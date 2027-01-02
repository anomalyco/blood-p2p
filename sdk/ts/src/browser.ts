import {
  SignalClient,
  identityFromSeed,
  verifyEd25519,
  type Identity,
  type InboundSignal,
  type SignalError,
} from "./signal.ts"
import {
  AsyncQueue,
  CloseReason,
  ConnClosedError,
  DEFAULT_RELAY_URL,
  MAX_RAW_FRAME_BYTES,
  MAX_RELAY_DATA_BYTES,
  RELAY_BP_FLAG_DROPPED,
  isRetryableCloseReason,
  isValidProtocol,
  normalizePeerKey,
  toHex,
  type Carrier,
  type CarrierDescription,
  type CloseReasonCode,
} from "./types.ts"

/** Default WebRTC DataChannel label expected by `blood_p2p` (`P2pConfig.data_channel_label`). */
export const DATA_CHANNEL_LABEL = "p2p"
/** Safe cross-browser DataChannel chunk size (60 KiB) for callers doing their own framing. */
export const BROWSER_CHUNK_BYTES = 60 * 1024
/** Backpressure high-water mark on `RTCDataChannel.bufferedAmount` (1 MiB). */
const BUFFERED_HIGH_WATER = 1024 * 1024
const BUFFERED_LOW_WATER = 256 * 1024
const DEFAULT_OPEN_TIMEOUT_MS = 15_000
/** Default per-connection queued inbound message byte cap (16 MiB). */
const DEFAULT_MAX_RX_BYTES = 16 * 1024 * 1024

const MAX_RX_MESSAGES = 1024
// An expired admission releases its slot, but the callback may ignore cancellation.
const MAX_AUTHORIZATIONS = 32
const MAX_CANDIDATES = 128
const RELAY_SIGNATURE_BYTES = 64
const RELAY_SEQUENCE_BYTES = 8
const RELAY_HEADER_BYTES = RELAY_SIGNATURE_BYTES + RELAY_SEQUENCE_BYTES
const RELAY_MORE = 1n << 63n
const RELAY_ATTRIBUTE = "a=x-blood-relay-v2:"

function relayNonce(sdp: string): string | undefined {
  const attrs = sdp.split(/\r?\n/).filter((line) => line.startsWith(RELAY_ATTRIBUTE))
  const nonce = attrs[0]?.slice(RELAY_ATTRIBUTE.length)
  return attrs.length === 1 && nonce && /^[a-f0-9]{64}$/.test(nonce) ? nonce : undefined
}

function resolveMaxRxBytes(value: number | undefined, fallback: number): number {
  const n = value ?? fallback
  if (!Number.isFinite(n) || n <= 0) {
    throw new RangeError("maxRxBytes must be a positive finite number")
  }
  return n
}

export const DEFAULT_ICE_SERVERS: readonly RTCIceServer[] = [
  { urls: "stun:p2p.anoma.ly:3478" },
]

/**
 * Splits `bytes` into `<= maxChunk` zero-copy `subarray` slices (unframed).
 * `BrowserConn.send()` does not call this because `raw_datachannel_mode` preserves
 * 1:1 message boundaries without reassembly framing.
 */
export function splitChunks(bytes: Uint8Array, maxChunk = BROWSER_CHUNK_BYTES): Uint8Array[] {
  if (bytes.byteLength <= maxChunk) return [bytes]
  const out: Uint8Array[] = []
  for (let off = 0; off < bytes.byteLength; off += maxChunk) {
    out.push(bytes.subarray(off, Math.min(off + maxChunk, bytes.byteLength)))
  }
  return out
}

export interface BrowserBindOptions {
  /** 32-byte Ed25519 secret seed. */
  readonly secretKey: Uint8Array
  /** Signaling/relay WebSocket URL (default `wss://p2p.anoma.ly/ws`). */
  readonly relayUrl?: string
  /** STUN/TURN servers (default `[{ urls: "stun:p2p.anoma.ly:3478" }]`). */
  readonly iceServers?: readonly RTCIceServer[]
  /**
   * Optional time in ms to wait for ICE gathering before sending SDP (default `0` = pure trickle ICE).
   * Set e.g. `1500` when dialing a `p2p_ffi` peer until `bp_conn_on_remote_candidate` is exported.
   */
  readonly gatherTimeoutMs?: number
  /**
   * Allow signed browser-to-browser WebSocket fallback on initial WebRTC timeout (default false).
   * Both sides must opt in to v2. Each frame carries a 64-byte signature and an 8-byte
   * sequence word. The largest messages use two frames. There is no confidentiality.
   * Note: browser peers run without `p2p_conn`'s carrier/relay-AEAD envelope (`raw_datachannel_mode`);
   * always run an end-to-end encrypted layer such as OpenCode's Noise XX `Link` on top.
   */
  readonly relayFallback?: boolean
  /** Inbound authorization and WebRTC deadline (default 15000 ms). Signed fallback can take another 15000 ms. */
  readonly acceptTimeoutMs?: number
  /** Max queued unread inbound bytes per connection before closing it (default 16 MiB). */
  readonly maxRxBytes?: number
  readonly keepaliveMs?: number
  readonly createWebSocket?: (url: string) => WebSocket
  /** Allow inbound offers. Defaults to true only with a handler or a waiting accept(). */
  readonly listen?: boolean
  /** Live inbound connections plus pending admissions (default 32). */
  readonly maxInbound?: number
  /** Called before allocating WebRTC. The signaling key is a claim. Return a close reason to deny.
   * Honor cancellation: unsettled callbacks continue to count against the callback cap. */
  readonly onAuthorize?: (
    peerKey: Uint8Array,
    protocol: string | undefined,
    signal: AbortSignal,
  ) => CloseReasonCode | null | undefined | Promise<CloseReasonCode | null | undefined>
  readonly onConnection?: (conn: BrowserConn) => void
  readonly onSignalError?: (err: SignalError) => void
}

export interface BrowserConnectOptions {
  /** Optional protocol/ALPN identifier (`1..=64` printable non-whitespace ASCII bytes) sent on `offer`. */
  readonly protocol?: string
  readonly timeoutMs?: number
  readonly gatherTimeoutMs?: number
  readonly relayFallback?: boolean
  /** Max queued unread inbound bytes for this connection before closing it (defaults to endpoint `maxRxBytes`). */
  readonly maxRxBytes?: number
}

interface OpenWaiter {
  resolve: () => void
  reject: (err: Error) => void
}

function waitForIceGathering(pc: RTCPeerConnection, timeoutMs: number): Promise<void> {
  if (timeoutMs <= 0 || pc.iceGatheringState === "complete") return Promise.resolve()
  return new Promise<void>((resolve) => {
    const done = () => {
      clearTimeout(timer)
      pc.removeEventListener("icegatheringstatechange", onChange)
      resolve()
    }
    const onChange = () => {
      if (pc.iceGatheringState === "complete") done()
    }
    const timer = setTimeout(done, timeoutMs)
    pc.addEventListener("icegatheringstatechange", onChange)
  })
}

/**
 * Browser WebRTC peer connection (`raw_datachannel_mode`, DataChannel `"p2p"`).
 * Implements `Carrier` (`{ send, receive, close, describe }`) directly so it pairs
 * with OpenCode's Noise XX `Link` on top.
 */
export class BrowserConn implements Carrier {
  readonly remoteId: string
  readonly remoteKey: Uint8Array
  readonly protocol: string | undefined
  readonly pc: RTCPeerConnection

  private readonly signal: SignalClient
  private readonly onRemove: (conn: BrowserConn) => void
  private readonly gatherTimeoutMs: number
  private readonly relayFallback: boolean
  private readonly maxRxBytes: number
  private readonly localNonce: string | undefined
  private peerNonce?: string
  private applyingAnswer = false
  private pendingCommit?: Uint8Array
  private relayPrefix?: Uint8Array
  private relayStarting = false
  private relaySent = false
  private relayTimer?: ReturnType<typeof setTimeout>
  private txSeq = 0n
  private rxSeq = 0n
  private txTail = Promise.resolve()
  private rxTail = Promise.resolve()
  private verifying = 0
  private verifyingBytes = 0
  private sending = 0
  private candidateCount = 0
  private readonly rx = new AsyncQueue<Uint8Array>()
  private rxBytes = 0
  private readonly pendingCandidates: RTCIceCandidateInit[] = []
  private dc: RTCDataChannel | null = null
  private _mode: "none" | "direct" | "relay" = "none"
  private _closed = false
  private _closeErr: Error | null = null
  private openWaiters: OpenWaiter[] = []

  /** @internal */
  constructor(
    signal: SignalClient,
    remoteKey: Uint8Array,
    remoteId: string,
    iceServers: readonly RTCIceServer[],
    gatherTimeoutMs: number,
    relayFallback: boolean,
    onRemove: (conn: BrowserConn) => void,
    protocol?: string,
    maxRxBytes = DEFAULT_MAX_RX_BYTES,
  ) {
    this.signal = signal
    this.remoteKey = remoteKey
    this.remoteId = remoteId
    this.protocol = protocol
    this.gatherTimeoutMs = gatherTimeoutMs
    this.relayFallback = relayFallback
    if (relayFallback) this.localNonce = toHex(crypto.getRandomValues(new Uint8Array(32)))
    this.maxRxBytes = resolveMaxRxBytes(maxRxBytes, DEFAULT_MAX_RX_BYTES)
    this.onRemove = onRemove

    this.pc = new RTCPeerConnection({ iceServers: [...iceServers] })
    this.pc.onicecandidate = (ev) => {
      if (this._closed || this.relayStarting || !ev.candidate) return
      this.signal.sendSignal({
        type: "candidate",
        to: this.remoteId,
        candidate: ev.candidate.candidate,
        ...(ev.candidate.sdpMid ? { sdpMid: ev.candidate.sdpMid } : {}),
      })
    }
    this.pc.ondatachannel = (ev) => {
      this.attachChannel(ev.channel)
    }
    this.pc.oniceconnectionstatechange = () => {
      if (this._closed || this.relayStarting) return
      const st = this.pc.iceConnectionState
      if (st === "failed") {
        if (this.applyingAnswer && this._mode === "none") return
        if (this._mode === "none" && this.peerNonce && this.signal.authed) {
          this.startRelay()
        } else {
          this.fail(new ConnClosedError(CloseReason.IceFailed, true))
        }
      } else if (st === "closed") {
        this.close()
      }
    }
  }

  /** @internal */
  _matchesPolicy(relayFallback: boolean, maxRxBytes: number): boolean {
    return this.relayFallback === relayFallback && this.maxRxBytes === maxRxBytes
  }

  get mode(): "none" | "direct" | "relay" {
    return this._mode
  }

  get closed(): boolean {
    return this._closed
  }

  /** Resolves once the DataChannel (or relay fallback) is open and ready to send. */
  ready(timeoutMs = DEFAULT_OPEN_TIMEOUT_MS): Promise<void> {
    return this._waitOpen(timeoutMs, false)
  }

  /**
   * Sends a single framed message over the DataChannel or relay fallback,
   * preserving message boundaries. Waits for the channel to open if still connecting, and throws
   * `RangeError` if `message` exceeds the active transport's single-message cap
   * (`min(MAX_RAW_FRAME_BYTES, pc.sctp.maxMessageSize)` on direct, negotiated relay maximum minus 64 bytes on relay).
   */
  async send(message: Uint8Array): Promise<void> {
    if (this._closed) throw this._closeErr ?? new ConnClosedError(CloseReason.LocalClose, false)
    if (this._mode === "none") await this.ready()
    const dc = this.dc
    if (this._mode === "direct" && dc?.readyState === "open") {
      const sctpMax = this.pc.sctp?.maxMessageSize
      const max =
        sctpMax !== undefined && sctpMax > 0 ? Math.min(MAX_RAW_FRAME_BYTES, sctpMax) : MAX_RAW_FRAME_BYTES
      if (message.byteLength > max) {
        throw new RangeError(`frame of ${message.byteLength} bytes exceeds max ${max}`)
      }
      if (dc.bufferedAmount > BUFFERED_HIGH_WATER) {
        await this.waitBufferedLow(dc)
      }
      if (this._closed || dc.readyState !== "open") {
        throw this._closeErr ?? new ConnClosedError(CloseReason.RemoteClose, false)
      }
      dc.send(message as ArrayBufferView<ArrayBuffer>)
      return
    }
    if (this._mode === "relay") {
      const max = (this.signal.limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES) - RELAY_SIGNATURE_BYTES
      if (message.byteLength > max) {
        throw new RangeError(`frame of ${message.byteLength} bytes exceeds max ${max}`)
      }
      if (this.sending >= MAX_RX_MESSAGES) throw new Error("too many pending relay sends")
      this.sending++
      const copy = new Uint8Array(message)
      const sent = this.txTail.then(async () => {
        // Preserve the public message cap. Only the top eight sizes need a prefix.
        if (copy.length > max - RELAY_SEQUENCE_BYTES) {
          await this.sendSigned(copy.subarray(0, RELAY_SEQUENCE_BYTES), true)
          await this.sendSigned(copy.subarray(RELAY_SEQUENCE_BYTES))
        } else await this.sendSigned(copy)
      })
      this.txTail = sent.catch(() => this.fail(new ConnClosedError(CloseReason.Transient, true)))
      return sent.finally(() => this.sending--)
    }
    throw new Error("data channel is not open")
  }

  /** Receives the next message, throwing `ConnClosedError` once closed. */
  async receive(): Promise<Uint8Array> {
    const immediate = this.rx.tryShift()
    if (immediate !== undefined) {
      this.rxBytes -= immediate.byteLength
      return immediate
    }
    const msg = await this.rx.shift()
    if (msg === null) throw new ConnClosedError(CloseReason.RemoteClose, false)
    return msg
  }

  /** Triggers an ICE restart by sending an `ice_restart` SDP offer. */
  async restartIce(): Promise<void> {
    if (this._closed) throw new ConnClosedError(CloseReason.LocalClose, false)
    if (this._mode !== "direct") throw new Error("ICE restart requires a direct connection")
    const offer = await this.pc.createOffer({ iceRestart: true })
    await this.pc.setLocalDescription(offer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    const sdp = this.pc.localDescription?.sdp
    if (!this._closed && sdp) this.signal.sendSignal({ type: "ice_restart", to: this.remoteId, sdp })
  }

  describe(): CarrierDescription {
    if (this._mode === "none") return { type: "blood-p2p" }
    return { type: "blood-p2p", route: { path: this._mode === "direct" ? "direct" : "relayed", rtt: 0 } }
  }

  close(): void {
    if (this._closed) return
    this.pendingCommit = this.relayPrefix = undefined
    clearTimeout(this.relayTimer)
    this.pendingCandidates.length = 0
    this._closed = true
    this._mode = "none"
    const err = new ConnClosedError(CloseReason.LocalClose, false)
    this._closeErr = err
    this.dc?.close()
    this.pc.close()
    this.rx.close()
    this.rejectOpenWaiters(err)
    this.onRemove(this)
  }

  /** @internal */
  async _startOffer(timeoutMs: number): Promise<void> {
    const dc = this.pc.createDataChannel(DATA_CHANNEL_LABEL, { ordered: true })
    this.attachChannel(dc)
    const offer = await this.pc.createOffer()
    await this.pc.setLocalDescription(offer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    if (this._closed) throw this._closeErr ?? new ConnClosedError(CloseReason.LocalClose, false)
    let sdp = this.pc.localDescription?.sdp
    if (!sdp) throw new Error("missing local SDP offer")
    if (this.localNonce) sdp = `${sdp.trimEnd()}\r\n${RELAY_ATTRIBUTE}${this.localNonce}\r\n`
    if (!this.signal.sendSignal({ type: "offer", to: this.remoteId, sdp, protocol: this.protocol })) {
      throw new ConnClosedError(CloseReason.Transient, true)
    }
    await this._waitOpen(timeoutMs, true)
  }

  /** @internal */
  _onReject(reason: CloseReasonCode): void {
    this.fail(new ConnClosedError(reason, isRetryableCloseReason(reason)))
  }

  /** @internal */
  async _onOffer(sdp: string, deadline = Infinity): Promise<void> {
    await this.pc.setRemoteDescription({ type: "offer", sdp })
    await this.flushCandidates()
    const answer = await this.pc.createAnswer()
    await this.pc.setLocalDescription(answer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    let localSdp = this.pc.localDescription?.sdp
    if (this._closed || !localSdp) throw new Error("missing local SDP answer")
    if (performance.now() >= deadline) throw new Error("inbound offer expired")
    if (this.localNonce && this._mode === "none") {
      this.peerNonce = relayNonce(sdp)
      if (this.peerNonce) localSdp = `${localSdp.trimEnd()}\r\n${RELAY_ATTRIBUTE}${this.localNonce}\r\n`
    }
    if (!this.signal.sendSignal({ type: "answer", to: this.remoteId, sdp: localSdp })) {
      throw new ConnClosedError(CloseReason.Transient, true)
    }
  }

  /** @internal */
  async _onAnswer(sdp: string): Promise<void> {
    const nonce = this.localNonce && this._mode === "none" ? relayNonce(sdp) : undefined
    this.applyingAnswer = !!nonce
    try {
      await this.pc.setRemoteDescription({ type: "answer", sdp })
      if (this._closed) return
      if (nonce && this._mode === "none") {
        this.peerNonce = nonce
        if (this.pendingCommit) this._onRelay(this.pendingCommit)
        if (this.pc.iceConnectionState === "failed" && this.signal.authed) {
          this.startRelay()
          return
        }
      }
    } finally {
      this.applyingAnswer = false
      this.pendingCommit = undefined
    }
    await this.flushCandidates()
  }

  /** @internal */
  async _onCandidate(candidate: string, sdpMid?: string): Promise<void> {
    if (this._closed || this.relayStarting || candidate.length > 4096 || (sdpMid?.length ?? 0) > 256) return
    if (this.candidateCount >= MAX_CANDIDATES) return
    this.candidateCount++
    const init: RTCIceCandidateInit = { candidate, sdpMid: sdpMid ?? "0" }
    if (!this.pc.remoteDescription) {
      this.pendingCandidates.push(init)
      return
    }
    await this.pc.addIceCandidate(init)
  }

  /** @internal */
  _onRelayDropped(): void {
    if (this.relayStarting) this.fail(new ConnClosedError(CloseReason.Transient, true))
  }

  /** @internal */
  _onRelay(payload: Uint8Array): void {
    if (this._closed || this._mode === "direct") return
    const size = payload.byteLength
    if (size < RELAY_HEADER_BYTES || size > (this.signal.limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES)) return
    const word = new DataView(payload.buffer, payload.byteOffset).getBigUint64(RELAY_SIGNATURE_BYTES)
    const seq = word & (RELAY_MORE - 1n)
    const commitment = word === 0n && size === RELAY_HEADER_BYTES
    if (!this.peerNonce) {
      if (this.applyingAnswer && commitment) this.pendingCommit ??= new Uint8Array(payload)
      return
    }
    // Before local fallback, remember only a verified peer commitment. It cannot switch our path.
    if (seq < this.rxSeq || (!this.relayStarting && (!commitment || this.verifying))) return
    if (this.verifying >= MAX_RX_MESSAGES || this.verifyingBytes + size - RELAY_HEADER_BYTES > this.maxRxBytes) {
      this.fail(new ConnClosedError(CloseReason.Aborted, false))
      return
    }
    const frame = new Uint8Array(payload)
    this.verifying++
    this.verifyingBytes += size - RELAY_HEADER_BYTES
    this.rxTail = this.rxTail.then(async () => {
      if (this._closed || this._mode === "direct") return
      if (seq < this.rxSeq) return
      const body = frame.subarray(RELAY_HEADER_BYTES)
      const valid = await verifyEd25519(
        this.remoteKey, this.signedMessage(false, word, body), frame.subarray(0, RELAY_SIGNATURE_BYTES),
      )
      if (this._closed || this.mode === "direct" || !valid) return
      // Only an authenticated future sequence proves loss. Replays and forged gaps are inert.
      if (seq !== this.rxSeq || (seq === 0n && !commitment)) {
        this.fail(new ConnClosedError(CloseReason.Transient, true))
        return
      }
      this.rxSeq++
      if (commitment) return this.finishRelay()
      if (this._mode !== "relay") {
        this.fail(new ConnClosedError(CloseReason.Transient, true))
        return
      }
      if (word & RELAY_MORE) {
        if (this.relayPrefix || body.length !== RELAY_SEQUENCE_BYTES) {
          this.fail(new ConnClosedError(CloseReason.Aborted, false))
        } else this.relayPrefix = body
      } else if (this.relayPrefix) {
        const message = new Uint8Array(this.relayPrefix.length + body.length)
        message.set(this.relayPrefix)
        message.set(body, this.relayPrefix.length)
        this.relayPrefix = undefined
        this.enqueueRx(message)
      } else this.enqueueRx(body)
    }).catch(() => this.fail(new ConnClosedError(CloseReason.Aborted, false))).finally(() => {
      this.verifying--
      this.verifyingBytes -= size - RELAY_HEADER_BYTES
    })
  }

  // Sequence zero is an empty path commitment. Bind both fresh SDP nonces, direction,
  // identities and protocol so signatures cannot cross connections or message positions.
  private signedMessage(outgoing: boolean, seq: bigint, body: Uint8Array): Uint8Array {
    const local = [this.signal.id, this.localNonce]
    const remote = [this.remoteId, this.peerNonce]
    const header = new TextEncoder().encode(JSON.stringify([
      "blood-p2p.v2.browser-relay", outgoing ? local : remote, outgoing ? remote : local,
      this.protocol, seq.toString(),
    ]))
    const msg = new Uint8Array(header.length + body.length)
    msg.set(header)
    msg.set(body, header.length)
    return msg
  }

  private async sendSigned(body: Uint8Array, more = false): Promise<void> {
    if (this._closed) throw new ConnClosedError()
    if (this.txSeq >= RELAY_MORE) throw new Error("relay sequence exhausted")
    const word = more ? this.txSeq | RELAY_MORE : this.txSeq
    const sig = await this.signal.identity.sign(this.signedMessage(true, word, body))
    const frame = new Uint8Array(RELAY_HEADER_BYTES + body.length)
    frame.set(sig)
    new DataView(frame.buffer).setBigUint64(RELAY_SIGNATURE_BYTES, word)
    frame.set(body, RELAY_HEADER_BYTES)
    if (this._closed || !this.signal.sendRelay(this.remoteKey, frame)) {
      throw new ConnClosedError(CloseReason.Transient, true)
    }
    this.txSeq++
  }

  private enqueueRx(bytes: Uint8Array): void {
    if (this._closed) return
    if (
      this.rx.length >= MAX_RX_MESSAGES ||
      bytes.byteLength > MAX_RAW_FRAME_BYTES ||
      this.rxBytes + bytes.byteLength > this.maxRxBytes
    ) {
      this.fail(new ConnClosedError(CloseReason.Aborted, false))
      return
    }
    const before = this.rx.length
    if (this.rx.push(bytes) && this.rx.length > before) {
      this.rxBytes += bytes.byteLength
    }
  }

  private async flushCandidates(): Promise<void> {
    while (this.pendingCandidates.length > 0) {
      const c = this.pendingCandidates.shift()!
      await this.pc.addIceCandidate(c)
    }
  }

  private attachChannel(dc: RTCDataChannel): void {
    if (this._closed || this.relayStarting || this.dc || dc.label !== DATA_CHANNEL_LABEL || dc.ordered === false ||
        dc.maxRetransmits != null || dc.maxPacketLifeTime != null) {
      dc.close()
      return
    }
    dc.binaryType = "arraybuffer"
    dc.bufferedAmountLowThreshold = BUFFERED_LOW_WATER
    this.dc = dc
    const onOpen = () => {
      if (this._closed || this.relayStarting || this.dc !== dc) return
      this._mode = "direct"
      this.pendingCommit = undefined
      this.resolveOpenWaiters()
    }
    dc.onopen = onOpen
    dc.onmessage = (ev) => {
      if (this._closed || this.dc !== dc || this._mode !== "direct" || dc.readyState !== "open") return
      if (ev.data instanceof ArrayBuffer) {
        this.enqueueRx(new Uint8Array(ev.data))
      } else if (typeof ev.data === "string") {
        if (ev.data.length > this.maxRxBytes - this.rxBytes) {
          this.fail(new ConnClosedError(CloseReason.Aborted, false))
          return
        }
        this.enqueueRx(new TextEncoder().encode(ev.data))
      }
    }
    dc.onclose = () => {
      if (this._mode === "direct") this.close()
    }
    if (dc.readyState === "open") onOpen()
  }

  private startRelay(): void {
    if (this._closed || this._mode !== "none" || this.relayStarting) return
    this.relayStarting = true
    this.dc?.close()
    this.pc.close()
    this.relayTimer = setTimeout(() => this.fail(new Error("relay negotiation timed out")), DEFAULT_OPEN_TIMEOUT_MS)
    void this.sendSigned(new Uint8Array()).then(() => {
      this.relaySent = true
      this.finishRelay()
    }).catch(() => this.fail(new ConnClosedError(CloseReason.Transient, true)))
  }

  private finishRelay(): void {
    if (this._closed || !this.relaySent || this.rxSeq === 0n) return
    clearTimeout(this.relayTimer)
    this._mode = "relay"
    this.resolveOpenWaiters()
  }

  private resolveOpenWaiters(): void {
    const waiters = this.openWaiters
    this.openWaiters = []
    for (const w of waiters) w.resolve()
  }

  private rejectOpenWaiters(err: Error): void {
    const waiters = this.openWaiters
    this.openWaiters = []
    for (const w of waiters) w.reject(err)
  }

  /** @internal */
  _waitOpen(timeoutMs: number, failOnTimeout: boolean): Promise<void> {
    if (this._mode !== "none") return Promise.resolve()
    if (this._closed) return Promise.reject(this._closeErr ?? new ConnClosedError(CloseReason.LocalClose, false))
    if (this.openWaiters.length >= MAX_RX_MESSAGES) return Promise.reject(new Error("too many open waiters"))
    return new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const waiter: OpenWaiter = {
        resolve: () => {
          if (timer !== null) clearTimeout(timer)
          resolve()
        },
        reject: (err) => {
          if (timer !== null) clearTimeout(timer)
          reject(err)
        },
      }
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (failOnTimeout) {
            if (this.peerNonce && this.signal.authed) {
              this.startRelay()
              return
            }
            this.fail(new Error(`WebRTC connect to ${this.remoteId} timed out after ${timeoutMs}ms`))
            return
          }
          const idx = this.openWaiters.indexOf(waiter)
          if (idx >= 0) this.openWaiters.splice(idx, 1)
          reject(new Error(`WebRTC connect to ${this.remoteId} timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this.openWaiters.push(waiter)
    })
  }

  private waitBufferedLow(dc: RTCDataChannel): Promise<void> {
    return new Promise<void>((resolve) => {
      const done = () => {
        dc.removeEventListener("bufferedamountlow", done)
        dc.removeEventListener("close", done)
        resolve()
      }
      dc.addEventListener("bufferedamountlow", done, { once: true })
      dc.addEventListener("close", done, { once: true })
    })
  }

  private fail(err: Error): void {
    if (this._closed) return
    this.pendingCommit = this.relayPrefix = undefined
    clearTimeout(this.relayTimer)
    this.pendingCandidates.length = 0
    this._closed = true
    this._mode = "none"
    this._closeErr = err
    this.dc?.close()
    this.pc.close()
    this.rxBytes = 0
    this.rx.close(err)
    this.rejectOpenWaiters(err)
    this.onRemove(this)
  }
}

interface PendingOffer {
  controller: AbortController
  candidates: Extract<InboundSignal, { type: "candidate" }>[]
}

/** Browser endpoint managing `SignalClient` and `RTCPeerConnection` peers. */
export class BrowserEndpoint {
  readonly id: string
  readonly publicKey: Uint8Array

  private readonly signal: SignalClient
  private readonly iceServers: readonly RTCIceServer[]
  private readonly gatherTimeoutMs: number
  private readonly relayFallback: boolean
  private readonly acceptTimeoutMs: number
  private readonly maxRxBytes: number
  private readonly onConnection?: (conn: BrowserConn) => void
  private readonly conns = new Map<string, BrowserConn>()
  private readonly listen?: boolean
  private readonly onAuthorize?: BrowserBindOptions["onAuthorize"]
  private readonly maxInbound: number
  private readonly incoming = new Set<BrowserConn>()
  private readonly acceptors = new Set<(conn: BrowserConn | null) => void>()
  private readonly inbound = new Set<BrowserConn>()
  private readonly opening = new Set<BrowserConn>()
  private readonly pending = new Map<string, PendingOffer>()
  private readonly describing = new Set<BrowserConn>()
  private authorizing = 0
  private closed = false

  private constructor(identity: Identity, options: BrowserBindOptions) {
    this.id = identity.id
    this.publicKey = identity.publicKey
    this.iceServers = options.iceServers ?? DEFAULT_ICE_SERVERS
    this.gatherTimeoutMs = options.gatherTimeoutMs ?? 0
    this.relayFallback = options.relayFallback ?? false
    this.acceptTimeoutMs = options.acceptTimeoutMs ?? DEFAULT_OPEN_TIMEOUT_MS
    this.maxRxBytes = resolveMaxRxBytes(options.maxRxBytes, DEFAULT_MAX_RX_BYTES)
    this.onConnection = options.onConnection
    this.listen = options.listen
    this.onAuthorize = options.onAuthorize
    this.maxInbound = options.maxInbound ?? 32
    if (!Number.isSafeInteger(this.maxInbound) || this.maxInbound <= 0) {
      throw new RangeError("maxInbound must be a positive integer")
    }
    if (!Number.isSafeInteger(this.acceptTimeoutMs) || this.acceptTimeoutMs <= 0 || this.acceptTimeoutMs > 0x7fffffff) {
      throw new RangeError("acceptTimeoutMs must be a positive timer interval")
    }
    this.signal = new SignalClient({
      url: options.relayUrl ?? DEFAULT_RELAY_URL,
      identity,
      keepaliveMs: options.keepaliveMs,
      createWebSocket: options.createWebSocket,
      onSignal: (msg) => void this.handleSignal(msg),
      onRelay: (fromKey, payload) => {
        this.conns.get(toHex(fromKey))?._onRelay(payload)
      },
      onBackpressure: ({ flags, peerKey }) => {
        if (flags & RELAY_BP_FLAG_DROPPED) this.conns.get(toHex(peerKey))?._onRelayDropped()
      },
      onStateChange: (authed) => {
        if (authed) return
        this.cancelPending()
        for (const c of this.conns.values()) if (c.mode !== "direct") c.close()
      },
      onError: options.onSignalError,
    })
  }

  /** @internal */
  static async _bind(options: BrowserBindOptions): Promise<BrowserEndpoint> {
    const identity = await identityFromSeed(options.secretKey)
    const ep = new BrowserEndpoint(identity, options)
    try {
      await ep.signal.ready()
      return ep
    } catch (err) {
      ep.close()
      throw err
    }
  }

  async connect(peerKey: Uint8Array | string, options?: BrowserConnectOptions): Promise<BrowserConn> {
    if (this.closed) throw new Error("endpoint closed")
    const protocol = options?.protocol
    if (protocol !== undefined && !isValidProtocol(protocol)) {
      throw new RangeError("protocol must be 1..=64 printable non-whitespace ASCII bytes")
    }
    const timeoutMs = options?.timeoutMs ?? DEFAULT_OPEN_TIMEOUT_MS
    const maxRxBytes = resolveMaxRxBytes(options?.maxRxBytes, this.maxRxBytes)
    const { bytes, hex } = normalizePeerKey(peerKey)
    const relayFallback = options?.relayFallback ?? this.relayFallback
    const existing = this.conns.get(hex)
    if (existing && !existing.closed) {
      if (existing.protocol !== protocol) {
        throw new Error(
          `connection to ${hex} already open with protocol ${existing.protocol ?? "<none>"} (requested ${protocol ?? "<none>"}); concurrent multi-protocol connections to the same peer are not supported`,
        )
      }
      if (!existing._matchesPolicy(relayFallback, maxRxBytes)) {
        throw new Error("existing connection has incompatible relayFallback or maxRxBytes")
      }
      if (existing.mode === "none") await existing.ready(timeoutMs)
      if (existing.closed) throw new ConnClosedError()
      return existing
    }
    if (this.pending.has(hex)) throw new ConnClosedError(CloseReason.Busy, true)
    const conn = new BrowserConn(
      this.signal,
      bytes,
      hex,
      this.iceServers,
      options?.gatherTimeoutMs ?? this.gatherTimeoutMs,
      relayFallback,
      (c) => {
        if (this.conns.get(c.remoteId) === c) this.conns.delete(c.remoteId)
        this.describing.delete(c)
      },
      protocol,
      maxRxBytes,
    )
    this.conns.set(hex, conn)
    try {
      await conn._startOffer(timeoutMs)
    } catch (err) {
      conn.close()
      throw err
    }
    return conn
  }

  accept(): Promise<BrowserConn | null> {
    const next = this.incoming.values().next().value
    if (next) {
      this.incoming.delete(next)
      return Promise.resolve(next)
    }
    if (this.closed || this.listen === false) return Promise.resolve(null)
    if (this.acceptors.size >= this.maxInbound) return Promise.reject(new Error("too many pending accepts"))
    return new Promise((resolve) => this.acceptors.add(resolve))
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<BrowserConn, void, void> {
    while (true) {
      const next = await this.accept()
      if (!next) return
      yield next
    }
  }

  private cancelPending(): void {
    const pending = [...this.pending.values()]
    this.pending.clear()
    for (const { controller } of pending) controller.abort()
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.cancelPending()
    for (const c of [...this.conns.values()]) c.close()
    this.conns.clear()
    for (const resolve of this.acceptors) resolve(null)
    this.acceptors.clear()
    this.signal.close()
  }

  private async admit(msg: Extract<InboundSignal, { type: "offer" }>): Promise<void> {
    const { from, protocol } = msg
    const reject = (reason: CloseReasonCode) => {
      this.signal.sendSignal({ type: "reject", to: from, protocol, reason })
    }
    if (this.conns.has(from) || this.pending.has(from)) return reject(CloseReason.Busy)
    const listening = this.listen ?? Boolean(this.onConnection || this.onAuthorize || this.acceptors.size > this.opening.size)
    if (!listening || from === this.id) return reject(CloseReason.PolicyDenied)
    if (this.pending.size + this.inbound.size >= this.maxInbound || this.authorizing >= MAX_AUTHORIZATIONS) {
      return reject(CloseReason.Busy)
    }

    const key = normalizePeerKey(from)
    const deadline = performance.now() + this.acceptTimeoutMs
    const candidates: PendingOffer["candidates"] = []
    if (this.onAuthorize) {
      const controller = new AbortController()
      this.pending.set(from, { controller, candidates })
      const timer = setTimeout(() => {
        if (this.pending.get(from)?.controller !== controller) return
        this.pending.delete(from)
        controller.abort()
        reject(CloseReason.PolicyDenied)
      }, this.acceptTimeoutMs)
      controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true })
      this.authorizing++
      let reason: CloseReasonCode | null | undefined
      try {
        reason = await this.onAuthorize(key.bytes.slice(), protocol, controller.signal)
      } catch {
        reason = CloseReason.PolicyDenied
      } finally {
        clearTimeout(timer)
        this.authorizing--
      }
      if (this.pending.get(from)?.controller !== controller) return
      this.pending.delete(from)
      if (performance.now() >= deadline || this.closed || this.conns.has(from)) {
        controller.abort()
        return reject(CloseReason.PolicyDenied)
      }
      if (reason != null) return reject(reason)
    }

    const conn = new BrowserConn(
      this.signal, key.bytes, key.hex, this.iceServers, this.gatherTimeoutMs, this.relayFallback,
      (c) => {
        if (this.conns.get(from) === c) this.conns.delete(from)
        this.describing.delete(c)
        this.opening.delete(c)
        this.inbound.delete(c)
        this.incoming.delete(c)
      },
      protocol, this.maxRxBytes,
    )
    this.conns.set(from, conn)
    this.inbound.add(conn)
    this.opening.add(conn)
    const timer = setTimeout(() => conn.close(), Math.max(1, deadline - performance.now()))
    try {
      for (const candidate of candidates) void conn._onCandidate(candidate.candidate, candidate.sdpMid)
      await conn._onOffer(msg.sdp, deadline)
      clearTimeout(timer)
      await conn._waitOpen(Math.max(1, deadline - performance.now()), true)
      this.opening.delete(conn)
      if (conn.closed || this.closed) return
      const accept = this.acceptors.values().next().value
      if (this.onConnection) this.onConnection(conn)
      else if (accept) {
        this.acceptors.delete(accept)
        accept(conn)
      } else this.incoming.add(conn)
    } catch {
      conn.close()
    } finally {
      clearTimeout(timer)
    }
  }

  private async handleSignal(msg: InboundSignal): Promise<void> {
    if (this.closed) return
    const conn = this.conns.get(msg.from)
    if (msg.type === "reject") {
      const pending = this.pending.get(msg.from)
      if (pending) {
        this.pending.delete(msg.from)
        pending.controller.abort()
      }
      if (conn?.mode === "none" && (msg.protocol === undefined || msg.protocol === conn.protocol)) {
        conn._onReject(msg.reason)
      }
      return
    }
    try {
      if (msg.type === "offer") return await this.admit(msg)
      if (!conn && msg.type === "candidate") {
        const pending = this.pending.get(msg.from)
        if (pending && pending.candidates.length < MAX_CANDIDATES &&
            msg.candidate.length <= 4096 && (msg.sdpMid?.length ?? 0) <= 256) {
          pending.candidates.push(msg)
        }
        return
      }
      if (!conn || conn.closed || conn.mode === "relay") return
      if (msg.type === "candidate") return await conn._onCandidate(msg.candidate, msg.sdpMid)
      if (this.describing.has(conn)) return
      this.describing.add(conn)
      try {
        if (msg.type === "ice_restart" && conn.mode === "direct") await conn._onOffer(msg.sdp)
        if (msg.type === "answer" && conn.pc.localDescription?.type === "offer" &&
            (conn.pc.signalingState === "have-local-offer" || !conn.pc.remoteDescription)) {
          await conn._onAnswer(msg.sdp)
        }
      } finally {
        this.describing.delete(conn)
      }
    } catch {
      // Malformed or late SDP/candidates and rejected offers cannot affect other peers.
    }
  }
}

/** Binds a browser WebRTC endpoint. */
export function bindBrowser(options: BrowserBindOptions): Promise<BrowserEndpoint> {
  return BrowserEndpoint._bind(options)
}
