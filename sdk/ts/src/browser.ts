import {
  SignalClient,
  identityFromSeed,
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
  isRetryableCloseReason,
  isValidProtocol,
  normalizePeerId,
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
   * Fall back to raw binary WebSocket `relay_data` if WebRTC fails or times out (default `false`).
   * Note: browser peers run without `p2p_conn`'s carrier/relay-AEAD envelope (`raw_datachannel_mode`);
   * always run an end-to-end encrypted layer such as OpenCode's Noise XX `Link` on top.
   */
  readonly relayFallback?: boolean
  /** Max time in ms to wait for an inbound DataChannel (or relay fallback) to open before dropping it (default `15000`). */
  readonly acceptTimeoutMs?: number
  /** Max queued unread inbound bytes per connection before closing it (default 16 MiB). */
  readonly maxRxBytes?: number
  readonly keepaliveMs?: number
  readonly createWebSocket?: (url: string) => WebSocket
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
    this.maxRxBytes = resolveMaxRxBytes(maxRxBytes, DEFAULT_MAX_RX_BYTES)
    this.onRemove = onRemove

    this.pc = new RTCPeerConnection({ iceServers: [...iceServers] })
    this.pc.onicecandidate = (ev) => {
      if (this._closed || !ev.candidate) return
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
      if (this._closed) return
      const st = this.pc.iceConnectionState
      if (st === "failed") {
        if (this.relayFallback && this.signal.authed) {
          this.activateRelay()
        } else {
          this.fail(new ConnClosedError(CloseReason.IceFailed, true))
        }
      } else if (st === "closed") {
        this.close()
      }
    }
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
   * Sends a single framed message over the DataChannel or relay fallback without
   * splitting it. Waits for the channel to open if still connecting, and throws
   * `RangeError` if `message` exceeds the active transport's single-message cap
   * (`min(MAX_RAW_FRAME_BYTES, pc.sctp.maxMessageSize)` on direct, `MAX_RELAY_DATA_BYTES` on relay).
   */
  async send(message: Uint8Array): Promise<void> {
    if (this._closed) throw this._closeErr ?? new ConnClosedError(CloseReason.LocalClose, false)
    if (this._mode === "none") await this.ready()
    const dc = this.dc
    if (dc && dc.readyState === "open") {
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
      const max = this.signal.limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES
      if (message.byteLength > max) {
        throw new RangeError(`frame of ${message.byteLength} bytes exceeds max ${max}`)
      }
      if (!this.signal.sendRelay(this.remoteKey, message)) {
        throw new ConnClosedError(CloseReason.Transient, true)
      }
      return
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
    const offer = await this.pc.createOffer({ iceRestart: true })
    await this.pc.setLocalDescription(offer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    const sdp = this.pc.localDescription?.sdp
    if (sdp) this.signal.sendSignal({ type: "ice_restart", to: this.remoteId, sdp })
  }

  describe(): CarrierDescription {
    if (this._mode === "none") return { type: "blood-p2p" }
    return { type: "blood-p2p", route: { path: this._mode === "direct" ? "direct" : "relayed", rtt: 0 } }
  }

  close(): void {
    if (this._closed) return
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
    const sdp = this.pc.localDescription?.sdp
    if (!sdp) throw new Error("missing local SDP offer")
    this.signal.sendSignal(
      this.protocol !== undefined
        ? { type: "offer", to: this.remoteId, sdp, protocol: this.protocol }
        : { type: "offer", to: this.remoteId, sdp },
    )
    await this._waitOpen(timeoutMs, true)
  }

  /** @internal */
  _onReject(reason: CloseReasonCode): void {
    this.fail(new ConnClosedError(reason, isRetryableCloseReason(reason)))
  }

  /** @internal */
  async _onOffer(sdp: string): Promise<void> {
    await this.pc.setRemoteDescription({ type: "offer", sdp })
    await this.flushCandidates()
    const answer = await this.pc.createAnswer()
    await this.pc.setLocalDescription(answer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    const localSdp = this.pc.localDescription?.sdp
    if (localSdp) this.signal.sendSignal({ type: "answer", to: this.remoteId, sdp: localSdp })
  }

  /** @internal */
  async _onAnswer(sdp: string): Promise<void> {
    await this.pc.setRemoteDescription({ type: "answer", sdp })
    await this.flushCandidates()
  }

  /** @internal */
  async _onCandidate(candidate: string, sdpMid?: string): Promise<void> {
    const init: RTCIceCandidateInit = { candidate, sdpMid: sdpMid ?? "0" }
    if (!this.pc.remoteDescription) {
      this.pendingCandidates.push(init)
      return
    }
    await this.pc.addIceCandidate(init)
  }

  /** @internal */
  _onRelay(payload: Uint8Array): void {
    if (!this.relayFallback || this._closed) return
    if (this._mode === "none") this.activateRelay()
    if (this.rxBytes + payload.byteLength > this.maxRxBytes) {
      this.fail(new ConnClosedError(CloseReason.Aborted, false))
      return
    }
    this.enqueueRx(payload.slice())
  }

  private enqueueRx(bytes: Uint8Array): void {
    if (this._closed) return
    if (bytes.byteLength > this.maxRxBytes || this.rxBytes + bytes.byteLength > this.maxRxBytes) {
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
    dc.binaryType = "arraybuffer"
    dc.bufferedAmountLowThreshold = BUFFERED_LOW_WATER
    this.dc = dc
    const onOpen = () => {
      if (this._closed) return
      this._mode = "direct"
      this.resolveOpenWaiters()
    }
    dc.onopen = onOpen
    dc.onmessage = (ev) => {
      if (this._closed) return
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

  private activateRelay(): void {
    if (this._closed) return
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
            if (this.relayFallback && this.signal.authed) {
              this.activateRelay()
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

/** Browser endpoint managing `SignalClient` and `RTCPeerConnection` peers. */
export class BrowserEndpoint {
  readonly id: string
  readonly sigAlg: number
  readonly publicKey: Uint8Array
  readonly peerId: Uint8Array

  private readonly signal: SignalClient
  private readonly iceServers: readonly RTCIceServer[]
  private readonly gatherTimeoutMs: number
  private readonly relayFallback: boolean
  private readonly acceptTimeoutMs: number
  private readonly maxRxBytes: number
  private readonly onConnection?: (conn: BrowserConn) => void
  private readonly conns = new Map<string, BrowserConn>()
  private readonly incoming = new AsyncQueue<BrowserConn>()
  private closed = false

  private constructor(identity: Identity, options: BrowserBindOptions) {
    this.id = identity.id
    this.sigAlg = identity.sigAlg
    this.publicKey = identity.publicKey
    this.peerId = identity.peerId
    this.iceServers = options.iceServers ?? DEFAULT_ICE_SERVERS
    this.gatherTimeoutMs = options.gatherTimeoutMs ?? 0
    this.relayFallback = options.relayFallback ?? false
    this.acceptTimeoutMs = options.acceptTimeoutMs ?? DEFAULT_OPEN_TIMEOUT_MS
    this.maxRxBytes = resolveMaxRxBytes(options.maxRxBytes, DEFAULT_MAX_RX_BYTES)
    this.onConnection = options.onConnection
    this.signal = new SignalClient({
      url: options.relayUrl ?? DEFAULT_RELAY_URL,
      identity,
      keepaliveMs: options.keepaliveMs,
      createWebSocket: options.createWebSocket,
      onSignal: (msg) => void this.handleSignal(msg),
      onRelay: (fromKey, payload) => {
        this.conns.get(toHex(fromKey))?._onRelay(payload)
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
    const { bytes, hex } = normalizePeerId(peerKey)
    const existing = this.conns.get(hex)
    if (existing && !existing.closed) {
      if (existing.protocol !== protocol) {
        throw new Error(
          `connection to ${hex} already open with protocol ${existing.protocol ?? "<none>"} (requested ${protocol ?? "<none>"}); concurrent multi-protocol connections to the same peer are not supported`,
        )
      }
      if (existing.mode === "none") await existing.ready(timeoutMs)
      return existing
    }
    const conn = new BrowserConn(
      this.signal,
      bytes,
      hex,
      this.iceServers,
      options?.gatherTimeoutMs ?? this.gatherTimeoutMs,
      options?.relayFallback ?? this.relayFallback,
      (c) => {
        if (this.conns.get(c.remoteId) === c) this.conns.delete(c.remoteId)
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
    return this.incoming.shift()
  }

  [Symbol.asyncIterator](): AsyncGenerator<BrowserConn, void, void> {
    return this.incoming[Symbol.asyncIterator]()
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    for (const c of [...this.conns.values()]) c.close()
    this.conns.clear()
    this.incoming.close()
    this.signal.close()
  }

  private async handleSignal(msg: InboundSignal): Promise<void> {
    if (this.closed) return
    if (msg.type === "reject") {
      const conn = this.conns.get(msg.from)
      // Only honor unauthenticated signaling rejects before the connection opens.
      if (conn && !conn.closed && conn.mode === "none") {
        if (msg.protocol === undefined || msg.protocol === conn.protocol) {
          conn._onReject(msg.reason)
        }
      }
      return
    }
    if (msg.type === "offer" || msg.type === "ice_restart") {
      let conn = this.conns.get(msg.from)
      let isNew = false
      if (!conn || conn.closed) {
        if (msg.type !== "offer") return
        let key: { bytes: Uint8Array; hex: string }
        try {
          key = normalizePeerId(msg.from)
        } catch {
          return
        }
        conn = new BrowserConn(
          this.signal,
          key.bytes,
          key.hex,
          this.iceServers,
          this.gatherTimeoutMs,
          this.relayFallback,
          (c) => {
            if (this.conns.get(c.remoteId) === c) this.conns.delete(c.remoteId)
          },
          msg.protocol,
          this.maxRxBytes,
        )
        this.conns.set(key.hex, conn)
        isNew = true
      } else if (msg.type === "offer" && msg.protocol !== conn.protocol) {
        this.signal.sendSignal(
          msg.protocol !== undefined
            ? { type: "reject", to: msg.from, reason: CloseReason.Busy, protocol: msg.protocol }
            : { type: "reject", to: msg.from, reason: CloseReason.Busy },
        )
        return
      }
      try {
        await conn._onOffer(msg.sdp)
        if (isNew && !conn.closed && !this.closed) {
          await conn._waitOpen(this.acceptTimeoutMs, true)
        }
      } catch {
        if (isNew) conn.close()
        return
      }
      if (isNew && !conn.closed && !this.closed) {
        if (this.onConnection) this.onConnection(conn)
        else this.incoming.push(conn)
      }
    } else if (msg.type === "answer") {
      try {
        await this.conns.get(msg.from)?._onAnswer(msg.sdp)
      } catch {
        // Ignore late/invalid answers on closed or failed peer connections.
      }
    } else if (msg.type === "candidate") {
      try {
        await this.conns.get(msg.from)?._onCandidate(msg.candidate, msg.sdpMid)
      } catch {
        // Ignore late/invalid candidates on closed or failed peer connections.
      }
    }
  }
}

/** Binds a browser WebRTC endpoint. */
export function bindBrowser(options: BrowserBindOptions): Promise<BrowserEndpoint> {
  return BrowserEndpoint._bind(options)
}
