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
  normalizePeerKey,
  toHex,
  type Carrier,
  type CarrierDescription,
} from "./types.ts"

/** Default WebRTC DataChannel label expected by `blood_p2p` (`P2pConfig.data_channel_label`). */
export const DATA_CHANNEL_LABEL = "p2p"
/** Safe cross-browser DataChannel chunk size (60 KiB). */
export const BROWSER_CHUNK_BYTES = 60 * 1024
/** Backpressure high-water mark on `RTCDataChannel.bufferedAmount` (1 MiB). */
const BUFFERED_HIGH_WATER = 1024 * 1024
const BUFFERED_LOW_WATER = 256 * 1024

export const DEFAULT_ICE_SERVERS: readonly RTCIceServer[] = [
  { urls: "stun:p2p.anoma.ly:3478" },
]

/** Splits `bytes` into `<= maxChunk` zero-copy `subarray` slices. */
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
  readonly keepaliveMs?: number
  readonly createWebSocket?: (url: string) => WebSocket
  readonly onConnection?: (conn: BrowserConn) => void
  readonly onSignalError?: (err: SignalError) => void
}

export interface BrowserConnectOptions {
  readonly timeoutMs?: number
  readonly gatherTimeoutMs?: number
  readonly relayFallback?: boolean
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
  readonly pc: RTCPeerConnection

  private readonly signal: SignalClient
  private readonly onRemove: (conn: BrowserConn) => void
  private readonly gatherTimeoutMs: number
  private readonly relayFallback: boolean
  private readonly rx = new AsyncQueue<Uint8Array>()
  private readonly pendingCandidates: RTCIceCandidateInit[] = []
  private dc: RTCDataChannel | null = null
  private _mode: "none" | "direct" | "relay" = "none"
  private _closed = false
  private openResolve: (() => void) | null = null
  private openReject: ((err: Error) => void) | null = null

  /** @internal */
  constructor(
    signal: SignalClient,
    remoteKey: Uint8Array,
    remoteId: string,
    iceServers: readonly RTCIceServer[],
    gatherTimeoutMs: number,
    relayFallback: boolean,
    onRemove: (conn: BrowserConn) => void,
  ) {
    this.signal = signal
    this.remoteKey = remoteKey
    this.remoteId = remoteId
    this.gatherTimeoutMs = gatherTimeoutMs
    this.relayFallback = relayFallback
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

  /** Sends bytes over the DataChannel (chunked at 60 KiB) or relay fallback if active. */
  async send(message: Uint8Array): Promise<void> {
    if (this._closed) throw new ConnClosedError(CloseReason.LocalClose, false)
    const chunks = splitChunks(message, BROWSER_CHUNK_BYTES)
    const dc = this.dc
    if (dc && dc.readyState === "open") {
      for (const chunk of chunks) {
        if (dc.bufferedAmount > BUFFERED_HIGH_WATER) {
          await this.waitBufferedLow(dc)
        }
        if (this._closed || dc.readyState !== "open") {
          throw new ConnClosedError(CloseReason.RemoteClose, false)
        }
        dc.send(chunk as ArrayBufferView<ArrayBuffer>)
      }
      return
    }
    if (this._mode === "relay") {
      for (const chunk of chunks) {
        if (!this.signal.sendRelay(this.remoteKey, chunk)) {
          throw new ConnClosedError(CloseReason.Transient, true)
        }
      }
      return
    }
    throw new Error("data channel is not open")
  }

  /** Receives the next message, throwing `ConnClosedError` once closed. */
  async receive(): Promise<Uint8Array> {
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
    this.dc?.close()
    this.pc.close()
    this.rx.close()
    const rej = this.openReject
    this.openResolve = null
    this.openReject = null
    rej?.(new ConnClosedError(CloseReason.LocalClose, false))
    this.onRemove(this)
  }

  /** @internal */
  async _startOffer(timeoutMs: number): Promise<void> {
    const dc = this.pc.createDataChannel(DATA_CHANNEL_LABEL, { ordered: true })
    this.attachChannel(dc)
    const offer = await this.pc.createOffer()
    await this.pc.setLocalDescription(offer)
    await waitForIceGathering(this.pc, this.gatherTimeoutMs)
    const sdp = this.pc.localDescription?.sdp
    if (!sdp) throw new Error("missing local SDP offer")
    this.signal.sendSignal({ type: "offer", to: this.remoteId, sdp })
    await this.waitOpen(timeoutMs)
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
    this.rx.push(payload.slice())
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
    dc.onopen = () => {
      if (this._closed) return
      this._mode = "direct"
      const res = this.openResolve
      this.openResolve = null
      this.openReject = null
      res?.()
    }
    dc.onmessage = (ev) => {
      if (this._closed) return
      if (ev.data instanceof ArrayBuffer) {
        this.rx.push(new Uint8Array(ev.data))
      } else if (typeof ev.data === "string") {
        this.rx.push(new TextEncoder().encode(ev.data))
      }
    }
    dc.onclose = () => {
      if (this._mode === "direct") this.close()
    }
  }

  private activateRelay(): void {
    this._mode = "relay"
    const res = this.openResolve
    this.openResolve = null
    this.openReject = null
    res?.()
  }

  private waitOpen(timeoutMs: number): Promise<void> {
    if (this._mode !== "none") return Promise.resolve()
    return new Promise<void>((resolve, reject) => {
      const timer =
        timeoutMs > 0
          ? setTimeout(() => {
              if (this.relayFallback && this.signal.authed) {
                this.activateRelay()
                return
              }
              this.fail(new Error(`WebRTC connect to ${this.remoteId} timed out after ${timeoutMs}ms`))
            }, timeoutMs)
          : null
      this.openResolve = () => {
        if (timer !== null) clearTimeout(timer)
        resolve()
      }
      this.openReject = (err) => {
        if (timer !== null) clearTimeout(timer)
        reject(err)
      }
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
    this.dc?.close()
    this.pc.close()
    this.rx.close(err)
    const rej = this.openReject
    this.openResolve = null
    this.openReject = null
    rej?.(err)
    this.onRemove(this)
  }
}

/** Browser endpoint managing `SignalClient` and `RTCPeerConnection` peers. */
export class BrowserEndpoint {
  readonly id: string
  readonly publicKey: Uint8Array

  private readonly signal: SignalClient
  private readonly iceServers: readonly RTCIceServer[]
  private readonly gatherTimeoutMs: number
  private readonly relayFallback: boolean
  private readonly onConnection?: (conn: BrowserConn) => void
  private readonly conns = new Map<string, BrowserConn>()
  private readonly incoming = new AsyncQueue<BrowserConn>()
  private closed = false

  private constructor(identity: Identity, options: BrowserBindOptions) {
    this.id = identity.id
    this.publicKey = identity.publicKey
    this.iceServers = options.iceServers ?? DEFAULT_ICE_SERVERS
    this.gatherTimeoutMs = options.gatherTimeoutMs ?? 0
    this.relayFallback = options.relayFallback ?? false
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
    const { bytes, hex } = normalizePeerKey(peerKey)
    const existing = this.conns.get(hex)
    if (existing && !existing.closed) return existing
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
    )
    this.conns.set(hex, conn)
    await conn._startOffer(options?.timeoutMs ?? 15_000)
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
    if (msg.type === "offer" || msg.type === "ice_restart") {
      let conn = this.conns.get(msg.from)
      let isNew = false
      if (!conn || conn.closed) {
        if (msg.type === "ice_restart") return
        const { bytes, hex } = normalizePeerKey(msg.from)
        conn = new BrowserConn(
          this.signal,
          bytes,
          hex,
          this.iceServers,
          this.gatherTimeoutMs,
          this.relayFallback,
          (c) => {
            if (this.conns.get(c.remoteId) === c) this.conns.delete(c.remoteId)
          },
        )
        this.conns.set(hex, conn)
        isNew = true
      }
      await conn._onOffer(msg.sdp)
      if (isNew && !conn.closed) {
        if (this.onConnection) this.onConnection(conn)
        else this.incoming.push(conn)
      }
    } else if (msg.type === "answer") {
      await this.conns.get(msg.from)?._onAnswer(msg.sdp)
    } else if (msg.type === "candidate") {
      await this.conns.get(msg.from)?._onCandidate(msg.candidate, msg.sdpMid)
    }
  }
}

/** Binds a browser WebRTC endpoint. */
export function bindBrowser(options: BrowserBindOptions): Promise<BrowserEndpoint> {
  return BrowserEndpoint._bind(options)
}
