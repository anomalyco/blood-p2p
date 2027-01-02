import { timingSafeEqual } from "node:crypto"
import { lookup } from "node:dns/promises"
import { networkInterfaces } from "node:os"
import {
  BP_CAND_HOST,
  BP_CAND_SRFLX,
  BP_DESCRIBE_MAX_LEN,
  BP_ERR_BUF_TOO_SMALL,
  BP_ERR_CLOSED,
  BP_ERR_FULL,
  BP_ERR_INVALID_FORMAT,
  BP_ERR_WOULD_BLOCK,
  BP_NO_DEADLINE,
  BP_OK,
  BP_STATS_LEN,
  BP_VALID,
  assertNoTrap,
  PollBuffer,
  SendBatchWriter,
  decodeConnStats,
  decodePathInfo,
  decodePollBatch,
  encodeAcceptConfig,
  encodeCandidateList,
  encodeConnConfig,
  formatIpv4Be,
  formatIpv6,
  ipv4BeToBytes,
  loadBloodP2p,
  parseIpv4Be,
  parseIpv6,
  slicePtr,
  type AcceptPoolConfig,
  type BloodP2pSymbols,
  type ConnConfig,
  type LocalCandidate,
  type NativeConnStats,
  type PathInfo,
  type PollVisitor,
} from "./ffi.ts"
import {
  SignalClient,
  identityFromSeed,
  type Identity,
  type InboundSignal,
  type SignalError,
} from "./signal.ts"
import {
  buildStunBindingRequest,
  parseHostPort,
  parseStunBindingResponse,
  type StunMappedAddr,
} from "./stun.ts"
import {
  AsyncQueue,
  CONN_PHASES,
  CloseReason,
  ConnClosedError,
  DEFAULT_RELAY_URL,
  DEFAULT_STUN_ADDR,
  MAX_FRAME_BYTES,
  MAX_RAW_FRAME_BYTES,
  MAX_RELAY_DATA_BYTES,
  RELAY_BP_FLAG_RESUME,
  StreamResetError,
  closeReasonFromCode,
  isDirectMode,
  isRetryableCloseReason,
  isValidProtocol,
  normalizePeerId,
  toCarrier,
  toHex,
  type Carrier,
  type CarrierDescription,
  type CloseReasonCode,
  type ConnPhase,
  type PathMode,
  type RelayBackpressure,
  type RelayLimits,
  type StreamLike,
} from "./types.ts"

const RESOLVED: Promise<void> = Promise.resolve()
const LOOPBACK_BE = 0x7f00_0001
const LOOPBACK_V6 = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
const EMPTY = new Uint8Array(0)
const MAX_UDP_RETRY_QUEUE = 256
const DEFAULT_RX_HIGH_WATER_BYTES = 2 * 1024 * 1024
const textEncoder = new TextEncoder()

type UdpSock = Bun.udp.Socket<"buffer">

interface LocalIface {
  readonly ipBe: number
  readonly maskBe: number
}

interface LocalIfaceV6 {
  readonly bytes: Uint8Array
  readonly ip: string
}

interface PendingTx {
  readonly data: Uint8Array
  readonly resolve: () => void
  readonly reject: (err: unknown) => void
}

interface StreamTxQueue {
  items: PendingTx[]
  head: number
  finPending: boolean
}

interface PendingAuth {
  cancelled: boolean
  token: bigint
  readonly protocol: string | undefined
}

interface ConnectWaiter {
  target: PeerConn
  timer: ReturnType<typeof setTimeout> | null
  resolve: (conn: PeerConn) => void
  reject: (err: Error) => void
}

interface QueuedUdp {
  readonly data: Uint8Array
  readonly port: number
  readonly addr: string
}

export interface BindOptions {
  /** 32-byte Ed25519 secret seed. */
  readonly secretKey: Uint8Array
  /** Signaling/relay WebSocket URL, or `false` for offline mode (default `wss://p2p.anoma.ly/ws`). */
  readonly relayUrl?: string | false
  /** Ordered signaling/relay WebSocket URLs tried with failover (`[]` = offline mode). */
  readonly relayUrls?: readonly string[]
  /**
   * STUN `host:port` for srflx discovery, or `false` to disable
   * (default `p2p.anoma.ly:3478`, or `false` when offline).
   */
  readonly stunAddr?: string | false
  /** Timeout for initial STUN probe in ms (default 1500). */
  readonly stunTimeoutMs?: number
  /** Local IPv4 bind address (default `"0.0.0.0"`). */
  readonly bindHost?: string
  /** Local UDP bind port (default `0`, ephemeral). */
  readonly bindPort?: number
  /** Enable an IPv6 UDP socket when available (default `true` when `bindHost` is `"0.0.0.0"`/omitted). */
  readonly ipv6?: boolean
  /** Local IPv6 bind address (default `"::"`). */
  readonly bindHostV6?: string
  /** Local IPv6 UDP bind port (default `0`, ephemeral). */
  readonly bindPortV6?: number
  /** Set `false` to disable UDP completely (relay-only mode). */
  readonly udp?: boolean
  /** Path to `libblood_p2p.{so,dylib,dll}` (default `BLOOD_P2P_LIB`, `@anomaly/p2p-<platform>-<arch>`, or repo `.build/`). */
  readonly libPath?: string
  /** Maximum concurrent connections in the native engine (default 256). */
  readonly maxConns?: number
  /** Default `raw_datachannel_mode` for inbound connections (default `false`). */
  readonly rawDataChannel?: boolean
  /** Default `P2pConfig` knobs applied to new connections via `bp_conn_new_ex`. */
  readonly connConfig?: ConnConfig
  /**
   * Per-stream RX flow-control window in bytes for carrier-mode connections (default 2 MiB).
   * Must be at least as large as the largest single frame sent on a stream.
   */
  readonly rxHighWaterBytes?: number
  /**
   * Optional bounded pre-handshake admission pool (`true` / `"opencode"` uses
   * `mn_accept_opencode_defaults()`). Checked before `bp_conn_new_ex` on inbound offers;
   * refusals immediately reply with a signaling `reject`.
   */
  readonly acceptPool?: true | "opencode" | AcceptPoolConfig
  /**
   * Optional inbound-offer authorization hook invoked after `acceptPool` admits and before
   * `bp_conn_new_ex`. Return a `CloseReason` code to reject with that exact reason.
   */
  readonly onAuthorize?: (
    peerKey: Uint8Array,
    protocol: string | undefined,
  ) => CloseReasonCode | null | undefined | Promise<CloseReasonCode | null | undefined>
  /** Signal keepalive interval in ms (default 30000). */
  readonly keepaliveMs?: number
  /** Optional WebSocket factory (e.g. custom headers/TLS SNI). */
  readonly createWebSocket?: (url: string) => WebSocket
  /** Optional callback for incoming connections (otherwise use `accept()` / `for await`). */
  readonly onConnection?: (conn: PeerConn) => void
  /** Optional callback for relay signaling errors. */
  readonly onSignalError?: (err: SignalError) => void
}

export interface ConnectOptions {
  /** Optional protocol/ALPN identifier (`1..=64` printable ASCII `0x21..=0x7e`), sent on `offer` and bound into the authenticated handshake. */
  readonly protocol?: string
  /** Use `raw_datachannel_mode` (no carrier envelope; for plain browser `RTCPeerConnection`). */
  readonly rawDataChannel?: boolean
  /**
   * Ed25519 peer key pinned inside `p2p_conn` (defaults to `peerKey` in carrier mode;
   * pass `false` to disable native pinning).
   */
  readonly expectedPeerId?: Uint8Array | string | false
  /** Per-connection `P2pConfig` overrides (merged over `BindOptions.connConfig`). */
  readonly connConfig?: ConnConfig
  /** Per-stream RX flow-control window override in bytes (default `BindOptions.rxHighWaterBytes` / 2 MiB). */
  readonly rxHighWaterBytes?: number
  /** Handshake timeout in ms (default 15000). */
  readonly timeoutMs?: number
}

export interface AbortOptions {
  /** Optional delay in ms to wait after flushing the abort frame(s) before resolving. */
  readonly lingerMs?: number
}

export interface CloseOptions {
  /** Close reason sent on the wire to live connections (default `CloseReason.LocalClose`). */
  readonly reason?: CloseReasonCode
  /** Time in ms to keep WS/UDP sockets open after flushing abort frames (default `0`). */
  readonly lingerMs?: number
}

/**
 * Combined SDK-tracked and native `p2p_conn.ConnStats` (`bp_conn_stats`) counters.
 * All numeric fields are JSON-safe `number`s (use `decodeConnStats` in `@anomaly/p2p/ffi`
 * if you need exact 64-bit `bigint` timestamps).
 */
export interface ConnStats {
  readonly mode: PathMode
  readonly phase: ConnPhase
  readonly rttMs: number
  readonly bytesTx: number
  readonly bytesRx: number
  readonly framesTx: number
  readonly framesRx: number
  readonly udpPacketsTx: number
  readonly udpPacketsRx: number
  readonly relayFramesTx: number
  readonly relayFramesRx: number
  readonly directUpgrades: number
  readonly relayFailovers: number
  readonly iceRestarts: number
  readonly clockJumps: number
  readonly bytesTxDirect: number
  readonly bytesTxRelay: number
  readonly bytesRxDirect: number
  readonly bytesRxRelay: number
  readonly firstConnectedNs: number | null
  readonly firstDirectNs: number | null
  readonly dupFramesDropped: number
  readonly txFullCount: number
}

const ZERO_NATIVE_STATS: NativeConnStats = {
  directUpgrades: 0,
  relayFailovers: 0,
  iceRestarts: 0,
  clockJumps: 0,
  bytesTxDirect: 0n,
  bytesTxRelay: 0n,
  bytesRxDirect: 0n,
  bytesRxRelay: 0n,
  firstConnectedNs: null,
  firstDirectNs: null,
  dupFramesDropped: 0n,
  txFullCount: 0n,
}

export interface BatchFrame {
  readonly streamId: number
  readonly data: Uint8Array
}

function nowNs(): bigint {
  return process.hrtime.bigint()
}

function nowSecs(): bigint {
  return BigInt(Math.floor(Date.now() / 1000))
}

function resolveRelayUrls(options: BindOptions): string[] {
  if (options.relayUrl === false) return []
  if (options.relayUrls !== undefined) return [...options.relayUrls]
  if (options.relayUrl !== undefined) return [options.relayUrl]
  return [DEFAULT_RELAY_URL]
}

function sourceTagFromKey(key: Uint8Array): bigint {
  const v = new DataView(key.buffer, key.byteOffset, key.byteLength)
  return v.getBigUint64(0, true) ^ v.getBigUint64(8, true) ^ v.getBigUint64(16, true) ^ v.getBigUint64(24, true)
}

function sleepMs(ms: number): Promise<void> {
  return ms > 0 ? new Promise<void>((r) => setTimeout(r, ms)) : RESOLVED
}

function keysEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.byteLength === b.byteLength && timingSafeEqual(a, b)
}

function pinAllowsExisting(pin: Uint8Array, existing: PeerConn): boolean {
  if (pin.byteLength === 0) return true
  if (existing._isConnected) {
    return existing._peerKey !== null && keysEqual(existing._peerKey, pin)
  }
  return existing._dialPin.byteLength > 0 && keysEqual(existing._dialPin, pin)
}

function collectLocalIfaces(bindHost: string): { ifaces: LocalIface[]; primaryBe: number; hasLoopback: boolean } {
  if (bindHost !== "0.0.0.0") {
    const ipBe = parseIpv4Be(bindHost)
    if (ipBe === null) throw new RangeError(`invalid IPv4 bindHost "${bindHost}"`)
    return {
      ifaces: [{ ipBe, maskBe: 0xffff_ffff }],
      primaryBe: ipBe,
      hasLoopback: (ipBe >>> 24) === 127,
    }
  }
  const primary: LocalIface[] = []
  const secondary: LocalIface[] = []
  const all = networkInterfaces()
  for (const [name, addrs] of Object.entries(all)) {
    if (!addrs) continue
    const isVirtual = name.startsWith("docker") || name.startsWith("br-") || name.startsWith("veth")
    for (const a of addrs) {
      if (a.family !== "IPv4" || a.internal) continue
      const ipBe = parseIpv4Be(a.address)
      const maskBe = parseIpv4Be(a.netmask) ?? 0xffff_ff00
      if (ipBe === null) continue
      ;(isVirtual ? secondary : primary).push({ ipBe, maskBe })
    }
  }
  const ifaces = [...primary, ...secondary, { ipBe: LOOPBACK_BE, maskBe: 0xff00_0000 }]
  const primaryBe = ifaces[0]!.ipBe
  return { ifaces, primaryBe, hasLoopback: true }
}

function collectLocalIfacesV6(bindHostV6: string): LocalIfaceV6[] {
  if (bindHostV6 !== "::") {
    const bytes = parseIpv6(bindHostV6)
    if (!bytes) throw new RangeError(`invalid IPv6 bindHostV6 "${bindHostV6}"`)
    return [{ bytes, ip: formatIpv6(bytes) }]
  }
  const out: LocalIfaceV6[] = []
  const all = networkInterfaces()
  for (const [name, addrs] of Object.entries(all)) {
    if (!addrs) continue
    if (name.startsWith("docker") || name.startsWith("br-") || name.startsWith("veth")) continue
    for (const a of addrs) {
      if (a.family !== "IPv6" || a.internal) continue
      const bytes = parseIpv6(a.address)
      if (!bytes) continue
      // Skip link-local fe80::/10 (requires interface scope ID, unsupported in SDP).
      if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) continue
      out.push({ bytes, ip: formatIpv6(bytes) })
    }
  }
  out.push({ bytes: LOOPBACK_V6, ip: "::1" })
  return out
}

function formatCandidateLine(seq: number, c: LocalCandidate): string {
  const ip = c.ip.byteLength === 4
    ? `${c.ip[0]}.${c.ip[1]}.${c.ip[2]}.${c.ip[3]}`
    : formatIpv6(c.ip)
  const typ = c.kind === BP_CAND_SRFLX ? "srflx" : "host"
  const typePref = c.kind === BP_CAND_SRFLX ? 100 : 126
  const localPref = c.ip.byteLength === 16 ? 65535 : 65534
  const prio = ((typePref << 24) | (localPref << 8) | 255) >>> 0
  if (c.relatedIp && c.relatedIp.byteLength > 0 && c.relatedPort) {
    const rip = c.relatedIp.byteLength === 4
      ? `${c.relatedIp[0]}.${c.relatedIp[1]}.${c.relatedIp[2]}.${c.relatedIp[3]}`
      : formatIpv6(c.relatedIp)
    return `candidate:r${seq} 1 udp ${prio} ${ip} ${c.port} typ ${typ} raddr ${rip} rport ${c.relatedPort}`
  }
  return `candidate:r${seq} 1 udp ${prio} ${ip} ${c.port} typ ${typ}`
}

/** One bidirectional, message-framed stream inside a `PeerConn`. */
export class PeerStream implements StreamLike {
  readonly id: number
  readonly conn: PeerConn
  /** @internal */
  readonly _rx = new AsyncQueue<Uint8Array>()
  private localClosed = false
  /** @internal */
  _remoteClosed = false
  private _rxBytes = 0
  private _pendingCredit = 0

  /** @internal */
  get _isDone(): boolean {
    return this.localClosed && this._remoteClosed
  }

  /** @internal */
  constructor(conn: PeerConn, id: number) {
    this.conn = conn
    this.id = id
  }

  /** Bytes currently queued in this stream's unread RX buffer. */
  get bufferedRxBytes(): number {
    return this._rxBytes
  }

  /** Sends one framed message, awaiting TX window credit only when backpressured. */
  write(bytes: Uint8Array): Promise<void> {
    if (this.localClosed) return Promise.reject(new ConnClosedError(CloseReason.LocalClose, false))
    return this.conn._writeStream(this.id, bytes)
  }

  /** Sends multiple framed messages in batched `bp_conn_send_batch` calls with backpressure. */
  writeMany(chunks: readonly Uint8Array[]): Promise<void> {
    if (this.localClosed) return Promise.reject(new ConnClosedError(CloseReason.LocalClose, false))
    return this.conn._writeStreamMany(this.id, chunks)
  }

  /** Reads the next framed message, or `null` once the remote side half-closes. */
  read(): Promise<Uint8Array | null> {
    const immediate = this._rx.tryShift()
    if (immediate !== undefined) {
      this._onConsumed(immediate.byteLength)
      return Promise.resolve(immediate)
    }
    return this._rx.shift().then((chunk) => {
      if (chunk !== null) this._onConsumed(chunk.byteLength)
      return chunk
    })
  }

  /** Half-closes the local send side of this stream (after any queued TX frames drain). */
  close(): void {
    if (this.localClosed) return
    this.localClosed = true
    this.conn._closeStream(this.id, this)
  }

  /** Abruptly resets this stream in both directions. */
  reset(code = 0): void {
    if (this.localClosed && this._remoteClosed) return
    this.localClosed = true
    this._closeRx(new StreamResetError(this.id, code))
    this.conn._resetStream(this.id, code, this)
  }

  /** Adapts this stream into an OpenCode-shaped `Carrier`. */
  toCarrier(): Carrier {
    return toCarrier(this, () => this.conn.describe())
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array, void, void> {
    while (true) {
      const next = await this.read()
      if (next === null) return
      yield next
    }
  }

  /** @internal */
  _pushRx(chunk: Uint8Array): void {
    if (this._rx.push(chunk)) this._rxBytes += chunk.byteLength
  }

  /** @internal */
  _closeRx(err?: unknown): void {
    this._remoteClosed = true
    if (err !== undefined) {
      this._rxBytes = 0
      this._pendingCredit = 0
    }
    this._rx.close(err)
  }

  /** @internal */
  _markReset(err: unknown): void {
    this.localClosed = true
    this._closeRx(err)
  }

  private _onConsumed(n: number): void {
    if (n <= 0) return
    this._rxBytes = this._rxBytes > n ? this._rxBytes - n : 0
    if (this._remoteClosed || this.conn.rawDataChannel || this.conn.closed) return
    this._pendingCredit += n
    const step = Math.max(1, Math.floor(this.conn._rxHighWaterBytes / 4))
    if (this._pendingCredit >= step || this._rxBytes === 0) {
      const credit = this._pendingCredit
      this._pendingCredit = 0
      this.conn._streamRxConsumed(this.id, credit)
    }
  }
}

function checkRc(lib: BloodP2pSymbols, fnName: string, rc: number): number {
  if (rc === 0) assertNoTrap(lib, fnName)
  return rc
}

/** Extracts a `sess-id|fingerprint` key identifying one remote SDP session, or `null` if incomplete. */
function sdpSessionKey(sdp: string): string | null {
  let sessId: string | null = null
  let fp: string | null = null
  for (const raw of sdp.split(/\r?\n/)) {
    const line = raw.trim()
    if (sessId === null && line.startsWith("o=")) {
      const parts = line.slice(2).trim().split(/\s+/)
      if (parts.length >= 3 && /^\d+$/.test(parts[1]!)) sessId = parts[1]!
    } else if (fp === null && line.startsWith("a=fingerprint:")) {
      const val = line.slice("a=fingerprint:".length).trim().toLowerCase()
      if (val.length > 0) fp = val
    }
    if (sessId !== null && fp !== null) return `${sessId}|${fp}`
  }
  return null
}

/** One authenticated P2P connection (relay-first, upgrading to direct UDP). */
export class PeerConn {
  readonly remoteId: string
  readonly remoteKey: Uint8Array
  readonly protocol: string | undefined
  readonly isInitiator: boolean
  readonly rawDataChannel: boolean

  /** @internal */
  _handle: bigint
  /** @internal */
  _acceptToken = 0n
  /** @internal */
  readonly _rxHighWaterBytes: number
  /** @internal */
  _udpPacketsTx = 0
  /** @internal */
  _udpPacketsRx = 0
  /** @internal */
  _relayFramesTx = 0
  /** @internal */
  _relayFramesRx = 0
  /** @internal */
  _ignoreRelayUntilAnswer = false
  /** @internal */
  _remoteSessionKey: string | null = null
  /** @internal */
  _dialPin: Uint8Array = EMPTY
  /** @internal */
  _peerKey: Uint8Array | null = null
  /** @internal */
  _dialConnConfig: ConnConfig | undefined = undefined

  private readonly ep: PeerEndpoint
  private readonly streams = new Map<number, PeerStream>()
  private readonly incomingStreams = new AsyncQueue<PeerStream>()
  private readonly pathListeners = new Set<(mode: PathMode, rttMs: number) => void>()
  private readonly closeListeners = new Set<(reason: CloseReasonCode, retryable: boolean) => void>()
  private readonly txQueues = new Map<number, StreamTxQueue>()
  private _mode: PathMode = "none"
  private _rttMs = 0
  private _closed = false
  private _closeReason: CloseReasonCode = CloseReason.LocalClose
  private _closeRetryable = false
  private _connected = false
  private _connectWaiters: ConnectWaiter[] = []
  private _bytesTx = 0
  private _bytesRx = 0
  private _framesTx = 0
  private _framesRx = 0
  private _lastNativeStats: NativeConnStats = ZERO_NATIVE_STATS

  /** @internal */
  constructor(
    ep: PeerEndpoint,
    handle: bigint,
    remoteKey: Uint8Array,
    remoteId: string,
    isInitiator: boolean,
    rawDataChannel: boolean,
    protocol: string | undefined,
    rxHighWaterBytes: number,
  ) {
    this.ep = ep
    this._handle = handle
    this.remoteKey = remoteKey
    this.remoteId = remoteId
    this.isInitiator = isInitiator
    this.rawDataChannel = rawDataChannel
    this.protocol = protocol
    this._rxHighWaterBytes = rxHighWaterBytes
  }

  /** Alias for `remoteKey` (the peer's verified 32-byte Ed25519 public key). */
  /** Canonical 32-byte hashed `peer_id` of the remote peer. */
  get remotePeerId(): Uint8Array {
    return this.remoteKey
  }

  /** @internal */
  get _isConnected(): boolean {
    return this._connected
  }

  get mode(): PathMode {
    return this._mode
  }

  /** Maximum single-frame payload for the active transport and negotiated relay limits. */
  get maxFrameBytes(): number {
    if (this.rawDataChannel) return MAX_RAW_FRAME_BYTES
    const relayMax = this.ep.relayLimits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES
    return Math.min(MAX_FRAME_BYTES, relayMax - 39)
  }

  get rttMs(): number {
    return this._rttMs
  }

  get closed(): boolean {
    return this._closed
  }

  get closeReason(): CloseReasonCode | null {
    return this._closed ? this._closeReason : null
  }

  get phase(): ConnPhase {
    if (this._closed || this._handle === 0n) return "closed"
    const code = checkRc(this.ep._lib, "bp_conn_phase", this.ep._lib.bp_conn_phase(this.ep._engine, this._handle))
    return CONN_PHASES[code] ?? "closed"
  }

  /** Opens a 0-RTT bidirectional stream (even IDs for initiator, odd for responder). */
  openStream(): PeerStream {
    if (this._closed || this._handle === 0n) {
      throw new ConnClosedError(this._closeReason, this._closeRetryable)
    }
    const sid = checkRc(
      this.ep._lib,
      "bp_conn_open_stream",
      this.ep._lib.bp_conn_open_stream(this.ep._engine, this._handle),
    )
    if (sid < 0) {
      if (sid === BP_ERR_CLOSED) throw new ConnClosedError(this._closeReason, this._closeRetryable)
      throw new Error(`bp_conn_open_stream failed (${sid})`)
    }
    const stream = new PeerStream(this, sid)
    this.streams.set(sid, stream)
    return stream
  }

  /** Accepts the next peer-opened stream, or `null` when the connection closes. */
  acceptStream(): Promise<PeerStream | null> {
    return this.incomingStreams.shift()
  }

  /**
   * Non-blocking single-frame send. Returns `true` if accepted, `false` if the TX
   * window is full or no path is ready yet (`WouldBlock`). Throws on closed/oversized.
   */
  send(bytes: Uint8Array, streamId = 0): boolean {
    this.checkFrameSize(bytes.byteLength)
    if (this._closed || this._handle === 0n) {
      throw new ConnClosedError(this._closeReason, this._closeRetryable)
    }
    const rc = checkRc(
      this.ep._lib,
      "bp_conn_send",
      this.ep._lib.bp_conn_send(
        this.ep._engine,
        this._handle,
        streamId,
        slicePtr(bytes),
        BigInt(bytes.byteLength),
        nowNs(),
      ),
    )
    this.ep._pollAndSchedule(this)
    if (rc === BP_OK) {
      this._bytesTx += bytes.byteLength
      this._framesTx++
      return true
    }
    if (rc === BP_ERR_FULL || rc === BP_ERR_WOULD_BLOCK) return false
    if (rc === BP_ERR_INVALID_FORMAT) throw new RangeError(`frame of ${bytes.byteLength} bytes rejected as invalid format`)
    if (rc === BP_ERR_CLOSED) throw new ConnClosedError(this._closeReason, this._closeRetryable)
    throw new Error(`bp_conn_send failed (${rc})`)
  }

  /**
   * Non-blocking batched send via `bp_conn_send_batch` using the endpoint's
   * pre-allocated scratch buffer. Returns the number of frames accepted in order.
   */
  sendBatch(frames: readonly BatchFrame[]): number {
    if (frames.length === 0) return 0
    if (this._closed || this._handle === 0n) {
      throw new ConnClosedError(this._closeReason, this._closeRetryable)
    }
    const writer = this.ep._sendBatch
    let totalAccepted = 0
    let idx = 0
    const now = nowNs()
    while (idx < frames.length) {
      writer.reset()
      const start = idx
      while (idx < frames.length) {
        const f = frames[idx]!
        this.checkFrameSize(f.data.byteLength)
        if (!writer.push(f.streamId, f.data)) break
        idx++
      }
      const rc = checkRc(
        this.ep._lib,
        "bp_conn_send_batch",
        this.ep._lib.bp_conn_send_batch(
          this.ep._engine,
          this._handle,
          writer.bufPtr,
          BigInt(writer.byteLength),
          now,
        ),
      )
      if (rc < 0) {
        if (rc === BP_ERR_WOULD_BLOCK || rc === BP_ERR_FULL) break
        this.ep._pollAndSchedule(this)
        if (rc === BP_ERR_INVALID_FORMAT) throw new RangeError("frame in batch rejected as invalid format")
        if (rc === BP_ERR_CLOSED) throw new ConnClosedError(this._closeReason, this._closeRetryable)
        throw new Error(`bp_conn_send_batch failed (${rc})`)
      }
      for (let i = 0; i < rc; i++) {
        this._bytesTx += frames[start + i]!.data.byteLength
      }
      this._framesTx += rc
      totalAccepted += rc
      if (rc < writer.count) break
    }
    this.ep._pollAndSchedule(this)
    return totalAccepted
  }

  /** Subscribes to path changes (`relay` <-> `direct-*`). Returns an unsubscribe function. */
  onPathChange(listener: (mode: PathMode, rttMs: number) => void): () => void {
    this.pathListeners.add(listener)
    return () => {
      this.pathListeners.delete(listener)
    }
  }

  /** Subscribes to connection close. Returns an unsubscribe function. */
  onClose(listener: (reason: CloseReasonCode, retryable: boolean) => void): () => void {
    if (this._closed) {
      listener(this._closeReason, this._closeRetryable)
      return () => {}
    }
    this.closeListeners.add(listener)
    return () => {
      this.closeListeners.delete(listener)
    }
  }

  /** Returns combined SDK-tracked and native `bp_conn_stats` counters. */
  stats(): ConnStats {
    const ns = this.snapshotNativeStats()
    return {
      mode: this._mode,
      phase: this.phase,
      rttMs: this._rttMs,
      bytesTx: this._bytesTx,
      bytesRx: this._bytesRx,
      framesTx: this._framesTx,
      framesRx: this._framesRx,
      udpPacketsTx: this._udpPacketsTx,
      udpPacketsRx: this._udpPacketsRx,
      relayFramesTx: this._relayFramesTx,
      relayFramesRx: this._relayFramesRx,
      directUpgrades: ns.directUpgrades,
      relayFailovers: ns.relayFailovers,
      iceRestarts: ns.iceRestarts,
      clockJumps: ns.clockJumps,
      bytesTxDirect: Number(ns.bytesTxDirect),
      bytesTxRelay: Number(ns.bytesTxRelay),
      bytesRxDirect: Number(ns.bytesRxDirect),
      bytesRxRelay: Number(ns.bytesRxRelay),
      firstConnectedNs: ns.firstConnectedNs === null ? null : Number(ns.firstConnectedNs),
      firstDirectNs: ns.firstDirectNs === null ? null : Number(ns.firstDirectNs),
      dupFramesDropped: Number(ns.dupFramesDropped),
      txFullCount: Number(ns.txFullCount),
    }
  }

  /** Returns the full native `p2p_conn.PathInfo` snapshot from `bp_conn_describe`. */
  pathInfo(): PathInfo {
    if (!this._closed && this._handle !== 0n) {
      const info = this.ep._readPathInfo(this._handle)
      if (info) return info
    }
    return {
      mode: this._mode,
      phase: this._closed ? "closed" : this.phase,
      rttMs: this._rttMs,
      iceGen: 0,
      unackedBytes: 0,
      peerId: null,
      localAddr: null,
      remoteAddr: null,
    }
  }

  /** Returns an OpenCode `Link.Carrier.describe`-compatible route summary backed by `bp_conn_describe`. */
  describe(): CarrierDescription {
    const info = !this._closed && this._handle !== 0n ? this.ep._readPathInfo(this._handle) : null
    const mode = info ? info.mode : this._mode
    const rtt = info ? info.rttMs : this._rttMs
    if (mode === "none") return { type: "blood-p2p" }
    return {
      type: "blood-p2p",
      route: { path: isDirectMode(mode) ? "direct" : "relayed", rtt },
    }
  }

  /** Triggers a local ICE restart with fresh credentials and current local candidates. */
  restartIce(): boolean {
    if (this._closed || this._handle === 0n) return false
    return this.ep._restartConnIce(this)
  }

  private snapshotNativeStats(): NativeConnStats {
    if (this._handle !== 0n) {
      const ns = this.ep._readNativeStats(this._handle)
      if (ns) this._lastNativeStats = ns
    }
    return this._lastNativeStats
  }

  /** Begins graceful close/drain. */
  close(): void {
    if (this._closed || this._handle === 0n) return
    checkRc(this.ep._lib, "bp_conn_close", this.ep._lib.bp_conn_close(this.ep._engine, this._handle, nowNs()))
    this.ep._pollAndSchedule(this)
  }

  /**
   * Immediately terminates the connection without draining, emitting a carrier `ABORT`
   * frame on verified direct/relay paths (and a signaling `reject` if still pre-handshake).
   */
  abort(reason: CloseReasonCode = CloseReason.Aborted, options?: AbortOptions): Promise<void> {
    if (!this._abortNow(reason, true)) return RESOLVED
    return sleepMs(options?.lingerMs ?? 0)
  }

  /** @internal */
  _abortNow(reason: CloseReasonCode, sendRejectIfPreHandshake: boolean): boolean {
    if (this._closed || this._handle === 0n) return false
    if (sendRejectIfPreHandshake && !this._connected) {
      this.ep._sendReject(this.remoteId, reason, this.protocol)
    }
    checkRc(this.ep._lib, "bp_conn_abort", this.ep._lib.bp_conn_abort(this.ep._engine, this._handle, reason))
    this.ep._pollAndSchedule(this)
    return true
  }

  /** @internal */
  _waitConnected(timeoutMs: number): Promise<PeerConn> {
    if (this._connected) return Promise.resolve(this)
    if (this._closed) return Promise.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
    return new Promise<PeerConn>((resolve, reject) => {
      const waiter: ConnectWaiter = { target: this, timer: null, resolve, reject }
      if (timeoutMs > 0) {
        waiter.timer = setTimeout(() => {
          const target = waiter.target
          const idx = target._connectWaiters.indexOf(waiter)
          if (idx >= 0) target._connectWaiters.splice(idx, 1)
          void target.abort(CloseReason.Transient)
          reject(new Error(`connect to ${target.remoteId} timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this._connectWaiters.push(waiter)
    })
  }

  /** @internal */
  _takeConnectWaiters(): ConnectWaiter[] {
    const waiters = this._connectWaiters
    this._connectWaiters = []
    return waiters
  }

  /** @internal */
  _adoptConnectWaiters(waiters: ConnectWaiter[]): void {
    for (const w of waiters) {
      w.target = this
      if (this._connected) {
        if (w.timer !== null) clearTimeout(w.timer)
        w.resolve(this)
      } else if (this._closed) {
        if (w.timer !== null) clearTimeout(w.timer)
        w.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
      } else {
        this._connectWaiters.push(w)
      }
    }
  }

  private getTxQueue(streamId: number): StreamTxQueue {
    let q = this.txQueues.get(streamId)
    if (!q) {
      q = { items: [], head: 0, finPending: false }
      this.txQueues.set(streamId, q)
    }
    return q
  }

  /** @internal */
  _writeStream(streamId: number, bytes: Uint8Array): Promise<void> {
    this.checkFrameSize(bytes.byteLength)
    if (this._closed || this._handle === 0n) {
      return Promise.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
    }
    const existing = this.txQueues.get(streamId)
    if (!existing || existing.head === existing.items.length) {
      const rc = checkRc(
        this.ep._lib,
        "bp_conn_send",
        this.ep._lib.bp_conn_send(
          this.ep._engine,
          this._handle,
          streamId,
          slicePtr(bytes),
          BigInt(bytes.byteLength),
          nowNs(),
        ),
      )
      if (rc === BP_OK) {
        this._bytesTx += bytes.byteLength
        this._framesTx++
        this.ep._pollAndSchedule(this)
        return RESOLVED
      }
      if (rc === BP_ERR_CLOSED) {
        this.ep._pollAndSchedule(this)
        return Promise.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
      }
      if (rc === BP_ERR_INVALID_FORMAT) {
        return Promise.reject(new RangeError(`frame of ${bytes.byteLength} bytes rejected as invalid format`))
      }
      if (rc !== BP_ERR_FULL && rc !== BP_ERR_WOULD_BLOCK) {
        return Promise.reject(new Error(`bp_conn_send failed (${rc})`))
      }
      this.ep._pollAndSchedule(this)
    }
    return new Promise<void>((resolve, reject) => {
      this.getTxQueue(streamId).items.push({ data: bytes, resolve, reject })
    })
  }

  /** @internal */
  _writeStreamMany(streamId: number, chunks: readonly Uint8Array[]): Promise<void> {
    if (chunks.length === 0) return RESOLVED
    if (this._closed || this._handle === 0n) {
      return Promise.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
    }
    for (const c of chunks) this.checkFrameSize(c.byteLength)
    let idx = 0
    const existing = this.txQueues.get(streamId)
    if (!existing || existing.head === existing.items.length) {
      const writer = this.ep._sendBatch
      const now = nowNs()
      while (idx < chunks.length) {
        writer.reset()
        const start = idx
        while (idx < chunks.length) {
          const c = chunks[idx]!
          this.checkFrameSize(c.byteLength)
          if (!writer.push(streamId, c)) break
          idx++
        }
        const rc = checkRc(
          this.ep._lib,
          "bp_conn_send_batch",
          this.ep._lib.bp_conn_send_batch(
            this.ep._engine,
            this._handle,
            writer.bufPtr,
            BigInt(writer.byteLength),
            now,
          ),
        )
        if (rc < 0) {
          if (rc === BP_ERR_FULL || rc === BP_ERR_WOULD_BLOCK) {
            idx = start
            break
          }
          this.ep._pollAndSchedule(this)
          if (rc === BP_ERR_CLOSED) {
            return Promise.reject(new ConnClosedError(this._closeReason, this._closeRetryable))
          }
          if (rc === BP_ERR_INVALID_FORMAT) {
            return Promise.reject(new RangeError("frame in batch rejected as invalid format"))
          }
          return Promise.reject(new Error(`bp_conn_send_batch failed (${rc})`))
        }
        for (let i = 0; i < rc; i++) this._bytesTx += chunks[start + i]!.byteLength
        this._framesTx += rc
        if (rc < writer.count) {
          idx = start + rc
          break
        }
      }
      this.ep._pollAndSchedule(this)
      if (idx === chunks.length) return RESOLVED
    }
    return new Promise<void>((resolve, reject) => {
      const q = this.getTxQueue(streamId)
      const noop = () => {}
      for (let i = idx; i < chunks.length; i++) {
        const c = chunks[i]!
        this.checkFrameSize(c.byteLength)
        const isLast = i === chunks.length - 1
        q.items.push({
          data: c,
          resolve: isLast ? resolve : noop,
          reject,
        })
      }
    })
  }

  /** @internal Flushes per-stream backpressured writes independently (no cross-stream HOL blocking). */
  _flushTx(): boolean {
    if (this._closed || this._handle === 0n || this.txQueues.size === 0) return false
    const now = nowNs()
    let sentAny = false
    let touchedNative = false
    for (const [streamId, q] of [...this.txQueues.entries()]) {
      if (this._closed || this._handle === 0n) break
      let streamSent = false
      let streamFailed = false
      while (q.head < q.items.length) {
        const head = q.items[q.head]!
        // Zero-copy probe/send for the first item and for large frames (>= 16 KiB) so a full
        // TX window never triggers a wasted 512 KiB memcpy into the batch scratch buffer.
        if (!streamSent || head.data.byteLength >= 16 * 1024 || q.items.length - q.head === 1) {
          touchedNative = true
          const rc = checkRc(
            this.ep._lib,
            "bp_conn_send",
            this.ep._lib.bp_conn_send(
              this.ep._engine,
              this._handle,
              streamId,
              slicePtr(head.data),
              BigInt(head.data.byteLength),
              now,
            ),
          )
          if (rc === BP_OK) {
            q.items[q.head++] = undefined as unknown as PendingTx
            this._bytesTx += head.data.byteLength
            this._framesTx++
            streamSent = true
            sentAny = true
            head.resolve()
            continue
          }
          if (rc === BP_ERR_CLOSED) {
            this.failStreamTxQueue(streamId, new ConnClosedError(this._closeReason, this._closeRetryable))
            streamFailed = true
            break
          }
          if (rc === BP_ERR_FULL || rc === BP_ERR_WOULD_BLOCK) break
          const err =
            rc === BP_ERR_INVALID_FORMAT
              ? new RangeError(`frame of ${head.data.byteLength} bytes rejected as invalid format`)
              : new Error(`bp_conn_send failed (${rc})`)
          q.items[q.head++] = undefined as unknown as PendingTx
          head.reject(err)
          continue
        }
        const writer = this.ep._sendBatch
        writer.reset()
        const start = q.head
        let end = start
        while (end < q.items.length) {
          const item = q.items[end]!
          if (item.data.byteLength >= 16 * 1024 || !writer.push(streamId, item.data)) break
          end++
        }
        touchedNative = true
        const rc = checkRc(
          this.ep._lib,
          "bp_conn_send_batch",
          this.ep._lib.bp_conn_send_batch(
            this.ep._engine,
            this._handle,
            writer.bufPtr,
            BigInt(writer.byteLength),
            now,
          ),
        )
        if (rc <= 0) {
          if (rc === BP_ERR_CLOSED) {
            this.failStreamTxQueue(streamId, new ConnClosedError(this._closeReason, this._closeRetryable))
            streamFailed = true
            break
          }
          if (rc === BP_ERR_FULL || rc === BP_ERR_WOULD_BLOCK || rc === 0) break
          const head = q.items[q.head]!
          const err =
            rc === BP_ERR_INVALID_FORMAT
              ? new RangeError(`frame of ${head.data.byteLength} bytes rejected as invalid format`)
              : new Error(`bp_conn_send_batch failed (${rc})`)
          q.items[q.head++] = undefined as unknown as PendingTx
          head.reject(err)
          continue
        }
        for (let i = 0; i < rc; i++) {
          const item = q.items[start + i]!
          q.items[start + i] = undefined as unknown as PendingTx
          this._bytesTx += item.data.byteLength
          item.resolve()
        }
        this._framesTx += rc
        q.head = start + rc
        sentAny = true
        if (rc < writer.count) break
      }
      if (streamFailed) continue
      if (q.head === q.items.length) {
        const sendFin = q.finPending
        this.txQueues.delete(streamId)
        if (sendFin && !this._closed && this._handle !== 0n) {
          checkRc(this.ep._lib, "bp_conn_close_stream", this.ep._lib.bp_conn_close_stream(this.ep._engine, this._handle, streamId, now))
          sentAny = true
        }
      } else if (q.head > 512 && q.head * 2 >= q.items.length) {
        q.items.splice(0, q.head)
        q.head = 0
      }
    }
    return sentAny || touchedNative
  }

  /** @internal */
  _streamRxConsumed(streamId: number, bytes: number): void {
    if (this._closed || this._handle === 0n || bytes <= 0) return
    checkRc(this.ep._lib, "bp_conn_stream_rx_consumed", this.ep._lib.bp_conn_stream_rx_consumed(this.ep._engine, this._handle, streamId, BigInt(bytes), nowNs()))
    this.ep._pollAndSchedule(this)
  }

  /** @internal */
  _closeStream(streamId: number, stream?: PeerStream): void {
    if (stream !== undefined) {
      if (this.streams.get(streamId) !== stream) return
      if (stream._isDone) this.streams.delete(streamId)
    }
    if (this._closed || this._handle === 0n) return
    const q = this.txQueues.get(streamId)
    if (q && q.head < q.items.length) {
      q.finPending = true
      return
    }
    checkRc(this.ep._lib, "bp_conn_close_stream", this.ep._lib.bp_conn_close_stream(this.ep._engine, this._handle, streamId, nowNs()))
    this.ep._pollAndSchedule(this)
  }

  /** @internal */
  _resetStream(streamId: number, code: number, stream?: PeerStream): void {
    if (stream !== undefined) {
      if (this.streams.get(streamId) !== stream) return
      this.streams.delete(streamId)
    } else {
      this.streams.delete(streamId)
    }
    this.failStreamTxQueue(streamId, new StreamResetError(streamId, code))
    if (this._closed || this._handle === 0n) return
    checkRc(this.ep._lib, "bp_conn_reset_stream", this.ep._lib.bp_conn_reset_stream(this.ep._engine, this._handle, streamId, code, nowNs()))
    this.ep._pollAndSchedule(this)
  }

  /** @internal Returns `false` if identity pinning failed and the connection must be aborted. */
  _onConnected(mode: PathMode, peerKey: Uint8Array | null, deferred: Array<() => void>): boolean {
    if (
      !this.rawDataChannel &&
      this._dialPin.byteLength > 0 &&
      (peerKey === null || !keysEqual(peerKey, this._dialPin))
    ) {
      return false
    }
    // Copy out of the shared poll scratch buffer before the next bp_conn_poll_batch call.
    this._peerKey = peerKey !== null ? peerKey.slice() : null
    this._mode = mode
    this._connected = true
    this.ep._releaseConnAcceptToken(this)
    const waiters = this._takeConnectWaiters()
    for (const w of waiters) {
      if (w.timer !== null) clearTimeout(w.timer)
    }
    if (waiters.length > 0) {
      deferred.push(() => {
        for (const w of waiters) w.resolve(this)
      })
    }
    if (this.pathListeners.size > 0) {
      const rtt = this._rttMs
      deferred.push(() => {
        for (const fn of this.pathListeners) fn(mode, rtt)
      })
    }
    return true
  }

  /** @internal */
  _onPathChanged(mode: PathMode, rttMs: number, deferred: Array<() => void>): void {
    this._mode = mode
    this._rttMs = rttMs
    if (this.pathListeners.size > 0) {
      deferred.push(() => {
        for (const fn of this.pathListeners) fn(mode, rttMs)
      })
    }
  }

  /** @internal */
  _ensureStream(streamId: number): PeerStream {
    let s = this.streams.get(streamId)
    if (!s || s._isDone) {
      s = new PeerStream(this, streamId)
      this.streams.set(streamId, s)
      this.incomingStreams.push(s)
    }
    return s
  }

  /** @internal */
  _onStreamOpened(streamId: number): void {
    const existing = this.streams.get(streamId)
    if (existing && !existing._remoteClosed) return
    const s = new PeerStream(this, streamId)
    this.streams.set(streamId, s)
    this.incomingStreams.push(s)
  }

  /** @internal */
  _onFrame(streamId: number, data: Uint8Array): void {
    this._bytesRx += data.byteLength
    this._framesRx++
    // Copy out of the shared poll scratch buffer before the next bp_conn_poll_batch call.
    this._ensureStream(streamId)._pushRx(data.slice())
  }

  /** @internal */
  _onStreamHalfClosed(streamId: number): void {
    const s = this._ensureStream(streamId)
    s._closeRx()
    if (s._isDone) this.streams.delete(streamId)
  }

  /** @internal */
  _onStreamReset(streamId: number, code: number): void {
    const err = new StreamResetError(streamId, code)
    this.failStreamTxQueue(streamId, err)
    const s = this.streams.get(streamId)
    if (s) {
      this.streams.delete(streamId)
      s._markReset(err)
    }
  }

  /** @internal */
  _onHalfClosed(): void {
    for (const [sid, s] of this.streams) {
      s._closeRx()
      if (s._isDone) this.streams.delete(sid)
    }
  }

  /** @internal */
  _onClosed(reason: CloseReasonCode, retryable: boolean, deferred: Array<() => void>): void {
    if (this._closed) return
    this.snapshotNativeStats()
    this._closed = true
    this._closeReason = reason
    this._closeRetryable = retryable
    this._mode = "none"
    const err = new ConnClosedError(reason, retryable)
    const waiters = this._takeConnectWaiters()
    for (const w of waiters) {
      if (w.timer !== null) clearTimeout(w.timer)
    }
    if (waiters.length > 0) {
      deferred.push(() => {
        for (const w of waiters) w.reject(err)
      })
    }
    this.failTxQueue(err)
    this.incomingStreams.close()
    const clean = reason === CloseReason.LocalClose || reason === CloseReason.RemoteClose
    for (const s of this.streams.values()) s._closeRx(clean ? undefined : err)
    this.streams.clear()
    if (this.closeListeners.size > 0) {
      const fns = [...this.closeListeners]
      this.closeListeners.clear()
      deferred.push(() => {
        for (const fn of fns) fn(reason, retryable)
      })
    }
    this.ep._removeConn(this)
  }

  private failStreamTxQueue(streamId: number, err: Error): void {
    const q = this.txQueues.get(streamId)
    if (!q) return
    this.txQueues.delete(streamId)
    q.finPending = false
    while (q.head < q.items.length) {
      const item = q.items[q.head++]!
      item.reject(err)
    }
    q.items.length = 0
  }

  private failTxQueue(err: Error): void {
    for (const q of this.txQueues.values()) {
      q.finPending = false
      while (q.head < q.items.length) {
        const item = q.items[q.head++]!
        item.reject(err)
      }
      q.items.length = 0
    }
    this.txQueues.clear()
  }

  private checkFrameSize(len: number): void {
    const max = this.maxFrameBytes
    if (len > max) throw new RangeError(`frame of ${len} bytes exceeds max ${max}`)
  }
}

/** Native `blood_p2p` endpoint backed by `bun:ffi`, `Bun.udpSocket`, and `SignalClient`. */
export class PeerEndpoint {
  /** Lowercase 64-char hex Ed25519 public key. */
  readonly id: string
  /** 32-byte Ed25519 public key. */
  readonly sigAlg: number
  readonly publicKey: Uint8Array
  readonly peerId: Uint8Array
  /** Local IPv4 UDP port, or `0` when UDP is disabled. */
  readonly udpPort: number
  /** Local IPv6 UDP port, or `0` when IPv6 UDP is disabled/unavailable. */
  readonly udpPortV6: number
  /** Underlying authenticated signaling client (also exposes `pairPublish` / `pairLookup`). */
  readonly signal: SignalClient
  /** Discovered server-reflexive address from STUN, if any. */
  srflx: StunMappedAddr | null = null

  /** @internal */
  readonly _lib: BloodP2pSymbols
  /** @internal */
  readonly _engine: bigint
  /** @internal */
  readonly _sendBatch = new SendBatchWriter(512 * 1024)

  private readonly seed: Uint8Array
  private readonly seed64 = new Uint8Array(64)
  private readonly pollBuf = new PollBuffer(1024 * 1024)
  private readonly statsBuf = new Uint8Array(BP_STATS_LEN)
  private readonly statsView = new DataView(this.statsBuf.buffer)
  private readonly descBuf = new Uint8Array(BP_DESCRIBE_MAX_LEN)
  private readonly descView = new DataView(this.descBuf.buffer)
  private sdpBuf = new Uint8Array(16 * 1024)
  private readonly bindHost: string
  private readonly bindHostV6: string
  private readonly udp: UdpSock | null
  private readonly udp6: UdpSock | null
  private readonly udpV4ByAddr = new Map<number, UdpSock>()
  private readonly udpV6ByAddr = new Map<string, UdpSock>()
  private ifaces: LocalIface[]
  private ifacesV6: LocalIfaceV6[]
  private primaryIpBe: number
  private hasLoopback: boolean
  private readonly defaultRawDc: boolean
  private readonly defaultConnConfig?: ConnConfig
  private readonly defaultRxHighWater: number
  private readonly onConnection?: (conn: PeerConn) => void
  private readonly onAuthorize?: BindOptions["onAuthorize"]
  private readonly onSignalError?: (err: SignalError) => void
  private acceptPool: bigint
  private readonly acceptTokBuf = new Uint8Array(8)
  private readonly acceptTokView = new DataView(this.acceptTokBuf.buffer)
  private readonly pendingAuth = new Map<string, PendingAuth>()
  private relaySwapping = false
  private relaySwapGen = 0
  private closing = false

  private readonly conns = new Map<string, PeerConn>()
  private readonly udpRoutes = new Map<number, PeerConn>()
  private readonly udp6Routes = new Map<string, PeerConn>()
  private readonly udpRetry: QueuedUdp[] = []
  private readonly udpBatch: Array<Uint8Array | number | string> = []
  private readonly incoming = new AsyncQueue<PeerConn>()

  private readonly deferred: Array<() => void> = []
  private activeConn: PeerConn | null = null
  private activeMismatch = false
  private readonly visitor: PollVisitor = {
    onSendUdpV4: (ipBe, port, data, fromIpBe, fromPort) => {
      if (this.activeMismatch) return
      const sock = (fromIpBe !== null ? this.udpV4ByAddr.get(fromIpBe * 65536 + fromPort) : undefined) ?? this.udp
      if (!sock) return
      const conn = this.activeConn!
      this.udpRoutes.set(ipBe * 65536 + port, conn)
      if (sock === this.udp) {
        this.udpBatch.push(data, port, formatIpv4Be(ipBe))
      } else {
        try { sock.send(data, port, formatIpv4Be(ipBe)) } catch { /* best-effort UDP */ }
      }
      conn._udpPacketsTx++
    },
    onSendUdpV6: (ip, port, data, fromIp, fromPort) => {
      if (this.activeMismatch) return
      const sock = (fromIp !== null ? this.udpV6ByAddr.get(`${formatIpv6(fromIp)}:${fromPort}`) : undefined) ?? this.udp6
      if (!sock) return
      const conn = this.activeConn!
      const dst = formatIpv6(ip)
      this.udp6Routes.set(`${dst}:${port}`, conn)
      try { sock.send(data, port, dst) } catch { /* best-effort UDP */ }
      conn._udpPacketsTx++
    },
    onSendRelay: (data) => {
      if (this.activeMismatch) return
      const conn = this.activeConn!
      if (this.signal.sendRelay(conn.remoteKey, data)) conn._relayFramesTx++
    },
    onSendSignal: (kind, value) => {
      if (this.activeMismatch) return
      const conn = this.activeConn!
      if (kind === "offer") {
        this.signal.sendSignal(
          conn.protocol !== undefined
            ? { type: "offer", to: conn.remoteId, sdp: value, protocol: conn.protocol }
            : { type: "offer", to: conn.remoteId, sdp: value },
        )
      } else if (kind === "answer" || kind === "ice_restart") {
        this.signal.sendSignal({ type: kind, to: conn.remoteId, sdp: value })
      } else if (kind === "candidate") {
        this.signal.sendSignal({ type: "candidate", to: conn.remoteId, candidate: value })
      }
    },
    onConnected: (mode, peerKey) => {
      if (!this.activeConn!._onConnected(mode, peerKey, this.deferred)) this.activeMismatch = true
    },
    onPathChanged: (mode, rttMs) => {
      if (!this.activeMismatch) this.activeConn!._onPathChanged(mode, rttMs, this.deferred)
    },
    onFrame: (streamId, data) => {
      if (!this.activeMismatch) this.activeConn!._onFrame(streamId, data)
    },
    onStreamOpened: (streamId) => {
      if (!this.activeMismatch) this.activeConn!._onStreamOpened(streamId)
    },
    onStreamHalfClosed: (streamId) => {
      if (!this.activeMismatch) this.activeConn!._onStreamHalfClosed(streamId)
    },
    onStreamReset: (streamId, code) => {
      if (!this.activeMismatch) this.activeConn!._onStreamReset(streamId, code)
    },
    onHalfClosed: () => {
      if (!this.activeMismatch) this.activeConn!._onHalfClosed()
    },
    onClosed: (reason, retryable) => {
      this.activeConn!._onClosed(reason, retryable, this.deferred)
    },
    onNeedIceRestart: () => {
      if (this.activeMismatch) return
      const conn = this.activeConn!
      this.deferred.push(() => {
        if (!this.closed && !conn.closed) this._restartConnIce(conn)
      })
    },
  }

  private stunTxId: Uint8Array | null = null
  private stunResolve: ((addr: StunMappedAddr | null) => void) | null = null
  private timer: ReturnType<typeof setTimeout> | null = null
  private armedAtMs = Infinity
  private polling = false
  private closed = false

  private constructor(
    lib: BloodP2pSymbols,
    engine: bigint,
    identity: Identity,
    seed: Uint8Array,
    bindHost: string,
    bindHostV6: string,
    udp: UdpSock | null,
    udp6: UdpSock | null,
    ifaces: LocalIface[],
    ifacesV6: LocalIfaceV6[],
    primaryIpBe: number,
    hasLoopback: boolean,
    acceptPool: bigint,
    relayUrls: string[],
    options: BindOptions,
  ) {
    this._lib = lib
    this._engine = engine
    this.id = identity.id
    this.sigAlg = identity.sigAlg
    this.publicKey = identity.publicKey
    this.peerId = identity.peerId
    this.seed = new Uint8Array(seed)
    this.bindHost = bindHost
    this.bindHostV6 = bindHostV6
    this.udp = udp
    this.udp6 = udp6
    this.udpPort = udp ? udp.port : 0
    this.udpPortV6 = udp6 ? udp6.port : 0
    this.ifaces = ifaces
    this.ifacesV6 = ifacesV6
    this.primaryIpBe = primaryIpBe
    this.hasLoopback = hasLoopback
    this.defaultRawDc = options.rawDataChannel ?? false
    this.defaultConnConfig = options.connConfig
    this.defaultRxHighWater =
      options.rxHighWaterBytes ?? options.connConfig?.maxStreamRxBytes ?? DEFAULT_RX_HIGH_WATER_BYTES
    this.onConnection = options.onConnection
    this.onAuthorize = options.onAuthorize
    this.onSignalError = options.onSignalError
    this.acceptPool = acceptPool
    if (udp && bindHost !== "0.0.0.0") {
      this.udpV4ByAddr.set(primaryIpBe * 65536 + udp.port, udp)
    }
    if (udp6 && bindHostV6 !== "::" && ifacesV6[0]) {
      this.udpV6ByAddr.set(`${ifacesV6[0].ip}:${udp6.port}`, udp6)
    }

    this.signal = new SignalClient({
      urls: relayUrls,
      identity,
      keepaliveMs: options.keepaliveMs,
      createWebSocket: options.createWebSocket,
      onSignal: (msg) => this.handleSignal(msg),
      onRelay: (fromKey, payload) => this.handleRelay(fromKey, payload),
      onBackpressure: (bp) => this.handleRelayBackpressure(bp),
      onError: (err) => this.handleSignalError(err),
      onStateChange: (authed) => this.handleRelayState(authed),
    })
  }

  /** Negotiated relay limits from the current `authed` reply, or `null` while offline. */
  get relayLimits(): RelayLimits | null {
    return this.signal.limits
  }

  /** @internal */
  static async _bind(options: BindOptions): Promise<PeerEndpoint> {
    if (options.secretKey.byteLength !== 32) {
      throw new RangeError("secretKey must be a 32-byte Ed25519 seed")
    }
    const lib = loadBloodP2p(options.libPath)
    const maxConns = options.maxConns ?? 256
    if (
      options.rxHighWaterBytes !== undefined &&
      (!Number.isSafeInteger(options.rxHighWaterBytes) || options.rxHighWaterBytes < 1)
    ) {
      throw new RangeError("rxHighWaterBytes must be a positive safe integer")
    }
    const acceptCfg = options.acceptPool !== undefined ? encodeAcceptConfig(options.acceptPool) : null
    const engine = lib.bp_engine_new(maxConns)
    if (engine === 0n) throw new Error(`bp_engine_new(${maxConns}) failed`)
    let acceptPool = 0n
    if (acceptCfg !== null) {
      acceptPool = lib.bp_accept_new(slicePtr(acceptCfg), BigInt(acceptCfg.byteLength))
      if (acceptPool === 0n) {
        lib.bp_engine_free(engine)
        throw new Error("bp_accept_new failed (invalid acceptPool config)")
      }
    }
    const relayUrls = resolveRelayUrls(options)
    const offline = relayUrls.length === 0

    const identity = await identityFromSeed(options.secretKey)
    const bindHost = options.bindHost ?? "0.0.0.0"
    const bindHostV6 = options.bindHostV6 ?? "::"
    const wantV6 = options.ipv6 ?? (options.bindHostV6 !== undefined || bindHost === "0.0.0.0")
    const { ifaces, primaryBe, hasLoopback } = collectLocalIfaces(bindHost)
    const ifacesV6 = wantV6 ? collectLocalIfacesV6(bindHostV6) : []

    let ep: PeerEndpoint | null = null
    let udp: UdpSock | null = null
    let udp6: UdpSock | null = null
    if (options.udp !== false) {
      try {
        udp = await Bun.udpSocket({
          hostname: bindHost,
          port: options.bindPort ?? 0,
          socket: {
            data(_sock, buf, port, addr) {
              ep?.handleUdp(buf, port, addr)
            },
            drain() {
              ep?.flushUdpRetry()
            },
          },
        })
      } catch (err) {
        if (acceptPool !== 0n) lib.bp_accept_free(acceptPool)
        lib.bp_engine_free(engine)
        throw err
      }
      if (wantV6) {
        try {
          udp6 = await Bun.udpSocket({
            hostname: bindHostV6,
            port: options.bindPortV6 ?? 0,
            socket: {
              data(_sock, buf, port, addr) {
                ep?.handleUdpV6(buf, port, addr)
              },
            },
          })
        } catch (err) {
          // Only fail bind if IPv6 was explicitly requested.
          if (options.ipv6 === true || options.bindHostV6 !== undefined) {
            udp.close()
            if (acceptPool !== 0n) lib.bp_accept_free(acceptPool)
            lib.bp_engine_free(engine)
            throw err
          }
        }
      }
    }

    ep = new PeerEndpoint(
      lib, engine, identity, options.secretKey, bindHost, bindHostV6,
      udp, udp6, ifaces, ifacesV6, primaryBe, hasLoopback, acceptPool, relayUrls, options,
    )
    try {
      const stunAddr = options.stunAddr === undefined ? (offline ? false : DEFAULT_STUN_ADDR) : options.stunAddr
      const tasks: Promise<unknown>[] = []
      if (!offline) tasks.push(ep.signal.ready())
      if (udp && stunAddr !== false) {
        tasks.push(ep.probeStun(stunAddr, options.stunTimeoutMs ?? 1500))
      }
      if (tasks.length > 0) await Promise.all(tasks)
      return ep
    } catch (err) {
      await ep.close()
      throw err
    }
  }

  /** Sends a STUN Binding Request from this endpoint's UDP socket and records `srflx`. */
  async probeStun(stunAddr: string, timeoutMs = 1500): Promise<StunMappedAddr | null> {
    if (!this.udp || this.closed) return null
    let targetIp: string
    let targetPort: number
    try {
      const { host, port } = parseHostPort(stunAddr)
      targetPort = port
      targetIp = parseIpv4Be(host) !== null ? host : (await lookup(host, { family: 4 })).address
    } catch {
      return null
    }
    const txId = crypto.getRandomValues(new Uint8Array(12))
    const req = buildStunBindingRequest(txId)
    this.stunTxId = txId
    return new Promise<StunMappedAddr | null>((resolve) => {
      const timer = setTimeout(() => {
        if (this.stunTxId === txId) {
          this.stunTxId = null
          this.stunResolve = null
          resolve(null)
        }
      }, timeoutMs)
      this.stunResolve = (mapped) => {
        clearTimeout(timer)
        if (mapped) this.srflx = mapped
        resolve(mapped)
      }
      try {
        this.udp?.send(req, targetPort, targetIp)
      } catch {
        clearTimeout(timer)
        this.stunTxId = null
        this.stunResolve = null
        resolve(null)
      }
    })
  }

  /** Dials `peerKey` (32-byte Uint8Array or 64-char hex) and resolves once connected (relay or direct). */
  async connect(peerKey: Uint8Array | string, options?: ConnectOptions): Promise<PeerConn> {
    if (this.closed || this.closing) throw new Error("endpoint closed")
    if (this.signal.urls.length === 0) throw new Error("endpoint is offline (no relay configured)")
    const protocol = options?.protocol ?? options?.connConfig?.protocol
    if (protocol !== undefined && !isValidProtocol(protocol)) {
      throw new RangeError("protocol must be 1..=64 printable non-whitespace ASCII bytes")
    }
    const { bytes, hex } = normalizePeerId(peerKey)
    const rawDc = options?.rawDataChannel ?? false
    const pin =
      rawDc || options?.expectedPeerId === false
        ? EMPTY
        : options?.expectedPeerId !== undefined
          ? normalizePeerId(options.expectedPeerId).bytes
          : bytes
    const timeoutMs = options?.timeoutMs ?? 15_000
    const existing = this.conns.get(hex)
    if (existing && !existing.closed) {
      if (existing.protocol !== protocol) {
        throw new Error(
          `connection to ${hex} already open with protocol ${existing.protocol ?? "<none>"} (requested ${protocol ?? "<none>"}); concurrent multi-protocol connections to the same peer are not supported`,
        )
      }
      if (existing.rawDataChannel !== rawDc) {
        throw new Error(
          `connection to ${hex} already open with rawDataChannel=${existing.rawDataChannel} (requested ${rawDc}); concurrent connections with different transport modes to the same peer are not supported`,
        )
      }
      if (!rawDc && !pinAllowsExisting(pin, existing)) {
        throw new ConnClosedError(CloseReason.IdentityMismatch, false)
      }
      return existing._isConnected ? existing : await existing._waitConnected(timeoutMs)
    }


    const conn = this.createConn(bytes, hex, true, rawDc, pin, options?.connConfig, protocol, options?.rxHighWaterBytes)
    conn._dialConnConfig = options?.connConfig
    const now = nowNs()
    try {
      this.addLocalCandidates(conn._handle, now)
      this.callCreateOffer(conn._handle, now)
    } catch (err) {
      conn._abortNow(CloseReason.LocalClose, false)
      throw err
    }
    if (!rawDc && this.signal.authed) {
      this.applyRelayLimits(conn, now)
      checkRc(this._lib, "bp_conn_set_relay_ready", this._lib.bp_conn_set_relay_ready(this._engine, conn._handle, 1, now))
    }
    this._pollAndSchedule(conn)
    return await conn._waitConnected(timeoutMs)
  }

  /** Accepts the next inbound connection, or `null` once the endpoint closes. */
  accept(): Promise<PeerConn | null> {
    return this.incoming.shift()
  }

  [Symbol.asyncIterator](): AsyncGenerator<PeerConn, void, void> {
    return this.incoming[Symbol.asyncIterator]()
  }

  /**
   * Switches the signaling/relay WebSocket to `urls` (pass `[]` to go offline) and
   * calls `bp_conn_update_relay` on all live carrier-mode connections without
   * disturbing active direct paths.
   */
  async updateRelays(urls: readonly string[]): Promise<void> {
    if (this.closed || this.closing) throw new Error("endpoint closed")
    const gen = ++this.relaySwapGen
    this.relaySwapping = true
    try {
      this.signal.updateUrls(urls)
      const now = nowNs()
      for (const conn of [...this.conns.values()]) {
        if (conn.closed || conn.rawDataChannel || conn._handle === 0n) continue
        checkRc(this._lib, "bp_conn_update_relay", this._lib.bp_conn_update_relay(this._engine, conn._handle, 0, now))
        this._pollAndSchedule(conn)
      }
      if (urls.length === 0) return
      await this.signal.ready()
      if (this.closed || this.closing || this.relaySwapGen !== gen || !this.signal.authed) return
      const readyNow = nowNs()
      for (const conn of [...this.conns.values()]) {
        if (conn.closed || conn.rawDataChannel || conn._handle === 0n) continue
        this.applyRelayLimits(conn, readyNow)
        checkRc(this._lib, "bp_conn_update_relay", this._lib.bp_conn_update_relay(this._engine, conn._handle, 1, readyNow))
        this._pollAndSchedule(conn, true)
      }
    } finally {
      if (this.relaySwapGen === gen) {
        this.relaySwapping = false
      }
    }
  }

  /** Closes all connections, the signaling WebSocket, the UDP socket, and frees the native engine. */
  async close(options?: CloseOptions): Promise<void> {
    if (this.closed || this.closing) return
    this.closing = true
    this.relaySwapGen++
    this.relaySwapping = false
    if (this.timer !== null) {
      clearTimeout(this.timer)
      this.timer = null
      this.armedAtMs = Infinity
    }
    if (this.stunResolve) {
      const r = this.stunResolve
      this.stunResolve = null
      this.stunTxId = null
      r(null)
    }
    for (const [peerId, entry] of this.pendingAuth) {
      entry.cancelled = true
      const tok = entry.token
      entry.token = 0n
      this.releaseAcceptToken(tok)
      if (options?.reason !== undefined) this._sendReject(peerId, options.reason, entry.protocol)
    }
    this.pendingAuth.clear()

    const reason = options?.reason ?? CloseReason.LocalClose
    const lingerMs = options?.lingerMs ?? 0
    const sendWireAbort = options?.reason !== undefined || lingerMs > 0
    const live = [...this.conns.values()]
    const deferred: Array<() => void> = []
    if (sendWireAbort && live.length > 0) {
      for (const conn of live) {
        if (conn.closed || conn._handle === 0n) continue
        conn._abortNow(reason, true)
      }
      this.flushUdpRetry()
      if (lingerMs > 0) await sleepMs(lingerMs)
    }
    this.closed = true
    if (this.timer !== null) {
      clearTimeout(this.timer)
      this.timer = null
      this.armedAtMs = Infinity
    }
    for (const conn of [...this.conns.values()]) {
      conn._onClosed(reason, isRetryableCloseReason(reason), deferred)
    }
    this.conns.clear()
    this.udpRoutes.clear()
    this.udp6Routes.clear()
    this.udpV4ByAddr.clear()
    this.udpV6ByAddr.clear()
    this.udpRetry.length = 0
    this.incoming.close()
    this.signal.close()
    this.udp?.close()
    this.udp6?.close()
    if (this.acceptPool !== 0n) {
      this._lib.bp_accept_free(this.acceptPool)
      this.acceptPool = 0n
    }
    this._lib.bp_engine_free(this._engine)
    this.seed.fill(0)
    this.seed64.fill(0)
    for (const fn of deferred) fn()
  }

  /**
   * Refreshes local network interfaces and triggers a local ICE restart (replacing
   * local candidates and trickling the refreshed set) on every live connection.
   */
  onNetworkChange(): void {
    if (this.closed) return
    const v4 = collectLocalIfaces(this.bindHost)
    this.ifaces = v4.ifaces
    this.primaryIpBe = v4.primaryBe
    this.hasLoopback = v4.hasLoopback
    if (this.udp6) this.ifacesV6 = collectLocalIfacesV6(this.bindHostV6)
    for (const conn of [...this.conns.values()]) {
      if (!conn.closed) this._restartConnIce(conn)
    }
  }

  /** @internal */
  _restartConnIce(conn: PeerConn): boolean {
    if (this.closed || conn.closed || conn._handle === 0n) return false
    const rand = crypto.getRandomValues(new Uint8Array(32))
    const ufrag = textEncoder.encode(toHex(rand.subarray(0, 8)))
    const pwd = textEncoder.encode(toHex(rand.subarray(8, 24)))
    const tie = new DataView(rand.buffer).getBigUint64(24, true)
    const now = nowNs()
    let ok = false
    try {
      while (true) {
        const rc = this._lib.bp_conn_on_network_change(
          this._engine,
          conn._handle,
          slicePtr(ufrag), BigInt(ufrag.byteLength),
          slicePtr(pwd), BigInt(pwd.byteLength),
          tie,
          now,
          slicePtr(this.sdpBuf), BigInt(this.sdpBuf.byteLength),
        )
        if (rc === BP_ERR_BUF_TOO_SMALL) {
          this.sdpBuf = new Uint8Array(this.sdpBuf.byteLength * 2)
          continue
        }
        if (rc === 0) assertNoTrap(this._lib, "bp_conn_on_network_change")
        ok = rc > 0
        break
      }
    } finally {
      rand.fill(0)
      pwd.fill(0)
    }
    if (!ok) return false
    const fresh = this.buildLocalCandidates()
    const packed = encodeCandidateList(fresh)
    checkRc(
      this._lib,
      "bp_conn_replace_local_candidates",
      this._lib.bp_conn_replace_local_candidates(
        this._engine, conn._handle, slicePtr(packed), BigInt(packed.byteLength), now,
      ),
    )
    this._pollAndSchedule(conn)
    for (let i = 0; i < fresh.length; i++) {
      this.signal.sendSignal({ type: "candidate", to: conn.remoteId, candidate: formatCandidateLine(i + 1, fresh[i]!) })
    }
    if (fresh.length > 0) {
      this.signal.sendSignal({ type: "candidate", to: conn.remoteId, candidate: "a=end-of-candidates" })
    }
    return true
  }

  /** @internal */
  _readNativeStats(handle: bigint): NativeConnStats | null {
    if (this.closed || handle === 0n) return null
    const rc = checkRc(this._lib, "bp_conn_stats", this._lib.bp_conn_stats(this._engine, handle, slicePtr(this.statsBuf), BigInt(BP_STATS_LEN)))
    if (rc !== BP_STATS_LEN) return null
    return decodeConnStats(this.statsBuf, this.statsView)
  }

  /** @internal */
  _readPathInfo(handle: bigint): PathInfo | null {
    if (this.closed || handle === 0n) return null
    const rc = checkRc(this._lib, "bp_conn_describe", this._lib.bp_conn_describe(this._engine, handle, slicePtr(this.descBuf), BigInt(BP_DESCRIBE_MAX_LEN)))
    if (rc < 29) return null
    return decodePathInfo(this.descBuf, this.descView, rc)
  }

  private createConn(
    remoteKey: Uint8Array,
    remoteId: string,
    isInitiator: boolean,
    rawDc: boolean,
    expectedPeerId: Uint8Array,
    connConfig?: ConnConfig,
    protocol?: string,
    rxHighWaterOverride?: number,
  ): PeerConn {
    if (
      rxHighWaterOverride !== undefined &&
      (!Number.isSafeInteger(rxHighWaterOverride) || rxHighWaterOverride < 1)
    ) {
      throw new RangeError("rxHighWaterBytes must be a positive safe integer")
    }
    const rxHighWater = rxHighWaterOverride ?? connConfig?.maxStreamRxBytes ?? this.defaultRxHighWater
    const merged: ConnConfig = {
      ...this.defaultConnConfig,
      ...connConfig,
      ...(protocol !== undefined ? { protocol } : {}),
      ...(!rawDc
        ? {
            maxStreamRxBytes: rxHighWater,
            manualRxCredit: connConfig?.manualRxCredit ?? this.defaultConnConfig?.manualRxCredit ?? true,
          }
        : {}),
    }
    const tlv = encodeConnConfig(merged)
    // 64-byte seed = ed25519_seed[32] || fresh_rng_seed[32] so p2p_conn uses our exact identity key.
    let handle: bigint
    this.seed64.set(this.seed, 0)
    try {
      crypto.getRandomValues(this.seed64.subarray(32, 64))
      handle = this._lib.bp_conn_new_ex(
        this._engine,
        isInitiator ? 1 : 0,
        rawDc ? 1 : 0,
        slicePtr(this.seed64),
        64n,
        slicePtr(expectedPeerId),
        BigInt(expectedPeerId.byteLength),
        slicePtr(tlv),
        BigInt(tlv.byteLength),
        nowSecs(),
        nowNs(),
      )
    } finally {
      this.seed64.fill(0)
    }
    if (handle === 0n) throw new Error("bp_conn_new_ex failed (engine full or invalid config)")
    const conn = new PeerConn(this, handle, remoteKey, remoteId, isInitiator, rawDc, protocol, rxHighWater)
    conn._dialPin = expectedPeerId.byteLength === 0 ? EMPTY : expectedPeerId
    this.conns.set(remoteId, conn)
    return conn
  }

  private buildLocalCandidates(): LocalCandidate[] {
    const out: LocalCandidate[] = []
    if (this.udp) {
      const port = this.udp.port
      for (const iface of this.ifaces) {
        out.push({ kind: BP_CAND_HOST, ip: ipv4BeToBytes(iface.ipBe), port })
      }
      if (this.srflx) {
        out.push({
          kind: BP_CAND_SRFLX,
          ip: ipv4BeToBytes(this.srflx.ipBe),
          port: this.srflx.port,
          relatedIp: ipv4BeToBytes(this.primaryIpBe),
          relatedPort: port,
        })
      }
    }
    if (this.udp6) {
      const port6 = this.udp6.port
      for (const iface of this.ifacesV6) {
        out.push({ kind: BP_CAND_HOST, ip: iface.bytes, port: port6 })
      }
    }
    return out
  }

  private addLocalCandidates(handle: bigint, now: bigint): void {
    for (const c of this.buildLocalCandidates()) {
      const relIp = c.relatedIp ?? EMPTY
      const relPort = c.relatedPort ?? 0
      checkRc(
        this._lib,
        "bp_conn_add_candidate_ex",
        this._lib.bp_conn_add_candidate_ex(
          this._engine, handle,
          slicePtr(c.ip), BigInt(c.ip.byteLength), c.port, c.kind,
          slicePtr(relIp), BigInt(relIp.byteLength), relPort,
          now,
        ),
      )
    }
  }

  private callCreateOffer(handle: bigint, now: bigint): void {
    while (true) {
      const rc = this._lib.bp_conn_create_offer(
        this._engine,
        handle,
        now,
        slicePtr(this.sdpBuf),
        BigInt(this.sdpBuf.byteLength),
      )
      if (rc === BP_ERR_BUF_TOO_SMALL) {
        this.sdpBuf = new Uint8Array(this.sdpBuf.byteLength * 2)
        continue
      }
      if (rc === 0) assertNoTrap(this._lib, "bp_conn_create_offer")
      if (rc < 0) throw new Error(`bp_conn_create_offer failed (${rc})`)
      return
    }
  }

  private callOnOffer(handle: bigint, sdp: string, now: bigint): boolean {
    const sdpBytes = textEncoder.encode(sdp)
    while (true) {
      const rc = this._lib.bp_conn_on_offer(
        this._engine,
        handle,
        slicePtr(sdpBytes),
        BigInt(sdpBytes.byteLength),
        now,
        slicePtr(this.sdpBuf),
        BigInt(this.sdpBuf.byteLength),
      )
      if (rc === BP_ERR_BUF_TOO_SMALL) {
        this.sdpBuf = new Uint8Array(this.sdpBuf.byteLength * 2)
        continue
      }
      if (rc === 0) assertNoTrap(this._lib, "bp_conn_on_offer")
      return rc >= 0
    }
  }

  /** @internal */
  _sendReject(to: string, reason: CloseReasonCode, protocol?: string): void {
    this.signal.sendSignal(
      protocol !== undefined
        ? { type: "reject", to, reason, protocol }
        : { type: "reject", to, reason },
    )
  }

  private releaseAcceptToken(token: bigint): void {
    if (token !== 0n && this.acceptPool !== 0n && !this.closed) {
      checkRc(this._lib, "bp_accept_release", this._lib.bp_accept_release(this.acceptPool, token))
    }
  }

  /** @internal */
  _releaseConnAcceptToken(conn: PeerConn): void {
    if (conn._acceptToken !== 0n) {
      const tok = conn._acceptToken
      conn._acceptToken = 0n
      this.releaseAcceptToken(tok)
    }
  }

  private finishInboundOffer(
    key: { bytes: Uint8Array; hex: string },
    sdp: string,
    protocol: string | undefined,
    token: bigint,
  ): void {
    if (this.closed || this.closing) {
      this.releaseAcceptToken(token)
      return
    }
    const existing = this.conns.get(key.hex)
    if (existing && !existing.closed) {
      this.releaseAcceptToken(token)
      if (existing.protocol !== protocol) {
        this._sendReject(key.hex, CloseReason.Busy, protocol)
      }
      return
    }
    const now = nowNs()
    let conn: PeerConn
    try {
      conn = this.createConn(
        key.bytes, key.hex, false, this.defaultRawDc,
        this.defaultRawDc ? EMPTY : key.bytes, undefined, protocol,
      )
    } catch {
      this.releaseAcceptToken(token)
      this._sendReject(key.hex, CloseReason.Transient, protocol)
      return
    }
    conn._acceptToken = token
    this.addLocalCandidates(conn._handle, now)
    if (!this.callOnOffer(conn._handle, sdp, now)) {
      conn._abortNow(CloseReason.Aborted, true)
      return
    }
    conn._remoteSessionKey = sdpSessionKey(sdp)
    if (!conn.rawDataChannel && this.signal.authed) {
      this.applyRelayLimits(conn, now)
      checkRc(this._lib, "bp_conn_set_relay_ready", this._lib.bp_conn_set_relay_ready(this._engine, conn._handle, 1, now))
    }
    this._pollAndSchedule(conn)
    if (!conn.closed) {
      if (this.onConnection) this.onConnection(conn)
      else this.incoming.push(conn)
    }
  }

  private handleNewOffer(from: string, sdp: string, protocol: string | undefined, now: bigint): void {
    let key: { bytes: Uint8Array; hex: string }
    try {
      key = normalizePeerId(from)
    } catch {
      return
    }
    // Reject duplicate offers while an earlier onAuthorize for this peer is still in flight
    // so repeated offers cannot spawn unbounded concurrent callbacks or recycle its pool slot.
    if (this.pendingAuth.has(key.hex)) {
      this._sendReject(key.hex, CloseReason.Busy, protocol)
      return
    }
    let token = 0n
    if (this.acceptPool !== 0n) {
      const protoBytes = protocol !== undefined ? textEncoder.encode(protocol) : EMPTY
      const rc = this._lib.bp_accept_admit(
        this.acceptPool,
        slicePtr(protoBytes),
        BigInt(protoBytes.byteLength),
        sourceTagFromKey(key.bytes),
        now,
        slicePtr(this.acceptTokBuf),
        8n,
      )
      if (rc === 0) {
        // bp_accept_admit never returns 0 normally; 0 indicates a native Blood trap.
        this._sendReject(key.hex, CloseReason.Transient, protocol)
        assertNoTrap(this._lib, "bp_accept_admit")
        return
      }
      if (rc !== BP_VALID) {
        this._sendReject(key.hex, rc > 0 ? closeReasonFromCode(rc) : CloseReason.Transient, protocol)
        return
      }
      token = this.acceptTokView.getBigUint64(0, true)
    }
    if (!this.onAuthorize) {
      this.finishInboundOffer(key, sdp, protocol, token)
      return
    }
    const entry: PendingAuth = { cancelled: false, token, protocol }
    this.pendingAuth.set(key.hex, entry)
    const settle = (decision: CloseReasonCode | null | undefined) => {
      if (this.pendingAuth.get(key.hex) === entry) this.pendingAuth.delete(key.hex)
      const tok = entry.token
      entry.token = 0n
      if (entry.cancelled || this.closed || this.closing) {
        this.releaseAcceptToken(tok)
        return
      }
      if (decision !== null && decision !== undefined) {
        this.releaseAcceptToken(tok)
        this._sendReject(key.hex, decision, protocol)
        return
      }
      this.finishInboundOffer(key, sdp, protocol, tok)
    }
    try {
      const res = this.onAuthorize(key.bytes.slice(), protocol)
      if (res && typeof (res as Promise<unknown>).then === "function") {
        void (res as Promise<CloseReasonCode | null | undefined>).then(settle, () => settle(CloseReason.PolicyDenied))
      } else {
        settle(res as CloseReasonCode | null | undefined)
      }
    } catch {
      settle(CloseReason.PolicyDenied)
    }
  }

  private yieldGlareOffer(oldConn: PeerConn, sdp: string, protocol: string | undefined, now: bigint): void {
    const waiters = oldConn._takeConnectWaiters()
    const rawDc = oldConn.rawDataChannel
    const pin = oldConn._dialPin
    const connConfig = oldConn._dialConnConfig
    const rxHighWater = oldConn._rxHighWaterBytes
    const remoteKey = oldConn.remoteKey
    const remoteId = oldConn.remoteId
    // Close the yielded outgoing attempt silently so we do not reject the winning peer's dial.
    oldConn._abortNow(CloseReason.LocalClose, false)
    let next: PeerConn
    try {
      next = this.createConn(remoteKey, remoteId, false, rawDc, pin, connConfig, protocol, rxHighWater)
    } catch (err) {
      const e = err instanceof Error ? err : new Error(String(err))
      for (const w of waiters) {
        if (w.timer !== null) clearTimeout(w.timer)
        w.reject(e)
      }
      this._sendReject(remoteId, CloseReason.Transient, protocol)
      return
    }
    next._adoptConnectWaiters(waiters)
    this.addLocalCandidates(next._handle, now)
    if (!this.callOnOffer(next._handle, sdp, now)) {
      next._abortNow(CloseReason.Aborted, true)
      return
    }
    next._remoteSessionKey = sdpSessionKey(sdp)
    if (!next.rawDataChannel && this.signal.authed) {
      this.applyRelayLimits(next, now)
      checkRc(this._lib, "bp_conn_set_relay_ready", this._lib.bp_conn_set_relay_ready(this._engine, next._handle, 1, now))
    }
    this._pollAndSchedule(next)
    if (!next.closed && waiters.length === 0) {
      if (this.onConnection) this.onConnection(next)
      else this.incoming.push(next)
    }
  }

  private handleSignal(msg: InboundSignal): void {
    if (this.closed || this.closing) return
    const now = nowNs()
    if (msg.type === "reject") {
      const pending = this.pendingAuth.get(msg.from)
      if (pending && (msg.protocol === undefined || msg.protocol === pending.protocol)) {
        // Hold the entry and its AcceptPool token until the in-flight onAuthorize settles.
        pending.cancelled = true
      }
      const conn = this.conns.get(msg.from)
      // Only honor unauthenticated signaling rejects pre-handshake so a relay cannot tear down live sessions.
      if (conn && !conn.closed && !conn._isConnected) {
        if (msg.protocol === undefined || msg.protocol === conn.protocol) {
          conn._abortNow(msg.reason, false)
        }
      }
      return
    }
    if (msg.type === "offer" || msg.type === "ice_restart") {
      const conn = this.conns.get(msg.from)
      if (!conn || conn.closed) {
        if (msg.type === "offer") this.handleNewOffer(msg.from, msg.sdp, msg.protocol, now)
        return
      }
      if (msg.type === "offer" && msg.protocol !== conn.protocol) {
        this._sendReject(msg.from, CloseReason.Busy, msg.protocol)
        return
      }
      if (msg.type === "offer" && conn.isInitiator && !conn._isConnected) {
        // Simultaneous open (glare): the lexicographically smaller peer ID is impolite
        // and keeps its outgoing dial; the larger peer ID yields and accepts the offer.
        if (this.id < msg.from) {
          // Drop stale relay handshake frames from the peer's yielded outgoing attempt
          // until its answer (sent ahead of its new responder relay Init) arrives.
          conn._ignoreRelayUntilAnswer = true
          return
        }
        if (this.id > msg.from) {
          this.yieldGlareOffer(conn, msg.sdp, msg.protocol, now)
          return
        }
      }
      if (msg.type === "offer") {
        const nextKey = sdpSessionKey(msg.sdp)
        if (nextKey !== null && nextKey !== conn._remoteSessionKey) {
          // Fresh offer from a restarted peer (new SDP o= session ID or DTLS fingerprint):
          // retire the stale connection locally without sending reject/abort so the new
          // session gets a fresh P2pConn instead of dropping seq=0 frames as duplicates.
          conn._onClosed(CloseReason.RemoteClose, isRetryableCloseReason(CloseReason.RemoteClose), this.deferred)
          this.runDeferred()
          if (this.closed || this.closing) return
          this.handleNewOffer(msg.from, msg.sdp, msg.protocol, now)
          return
        }
      }
      if (!this.callOnOffer(conn._handle, msg.sdp, now)) return
      const key = sdpSessionKey(msg.sdp)
      if (key !== null) conn._remoteSessionKey = key
      this._pollAndSchedule(conn)
      return
    }
    if (msg.type === "answer") {
      const conn = this.conns.get(msg.from)
      if (!conn || conn.closed) return
      conn._ignoreRelayUntilAnswer = false
      const sdpBytes = textEncoder.encode(msg.sdp)
      const rc = checkRc(
        this._lib,
        "bp_conn_on_answer",
        this._lib.bp_conn_on_answer(this._engine, conn._handle, slicePtr(sdpBytes), BigInt(sdpBytes.byteLength), now),
      )
      if (rc >= 0) {
        const key = sdpSessionKey(msg.sdp)
        if (key !== null) conn._remoteSessionKey = key
      }
      this._pollAndSchedule(conn)
      return
    }
    if (msg.type === "candidate") {
      const conn = this.conns.get(msg.from)
      if (!conn || conn.closed) return
      const candBytes = textEncoder.encode(msg.candidate)
      checkRc(
        this._lib,
        "bp_conn_on_remote_candidate",
        this._lib.bp_conn_on_remote_candidate(
          this._engine, conn._handle, slicePtr(candBytes), BigInt(candBytes.byteLength), now,
        ),
      )
      this._pollAndSchedule(conn)
    }
  }

  private handleRelay(fromKey: Uint8Array, payload: Uint8Array): void {
    if (this.closed) return
    const conn = this.conns.get(toHex(fromKey))
    if (!conn || conn.closed || conn._ignoreRelayUntilAnswer) return
    conn._relayFramesRx++
    checkRc(
      this._lib,
      "bp_conn_on_relay",
      this._lib.bp_conn_on_relay(this._engine, conn._handle, slicePtr(payload), BigInt(payload.byteLength), nowNs()),
    )
    this._pollAndSchedule(conn, true)
  }

  private applyRelayLimits(conn: PeerConn, now: bigint): void {
    const lim = this.signal.limits
    if (!lim || conn.rawDataChannel || conn._handle === 0n) return
    checkRc(
      this._lib,
      "bp_conn_set_relay_limits",
      this._lib.bp_conn_set_relay_limits(
        this._engine,
        conn._handle,
        BigInt(lim.maxRelayDataBytes),
        BigInt(lim.maxTxBufBytes),
        lim.ratePerSec,
        lim.rateBurst,
        now,
      ),
    )
  }

  private handleRelayBackpressure(bp: RelayBackpressure): void {
    if (this.closed) return
    const conn = this.conns.get(toHex(bp.peerId))
    if (!conn || conn.closed || conn.rawDataChannel || conn._handle === 0n) return
    checkRc(
      this._lib,
      "bp_conn_on_relay_bp",
      this._lib.bp_conn_on_relay_bp(this._engine, conn._handle, bp.flags, bp.availBytes, nowNs()),
    )
    this._pollAndSchedule(conn, true)
    if ((bp.flags & RELAY_BP_FLAG_RESUME) !== 0 && !conn.closed) this._pollAndSchedule(conn, true)
  }

  private handleSignalError(err: SignalError): void {
    this.onSignalError?.(err)
    if (this.closed || err.code !== "rate_limited") return
    const now = nowNs()
    for (const conn of [...this.conns.values()]) {
      if (conn.closed || conn.rawDataChannel || conn._handle === 0n) continue
      checkRc(this._lib, "bp_conn_on_relay_rate_limited", this._lib.bp_conn_on_relay_rate_limited(this._engine, conn._handle, now))
      this._pollAndSchedule(conn)
    }
    this.scheduleTimer()
  }

  private handleRelayState(authed: boolean): void {
    if (this.closed || this.closing || this.relaySwapping) return
    const now = nowNs()
    for (const conn of [...this.conns.values()]) {
      if (conn.closed || conn.rawDataChannel || conn._handle === 0n) continue
      if (authed) this.applyRelayLimits(conn, now)
      checkRc(this._lib, "bp_conn_set_relay_ready", this._lib.bp_conn_set_relay_ready(this._engine, conn._handle, authed ? 1 : 0, now))
      this._pollAndSchedule(conn, authed)
    }
  }

  private matchLocalIp(remoteIpBe: number): number {
    if (this.ifaces.length === 1) return this.primaryIpBe
    if (this.hasLoopback && (remoteIpBe >>> 24) === 127) return LOOPBACK_BE
    for (let i = 0; i < this.ifaces.length; i++) {
      const iface = this.ifaces[i]!
      if (((remoteIpBe & iface.maskBe) >>> 0) === ((iface.ipBe & iface.maskBe) >>> 0)) {
        return iface.ipBe
      }
    }
    return this.primaryIpBe
  }

  private handleUdp(buf: Uint8Array, remotePort: number, remoteAddr: string): void {
    if (this.closed || buf.byteLength === 0) return
    if (this.stunTxId !== null && buf[0]! <= 3) {
      const mapped = parseStunBindingResponse(buf, this.stunTxId)
      if (mapped) {
        const r = this.stunResolve
        this.stunTxId = null
        this.stunResolve = null
        r?.(mapped)
        return
      }
    }
    if (this.conns.size === 0) return
    const remoteIpBe = parseIpv4Be(remoteAddr)
    if (remoteIpBe === null) return
    const localIpBe = this.matchLocalIp(remoteIpBe)
    const now = nowNs()
    const dataPtr = slicePtr(buf)
    const dataLen = BigInt(buf.byteLength)

    if (this.conns.size === 1) {
      const conn = this.conns.values().next().value!
      if (conn.closed) return
      conn._udpPacketsRx++
      checkRc(this._lib, "bp_conn_on_udp_v4", this._lib.bp_conn_on_udp_v4(
        this._engine, conn._handle, localIpBe, this.udpPort, remoteIpBe, remotePort, dataPtr, dataLen, now,
      ))
      this._pollAndSchedule(conn, true)
      return
    }

    const routeKey = remoteIpBe * 65536 + remotePort
    const routed = this.udpRoutes.get(routeKey)
    if (routed && !routed.closed) {
      routed._udpPacketsRx++
      checkRc(this._lib, "bp_conn_on_udp_v4", this._lib.bp_conn_on_udp_v4(
        this._engine, routed._handle, localIpBe, this.udpPort, remoteIpBe, remotePort, dataPtr, dataLen, now,
      ))
      this._pollAndSchedule(routed, true)
      return
    }
    // Unrouted STUN binding check (e.g. peer-reflexive NAT mapping): fan out to live connections.
    if (buf[0]! <= 3) {
      for (const conn of [...this.conns.values()]) {
        if (conn.closed) continue
        checkRc(this._lib, "bp_conn_on_udp_v4", this._lib.bp_conn_on_udp_v4(
          this._engine, conn._handle, localIpBe, this.udpPort, remoteIpBe, remotePort, dataPtr, dataLen, now,
        ))
        this._pollAndSchedule(conn, true)
      }
    }
  }

  private matchLocalIpV6(remote: Uint8Array): Uint8Array {
    if (this.ifacesV6.length === 0) return LOOPBACK_V6
    if (this.ifacesV6.length === 1) return this.ifacesV6[0]!.bytes
    let isLoop = remote[15] === 1
    for (let i = 0; i < 15 && isLoop; i++) {
      if (remote[i] !== 0) isLoop = false
    }
    if (isLoop) return LOOPBACK_V6
    return this.ifacesV6[0]!.bytes
  }

  private handleUdpV6(buf: Uint8Array, remotePort: number, remoteAddr: string): void {
    if (this.closed || buf.byteLength === 0 || this.conns.size === 0 || !this.udp6) return
    const remoteIp = parseIpv6(remoteAddr)
    if (!remoteIp) return
    const localIp = this.matchLocalIpV6(remoteIp)
    const now = nowNs()
    const localPtr = slicePtr(localIp)
    const remotePtr = slicePtr(remoteIp)
    const dataPtr = slicePtr(buf)
    const dataLen = BigInt(buf.byteLength)

    if (this.conns.size === 1) {
      const conn = this.conns.values().next().value!
      if (conn.closed) return
      conn._udpPacketsRx++
      checkRc(this._lib, "bp_conn_on_udp_v6", this._lib.bp_conn_on_udp_v6(
        this._engine, conn._handle, localPtr, 16n, this.udpPortV6, remotePtr, 16n, remotePort, dataPtr, dataLen, now,
      ))
      this._pollAndSchedule(conn, true)
      return
    }

    const routed = this.udp6Routes.get(`${formatIpv6(remoteIp)}:${remotePort}`)
    if (routed && !routed.closed) {
      routed._udpPacketsRx++
      checkRc(this._lib, "bp_conn_on_udp_v6", this._lib.bp_conn_on_udp_v6(
        this._engine, routed._handle, localPtr, 16n, this.udpPortV6, remotePtr, 16n, remotePort, dataPtr, dataLen, now,
      ))
      this._pollAndSchedule(routed, true)
      return
    }
    if (buf[0]! <= 3) {
      for (const conn of [...this.conns.values()]) {
        if (conn.closed) continue
        checkRc(this._lib, "bp_conn_on_udp_v6", this._lib.bp_conn_on_udp_v6(
          this._engine, conn._handle, localPtr, 16n, this.udpPortV6, remotePtr, 16n, remotePort, dataPtr, dataLen, now,
        ))
        this._pollAndSchedule(conn, true)
      }
    }
  }

  /** @internal */
  _pollAndSchedule(conn: PeerConn, flushTx = false): void {
    if (this.closed || this.polling) return
    this.polling = true
    try {
      this.drainConn(conn)
      if (flushTx && !conn.closed && conn._flushTx()) {
        this.drainConn(conn)
      }
    } finally {
      this.polling = false
    }
    this.scheduleTimer()
    this.runDeferred()
  }

  private runDeferred(): void {
    if (this.deferred.length === 0) return
    const fns = this.deferred.slice()
    this.deferred.length = 0
    for (let i = 0; i < fns.length; i++) fns[i]!()
  }

  private drainConn(conn: PeerConn): void {
    this.activeConn = conn
    this.activeMismatch = false
    const udpBatch = this.udpBatch
    try {
      while (!conn.closed && conn._handle !== 0n) {
        const n = this._lib.bp_conn_poll_batch(
          this._engine,
          conn._handle,
          this.pollBuf.bufPtr,
          BigInt(this.pollBuf.buf.byteLength),
        )
        if (n === 0) {
          assertNoTrap(this._lib, "bp_conn_poll_batch")
          break
        }
        if (n === BP_ERR_BUF_TOO_SMALL) {
          this.pollBuf.grow()
          continue
        }
        if (n < 0) break
        udpBatch.length = 0
        decodePollBatch(this.pollBuf.buf, this.pollBuf.view, n, this.visitor)
        if (udpBatch.length > 0) this.flushUdpBatch(udpBatch)
        if (this.activeMismatch && !conn.closed && conn._handle !== 0n) {
          checkRc(this._lib, "bp_conn_abort", this._lib.bp_conn_abort(this._engine, conn._handle, CloseReason.IdentityMismatch))
          this.activeMismatch = false
        }
      }
    } finally {
      this.activeConn = null
      this.activeMismatch = false
    }
  }

  private flushUdpBatch(batch: Array<Uint8Array | number | string>): void {
    const udp = this.udp
    if (!udp) return
    const count = batch.length / 3
    if (this.udpRetry.length === 0) {
      const sent =
        count === 1
          ? udp.send(batch[0] as Uint8Array, batch[1] as number, batch[2] as string)
            ? 1
            : 0
          : udp.sendMany(batch)
      if (sent === count) {
        batch.length = 0
        return
      }
      for (let i = sent; i < count && this.udpRetry.length < MAX_UDP_RETRY_QUEUE; i++) {
        const b = i * 3
        this.udpRetry.push({
          data: (batch[b] as Uint8Array).slice(),
          port: batch[b + 1] as number,
          addr: batch[b + 2] as string,
        })
      }
    } else {
      for (let i = 0; i < count && this.udpRetry.length < MAX_UDP_RETRY_QUEUE; i++) {
        const b = i * 3
        this.udpRetry.push({
          data: (batch[b] as Uint8Array).slice(),
          port: batch[b + 1] as number,
          addr: batch[b + 2] as string,
        })
      }
      this.flushUdpRetry()
    }
    batch.length = 0
  }

  private flushUdpRetry(): void {
    const udp = this.udp
    if (!udp || this.udpRetry.length === 0) return
    let i = 0
    while (i < this.udpRetry.length) {
      const q = this.udpRetry[i]!
      if (!udp.send(q.data, q.port, q.addr)) break
      i++
    }
    if (i === this.udpRetry.length) this.udpRetry.length = 0
    else if (i > 0) this.udpRetry.splice(0, i)
  }

  private scheduleTimer(): void {
    if (this.closed || this.conns.size === 0) {
      if (this.timer !== null) {
        clearTimeout(this.timer)
        this.timer = null
        this.armedAtMs = Infinity
      }
      return
    }
    let minNs = BP_NO_DEADLINE
    for (const conn of this.conns.values()) {
      if (conn.closed || conn._handle === 0n) continue
      const dl = this._lib.bp_conn_next_deadline_ns(this._engine, conn._handle)
      if (dl === 0n) assertNoTrap(this._lib, "bp_conn_next_deadline_ns")
      if (dl < minNs) minNs = dl
    }
    if (minNs === BP_NO_DEADLINE) {
      if (this.timer !== null) {
        clearTimeout(this.timer)
        this.timer = null
        this.armedAtMs = Infinity
      }
      return
    }
    const now = nowNs()
    const delayMs = minNs <= now ? 0 : Math.min(Number((minNs - now + 999_999n) / 1_000_000n), 0x7fff_ffff)
    const targetMs = performance.now() + delayMs
    // Avoid churning setTimeout when an already-armed timer fires within 1 ms earlier.
    if (this.timer !== null && targetMs >= this.armedAtMs - 0.5 && targetMs <= this.armedAtMs + 50) {
      return
    }
    if (this.timer !== null) clearTimeout(this.timer)
    this.armedAtMs = targetMs
    this.timer = setTimeout(() => {
      this.timer = null
      this.armedAtMs = Infinity
      this.onTimer()
    }, delayMs)
  }

  private onTimer(): void {
    if (this.closed) return
    const now = nowNs()
    this.polling = true
    try {
      for (const conn of [...this.conns.values()]) {
        if (conn.closed || conn._handle === 0n) continue
        const dl = this._lib.bp_conn_next_deadline_ns(this._engine, conn._handle)
        if (dl === 0n) assertNoTrap(this._lib, "bp_conn_next_deadline_ns")
        if (dl <= now) {
          checkRc(this._lib, "bp_conn_on_timer", this._lib.bp_conn_on_timer(this._engine, conn._handle, now))
          this.drainConn(conn)
        }
        if (!conn.closed && conn._flushTx()) {
          this.drainConn(conn)
        }
      }
    } finally {
      this.polling = false
    }
    this.scheduleTimer()
    this.runDeferred()
  }

  /** @internal */
  _removeConn(conn: PeerConn): void {
    this._releaseConnAcceptToken(conn)
    if (conn._handle !== 0n) {
      if (!this.closed) checkRc(this._lib, "bp_conn_free", this._lib.bp_conn_free(this._engine, conn._handle))
      conn._handle = 0n
    }
    if (this.conns.get(conn.remoteId) === conn) this.conns.delete(conn.remoteId)
    for (const [k, v] of this.udpRoutes) {
      if (v === conn) this.udpRoutes.delete(k)
    }
    for (const [k, v] of this.udp6Routes) {
      if (v === conn) this.udp6Routes.delete(k)
    }
  }
}

/** Binds a native `blood_p2p` endpoint (Bun). */
export function bind(options: BindOptions): Promise<PeerEndpoint> {
  return PeerEndpoint._bind(options)
}

export {
  CloseReason,
  ConnClosedError,
  DEFAULT_RELAY_URL,
  DEFAULT_STUN_ADDR,
  MAX_FRAME_BYTES,
  MAX_RAW_FRAME_BYTES,
  StreamResetError,
  isDirectMode,
  toCarrier,
  type Carrier,
  type CarrierDescription,
  type CloseReasonCode,
  type ConnPhase,
  type PathMode,
} from "./types.ts"
export { closeReasonFromCode, isRetryableCloseReason, isValidProtocol } from "./types.ts"
export type { AcceptPoolConfig, ConnConfig, PathInfo, SocketAddr } from "./ffi.ts"
