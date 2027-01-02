export const DEFAULT_RELAY_URL = "wss://p2p.anoma.ly/ws"
export const DEFAULT_STUN_ADDR = "p2p.anoma.ly:3478"

/** Maximum payload of a binary `relay_data` WebSocket frame (64 KiB). */
export const MAX_RELAY_DATA_BYTES = 65_536
/** Minimum relay_data payload (25 B relay AEAD + 14 B carrier header + 96 B identity proof). */
export const MIN_RELAY_DATA_BYTES = 135
/** Default per-connection advertised data TX buffer (448 KiB). */
export const DEFAULT_MAX_TX_BUF_BYTES = 458_752
/** Default signaling per-peer token bucket refill rate (tokens per second). */
export const DEFAULT_RELAY_RATE_PER_SEC = 60
/** Default signaling per-peer token bucket burst capacity. */
export const DEFAULT_RELAY_RATE_BURST = 120
/** Maximum single carrier-mode frame: 65536 - 25 (relay AEAD) - 14 (carrier header). */
export const MAX_FRAME_BYTES = 65_497
/** Maximum single frame in `raw_datachannel_mode` (negotiated SCTP cap). */
export const MAX_RAW_FRAME_BYTES = 262_144

/** Backpressure flag: receiver TX queue crossed the high watermark (sender should pause). */
export const RELAY_BP_FLAG_PAUSE = 0x01
/** Backpressure flag: receiver TX queue drained below the low watermark (sender may resume). */
export const RELAY_BP_FLAG_RESUME = 0x02
/** Backpressure flag: at least one forwarded frame was dropped at the receiver. */
export const RELAY_BP_FLAG_DROPPED = 0x04
/** Mask of all defined backpressure flags. */
export const RELAY_BP_FLAG_MASK = 0x07

/** Negotiated per-connection relay limits carried in the `authed` signaling reply. */
export interface RelayLimits {
  readonly maxRelayDataBytes: number
  readonly maxTxBufBytes: number
  readonly ratePerSec: number
  readonly rateBurst: number
}

/** Decoded `relay_bp` backpressure notification from the relay. */
export interface RelayBackpressure {
  readonly peerKey: Uint8Array
  readonly flags: number
  readonly availBytes: number
}

export type PathMode = "none" | "relay" | "direct-v4" | "direct-v6" | "direct-lan"
export type ConnPhase = "init" | "connecting" | "relay-only" | "connected" | "draining" | "closed"

export const PATH_MODES: readonly PathMode[] = [
  "none",
  "relay",
  "direct-v4",
  "direct-v6",
  "direct-lan",
]

export const CONN_PHASES: readonly ConnPhase[] = [
  "init",
  "connecting",
  "relay-only",
  "connected",
  "draining",
  "closed",
]

/** Close reason codes matching `p2p_conn.CloseReason` / `bp_conn_abort`. */
export const CloseReason = {
  LocalClose: 0,
  RemoteClose: 1,
  DrainTimeout: 2,
  IdleTimeout: 3,
  IceFailed: 4,
  DtlsFailed: 5,
  SctpFailed: 6,
  IdentityMismatch: 7,
  Aborted: 8,
  Revoked: 9,
  PolicyDenied: 10,
  Transient: 11,
  WrongRole: 12,
  Busy: 13,
  Shutdown: 14,
} as const

export type CloseReasonCode = (typeof CloseReason)[keyof typeof CloseReason]

export const CLOSE_REASON_NAMES: readonly string[] = [
  "local_close",
  "remote_close",
  "drain_timeout",
  "idle_timeout",
  "ice_failed",
  "dtls_failed",
  "sctp_failed",
  "identity_mismatch",
  "aborted",
  "revoked",
  "policy_denied",
  "transient",
  "wrong_role",
  "busy",
  "shutdown",
]

/** Maximum byte length of a signaling/authenticated protocol (ALPN) identifier. */
export const MAX_PROTOCOL_BYTES = 64

/** Returns `true` iff `protocol` is `1..=64` printable non-whitespace ASCII chars (`0x21..=0x7e`). */
export function isValidProtocol(protocol: string): boolean {
  if (protocol.length === 0 || protocol.length > MAX_PROTOCOL_BYTES) return false
  for (let i = 0; i < protocol.length; i++) {
    const c = protocol.charCodeAt(i)
    if (c < 0x21 || c > 0x7e) return false
  }
  return true
}

/** Returns `true` when `reason` is retryable (matching `p2p_conn.mn_close_reason_retryable`). */
export function isRetryableCloseReason(reason: CloseReasonCode): boolean {
  return (
    reason === CloseReason.IdleTimeout ||
    reason === CloseReason.IceFailed ||
    reason === CloseReason.DtlsFailed ||
    reason === CloseReason.SctpFailed ||
    reason === CloseReason.Transient ||
    reason === CloseReason.Busy ||
    reason === CloseReason.Shutdown
  )
}

/** Maps a numeric wire code to a known `CloseReasonCode`, or `CloseReason.Aborted` if unknown. */
export function closeReasonFromCode(code: number): CloseReasonCode {
  if (Number.isInteger(code) && code >= 0 && code < CLOSE_REASON_NAMES.length) {
    return code as CloseReasonCode
  }
  return CloseReason.Aborted
}

export function isDirectMode(mode: PathMode): boolean {
  return mode === "direct-v4" || mode === "direct-v6" || mode === "direct-lan"
}

export class ConnClosedError extends Error {
  readonly reason: CloseReasonCode
  readonly retryable: boolean

  constructor(reason: CloseReasonCode = CloseReason.LocalClose, retryable = false) {
    super(`connection closed: ${CLOSE_REASON_NAMES[reason] ?? reason}`)
    this.name = "ConnClosedError"
    this.reason = reason
    this.retryable = retryable
  }
}

export class StreamResetError extends Error {
  readonly streamId: number
  readonly code: number

  constructor(streamId: number, code: number) {
    super(`stream ${streamId} reset (code ${code})`)
    this.name = "StreamResetError"
    this.streamId = streamId
    this.code = code
  }
}

/** Joiner's device enrollment payload (`role` is an open string, e.g. `"worker"` or `"client"`). */
export interface EnrollReq {
  readonly ed25519Pub: Uint8Array
  readonly role: string
  readonly name: string
  readonly platform: string
}

/** Host's device enrollment reply payload. */
export interface EnrollResp {
  readonly serverPub: Uint8Array
  readonly deviceId: string
  readonly assignedName: string
  readonly relayUrls: readonly string[]
  /** Optional human-readable server/host name (UTF-8, `<= 128` bytes, authenticated). */
  readonly serverName?: string
  /** Optional trailing versioned extension bytes (`<= 1024` bytes, authenticated). */
  readonly ext?: Uint8Array
}

export interface CarrierDescription {
  readonly type: "blood-p2p"
  readonly route?: { readonly path: "relayed" | "direct"; readonly rtt: number }
}

/**
 * Promise-based, zero-dependency message carrier matching OpenCode's `Link.Carrier` seam.
 * Wrap `send` / `receive` with `Effect.tryPromise` when integrating with Effect.
 */
export interface Carrier {
  readonly send: (message: Uint8Array) => Promise<void>
  readonly receive: () => Promise<Uint8Array>
  readonly close: () => void
  readonly describe?: () => CarrierDescription
}

export interface StreamLike {
  write(bytes: Uint8Array): Promise<void>
  read(): Promise<Uint8Array | null>
  close(): void
}

/** Adapts a `PeerStream` (or any `StreamLike`) into a `Carrier`. */
export function toCarrier(stream: StreamLike, describe?: () => CarrierDescription): Carrier {
  return {
    send: (message) => stream.write(message),
    receive: async () => {
      const msg = await stream.read()
      if (msg === null) throw new ConnClosedError(CloseReason.RemoteClose, false)
      return msg
    },
    close: () => stream.close(),
    ...(describe ? { describe } : {}),
  }
}

const HEX_TABLE: string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"))
const HEX_NIBBLE = new Int8Array(128).fill(-1)
for (let i = 0; i < 10; i++) HEX_NIBBLE[48 + i] = i
for (let i = 0; i < 6; i++) {
  HEX_NIBBLE[65 + i] = 10 + i
  HEX_NIBBLE[97 + i] = 10 + i
}

export function toHex(bytes: Uint8Array): string {
  let out = ""
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]!]!
  return out
}

export function fromHex(hex: string): Uint8Array {
  if ((hex.length & 1) !== 0) throw new RangeError("hex string must have even length")
  const out = new Uint8Array(hex.length >>> 1)
  for (let i = 0; i < out.length; i++) {
    const hiCode = hex.charCodeAt(i * 2)
    const loCode = hex.charCodeAt(i * 2 + 1)
    const hi = hiCode < 128 ? HEX_NIBBLE[hiCode]! : -1
    const lo = loCode < 128 ? HEX_NIBBLE[loCode]! : -1
    if (hi < 0 || lo < 0) throw new RangeError("invalid hex character")
    out[i] = (hi << 4) | lo
  }
  return out
}

export function normalizePeerKey(key: Uint8Array | string): { bytes: Uint8Array; hex: string } {
  if (typeof key === "string") {
    if (key.length !== 64) throw new RangeError("peer key hex must be 64 characters")
    const bytes = fromHex(key)
    return { bytes, hex: key.toLowerCase() }
  }
  if (key.byteLength !== 32) throw new RangeError("peer key must be 32 bytes")
  const bytes = new Uint8Array(key)
  return { bytes, hex: toHex(bytes) }
}

interface Waiter<T> {
  resolve: (value: T | null) => void
  reject: (err: unknown) => void
}

/**
 * Minimal O(1) async FIFO queue (head-index array, avoids `Array.shift()` overhead).
 * `shift()` resolves to `null` once closed cleanly, or rejects if closed with an error.
 */
export class AsyncQueue<T> {
  private items: T[] = []
  private head = 0
  private waiters: Waiter<T>[] = []
  private whead = 0
  private closed = false
  private err: unknown = undefined
  private hasErr = false

  get length(): number {
    return this.items.length - this.head
  }

  get isClosed(): boolean {
    return this.closed
  }

  push(item: T): boolean {
    if (this.closed) return false
    if (this.whead < this.waiters.length) {
      const w = this.waiters[this.whead++]!
      if (this.whead === this.waiters.length) {
        this.waiters.length = 0
        this.whead = 0
      }
      w.resolve(item)
      return true
    }
    this.items.push(item)
    return true
  }

  /** Unlink a canceled item from a bounded queue before handing it to a consumer. */
  remove(item: T): boolean {
    const index = this.items.indexOf(item, this.head)
    if (index < 0) return false
    if (index === this.head) this.tryShift()
    else this.items.splice(index, 1)
    return true
  }

  tryShift(): T | undefined {
    if (this.head >= this.items.length) return undefined
    const item = this.items[this.head]!
    this.items[this.head] = undefined as unknown as T
    this.head++
    if (this.head === this.items.length) {
      this.items.length = 0
      this.head = 0
    } else if (this.head > 1024 && this.head * 2 >= this.items.length) {
      this.items = this.items.slice(this.head)
      this.head = 0
    }
    return item
  }

  shift(): Promise<T | null> {
    if (this.head < this.items.length) {
      return Promise.resolve(this.tryShift()!)
    }
    if (this.closed) {
      return this.hasErr ? Promise.reject(this.err) : Promise.resolve(null)
    }
    return new Promise<T | null>((resolve, reject) => {
      this.waiters.push({ resolve, reject })
    })
  }

  /** Closes the queue. If `err` is passed, buffered items are discarded and waiters reject. */
  close(err?: unknown): void {
    if (this.closed) return
    this.closed = true
    if (err !== undefined) {
      this.hasErr = true
      this.err = err
      this.items.length = 0
      this.head = 0
    }
    while (this.whead < this.waiters.length) {
      const w = this.waiters[this.whead++]!
      if (this.hasErr) w.reject(this.err)
      else w.resolve(null)
    }
    this.waiters.length = 0
    this.whead = 0
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<T, void, void> {
    while (true) {
      const next = await this.shift()
      if (next === null) return
      yield next
    }
  }
}
