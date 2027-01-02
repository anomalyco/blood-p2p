import {
  DEFAULT_RELAY_URL,
  MAX_RELAY_DATA_BYTES,
  MIN_RELAY_DATA_BYTES,
  RELAY_BP_FLAG_MASK,
  RELAY_BP_FLAG_PAUSE,
  RELAY_BP_FLAG_RESUME,
  closeReasonFromCode,
  fromHex,
  isValidProtocol,
  normalizePeerKey,
  toHex,
  type CloseReasonCode,
  type RelayBackpressure,
  type RelayLimits,
} from "./types.ts"

export const SIG_AUTH_DOMAIN = "blood-p2p.v1.sig-auth"
export const PAIR_PUB_DOMAIN = "blood-p2p.v1.pair-pub"
export const PAIR_MAX_TTL_SECS = 300
export const RELAY_BIN_TAG = 0x01
export const RELAY_BP_BIN_TAG = 0x02
export const RELAY_BIN_HDR_BYTES = 33
export const RELAY_BP_FRAME_BYTES = 38
export const MAX_RELAY_BIN_BYTES = RELAY_BIN_HDR_BYTES + MAX_RELAY_DATA_BYTES

export type PairStatus = "open" | "used" | "closed"

/** Wire `status_byte` values matching `pkg/p2p_relay/rendezvous.blood`. */
export const PAIR_STATUS_BYTE: Readonly<Record<PairStatus, number>> = {
  open: 0x01,
  used: 0x02,
  closed: 0x03,
}

const textEncoder = new TextEncoder()
const AUTH_DOMAIN_BYTES = textEncoder.encode(SIG_AUTH_DOMAIN)
const PAIR_PUB_DOMAIN_BYTES = textEncoder.encode(PAIR_PUB_DOMAIN)
// ASN.1 DER prefix for an RFC 8410 Ed25519 PKCS#8 private key wrapping a 32-byte seed.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])

const PAIR_PUBLISH_ERR_CODES = new Set([
  "peer_mismatch",
  "invalid_signature",
  "stale_seq",
  "table_full",
  "quota_exceeded",
])

export interface Identity {
  readonly publicKey: Uint8Array
  /** Lowercase 64-char hex Ed25519 public key. */
  readonly id: string
  sign(data: Uint8Array): Promise<Uint8Array>
}

export interface PairPublishOptions {
  /** Lookup Ed25519 `Identity` or raw 32-byte `LookupKey.seed`. */
  readonly lookupKey: Identity | Uint8Array
  /** Monotonic sequence number (`0..=Number.MAX_SAFE_INTEGER`). */
  readonly seq: number
  readonly status: PairStatus
  /** TTL in seconds (`>= 1`, clamped to `300` by the relay; default `300`). */
  readonly ttlSecs?: number
  /** Request timeout in ms (default `10000`). A timeout retires the socket and rejects all pending pair requests. */
  readonly timeoutMs?: number
}

export interface PairPublished {
  readonly lookupPubHex: string
  readonly seq: number
  readonly status: PairStatus
  readonly ttlSecs: number
}

export interface PairFound {
  readonly lookupPubHex: string
  readonly lookupPub: Uint8Array
  readonly peerKeyHex: string
  readonly peerKey: Uint8Array
  readonly status: PairStatus
  readonly seq: number
  readonly sigHex: string
  readonly sig: Uint8Array
}

export interface PairLookupOptions {
  /** Verify the host's Ed25519 signature under `lookup_pub` (default `true`). */
  readonly verify?: boolean
  /** Request timeout in ms (default `10000`). A timeout retires the socket and rejects all pending pair requests. */
  readonly timeoutMs?: number
}

export class SignalRequestError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message ? `signal ${code}: ${message}` : `signal ${code}`)
    this.name = "SignalRequestError"
    this.code = code
  }
}

function isPairStatus(v: unknown): v is PairStatus {
  return v === "open" || v === "used" || v === "closed"
}

function base64UrlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length & 3)) & 3)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/**
 * Derives an Ed25519 `Identity` from a 32-byte seed using standard WebCrypto
 * (works in Bun, Node, and modern browsers with zero dependencies).
 */
export async function identityFromSeed(seed: Uint8Array): Promise<Identity> {
  if (seed.byteLength !== 32) throw new RangeError("Ed25519 secretKey seed must be 32 bytes")
  const pkcs8 = new Uint8Array(48)
  pkcs8.set(ED25519_PKCS8_PREFIX, 0)
  pkcs8.set(seed, 16)
  try {
    const tmp = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"])
    const jwk = await crypto.subtle.exportKey("jwk", tmp)
    if (!jwk.x) throw new Error("WebCrypto Ed25519 JWK export missing public key")
    const publicKey = base64UrlToBytes(jwk.x)
    if (publicKey.byteLength !== 32) throw new Error("invalid Ed25519 public key length")
    const signKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"])
    const id = toHex(publicKey)
    return {
      publicKey,
      id,
      async sign(data: Uint8Array): Promise<Uint8Array> {
        const sig = await crypto.subtle.sign("Ed25519", signKey, data as BufferSource)
        return new Uint8Array(sig)
      },
    }
  } finally {
    pkcs8.fill(0)
  }
}

/** Builds the 53-byte challenge preimage `"blood-p2p.v1.sig-auth" || nonce[32]`. */
export function buildAuthMessage(nonce: Uint8Array): Uint8Array {
  if (nonce.byteLength !== 32) throw new RangeError("challenge nonce must be 32 bytes")
  const msg = new Uint8Array(AUTH_DOMAIN_BYTES.length + 32)
  msg.set(AUTH_DOMAIN_BYTES, 0)
  msg.set(nonce, AUTH_DOMAIN_BYTES.length)
  return msg
}

/**
 * Builds the 63-byte `pair_publish` signing preimage:
 * `"blood-p2p.v1.pair-pub" || 0x00 || u64_be(seq) || status_byte || host_pub(32)`.
 */
export function buildPairPublishMessage(
  seq: bigint | number,
  status: PairStatus,
  hostPub: Uint8Array,
): Uint8Array {
  if (hostPub.byteLength !== 32) throw new RangeError("hostPub must be 32 bytes")
  const statusByte = PAIR_STATUS_BYTE[status]
  if (statusByte === undefined) throw new RangeError(`invalid pair status "${String(status)}"`)
  let seqU64: bigint
  if (typeof seq === "bigint") {
    if (seq < 0n || seq > 0xffff_ffff_ffff_ffffn) throw new RangeError("seq must fit in u64")
    seqU64 = seq
  } else {
    if (!Number.isSafeInteger(seq) || seq < 0) throw new RangeError("seq must be a non-negative safe integer")
    seqU64 = BigInt(seq)
  }
  const msg = new Uint8Array(63)
  msg.set(PAIR_PUB_DOMAIN_BYTES, 0) // 21 bytes
  msg[21] = 0x00
  new DataView(msg.buffer).setBigUint64(22, seqU64, false)
  msg[30] = statusByte
  msg.set(hostPub, 31)
  return msg
}

/** Signs a `pair_publish` record under the lookup Ed25519 key (WebCrypto). */
export async function signPairPublish(
  lookupKey: Identity | Uint8Array,
  seq: bigint | number,
  status: PairStatus,
  hostPub: Uint8Array,
): Promise<Uint8Array> {
  const id = lookupKey instanceof Uint8Array ? await identityFromSeed(lookupKey) : lookupKey
  const msg = buildPairPublishMessage(seq, status, hostPub)
  return id.sign(msg)
}

/** Verifies a `pair_found` / `pair_publish` record's Ed25519 signature under `lookupPub`. */
export async function verifyPairRecord(record: {
  readonly lookupPub: Uint8Array
  readonly peerKey: Uint8Array
  readonly seq: bigint | number
  readonly status: PairStatus
  readonly sig: Uint8Array
}): Promise<boolean> {
  const msg = buildPairPublishMessage(record.seq, record.status, record.peerKey)
  return verifyEd25519(record.lookupPub, msg, record.sig)
}

/** Verifies an Ed25519 signature using WebCrypto. */
export async function verifyEd25519(
  publicKey: Uint8Array,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (publicKey.byteLength !== 32 || signature.byteLength !== 64) return false
  try {
    const key = await crypto.subtle.importKey("raw", publicKey as BufferSource, { name: "Ed25519" }, false, ["verify"])
    return await crypto.subtle.verify("Ed25519", key, signature as BufferSource, data as BufferSource)
  } catch {
    return false
  }
}

/**
 * Encodes a binary `relay_data` frame (`0x01 || peer_key[32] || payload[..<=65536]`).
 * Writes into `scratch` (returning a `subarray`) when provided and large enough.
 */
export function encodeRelayFrame(
  peerKey: Uint8Array,
  payload: Uint8Array,
  scratch?: Uint8Array,
): Uint8Array {
  if (peerKey.byteLength !== 32) throw new RangeError("peerKey must be 32 bytes")
  if (payload.byteLength > MAX_RELAY_DATA_BYTES) {
    throw new RangeError(`relay_data payload exceeds ${MAX_RELAY_DATA_BYTES} bytes`)
  }
  const total = RELAY_BIN_HDR_BYTES + payload.byteLength
  const buf = scratch && scratch.byteLength >= total ? scratch : new Uint8Array(total)
  buf[0] = RELAY_BIN_TAG
  buf.set(peerKey, 1)
  buf.set(payload, RELAY_BIN_HDR_BYTES)
  return buf.byteLength === total ? buf : buf.subarray(0, total)
}

/** Decodes a binary `relay_data` frame into zero-copy `subarray` views, or `null` if malformed. */
export function decodeRelayFrame(
  frame: Uint8Array,
): { peerKey: Uint8Array; payload: Uint8Array } | null {
  if (frame.byteLength < RELAY_BIN_HDR_BYTES || frame.byteLength > MAX_RELAY_BIN_BYTES) return null
  if (frame[0] !== RELAY_BIN_TAG) return null
  return {
    peerKey: frame.subarray(1, RELAY_BIN_HDR_BYTES),
    payload: frame.subarray(RELAY_BIN_HDR_BYTES),
  }
}

/** Encodes a `relay_bp` frame: `0x02 || peer_key[32] || flags[1] || avail_bytes[4 be]`. */
export function encodeRelayBpFrame(peerKey: Uint8Array, flags: number, availBytes: number): Uint8Array {
  if (peerKey.byteLength !== 32) throw new RangeError("peerKey must be 32 bytes")
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
    throw new RangeError("flags must be an integer in 0..=255")
  }
  if (!Number.isInteger(availBytes) || availBytes < 0 || availBytes > 0xffff_ffff) {
    throw new RangeError("availBytes must be an integer in 0..=4294967295")
  }
  const frame = new Uint8Array(RELAY_BP_FRAME_BYTES)
  frame[0] = RELAY_BP_BIN_TAG
  frame.set(peerKey, 1)
  frame[33] = flags
  new DataView(frame.buffer).setUint32(34, availBytes, false)
  return frame
}

/**
 * Decodes a `relay_bp` frame with the same strict validation as `mr_sig_decode_relay_bp`:
 * exactly 38 bytes, tag `0x02`, non-zero defined flags, and never PAUSE and RESUME together.
 */
export function decodeRelayBpFrame(frame: Uint8Array): RelayBackpressure | null {
  if (frame.byteLength !== RELAY_BP_FRAME_BYTES) return null
  if (frame[0] !== RELAY_BP_BIN_TAG) return null
  const flags = frame[33]!
  if (flags === 0 || (flags & ~RELAY_BP_FLAG_MASK) !== 0) return null
  if ((flags & RELAY_BP_FLAG_PAUSE) !== 0 && (flags & RELAY_BP_FLAG_RESUME) !== 0) return null
  const availBytes = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(34, false)
  return { peerKey: frame.subarray(1, 33), flags, availBytes }
}

/** Strictly parses the four v1 relay limits fields from an `authed` message, or `null`. */
export function parseAuthedLimits(msg: Record<string, unknown>): RelayLimits | null {
  const maxRelayDataBytes = msg.max_relay_data_bytes
  const maxTxBufBytes = msg.max_tx_buf_bytes
  const ratePerSec = msg.rate_per_sec
  const rateBurst = msg.rate_burst
  if (
    typeof maxRelayDataBytes !== "number" || !Number.isSafeInteger(maxRelayDataBytes) ||
    typeof maxTxBufBytes !== "number" || !Number.isSafeInteger(maxTxBufBytes) ||
    typeof ratePerSec !== "number" || !Number.isSafeInteger(ratePerSec) ||
    typeof rateBurst !== "number" || !Number.isSafeInteger(rateBurst)
  ) {
    return null
  }
  if (
    maxRelayDataBytes < MIN_RELAY_DATA_BYTES || maxRelayDataBytes > MAX_RELAY_DATA_BYTES ||
    maxTxBufBytes < maxRelayDataBytes ||
    ratePerSec < 0 || ratePerSec > 0xffff_ffff ||
    rateBurst < 0 || rateBurst > 0xffff_ffff
  ) {
    return null
  }
  return { maxRelayDataBytes, maxTxBufBytes, ratePerSec, rateBurst }
}

export type InboundSignal =
  | { readonly type: "offer"; readonly from: string; readonly sdp: string; readonly protocol?: string }
  | { readonly type: "answer" | "ice_restart"; readonly from: string; readonly sdp: string }
  | { readonly type: "candidate"; readonly from: string; readonly candidate: string; readonly sdpMid?: string }
  | { readonly type: "reject"; readonly from: string; readonly reason: CloseReasonCode; readonly protocol?: string }

export type OutboundSignal =
  | { readonly type: "offer"; readonly to: string; readonly sdp: string; readonly protocol?: string }
  | { readonly type: "answer" | "ice_restart"; readonly to: string; readonly sdp: string }
  | { readonly type: "candidate"; readonly to: string; readonly candidate: string; readonly sdpMid?: string }
  | { readonly type: "reject"; readonly to: string; readonly reason: CloseReasonCode; readonly protocol?: string }

export interface SignalError {
  readonly code: string
  readonly message: string
}

export interface SignalClientOptions {
  /** Single relay WebSocket URL, or `false` for offline mode (default `wss://p2p.anoma.ly/ws`). */
  readonly url?: string | false
  /** Ordered list of relay WebSocket URLs tried with failover (`[]` = offline mode). */
  readonly urls?: readonly string[]
  readonly identity: Identity
  /** Interval for JSON `ping` keepalives while authenticated (default 30s; server idle timeout is 120s). */
  readonly keepaliveMs?: number
  /** Per-socket connection and authentication deadline in ms (default 15000). */
  readonly authTimeoutMs?: number
  /** Maximum time without WebSocket send queue progress in ms (default 15000). */
  readonly writeTimeoutMs?: number
  /** Automatically reconnect with jittered exponential backoff (default true). */
  readonly reconnect?: boolean
  readonly minBackoffMs?: number
  readonly maxBackoffMs?: number
  /** Optional WebSocket factory (e.g. for custom headers/TLS SNI in Bun). */
  readonly createWebSocket?: (url: string) => WebSocket
  readonly onSignal?: (msg: InboundSignal) => void
  readonly onRelay?: (fromKey: Uint8Array, payload: Uint8Array) => void
  readonly onBackpressure?: (bp: RelayBackpressure) => void
  readonly onError?: (err: SignalError) => void
  readonly onStateChange?: (authed: boolean) => void
}

interface RawSigMsg {
  type?: unknown
  nonce_hex?: unknown
  peer_key_hex?: unknown
  lookup_pub_hex?: unknown
  sig_hex?: unknown
  seq?: unknown
  status?: unknown
  ttl_secs?: unknown
  from?: unknown
  sdp?: unknown
  candidate?: unknown
  sdp_mid?: unknown
  protocol?: unknown
  reason?: unknown
  code?: unknown
  message?: unknown
  max_relay_data_bytes?: unknown
  max_tx_buf_bytes?: unknown
  rate_per_sec?: unknown
  rate_burst?: unknown
}

type PendingPairReq = { timer?: ReturnType<typeof setTimeout> } & (
  | {
      readonly kind: "publish"
      readonly lookupPubHex: string
      readonly seq: number
      readonly resolve: (val: PairPublished) => void
      readonly reject: (err: Error) => void
    }
  | {
      readonly kind: "lookup"
      readonly lookupPubHex: string
      readonly resolve: (val: PairFound | null) => void
      readonly reject: (err: Error) => void
    }
)

/**
 * Computes equal-jittered exponential backoff in `[cap/2, cap]` to avoid
 * thundering herds on relay restarts without spinning at 0 ms.
 */
export function jitteredBackoffMs(
  attempt: number,
  minMs: number,
  maxMs: number,
  rand: () => number = Math.random,
): number {
  const exp = Math.min(attempt, 30)
  const cap = Math.min(maxMs, minMs * 2 ** exp)
  return Math.floor(cap * (0.5 + rand() * 0.5))
}

export class SignalClient {
  readonly identity: Identity
  private _urls: string[]
  private urlIndex = 0

  private readonly keepaliveMs: number
  private readonly shouldReconnect: boolean
  private readonly minBackoffMs: number
  private readonly maxBackoffMs: number
  private readonly createWs: (url: string) => WebSocket
  private readonly onSignal?: (msg: InboundSignal) => void
  private readonly onRelay?: (fromKey: Uint8Array, payload: Uint8Array) => void
  private readonly onBackpressure?: (bp: RelayBackpressure) => void
  private readonly onError?: (err: SignalError) => void
  private readonly onStateChange?: (authed: boolean) => void

  private readonly txScratch = new Uint8Array(MAX_RELAY_BIN_BYTES)
  private ws: WebSocket | null = null
  private _authed = false
  private challenged = false
  private _limits: RelayLimits | null = null
  private closed = false
  private fatal = false
  private attempt = 0
  private generation = 0
  private readonly authTimeoutMs: number
  private readonly writeTimeoutMs: number
  private authTimer: ReturnType<typeof setTimeout> | null = null
  private drainTimer: ReturnType<typeof setTimeout> | null = null
  private lastBuffered = 0
  private pingTimer: ReturnType<typeof setInterval> | null = null
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private readyWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = []
  private pendingPair: PendingPairReq[] = []

  constructor(options: SignalClientOptions) {
    if (options.url === false) this._urls = []
    else if (options.urls !== undefined) this._urls = [...options.urls]
    else if (options.url !== undefined) this._urls = [options.url]
    else this._urls = [DEFAULT_RELAY_URL]
    this.identity = options.identity
    this.authTimeoutMs = options.authTimeoutMs ?? 15_000
    this.writeTimeoutMs = options.writeTimeoutMs ?? 15_000
    this.keepaliveMs = options.keepaliveMs ?? 30_000
    this.shouldReconnect = options.reconnect ?? true
    this.minBackoffMs = options.minBackoffMs ?? 250
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000
    this.createWs = options.createWebSocket ?? ((u) => new WebSocket(u))
    this.onSignal = options.onSignal
    this.onRelay = options.onRelay
    this.onBackpressure = options.onBackpressure
    this.onError = options.onError
    this.onStateChange = options.onStateChange
    this.open()
  }

  /** Currently selected relay URL, or `""` when offline. */
  get url(): string {
    return this._urls[this.urlIndex] ?? ""
  }

  /** Configured relay URLs in failover order (empty when offline). */
  get urls(): readonly string[] {
    return this._urls
  }

  get authed(): boolean {
    return this._authed
  }

  /** Negotiated relay limits from the `authed` reply, or `null` while disconnected. */
  get limits(): RelayLimits | null {
    return this._limits
  }

  get id(): string {
    return this.identity.id
  }

  /** Resolves once the WebSocket is connected and Ed25519-authenticated. */
  ready(timeoutMs = 15_000): Promise<void> {
    if (this._authed) return Promise.resolve()
    if (this.closed || this.fatal) return Promise.reject(new Error("signal client closed"))
    if (this._urls.length === 0) return Promise.reject(new Error("signal client is offline"))
    if (!this.ws && !this.shouldReconnect) return Promise.reject(new Error("signal disconnected"))
    if (this.readyWaiters.length >= 1024) return Promise.reject(new Error("too many pending signal waiters"))
    return new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const waiter = {
        resolve: () => {
          if (timer !== null) clearTimeout(timer)
          resolve()
        },
        reject: (err: Error) => {
          if (timer !== null) clearTimeout(timer)
          reject(err)
        },
      }
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.readyWaiters.indexOf(waiter)
          if (idx >= 0) this.readyWaiters.splice(idx, 1)
          reject(new Error(`signal auth timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this.readyWaiters.push(waiter)
    })
  }

  /** Sends a JSON signaling envelope. Returns `false` if disconnected or backpressured. */
  sendSignal(msg: OutboundSignal): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    if (msg.type === "candidate") {
      return this.write(
        ws,
        JSON.stringify(
          msg.sdpMid !== undefined
            ? { type: "candidate", to: msg.to, candidate: msg.candidate, sdp_mid: msg.sdpMid }
            : { type: "candidate", to: msg.to, candidate: msg.candidate },
        ),
      )
    } else if (msg.type === "reject") {
      if (msg.protocol !== undefined && !isValidProtocol(msg.protocol)) {
        throw new RangeError("invalid protocol identifier")
      }
      return this.write(
        ws,
        JSON.stringify(
          msg.protocol !== undefined
            ? { type: "reject", to: msg.to, reason: msg.reason, protocol: msg.protocol }
            : { type: "reject", to: msg.to, reason: msg.reason },
        ),
      )
    } else if (msg.type === "offer") {
      if (msg.protocol !== undefined && !isValidProtocol(msg.protocol)) {
        throw new RangeError("invalid protocol identifier")
      }
      return this.write(
        ws,
        JSON.stringify(
          msg.protocol !== undefined
            ? { type: "offer", to: msg.to, sdp: msg.sdp, protocol: msg.protocol }
            : { type: "offer", to: msg.to, sdp: msg.sdp },
        ),
      )
    } else {
      return this.write(ws, JSON.stringify({ type: msg.type, to: msg.to, sdp: msg.sdp }))
    }
  }

  /** Sends a binary `relay_data` frame using a reused scratch buffer. Returns `false` if disconnected or backpressured. */
  sendRelay(dstKey: Uint8Array, payload: Uint8Array): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    const maxBytes = this._limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES
    if (payload.byteLength > maxBytes) {
      throw new RangeError(`relay_data payload of ${payload.byteLength} bytes exceeds max ${maxBytes}`)
    }
    const frame = encodeRelayFrame(dstKey, payload, this.txScratch)
    return this.write(ws, frame)
  }

  /**
   * Signs and publishes a pairing rendezvous record (`pair_publish`) for this
   * authenticated host identity, resolving with the relay's `pair_published` ack.
   */
  async pairPublish(options: PairPublishOptions): Promise<PairPublished> {
    if (!Number.isSafeInteger(options.seq) || options.seq < 0) {
      throw new RangeError("seq must be a non-negative safe integer")
    }
    const ttlSecs = options.ttlSecs ?? PAIR_MAX_TTL_SECS
    if (!Number.isInteger(ttlSecs) || ttlSecs < 1) {
      throw new RangeError("ttlSecs must be an integer >= 1")
    }
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error("signal client not authenticated")
    }
    const generation = this.generation
    const { lookupKey, seq, status, timeoutMs = 10_000 } = options
    const lookupId = lookupKey instanceof Uint8Array ? await identityFromSeed(lookupKey) : lookupKey
    const lookupPubHex = lookupId.id
    const sig = await signPairPublish(lookupId, seq, status, this.identity.publicKey)
    if (generation !== this.generation) throw new Error("signal relay changed during publication")
    if (this.pendingPair.length >= 1024) throw new Error("too many pending pair requests")
    return new Promise<PairPublished>((resolve, reject) => {
      this.sendPair(
        ws,
        { kind: "publish", lookupPubHex, seq, resolve, reject },
        timeoutMs,
        JSON.stringify({
          type: "pair_publish",
          lookup_pub_hex: lookupPubHex,
          seq,
          status,
          peer_key_hex: this.identity.id,
          ttl_secs: ttlSecs,
          sig_hex: toHex(sig),
        }),
      )
    })
  }

  /**
   * Queries a pairing rendezvous record (`pair_lookup`). Returns `null` when the
   * relay responds with `not_found`. Verifies the host's Ed25519 signature under
   * `lookupPub` unless `options.verify === false`.
   */
  async pairLookup(
    lookupPub: Uint8Array | string,
    options?: PairLookupOptions,
  ): Promise<PairFound | null> {
    const { hex: lookupPubHex } = normalizePeerKey(lookupPub)
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error("signal client not authenticated")
    }
    if (this.pendingPair.length >= 1024) throw new Error("too many pending pair requests")
    const timeoutMs = options?.timeoutMs ?? 10_000
    const found = await new Promise<PairFound | null>((resolve, reject) => {
      this.sendPair(
        ws,
        { kind: "lookup", lookupPubHex, resolve, reject },
        timeoutMs,
        JSON.stringify({ type: "pair_lookup", lookup_pub_hex: lookupPubHex }),
      )
    })
    if (found && options?.verify !== false) {
      const ok = await verifyPairRecord(found)
      if (!ok) throw new SignalRequestError("invalid_signature", "pair_found signature verification failed")
    }
    return found
  }

  /** Replaces the relay URL list and immediately reconnects (or goes offline if empty). */
  updateUrls(urls: readonly string[]): void {
    if (this.closed) return
    this._urls = [...urls]
    this.urlIndex = 0
    this.attempt = 0
    this.fatal = false
    const wasAuthed = this.detach(new Error("signal relay updated"), 1000, "relay_update")
    if (this._urls.length === 0) this.rejectWaiters(new Error("signal client is offline"))
    if (wasAuthed) this.onStateChange?.(false)
    this.open()
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    const err = new Error("signal client closed")
    const wasAuthed = this.detach(err, 1000, "closed")
    this.rejectWaiters(err)
    if (wasAuthed) this.onStateChange?.(false)
  }

  private detach(err: Error, code?: number, reason?: string): boolean {
    this.generation++
    this.clearTimers()
    const wasAuthed = this._authed
    this._authed = false
    this._limits = null
    const ws = this.ws
    this.ws = null
    this.rejectPendingPair(err)
    if (ws) {
      ws.onmessage = null
      ws.onclose = null
      ws.onerror = null
      if (code !== undefined) {
        try {
          ws.close(code, reason)
        } catch {
          // Ignore close errors on half-open sockets.
        }
      }
    }
    return wasAuthed
  }

  private disconnect(err: Error, reason?: string, report?: SignalError): void {
    const wasAuthed = this.detach(err, reason ? 4000 : undefined, reason)
    // Finish the transition before callbacks can synchronously replace the relay.
    if (this.shouldReconnect && !this.fatal) this.scheduleReconnect()
    else this.rejectWaiters(err)
    const generation = this.generation
    if (wasAuthed) this.onStateChange?.(false)
    if (report && generation === this.generation) this.onError?.(report)
  }

  private open(): void {
    if (this.closed || this.fatal || this.ws || this.reconnectTimer !== null || !this._urls.length) return
    const generation = ++this.generation
    let ws: WebSocket
    try {
      ws = this.createWs(this.url)
    } catch {
      if (generation !== this.generation) return
      if (this.shouldReconnect) this.scheduleReconnect()
      else this.rejectWaiters(new Error("signal socket creation failed"))
      return
    }
    if (generation !== this.generation) {
      ws.close()
      return
    }
    ws.binaryType = "arraybuffer"
    this.ws = ws
    this.challenged = false
    this.authTimer = setTimeout(() => {
      if (generation !== this.generation || this._authed) return
      this.disconnect(new Error("signal auth timed out"), "auth_timeout")
    }, this.authTimeoutMs)

    ws.onmessage = (ev) => {
      if (generation !== this.generation) return
      const data = ev.data
      if (typeof data === "string") {
        this.handleText(ws, data)
      } else if (data instanceof ArrayBuffer) {
        this.handleBinary(new Uint8Array(data))
      } else if (ArrayBuffer.isView(data)) {
        this.handleBinary(new Uint8Array(data.buffer, data.byteOffset, data.byteLength))
      }
    }

    ws.onerror = () => {
      // `onclose` always follows and drives reconnect.
    }

    ws.onclose = (ev) => {
      if (generation !== this.generation) return
      const message = `signal closed (${ev.code})`
      if (ev.reason === "duplicate_login" || ev.reason === "auth_failed") {
        this.fatal = true
        this.disconnect(new SignalRequestError(ev.reason, message), undefined, { code: ev.reason, message })
      } else {
        this.disconnect(new Error(message))
      }
    }
  }

  private write(ws: WebSocket, data: string | Uint8Array): boolean {
    if (this.ws !== ws || ws.readyState !== WebSocket.OPEN) return false
    const generation = this.generation
    const buffered = ws.bufferedAmount ?? 0
    this.watchDrain(ws, buffered)
    const size = typeof data === "string" ? textEncoder.encode(data).length : data.byteLength
    if (buffered + size > 1024 * 1024) return false
    try {
      ws.send(data as string | ArrayBufferView<ArrayBuffer>)
    } catch {
      if (generation === this.generation) this.disconnect(new Error("signal send failed"), "send_failed")
      return false
    }
    if (generation !== this.generation) return false
    this.watchDrain(ws, ws.bufferedAmount ?? 0)
    return true
  }

  // Only actual drain extends the deadline. Additional writes can increase
  // the observed queue length but must not keep a stalled socket alive.
  private watchDrain(ws: WebSocket, buffered: number): void {
    const progressed = buffered < this.lastBuffered
    this.lastBuffered = buffered
    if (this.drainTimer !== null) {
      if (!progressed) return
      clearTimeout(this.drainTimer)
      this.drainTimer = null
    }
    if (!buffered) return
    const timer = setTimeout(() => {
      if (this.drainTimer !== timer) return
      this.drainTimer = null
      if (ws.bufferedAmount < this.lastBuffered) this.watchDrain(ws, ws.bufferedAmount)
      else this.disconnect(new Error("signal write timed out"), "write_timeout")
    }, this.writeTimeoutMs)
    this.drainTimer = timer
  }

  private sendPair(ws: WebSocket, entry: PendingPairReq, timeoutMs: number, data: string): void {
    this.pendingPair.push(entry)
    if (timeoutMs > 0) {
      entry.timer = setTimeout(() => {
        if (!this.pendingPair.includes(entry)) return
        // v1 errors (including not_found) have no request ID. A late error
        // cannot safely be assigned to any other request on this socket.
        this.disconnect(new Error(`pair_${entry.kind} timed out after ${timeoutMs}ms`), "pair_timeout")
      }, timeoutMs)
    }
    if (!this.write(ws, data)) {
      const idx = this.pendingPair.indexOf(entry)
      if (idx >= 0) this.takePair(idx).reject(new Error("signal write blocked"))
    }
  }

  private takePair(idx: number): PendingPairReq {
    const entry = this.pendingPair.splice(idx, 1)[0]!
    clearTimeout(entry.timer)
    return entry
  }

  private handleText(ws: WebSocket, raw: string): void {
    if (this.fatal || raw.length > 196_608) return
    let parsed: RawSigMsg
    try {
      parsed = JSON.parse(raw) as RawSigMsg
    } catch {
      return
    }
    if (!parsed || typeof parsed !== "object" || typeof parsed.type !== "string") return

    if (!this._authed && parsed.type !== "challenge" && parsed.type !== "authed" && parsed.type !== "error") return
    if (parsed.from !== undefined && (typeof parsed.from !== "string" || !/^[a-fA-F0-9]{64}$/.test(parsed.from))) return

    switch (parsed.type) {
      case "challenge": {
        if (this._authed || this.challenged) return
        if (typeof parsed.nonce_hex !== "string" || parsed.nonce_hex.length !== 64) return
        let nonce: Uint8Array
        try {
          nonce = fromHex(parsed.nonce_hex)
        } catch {
          return
        }
        const msg = buildAuthMessage(nonce)
        nonce.fill(0)
        this.challenged = true
        const generation = this.generation
        void this.identity.sign(msg).then((sig) => {
          if (generation !== this.generation || this.closed || this.fatal || this._authed || ws.readyState !== WebSocket.OPEN) return
          this.write(
            ws,
            JSON.stringify({
              type: "auth",
              peer_key_hex: this.identity.id,
              sig_hex: toHex(sig),
            }),
          )
        }).catch(() => {
          if (generation === this.generation) this.disconnect(new Error("signal signing failed"), "auth_failed")
        }).finally(() => msg.fill(0))
        return
      }
      case "authed": {
        if (this._authed) return
        const limits = parseAuthedLimits(parsed as unknown as Record<string, unknown>)
        if (limits === null || parsed.peer_key_hex !== this.identity.id) {
          const message = "authed missing or invalid relay limits"
          this.disconnect(new SignalRequestError("invalid_authed", message), "invalid_authed", { code: "invalid_authed", message })
          return
        }
        if (this.authTimer !== null) clearTimeout(this.authTimer)
        this.authTimer = null
        this._limits = limits
        this._authed = true
        this.attempt = 0
        this.startPing(ws)
        const waiters = this.readyWaiters
        this.readyWaiters = []
        for (const w of waiters) w.resolve()
        this.onStateChange?.(true)
        return
      }
      case "offer": {
        if (typeof parsed.from !== "string" || typeof parsed.sdp !== "string") return
        if (parsed.protocol !== undefined && (typeof parsed.protocol !== "string" || !isValidProtocol(parsed.protocol))) {
          return
        }
        this.onSignal?.({
          type: "offer",
          from: parsed.from.toLowerCase(),
          sdp: parsed.sdp,
          ...(parsed.protocol !== undefined ? { protocol: parsed.protocol } : {}),
        })
        return
      }
      case "answer":
      case "ice_restart": {
        if (typeof parsed.from !== "string" || typeof parsed.sdp !== "string") return
        this.onSignal?.({ type: parsed.type, from: parsed.from.toLowerCase(), sdp: parsed.sdp })
        return
      }
      case "reject": {
        if (
          typeof parsed.from !== "string" ||
          typeof parsed.reason !== "number" ||
          !Number.isInteger(parsed.reason) ||
          parsed.reason < 0 ||
          parsed.reason > 255
        ) {
          return
        }
        if (parsed.protocol !== undefined && (typeof parsed.protocol !== "string" || !isValidProtocol(parsed.protocol))) {
          return
        }
        this.onSignal?.({
          type: "reject",
          from: parsed.from.toLowerCase(),
          reason: closeReasonFromCode(parsed.reason),
          ...(parsed.protocol !== undefined ? { protocol: parsed.protocol } : {}),
        })
        return
      }
      case "candidate": {
        if (typeof parsed.from !== "string" || typeof parsed.candidate !== "string") return
        const sdpMid = typeof parsed.sdp_mid === "string" ? parsed.sdp_mid : undefined
        this.onSignal?.({
          type: "candidate",
          from: parsed.from.toLowerCase(),
          candidate: parsed.candidate,
          ...(sdpMid !== undefined ? { sdpMid } : {}),
        })
        return
      }
      case "pair_published": {
        if (
          typeof parsed.lookup_pub_hex !== "string" ||
          typeof parsed.seq !== "number" ||
          !isPairStatus(parsed.status) ||
          typeof parsed.ttl_secs !== "number"
        ) {
          return
        }
        const lookupPubHex = parsed.lookup_pub_hex.toLowerCase()
        const idx = this.pendingPair.findIndex(
          (p) => p.kind === "publish" && p.lookupPubHex === lookupPubHex && p.seq === parsed.seq,
        )
        if (idx >= 0) {
          const entry = this.takePair(idx)
          if (entry.kind === "publish") {
            entry.resolve({ lookupPubHex, seq: parsed.seq, status: parsed.status, ttlSecs: parsed.ttl_secs })
          }
        }
        return
      }
      case "pair_found": {
        if (
          typeof parsed.lookup_pub_hex !== "string" ||
          parsed.lookup_pub_hex.length !== 64 ||
          typeof parsed.peer_key_hex !== "string" ||
          parsed.peer_key_hex.length !== 64 ||
          typeof parsed.sig_hex !== "string" ||
          parsed.sig_hex.length !== 128 ||
          typeof parsed.seq !== "number" ||
          !isPairStatus(parsed.status)
        ) {
          return
        }
        const lookupPubHex = parsed.lookup_pub_hex.toLowerCase()
        const idx = this.pendingPair.findIndex((p) => p.kind === "lookup" && p.lookupPubHex === lookupPubHex)
        if (idx < 0) return
        const entry = this.takePair(idx)
        if (entry.kind !== "lookup") return
        try {
          const peerKeyHex = parsed.peer_key_hex.toLowerCase()
          const sigHex = parsed.sig_hex.toLowerCase()
          entry.resolve({
            lookupPubHex,
            lookupPub: fromHex(lookupPubHex),
            peerKeyHex,
            peerKey: fromHex(peerKeyHex),
            status: parsed.status,
            seq: parsed.seq,
            sigHex,
            sig: fromHex(sigHex),
          })
        } catch (err) {
          entry.reject(err instanceof Error ? err : new Error(String(err)))
        }
        return
      }
      case "error": {
        const code = typeof parsed.code === "string" ? parsed.code : "unknown"
        const message = typeof parsed.message === "string" ? parsed.message : ""
        if (code === "auth_failed" || code === "duplicate_login") {
          this.fatal = true
          this.disconnect(new SignalRequestError(code, message), code, { code, message })
          return
        }
        if (this.settlePairError(code, message)) return
        this.onError?.({ code, message })
        return
      }
      case "pong":
        return
    }
  }

  private handleBinary(data: Uint8Array): void {
    if (!this._authed) return
    if (data.byteLength === 0) return
    if (data[0] === RELAY_BIN_TAG) {
      const decoded = decodeRelayFrame(data)
      if (decoded) this.onRelay?.(decoded.peerKey, decoded.payload)
    } else if (data[0] === RELAY_BP_BIN_TAG) {
      const bp = decodeRelayBpFrame(data)
      if (bp) this.onBackpressure?.(bp)
    }
  }

  private settlePairError(code: string, message: string): boolean {
    if (this.pendingPair.length === 0) return false
    if (code === "not_found") {
      const idx = this.pendingPair.findIndex((p) => p.kind === "lookup")
      if (idx >= 0) {
        const entry = this.takePair(idx)
        if (entry.kind === "lookup") entry.resolve(null)
        return true
      }
      return false
    }
    if (PAIR_PUBLISH_ERR_CODES.has(code)) {
      const idx = this.pendingPair.findIndex((p) => p.kind === "publish")
      if (idx >= 0) {
        const entry = this.takePair(idx)
        entry.reject(new SignalRequestError(code, message))
        return true
      }
      return false
    }
    if (code === "invalid_message" || code === "rate_limited") {
      // v1 generic errors have no request ID and may belong to unrelated traffic.
      // Retire the socket so a late reply cannot be assigned to another request.
      this.disconnect(
        new SignalRequestError(code, message),
        code,
        code === "rate_limited" ? { code, message } : undefined,
      )
      return true
    }
    return false
  }

  private startPing(ws: WebSocket): void {
    this.stopPing()
    if (this.keepaliveMs <= 0) return
    const generation = this.generation
    this.pingTimer = setInterval(() => {
      if (generation === this.generation && this._authed && ws.readyState === WebSocket.OPEN) {
        this.write(ws, '{"type":"ping"}')
      }
    }, this.keepaliveMs)
  }

  private stopPing(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer)
      this.pingTimer = null
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || this.fatal || this.reconnectTimer !== null || this._urls.length === 0) return
    let delay: number
    if (this._urls.length > 1) {
      this.urlIndex = (this.urlIndex + 1) % this._urls.length
      // Fail over to the next relay immediately; back off only after cycling through all URLs.
      delay = this.urlIndex === 0 ? jitteredBackoffMs(this.attempt++, this.minBackoffMs, this.maxBackoffMs) : 0
    } else {
      delay = jitteredBackoffMs(this.attempt++, this.minBackoffMs, this.maxBackoffMs)
    }
    const generation = this.generation
    this.reconnectTimer = setTimeout(() => {
      if (generation !== this.generation) return
      this.reconnectTimer = null
      this.open()
    }, delay)
  }

  private clearTimers(): void {
    if (this.authTimer !== null) clearTimeout(this.authTimer)
    if (this.drainTimer !== null) clearTimeout(this.drainTimer)
    this.authTimer = this.drainTimer = null
    this.lastBuffered = 0
    this.stopPing()
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  private rejectWaiters(err: Error): void {
    const waiters = this.readyWaiters
    this.readyWaiters = []
    for (const w of waiters) w.reject(err)
  }

  private rejectPendingPair(err: Error): void {
    const pending = this.pendingPair
    this.pendingPair = []
    for (const p of pending) {
      clearTimeout(p.timer)
      p.reject(err)
    }
  }
}
