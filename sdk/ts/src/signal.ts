import {
  DEFAULT_RELAY_URL,
  MAX_PUBKEY_BYTES,
  MAX_RELAY_DATA_BYTES,
  MAX_SIG_BYTES,
  MIN_RELAY_DATA_BYTES,
  RELAY_BP_FLAG_MASK,
  RELAY_BP_FLAG_PAUSE,
  RELAY_BP_FLAG_RESUME,
  SigAlg,
  closeReasonFromCode,
  computePeerId,
  fromHex,
  isValidProtocol,
  normalizePeerId,
  toHex,
  type CloseReasonCode,
  type RelayBackpressure,
  type RelayLimits,
} from "./types.ts"

export const SIG_AUTH_DOMAIN = "blood-p2p.v2.sig-auth"
export const PAIR_PUB_DOMAIN = "blood-p2p.v2.pair-pub"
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
  /** Signature algorithm ID (`SigAlg.Ed25519` = `0x01`). */
  readonly sigAlg: number
  /** Raw encoded public key bytes (32 B for Ed25519; NOT the routing `peerId`). */
  readonly publicKey: Uint8Array
  /** Canonical 32-byte hashed `peer_id` = `SHA-256("blood-p2p.v2.peer-id" || 0x00 || sigAlg || publicKey)`. */
  readonly peerId: Uint8Array
  /** Lowercase 64-char hex canonical 32-byte hashed `peer_id`. */
  readonly id: string
  sign(data: Uint8Array): Promise<Uint8Array>
}

export interface PairPublishOptions {
  /** Lookup `Identity` or raw 32-byte Ed25519 `LookupKey.seed`. */
  readonly lookupKey: Identity | Uint8Array
  /** Monotonic sequence number (`0..=Number.MAX_SAFE_INTEGER`). */
  readonly seq: number
  readonly status: PairStatus
  /** TTL in seconds (`>= 1`, clamped to `300` by the relay; default `300`). */
  readonly ttlSecs?: number
  /** Request timeout in ms (default `10000`). */
  readonly timeoutMs?: number
}

export interface PairPublished {
  readonly lookupIdHex: string
  readonly seq: number
  readonly status: PairStatus
  readonly ttlSecs: number
}

export interface PairFound {
  readonly lookupIdHex: string
  readonly lookupId: Uint8Array
  readonly sigAlg: number
  readonly lookupPubHex: string
  readonly lookupPub: Uint8Array
  readonly peerIdHex: string
  readonly peerId: Uint8Array
  readonly status: PairStatus
  readonly seq: number
  readonly sigHex: string
  readonly sig: Uint8Array
}

export interface PairLookupOptions {
  /** Verify the host's Ed25519 signature under `lookup_pub` (default `true`). */
  readonly verify?: boolean
  /** Request timeout in ms (default `10000`). */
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
    const sigAlg = SigAlg.Ed25519
    const peerId = await computePeerId(sigAlg, publicKey)
    const id = toHex(peerId)
    return {
      sigAlg,
      publicKey,
      peerId,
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

/** Builds the 55-byte v2 challenge preimage `"blood-p2p.v2.sig-auth" || 0x00 || sig_alg:u8 || nonce[32]`. */
export function buildAuthMessage(nonce: Uint8Array, sigAlg: number = SigAlg.Ed25519): Uint8Array {
  if (nonce.byteLength !== 32) throw new RangeError("challenge nonce must be 32 bytes")
  if (!Number.isInteger(sigAlg) || sigAlg < 0 || sigAlg > 255) throw new RangeError("sigAlg must be a u8")
  const msg = new Uint8Array(AUTH_DOMAIN_BYTES.length + 2 + 32)
  msg.set(AUTH_DOMAIN_BYTES, 0)
  msg[AUTH_DOMAIN_BYTES.length] = 0x00
  msg[AUTH_DOMAIN_BYTES.length + 1] = sigAlg
  msg.set(nonce, AUTH_DOMAIN_BYTES.length + 2)
  return msg
}

/**
 * Builds the 64-byte v2 `pair_publish` signing preimage:
 * `"blood-p2p.v2.pair-pub" || 0x00 || sig_alg:u8 || u64_be(seq) || status_byte || peer_id(32)`.
 */
export function buildPairPublishMessage(
  seq: bigint | number,
  status: PairStatus,
  peerId: Uint8Array,
  sigAlg: number = SigAlg.Ed25519,
): Uint8Array {
  if (peerId.byteLength !== 32) throw new RangeError("peerId must be 32 bytes")
  if (!Number.isInteger(sigAlg) || sigAlg < 0 || sigAlg > 255) throw new RangeError("sigAlg must be a u8")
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
  const msg = new Uint8Array(64)
  msg.set(PAIR_PUB_DOMAIN_BYTES, 0) // 21 bytes
  msg[21] = 0x00
  msg[22] = sigAlg
  new DataView(msg.buffer).setBigUint64(23, seqU64, false)
  msg[31] = statusByte
  msg.set(peerId, 32)
  return msg
}

/** Signs a v2 `pair_publish` record under the lookup key (WebCrypto). */
export async function signPairPublish(
  lookupKey: Identity | Uint8Array,
  seq: bigint | number,
  status: PairStatus,
  peerId: Uint8Array,
): Promise<Uint8Array> {
  const id = lookupKey instanceof Uint8Array ? await identityFromSeed(lookupKey) : lookupKey
  const msg = buildPairPublishMessage(seq, status, peerId, id.sigAlg)
  return id.sign(msg)
}

/** Verifies a tagged identity signature (currently `SigAlg.Ed25519`). */
export async function verifyIdSig(
  sigAlg: number,
  publicKey: Uint8Array,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (publicKey.byteLength > MAX_PUBKEY_BYTES || signature.byteLength > MAX_SIG_BYTES) return false
  if (sigAlg === SigAlg.Ed25519) return verifyEd25519(publicKey, data, signature)
  return false
}

/** Verifies `computePeerId(sigAlg, lookupPub) == lookupId` and the record's signature. */
export async function verifyPairRecord(record: {
  readonly lookupId: Uint8Array
  readonly sigAlg: number
  readonly lookupPub: Uint8Array
  readonly peerId: Uint8Array
  readonly seq: bigint | number
  readonly status: PairStatus
  readonly sig: Uint8Array
}): Promise<boolean> {
  if (record.lookupId.byteLength !== 32) return false
  if (record.sigAlg !== SigAlg.Ed25519) return false
  const derived = await computePeerId(record.sigAlg, record.lookupPub)
  let diff = 0
  for (let i = 0; i < 32; i++) diff |= derived[i]! ^ record.lookupId[i]!
  if (diff !== 0) return false
  const msg = buildPairPublishMessage(record.seq, record.status, record.peerId, record.sigAlg)
  return verifyIdSig(record.sigAlg, record.lookupPub, msg, record.sig)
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
): { peerId: Uint8Array; payload: Uint8Array } | null {
  if (frame.byteLength < RELAY_BIN_HDR_BYTES || frame.byteLength > MAX_RELAY_BIN_BYTES) return null
  if (frame[0] !== RELAY_BIN_TAG) return null
  return {
    peerId: frame.subarray(1, RELAY_BIN_HDR_BYTES),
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
  return { peerId: frame.subarray(1, 33), flags, availBytes }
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
  sig_alg?: unknown
  pub_key_hex?: unknown
  peer_id_hex?: unknown
  lookup_id_hex?: unknown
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

type PendingPairReq =
  | {
      readonly kind: "publish"
      readonly lookupIdHex: string
      readonly seq: number
      readonly resolve: (val: PairPublished) => void
      readonly reject: (err: Error) => void
    }
  | {
      readonly kind: "lookup"
      readonly lookupIdHex: string
      readonly resolve: (val: PairFound | null) => void
      readonly reject: (err: Error) => void
    }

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
  private _limits: RelayLimits | null = null
  private closed = false
  private fatal = false
  private attempt = 0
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

  /** Sends a JSON signaling envelope. Returns `false` if not currently authenticated. */
  sendSignal(msg: OutboundSignal): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    if (msg.type === "candidate") {
      ws.send(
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
      ws.send(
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
      ws.send(
        JSON.stringify(
          msg.protocol !== undefined
            ? { type: "offer", to: msg.to, sdp: msg.sdp, protocol: msg.protocol }
            : { type: "offer", to: msg.to, sdp: msg.sdp },
        ),
      )
    } else {
      ws.send(JSON.stringify({ type: msg.type, to: msg.to, sdp: msg.sdp }))
    }
    return true
  }

  /** Sends a binary `relay_data` frame using a reused scratch buffer. Returns `false` if not authed. */
  sendRelay(dstKey: Uint8Array, payload: Uint8Array): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    const maxBytes = this._limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES
    if (payload.byteLength > maxBytes) {
      throw new RangeError(`relay_data payload of ${payload.byteLength} bytes exceeds max ${maxBytes}`)
    }
    const frame = encodeRelayFrame(dstKey, payload, this.txScratch)
    ws.send(frame as BufferSource)
    return true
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
    const lookupId =
      options.lookupKey instanceof Uint8Array
        ? await identityFromSeed(options.lookupKey)
        : options.lookupKey
    const sig = await signPairPublish(lookupId, options.seq, options.status, this.identity.peerId)
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error("signal client not authenticated")
    }
    const timeoutMs = options.timeoutMs ?? 10_000
    const lookupIdHex = lookupId.id
    return new Promise<PairPublished>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const entry: PendingPairReq = {
        kind: "publish",
        lookupIdHex,
        seq: options.seq,
        resolve: (val) => {
          if (timer !== null) clearTimeout(timer)
          resolve(val)
        },
        reject: (err) => {
          if (timer !== null) clearTimeout(timer)
          reject(err)
        },
      }
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.pendingPair.indexOf(entry)
          if (idx >= 0) this.pendingPair.splice(idx, 1)
          reject(new Error(`pair_publish timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this.pendingPair.push(entry)
      ws.send(
        JSON.stringify({
          type: "pair_publish",
          sig_alg: lookupId.sigAlg,
          lookup_pub_hex: toHex(lookupId.publicKey),
          seq: options.seq,
          status: options.status,
          ttl_secs: ttlSecs,
          sig_hex: toHex(sig),
        }),
      )
    })
  }

  /**
   * Queries a pairing rendezvous record (`pair_lookup`) by its 32-byte hashed `lookupId`.
   * Returns `null` when the relay responds with `not_found`. Verifies `lookupId` and the
   * host's signature under `lookupPub` unless `options.verify === false`.
   */
  async pairLookup(
    lookupId: Uint8Array | string,
    options?: PairLookupOptions,
  ): Promise<PairFound | null> {
    const { hex: lookupIdHex } = normalizePeerId(lookupId)
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error("signal client not authenticated")
    }
    const timeoutMs = options?.timeoutMs ?? 10_000
    const found = await new Promise<PairFound | null>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const entry: PendingPairReq = {
        kind: "lookup",
        lookupIdHex,
        resolve: (val) => {
          if (timer !== null) clearTimeout(timer)
          resolve(val)
        },
        reject: (err) => {
          if (timer !== null) clearTimeout(timer)
          reject(err)
        },
      }
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.pendingPair.indexOf(entry)
          if (idx >= 0) this.pendingPair.splice(idx, 1)
          reject(new Error(`pair_lookup timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this.pendingPair.push(entry)
      ws.send(JSON.stringify({ type: "pair_lookup", lookup_id_hex: lookupIdHex }))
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
    this.clearTimers()
    const wasAuthed = this._authed
    this._authed = false
    this._limits = null
    const ws = this.ws
    this.ws = null
    if (ws) {
      ws.onmessage = null
      ws.onclose = null
      ws.onerror = null
      try {
        ws.close(1000, "relay_update")
      } catch {
        // Ignore close errors on half-open sockets.
      }
    }
    this.rejectPendingPair(new Error("signal relay updated"))
    if (this._urls.length === 0) {
      this.rejectWaiters(new Error("signal client is offline"))
    }
    if (wasAuthed) this.onStateChange?.(false)
    if (this._urls.length > 0) this.open()
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.clearTimers()
    const wasAuthed = this._authed
    this._authed = false
    this._limits = null
    const ws = this.ws
    this.ws = null
    if (ws) {
      ws.onmessage = null
      ws.onclose = null
      ws.onerror = null
      try {
        ws.close(1000, "closed")
      } catch {
        // Ignore close errors on half-open sockets.
      }
    }
    const err = new Error("signal client closed")
    this.rejectWaiters(err)
    this.rejectPendingPair(err)
    if (wasAuthed) this.onStateChange?.(false)
  }

  private open(): void {
    if (this.closed || this.fatal || this._urls.length === 0) return
    const target = this._urls[this.urlIndex % this._urls.length]!
    let ws: WebSocket
    try {
      ws = this.createWs(target)
    } catch {
      this.scheduleReconnect()
      return
    }
    ws.binaryType = "arraybuffer"
    this.ws = ws

    ws.onmessage = (ev) => {
      if (this.ws !== ws) return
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
      if (this.ws !== ws) return
      this.ws = null
      this.stopPing()
      const wasAuthed = this._authed
      this._authed = false
      this._limits = null
      this.rejectPendingPair(new Error(`signal closed (${ev.code})`))
      if (ev.reason === "duplicate_login" || ev.reason === "auth_failed") {
        const wasFatal = this.fatal
        this.fatal = true
        this.rejectWaiters(new SignalRequestError(ev.reason, `signal closed (${ev.code})`))
        if (!wasFatal) this.onError?.({ code: ev.reason, message: `signal closed (${ev.code})` })
      }
      if (wasAuthed) this.onStateChange?.(false)
      if (!this.closed && !this.fatal) {
        if (this.shouldReconnect) this.scheduleReconnect()
        else this.rejectWaiters(new Error(`signal closed (${ev.code})`))
      }
    }
  }

  private handleText(ws: WebSocket, raw: string): void {
    let parsed: RawSigMsg
    try {
      parsed = JSON.parse(raw) as RawSigMsg
    } catch {
      return
    }
    if (!parsed || typeof parsed !== "object" || typeof parsed.type !== "string") return
    if (!this._authed && parsed.type !== "challenge" && parsed.type !== "authed" && parsed.type !== "error") {
      return
    }

    switch (parsed.type) {
      case "challenge": {
        if (this._authed) return
        if (typeof parsed.nonce_hex !== "string" || parsed.nonce_hex.length !== 64) return
        let nonce: Uint8Array
        try {
          nonce = fromHex(parsed.nonce_hex)
        } catch {
          return
        }
        const msg = buildAuthMessage(nonce, this.identity.sigAlg)
        void this.identity.sign(msg).then((sig) => {
          msg.fill(0)
          if (this._authed || this.ws !== ws || this.closed || ws.readyState !== WebSocket.OPEN) return
          ws.send(
            JSON.stringify({
              type: "auth",
              sig_alg: this.identity.sigAlg,
              pub_key_hex: toHex(this.identity.publicKey),
              sig_hex: toHex(sig),
            }),
          )
        })
        return
      }
      case "authed": {
        const pidOk = typeof parsed.peer_id_hex === "string" && parsed.peer_id_hex.toLowerCase() === this.identity.id
        const limits = pidOk ? parseAuthedLimits(parsed as unknown as Record<string, unknown>) : null
        if (limits === null) {
          const wasAuthed = this._authed
          this._authed = false
          this._limits = null
          this.stopPing()
          if (this.ws === ws) {
            this.ws = null
            ws.onmessage = null
            ws.onclose = null
            ws.onerror = null
            try {
              ws.close(4000, "invalid_authed")
            } catch {
              // Ignore close errors on half-open sockets.
            }
          }
          const err = new SignalRequestError("invalid_authed", "authed missing or invalid relay limits")
          this.rejectPendingPair(err)
          this.onError?.({ code: "invalid_authed", message: "authed missing or invalid relay limits" })
          if (wasAuthed) this.onStateChange?.(false)
          if (!this.closed && !this.fatal && this.shouldReconnect) this.scheduleReconnect()
          else this.rejectWaiters(err)
          return
        }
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
          typeof parsed.lookup_id_hex !== "string" ||
          typeof parsed.seq !== "number" ||
          !isPairStatus(parsed.status) ||
          typeof parsed.ttl_secs !== "number"
        ) {
          return
        }
        const lookupIdHex = parsed.lookup_id_hex.toLowerCase()
        const idx = this.pendingPair.findIndex(
          (p) => p.kind === "publish" && p.lookupIdHex === lookupIdHex && p.seq === parsed.seq,
        )
        if (idx >= 0) {
          const entry = this.pendingPair.splice(idx, 1)[0]!
          if (entry.kind === "publish") {
            entry.resolve({ lookupIdHex, seq: parsed.seq, status: parsed.status, ttlSecs: parsed.ttl_secs })
          }
        }
        return
      }
      case "pair_found": {
        if (
          typeof parsed.lookup_id_hex !== "string" ||
          parsed.lookup_id_hex.length !== 64 ||
          typeof parsed.sig_alg !== "number" ||
          !Number.isInteger(parsed.sig_alg) ||
          parsed.sig_alg < 0 ||
          parsed.sig_alg > 255 ||
          typeof parsed.lookup_pub_hex !== "string" ||
          parsed.lookup_pub_hex.length === 0 ||
          (parsed.lookup_pub_hex.length & 1) !== 0 ||
          parsed.lookup_pub_hex.length > MAX_PUBKEY_BYTES * 2 ||
          typeof parsed.peer_id_hex !== "string" ||
          parsed.peer_id_hex.length !== 64 ||
          typeof parsed.sig_hex !== "string" ||
          parsed.sig_hex.length === 0 ||
          (parsed.sig_hex.length & 1) !== 0 ||
          parsed.sig_hex.length > MAX_SIG_BYTES * 2 ||
          typeof parsed.seq !== "number" ||
          !isPairStatus(parsed.status)
        ) {
          return
        }
        const lookupIdHex = parsed.lookup_id_hex.toLowerCase()
        const idx = this.pendingPair.findIndex((p) => p.kind === "lookup" && p.lookupIdHex === lookupIdHex)
        if (idx < 0) return
        const entry = this.pendingPair.splice(idx, 1)[0]!
        if (entry.kind !== "lookup") return
        try {
          const lookupPubHex = parsed.lookup_pub_hex.toLowerCase()
          const peerIdHex = parsed.peer_id_hex.toLowerCase()
          const sigHex = parsed.sig_hex.toLowerCase()
          entry.resolve({
            lookupIdHex,
            lookupId: fromHex(lookupIdHex),
            sigAlg: parsed.sig_alg,
            lookupPubHex,
            lookupPub: fromHex(lookupPubHex),
            peerIdHex,
            peerId: fromHex(peerIdHex),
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
          const err = new SignalRequestError(code, message)
          this.rejectWaiters(err)
          this.rejectPendingPair(err)
        } else if (this.settlePairError(code, message)) {
          if (code !== "rate_limited") return
        }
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
      if (decoded) this.onRelay?.(decoded.peerId, decoded.payload)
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
        const entry = this.pendingPair.splice(idx, 1)[0]!
        if (entry.kind === "lookup") entry.resolve(null)
        return true
      }
      return false
    }
    if (PAIR_PUBLISH_ERR_CODES.has(code)) {
      const idx = this.pendingPair.findIndex((p) => p.kind === "publish")
      if (idx >= 0) {
        const entry = this.pendingPair.splice(idx, 1)[0]!
        entry.reject(new SignalRequestError(code, message))
        return true
      }
      return false
    }
    if (code === "invalid_message" || code === "rate_limited") {
      const entry = this.pendingPair.shift()!
      entry.reject(new SignalRequestError(code, message))
      return true
    }
    return false
  }

  private startPing(ws: WebSocket): void {
    this.stopPing()
    if (this.keepaliveMs <= 0) return
    this.pingTimer = setInterval(() => {
      if (this.ws === ws && this._authed && ws.readyState === WebSocket.OPEN) {
        ws.send('{"type":"ping"}')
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
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.open()
    }, delay)
  }

  private clearTimers(): void {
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
    for (const p of pending) p.reject(err)
  }
}
