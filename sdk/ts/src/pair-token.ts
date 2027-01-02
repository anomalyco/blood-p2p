import { identityFromSeed, verifyEd25519, type Identity } from "./signal.ts"
import { toHex, type EnrollReq, type EnrollResp } from "./types.ts"

export type { EnrollReq, EnrollResp }

/** ALPN / protocol identifier for `opencode-pair-token/1`. */
export const TOKEN_PAIR_PROTOCOL = "opencode-pair-token/1"
/** Raw pairing token entropy length in bytes (128 bits). */
export const PAIR_TOKEN_BYTES = 16
/** Canonical unpadded base64url pairing token length in ASCII characters. */
export const PAIR_TOKEN_LENGTH = 22
/** Default pending token lifetime: 5 minutes in milliseconds. */
export const TOKEN_PAIR_DEFAULT_TTL_MS = 300_000
/** Default maximum number of concurrently active pending tokens on a host. */
export const TOKEN_PAIR_DEFAULT_MAX_ACTIVE = 8

const WIRE_VERSION = 1
const MSG_REQ = 1
const MSG_RESP = 2
const REQ_AAD_LEN = 98
const RESP_AAD_LEN = 66
const TAG_LEN = 16
const SIG_LEN = 64

const MAX_ROLE_LEN = 64
const MAX_NAME_LEN = 128
const MAX_PLATFORM_LEN = 128
const MAX_DEVICE_ID_LEN = 128
const MAX_RELAY_URLS = 16
const MAX_RELAY_URL_LEN = 512
const MAX_SERVER_NAME_LEN = 128
const MAX_EXT_LEN = 1024

const MIN_ENROLL_REQ_BODY = 32 + 6 + 1
const MAX_ENROLL_REQ_BODY = 32 + 6 + MAX_ROLE_LEN + MAX_NAME_LEN + MAX_PLATFORM_LEN
const MIN_ENROLL_RESP_BODY = 32 + 6 + 1
const MAX_ENROLL_RESP_BODY =
  32 +
  6 +
  MAX_DEVICE_ID_LEN +
  MAX_NAME_LEN +
  MAX_RELAY_URLS * (2 + MAX_RELAY_URL_LEN) +
  (2 + MAX_SERVER_NAME_LEN) +
  (2 + MAX_EXT_LEN)

const REQ_MIN_LEN = REQ_AAD_LEN + MIN_ENROLL_REQ_BODY + SIG_LEN + TAG_LEN
const REQ_MAX_LEN = REQ_AAD_LEN + MAX_ENROLL_REQ_BODY + SIG_LEN + TAG_LEN
const RESP_MIN_LEN = RESP_AAD_LEN + MIN_ENROLL_RESP_BODY + SIG_LEN + TAG_LEN
const RESP_MAX_LEN = RESP_AAD_LEN + MAX_ENROLL_RESP_BODY + SIG_LEN + TAG_LEN

const enc = new TextEncoder()
const strictDec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })

const SALT_BYTES = enc.encode("opencode-pair-token.v1.salt")
const LOOKUP_INFO_BYTES = enc.encode("opencode-pair-token.v1.lookup")
const LOOKUP_HASH_DOMAIN_BYTES = enc.encode("opencode-pair-token.v1.lookup-hash")
const PSK_INFO_BYTES = enc.encode("opencode-pair-token.v1.psk")
const REQ_INFO_BYTES = enc.encode("opencode-pair-token.v1.req")
const RESP_INFO_BYTES = enc.encode("opencode-pair-token.v1.resp")
const TRANSCRIPT_DOMAIN_BYTES = enc.encode("opencode-pair-token.v1.transcript")
const JOINER_SIG_DOMAIN_BYTES = enc.encode("opencode-pair-token.v1.joiner-sig")
const HOST_SIG_DOMAIN_BYTES = enc.encode("opencode-pair-token.v1.host-sig")
const ZERO_NONCE_12 = new Uint8Array(12)
const ZERO_32 = new Uint8Array(32)
const X25519_PROBE_SEED = new Uint8Array(32).fill(1)

// ASN.1 DER prefix for an RFC 8410 X25519 PKCS#8 private key wrapping a 32-byte scalar.
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
])

const B64URL_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
const B64URL_VAL = new Int8Array(128).fill(-1)
for (let i = 0; i < B64URL_ALPHA.length; i++) B64URL_VAL[B64URL_ALPHA.charCodeAt(i)] = i

export type TokenPairErrorCode =
  | "non_ascii"
  | "invalid_token"
  | "invalid_params"
  | "invalid_point"
  | "invalid_frame"
  | "too_large"
  | "not_found"
  | "already_claimed"
  | "expired"
  | "bad_state"
  | "bad_mac"
  | "bad_signature"
  | "identity_mismatch"
  | "full"

export class TokenPairError extends Error {
  readonly code: TokenPairErrorCode

  constructor(code: TokenPairErrorCode, message?: string) {
    super(message ? `token pair ${code}: ${message}` : `token pair ${code}`)
    this.name = "TokenPairError"
    this.code = code
  }
}

export type TokenJoinerState = "awaiting-resp" | "completed" | "failed"
export type TokenHostState = "pending" | "claimed" | "completed" | "expired"

/** Generation-stamped handle referencing a slot in `TokenPairTable`. */
export interface TokenPairId {
  readonly slot: number
  readonly gen: number
}

/** Derived rendezvous lookup keypair, storage hash, and independent 256-bit PSK. */
export interface TokenLookupKey {
  /** Secret 32-byte Ed25519 lookup seed (pass to `SignalClient.pairPublish`). */
  readonly lookupSeed: Uint8Array
  /** WebCrypto Ed25519 `Identity` derived from `lookupSeed` (pass to `SignalClient.pairPublish`). */
  readonly lookupIdentity: Identity
  /** 32-byte Ed25519 lookup public key (pass to `SignalClient.pairLookup`). */
  readonly lookupPub: Uint8Array
  /** Lowercase 64-char hex Ed25519 lookup public key. */
  readonly lookupPubHex: string
  /** 32-byte `SHA-256("opencode-pair-token.v1.lookup-hash" || 0x00 || lookupPub)`. */
  readonly lookupHash: Uint8Array
  /** Independent secret 32-byte PSK used to authenticate/encrypt `opencode-pair-token/1`. */
  readonly psk: Uint8Array
  /** Permanently revokes this key and its signing wrapper, zeroing `lookupSeed` and `psk` in place. */
  wipe(): void
}

export interface TokenJoinerStartOptions {
  readonly token: string | Uint8Array | TokenLookupKey
  /** Joiner's Ed25519 `Identity` or raw 32-byte seed (must match `req.ed25519Pub`). */
  readonly joinerKey: Identity | Uint8Array
  readonly req: EnrollReq
  /** Optional 32-byte nonce (defaults to CSPRNG). */
  readonly nonceJ?: Uint8Array
  /** Optional 32-byte X25519 ephemeral private scalar (defaults to CSPRNG). */
  readonly ephJSeed?: Uint8Array
}

export interface TokenTableInsertOptions {
  /** Pending token lifetime in ms (`0`/omitted = default 5 minutes). */
  readonly ttlMs?: number
  /** Current timestamp in ms (defaults to `Date.now()`). */
  readonly nowMs?: number
}

export interface TokenTableRespondOptions {
  /** Optional 32-byte nonce (defaults to CSPRNG). */
  readonly nonceH?: Uint8Array
  /** Optional 32-byte X25519 ephemeral private scalar (defaults to CSPRNG). */
  readonly ephHSeed?: Uint8Array
  /** Current timestamp in ms (defaults to `Date.now()`). */
  readonly nowMs?: number
}

function isAsciiWs(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0d || c === 0x0a
}

function ctEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  let diff = 0
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (const p of parts) total += p.byteLength
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

function base64UrlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length & 3)) & 3)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/** Encodes 16 random bytes (128 bits) as a canonical 22-character unpadded base64url token. */
export function encodePairToken(bytes: Uint8Array): string {
  if (bytes.byteLength !== PAIR_TOKEN_BYTES) {
    throw new TokenPairError("invalid_token", `token must be ${PAIR_TOKEN_BYTES} bytes`)
  }
  let out = ""
  for (let g = 0; g < 5; g++) {
    const off = g * 3
    const v = (bytes[off]! << 16) | (bytes[off + 1]! << 8) | bytes[off + 2]!
    out += B64URL_ALPHA[(v >>> 18) & 0x3f]!
    out += B64URL_ALPHA[(v >>> 12) & 0x3f]!
    out += B64URL_ALPHA[(v >>> 6) & 0x3f]!
    out += B64URL_ALPHA[v & 0x3f]!
  }
  const last = bytes[15]!
  out += B64URL_ALPHA[(last >>> 2) & 0x3f]!
  out += B64URL_ALPHA[(last & 0x03) << 4]!
  return out
}

/** Generates a fresh 128-bit pairing token encoded as 22-char unpadded base64url. */
export function generatePairToken(): string {
  const raw = crypto.getRandomValues(new Uint8Array(PAIR_TOKEN_BYTES))
  try {
    return encodePairToken(raw)
  } finally {
    raw.fill(0)
  }
}

function extractTokenSpan(input: string, lo: number, hi: number): [number, number] {
  let hasSlash = false
  let hasScheme = false
  let schemeEnd = 0
  let hashPos = -1
  for (let i = lo; i < hi; i++) {
    const c = input.charCodeAt(i)
    if (c === 0x2f) hasSlash = true
    if (c === 0x23 && hashPos < 0) hashPos = i
    if (
      !hasScheme &&
      i + 2 < hi &&
      c === 0x3a &&
      input.charCodeAt(i + 1) === 0x2f &&
      input.charCodeAt(i + 2) === 0x2f
    ) {
      hasScheme = true
      schemeEnd = i + 3
    }
  }
  if (!hasSlash) return [lo, hi]
  if (hashPos >= 0 && hashPos + 1 < hi) return [hashPos + 1, hi]

  let end = hi
  for (let j = lo; j < end; j++) {
    const c = input.charCodeAt(j)
    if (c === 0x3f || c === 0x23) {
      end = j
      break
    }
  }
  const minEnd = hasScheme && schemeEnd <= end ? schemeEnd : lo
  while (end > minEnd && input.charCodeAt(end - 1) === 0x2f) end--
  let lastSlash = -1
  for (let k = lo; k < end; k++) {
    if (input.charCodeAt(k) === 0x2f) lastSlash = k
  }
  if (lastSlash < 0 || (hasScheme && lastSlash < schemeEnd)) {
    throw new TokenPairError("invalid_token", "URL has no token path segment or fragment")
  }
  return [lastSlash + 1, end]
}

/**
 * Parses and strictly validates a 22-character canonical unpadded base64url pairing token
 * (or a URL such as `https://opencode.ai/pair#<token>` or `https://host/auth/connect/<token>?x=1`).
 * Rejects non-ASCII input, wrong lengths, padding, invalid characters, and non-zero trailing 4 bits.
 */
export function parsePairToken(input: string): Uint8Array {
  for (let i = 0; i < input.length; i++) {
    if (input.charCodeAt(i) >= 0x80) {
      throw new TokenPairError("non_ascii", "token contains non-ASCII character")
    }
  }
  let lo = 0
  while (lo < input.length && isAsciiWs(input.charCodeAt(lo))) lo++
  let hi = input.length
  while (hi > lo && isAsciiWs(input.charCodeAt(hi - 1))) hi--
  if (lo >= hi) throw new TokenPairError("invalid_token", "empty token")

  const [segLo, segHi] = extractTokenSpan(input, lo, hi)
  if (segHi - segLo !== PAIR_TOKEN_LENGTH) {
    throw new TokenPairError("invalid_token", `expected ${PAIR_TOKEN_LENGTH} characters`)
  }
  const vals = new Uint8Array(PAIR_TOKEN_LENGTH)
  try {
    for (let i = 0; i < PAIR_TOKEN_LENGTH; i++) {
      const v = B64URL_VAL[input.charCodeAt(segLo + i)]!
      if (v < 0) throw new TokenPairError("invalid_token", "invalid base64url character")
      vals[i] = v
    }
    if ((vals[21]! & 0x0f) !== 0) {
      throw new TokenPairError("invalid_token", "non-canonical trailing base64url bits")
    }
    const out = new Uint8Array(PAIR_TOKEN_BYTES)
    for (let g = 0; g < 5; g++) {
      const ci = g * 4
      const bi = g * 3
      const v = (vals[ci]! << 18) | (vals[ci + 1]! << 12) | (vals[ci + 2]! << 6) | vals[ci + 3]!
      out[bi] = (v >>> 16) & 0xff
      out[bi + 1] = (v >>> 8) & 0xff
      out[bi + 2] = v & 0xff
    }
    out[15] = ((vals[20]! << 2) | (vals[21]! >>> 4)) & 0xff
    return out
  } finally {
    vals.fill(0)
  }
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource))
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const ck = await crypto.subtle.importKey(
    "raw",
    key as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  )
  return new Uint8Array(await crypto.subtle.sign("HMAC", ck, data as BufferSource))
}

async function hkdfExpand32(prk: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  const buf = new Uint8Array(info.byteLength + 1)
  buf.set(info, 0)
  buf[info.byteLength] = 0x01
  try {
    return await hmacSha256(prk, buf)
  } finally {
    buf.fill(0)
  }
}

async function hkdfExpand16(prk: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  const full = await hkdfExpand32(prk, info)
  try {
    return full.slice(0, 16)
  } finally {
    full.fill(0)
  }
}

async function aes128GcmSeal(key: Uint8Array, aad: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
  const ck = await crypto.subtle.importKey("raw", key as BufferSource, { name: "AES-GCM" }, false, ["encrypt"])
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: ZERO_NONCE_12, additionalData: aad as BufferSource, tagLength: 128 },
    ck,
    plain as BufferSource,
  )
  return new Uint8Array(ct)
}

async function aes128GcmOpen(key: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Promise<Uint8Array> {
  const ck = await crypto.subtle.importKey("raw", key as BufferSource, { name: "AES-GCM" }, false, ["decrypt"])
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ZERO_NONCE_12, additionalData: aad as BufferSource, tagLength: 128 },
      ck,
      sealed as BufferSource,
    )
    return new Uint8Array(pt)
  } catch {
    throw new TokenPairError("bad_mac", "AES-128-GCM authentication failed")
  }
}

async function x25519KeyPair(seed?: Uint8Array): Promise<{ privateKey: CryptoKey; publicKey: Uint8Array }> {
  if (seed === undefined) {
    const kp = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair
    const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))
    return { privateKey: kp.privateKey, publicKey }
  }
  if (seed.byteLength !== 32) {
    throw new TokenPairError("invalid_params", "X25519 ephemeral seed must be 32 bytes")
  }
  const pkcs8 = new Uint8Array(48)
  pkcs8.set(X25519_PKCS8_PREFIX, 0)
  pkcs8.set(seed, 16)
  try {
    const tmp = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, true, ["deriveBits"])
    const jwk = await crypto.subtle.exportKey("jwk", tmp)
    if (!jwk.x) throw new TokenPairError("invalid_params", "X25519 JWK export missing public key")
    const publicKey = base64UrlToBytes(jwk.x)
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"])
    return { privateKey, publicKey }
  } finally {
    pkcs8.fill(0)
  }
}

async function x25519Shared(privateKey: CryptoKey, peerPub: Uint8Array): Promise<Uint8Array> {
  if (peerPub.byteLength !== 32) throw new TokenPairError("invalid_point", "X25519 key must be 32 bytes")
  let shared: Uint8Array
  try {
    const pub = await crypto.subtle.importKey("raw", peerPub as BufferSource, { name: "X25519" }, false, [])
    shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pub }, privateKey, 256))
  } catch {
    throw new TokenPairError("invalid_point", "low-order or invalid X25519 public key")
  }
  if (shared.byteLength !== 32 || ctEq(shared, ZERO_32)) {
    shared.fill(0)
    throw new TokenPairError("invalid_point", "all-zero X25519 shared secret")
  }
  return shared
}

async function x25519CheckPeer(peerPub: Uint8Array): Promise<void> {
  const probe = await x25519KeyPair(X25519_PROBE_SEED)
  const shared = await x25519Shared(probe.privateKey, peerPub)
  shared.fill(0)
}

function isStrictEd25519Point(buf: Uint8Array, off: number): boolean {
  const v = new DataView(buf.buffer, buf.byteOffset + off, 32)
  const y0 = v.getBigUint64(0, true)
  const y1 = v.getBigUint64(8, true)
  const y2 = v.getBigUint64(16, true)
  const y3 = v.getBigUint64(24, true) & 0x7fff_ffff_ffff_ffffn
  if (y3 === 0x7fff_ffff_ffff_ffffn && (y1 & y2) === 0xffff_ffff_ffff_ffffn && y0 >= 0xffff_ffff_ffff_ffecn) {
    return false
  }
  if ((y1 | y2 | y3) === 0n && y0 <= 1n) return false
  if (
    y0 === 0xb027_b2c2_8f95_e826n &&
    y1 === 0xf098_eff2_89f4_c345n &&
    y2 === 0x3933_c6d3_05ac_dfd5n &&
    y3 === 0x05fc_536d_8802_38b1n
  ) {
    return false
  }
  if (
    y0 === 0x4fd8_4d3d_706a_17c7n &&
    y1 === 0x0f67_100d_760b_3cban &&
    y2 === 0xc6cc_392c_fa53_202an &&
    y3 === 0x7a03_ac92_77fd_c74en
  ) {
    return false
  }
  return true
}

function isCanonicalEd25519Scalar(sig: Uint8Array): boolean {
  const v = new DataView(sig.buffer, sig.byteOffset + 32, 32)
  const s0 = v.getBigUint64(0, true)
  const s1 = v.getBigUint64(8, true)
  const s2 = v.getBigUint64(16, true)
  const s3 = v.getBigUint64(24, true)
  if (s3 !== 0x1000_0000_0000_0000n) return s3 < 0x1000_0000_0000_0000n
  if (s2 !== 0n) return false
  if (s1 !== 0x14de_f9de_a2f7_9cd6n) return s1 < 0x14de_f9de_a2f7_9cd6n
  return s0 < 0x5812_631a_5cf5_d3edn
}

async function verifyEd25519Strict(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  if (pub.byteLength !== 32 || sig.byteLength !== 64) return false
  if (!isCanonicalEd25519Scalar(sig)) return false
  if (!isStrictEd25519Point(pub, 0) || !isStrictEd25519Point(sig, 0)) return false
  return verifyEd25519(pub, msg, sig)
}

function isTokenLookupKey(v: string | Uint8Array | TokenLookupKey): v is TokenLookupKey {
  return typeof v === "object" && !(v instanceof Uint8Array)
}

const revoked = new WeakSet<TokenLookupKey>()

function requireLiveKeys(keys: TokenLookupKey): void {
  if (revoked.has(keys)) throw new TokenPairError("bad_state", "lookup key was wiped")
  if (keys.lookupHash.byteLength !== 32 || keys.psk.byteLength !== 32 || ctEq(keys.psk, ZERO_32)) {
    throw new TokenPairError("invalid_params", "invalid TokenLookupKey")
  }
}

async function resolveKeys(token: string | Uint8Array | TokenLookupKey): Promise<{ keys: TokenLookupKey; owned: boolean }> {
  if (isTokenLookupKey(token)) {
    return { keys: token, owned: false }
  }
  return { keys: await deriveTokenLookupKey(token), owned: true }
}

async function resolveIdentity(key: Identity | Uint8Array): Promise<Identity> {
  if (key instanceof Uint8Array) {
    if (key.byteLength !== 32) throw new TokenPairError("invalid_params", "Ed25519 seed must be 32 bytes")
    return identityFromSeed(key)
  }
  return key
}

function checkNonce32(nonce?: Uint8Array): Uint8Array {
  if (nonce === undefined) return crypto.getRandomValues(new Uint8Array(32))
  if (nonce.byteLength !== 32) throw new TokenPairError("invalid_params", "nonce must be 32 bytes")
  return nonce.slice()
}

/**
 * Derives the rendezvous Ed25519 lookup keypair, `lookupHash`, and independent 256-bit `psk`
 * from a 22-char token (or URL) or raw 16-byte token using RFC 5869 HKDF-SHA256.
 */
export async function deriveTokenLookupKey(token: string | Uint8Array): Promise<TokenLookupKey> {
  if (typeof token !== "string" && token.byteLength !== PAIR_TOKEN_BYTES) {
    throw new TokenPairError("invalid_token", `token must be ${PAIR_TOKEN_BYTES} bytes`)
  }
  // Callers may wipe their token as soon as the operation starts. Buffer.slice aliases.
  const raw = typeof token === "string" ? parsePairToken(token) : new Uint8Array(token)
  let prk: Uint8Array | undefined
  let lookupSeed: Uint8Array | undefined
  try {
    prk = await hmacSha256(SALT_BYTES, raw)
    lookupSeed = await hkdfExpand32(prk, LOOKUP_INFO_BYTES)
    let signer: Identity | undefined = await identityFromSeed(lookupSeed)
    const lookupPub = signer.publicKey.slice()
    const lookupHash = await sha256(concatBytes(LOOKUP_HASH_DOMAIN_BYTES, new Uint8Array([0]), lookupPub))
    const psk = await hkdfExpand32(prk, PSK_INFO_BYTES)
    const seedRef = lookupSeed
    lookupSeed = undefined
    const keys: TokenLookupKey = {
      lookupSeed: seedRef,
      lookupIdentity: {
        publicKey: signer.publicKey,
        id: signer.id,
        async sign(data) {
          if (!signer) throw new TokenPairError("bad_state", "lookup key was wiped")
          const sig = await signer.sign(data)
          if (!signer) {
            sig.fill(0)
            throw new TokenPairError("bad_state", "lookup key was wiped during signing")
          }
          return sig
        },
      },
      lookupPub,
      lookupPubHex: toHex(lookupPub),
      lookupHash,
      psk,
      wipe() {
        signer = undefined
        revoked.add(keys)
        seedRef.fill(0)
        psk.fill(0)
      },
    }
    return keys
  } finally {
    raw.fill(0)
    prk?.fill(0)
    lookupSeed?.fill(0)
  }
}

function encodeU16StrBytes(s: string, minLen: number, maxLen: number): Uint8Array {
  const b = enc.encode(s)
  if (b.byteLength < minLen) throw new TokenPairError("invalid_frame", "string field below minimum length")
  if (b.byteLength > maxLen) throw new TokenPairError("too_large", "string field exceeds maximum length")
  return b
}

function writeU16Bytes(out: Uint8Array, view: DataView, pos: number, b: Uint8Array): number {
  view.setUint16(pos, b.byteLength, false)
  out.set(b, pos + 2)
  return pos + 2 + b.byteLength
}

function readU16StrBe(src: Uint8Array, view: DataView, pos: number, minLen: number, maxLen: number): [string, number] {
  if (pos > src.byteLength || src.byteLength - pos < 2) {
    throw new TokenPairError("invalid_frame", "truncated u16 length")
  }
  const n = view.getUint16(pos, false)
  pos += 2
  if (n < minLen) throw new TokenPairError("invalid_frame", "string field below minimum length")
  if (n > maxLen) throw new TokenPairError("too_large", "string field exceeds maximum length")
  if (src.byteLength - pos < n) throw new TokenPairError("invalid_frame", "truncated string field")
  let str: string
  try {
    str = strictDec.decode(src.subarray(pos, pos + n))
  } catch {
    throw new TokenPairError("invalid_frame", "invalid UTF-8 in string field")
  }
  return [str, pos + n]
}

function encodeEnrollReqBody(req: EnrollReq): Uint8Array {
  if (req.ed25519Pub.byteLength !== 32) throw new TokenPairError("invalid_params", "ed25519Pub must be 32 bytes")
  const role = encodeU16StrBytes(req.role, 1, MAX_ROLE_LEN)
  const name = encodeU16StrBytes(req.name, 0, MAX_NAME_LEN)
  const platform = encodeU16StrBytes(req.platform, 0, MAX_PLATFORM_LEN)
  const out = new Uint8Array(32 + 6 + role.byteLength + name.byteLength + platform.byteLength)
  const view = new DataView(out.buffer)
  out.set(req.ed25519Pub, 0)
  let pos = 32
  pos = writeU16Bytes(out, view, pos, role)
  pos = writeU16Bytes(out, view, pos, name)
  writeU16Bytes(out, view, pos, platform)
  return out
}

function decodeEnrollReqBody(body: Uint8Array): EnrollReq {
  if (body.byteLength < MIN_ENROLL_REQ_BODY) throw new TokenPairError("invalid_frame", "truncated EnrollReq")
  if (body.byteLength > MAX_ENROLL_REQ_BODY) throw new TokenPairError("too_large", "oversized EnrollReq")
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength)
  const ed25519Pub = body.slice(0, 32)
  const [role, p1] = readU16StrBe(body, view, 32, 1, MAX_ROLE_LEN)
  const [name, p2] = readU16StrBe(body, view, p1, 0, MAX_NAME_LEN)
  const [platform, p3] = readU16StrBe(body, view, p2, 0, MAX_PLATFORM_LEN)
  if (p3 !== body.byteLength) throw new TokenPairError("invalid_frame", "trailing bytes in EnrollReq")
  return { ed25519Pub, role, name, platform }
}

function encodeEnrollRespBody(resp: EnrollResp): Uint8Array {
  if (resp.serverPub.byteLength !== 32) throw new TokenPairError("invalid_params", "serverPub must be 32 bytes")
  if (resp.relayUrls.length > MAX_RELAY_URLS) throw new TokenPairError("too_large", "too many relayUrls")
  const deviceId = encodeU16StrBytes(resp.deviceId, 1, MAX_DEVICE_ID_LEN)
  const assignedName = encodeU16StrBytes(resp.assignedName, 0, MAX_NAME_LEN)
  const urls = resp.relayUrls.map((u) => encodeU16StrBytes(u, 1, MAX_RELAY_URL_LEN))
  const serverName = encodeU16StrBytes(resp.serverName ?? "", 0, MAX_SERVER_NAME_LEN)
  const ext = resp.ext ?? new Uint8Array(0)
  if (ext.byteLength > MAX_EXT_LEN) throw new TokenPairError("too_large", "ext exceeds maximum length")
  const hasExt = ext.byteLength > 0
  const hasTail = serverName.byteLength > 0 || hasExt
  let urlBytes = 0
  for (const u of urls) urlBytes += 2 + u.byteLength
  const tailBytes = hasTail ? 2 + serverName.byteLength + (hasExt ? 2 + ext.byteLength : 0) : 0
  const out = new Uint8Array(32 + 6 + deviceId.byteLength + assignedName.byteLength + urlBytes + tailBytes)
  const view = new DataView(out.buffer)
  out.set(resp.serverPub, 0)
  let pos = 32
  pos = writeU16Bytes(out, view, pos, deviceId)
  pos = writeU16Bytes(out, view, pos, assignedName)
  view.setUint16(pos, urls.length, false)
  pos += 2
  for (const u of urls) pos = writeU16Bytes(out, view, pos, u)
  if (hasTail) {
    pos = writeU16Bytes(out, view, pos, serverName)
    if (hasExt) writeU16Bytes(out, view, pos, ext)
  }
  return out
}

function decodeEnrollRespBody(body: Uint8Array): EnrollResp {
  if (body.byteLength < MIN_ENROLL_RESP_BODY) throw new TokenPairError("invalid_frame", "truncated EnrollResp")
  if (body.byteLength > MAX_ENROLL_RESP_BODY) throw new TokenPairError("too_large", "oversized EnrollResp")
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength)
  const serverPub = body.slice(0, 32)
  const [deviceId, p1] = readU16StrBe(body, view, 32, 1, MAX_DEVICE_ID_LEN)
  const [assignedName, p2] = readU16StrBe(body, view, p1, 0, MAX_NAME_LEN)
  if (body.byteLength - p2 < 2) throw new TokenPairError("invalid_frame", "truncated relayUrls count")
  const count = view.getUint16(p2, false)
  let pos = p2 + 2
  if (count > MAX_RELAY_URLS) throw new TokenPairError("too_large", "too many relayUrls")
  const relayUrls: string[] = []
  for (let i = 0; i < count; i++) {
    const [u, next] = readU16StrBe(body, view, pos, 1, MAX_RELAY_URL_LEN)
    relayUrls.push(u)
    pos = next
  }
  let serverName: string | undefined
  let ext: Uint8Array | undefined
  if (pos < body.byteLength) {
    const [sn, next] = readU16StrBe(body, view, pos, 0, MAX_SERVER_NAME_LEN)
    if (sn.length > 0) serverName = sn
    pos = next
  }
  if (pos < body.byteLength) {
    if (body.byteLength - pos < 2) throw new TokenPairError("invalid_frame", "truncated ext length")
    const elen = view.getUint16(pos, false)
    pos += 2
    if (elen > MAX_EXT_LEN) throw new TokenPairError("too_large", "ext exceeds maximum length")
    if (body.byteLength - pos < elen) throw new TokenPairError("invalid_frame", "truncated ext body")
    if (elen > 0) ext = body.slice(pos, pos + elen)
    pos += elen
  }
  if (pos !== body.byteLength) throw new TokenPairError("invalid_frame", "trailing bytes in EnrollResp")
  return {
    serverPub,
    deviceId,
    assignedName,
    relayUrls,
    ...(serverName !== undefined ? { serverName } : {}),
    ...(ext !== undefined ? { ext } : {}),
  }
}

async function deriveReqKey(psk: Uint8Array, nonceJ: Uint8Array, ephJ: Uint8Array): Promise<Uint8Array> {
  const info = concatBytes(REQ_INFO_BYTES, nonceJ, ephJ)
  try {
    return await hkdfExpand16(psk, info)
  } finally {
    info.fill(0)
  }
}

async function deriveRespKey(psk: Uint8Array, dh: Uint8Array, th: Uint8Array): Promise<Uint8Array> {
  const prk = await hmacSha256(psk, dh)
  const info = concatBytes(RESP_INFO_BYTES, th)
  try {
    return await hkdfExpand16(prk, info)
  } finally {
    prk.fill(0)
    info.fill(0)
  }
}

async function transcriptHash(reqFrame: Uint8Array, respAad: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(TRANSCRIPT_DOMAIN_BYTES, new Uint8Array([0]), reqFrame, respAad))
}

async function joinerSigMsg(reqAad: Uint8Array, body: Uint8Array): Promise<Uint8Array> {
  const inner = concatBytes(reqAad, body)
  try {
    const digest = await sha256(inner)
    return concatBytes(JOINER_SIG_DOMAIN_BYTES, new Uint8Array([0]), digest)
  } finally {
    inner.fill(0)
  }
}

async function hostSigMsg(th: Uint8Array, body: Uint8Array): Promise<Uint8Array> {
  const digest = await sha256(body)
  return concatBytes(HOST_SIG_DOMAIN_BYTES, new Uint8Array([0]), th, digest)
}

function peekReqLookupHash(reqFrame: Uint8Array): Uint8Array {
  if (reqFrame.byteLength > REQ_MAX_LEN) throw new TokenPairError("too_large", "TokenReq exceeds max size")
  if (reqFrame.byteLength < REQ_MIN_LEN) throw new TokenPairError("invalid_frame", "TokenReq too short")
  if (reqFrame[0] !== WIRE_VERSION || reqFrame[1] !== MSG_REQ) {
    throw new TokenPairError("invalid_frame", "invalid TokenReq version or kind")
  }
  return reqFrame.subarray(2, 34)
}

/** Joiner-side single-use `opencode-pair-token/1` session (pure WebCrypto). */
export class TokenPairJoiner {
  #state: TokenJoinerState = "awaiting-resp"
  #psk: Uint8Array
  #ephJPriv: CryptoKey | null
  #reqFrame: Uint8Array

  private constructor(psk: Uint8Array, ephJPriv: CryptoKey, reqFrame: Uint8Array) {
    this.#psk = psk
    this.#ephJPriv = ephJPriv
    this.#reqFrame = reqFrame
  }

  get state(): TokenJoinerState {
    return this.#state
  }

  /** Zeroes all retained secret bytes and drops the ephemeral X25519 private key handle. */
  wipe(): void {
    this.#psk.fill(0)
    this.#reqFrame.fill(0)
    this.#ephJPriv = null
  }

  /** Creates a `TokenPairJoiner` and its encrypted, signed `TokenReq` frame. */
  static async start(options: TokenJoinerStartOptions): Promise<{ joiner: TokenPairJoiner; request: Uint8Array }> {
    // Start both snapshots synchronously. Keep ownership of derived keys even if identity fails.
    const identity = resolveIdentity(options.joinerKey)
    const [keyResult, idResult] = await Promise.allSettled([resolveKeys(options.token), identity])
    if (keyResult.status === "rejected") throw keyResult.reason
    const { keys, owned } = keyResult.value
    let nonceJ: Uint8Array | undefined
    let kReq: Uint8Array | undefined
    let body: Uint8Array | undefined
    let pt: Uint8Array | undefined
    try {
      if (idResult.status === "rejected") throw idResult.reason
      const joinerId = idResult.value
      if (!ctEq(options.req.ed25519Pub, joinerId.publicKey)) {
        throw new TokenPairError("identity_mismatch", "req.ed25519Pub does not match joinerKey")
      }
      requireLiveKeys(keys)
      nonceJ = checkNonce32(options.nonceJ)
      const eph = await x25519KeyPair(options.ephJSeed)
      requireLiveKeys(keys)
      const reqAad = new Uint8Array(REQ_AAD_LEN)
      reqAad[0] = WIRE_VERSION
      reqAad[1] = MSG_REQ
      reqAad.set(keys.lookupHash, 2)
      reqAad.set(nonceJ, 34)
      reqAad.set(eph.publicKey, 66)

      kReq = await deriveReqKey(keys.psk, nonceJ, eph.publicKey)
      body = encodeEnrollReqBody(options.req)
      const sigMsg = await joinerSigMsg(reqAad, body)
      const sig = await joinerId.sign(sigMsg)
      sigMsg.fill(0)

      pt = concatBytes(body, sig)
      const ct = await aes128GcmSeal(kReq, reqAad, pt)
      requireLiveKeys(keys)
      const request = concatBytes(reqAad, ct)
      const joiner = new TokenPairJoiner(new Uint8Array(keys.psk), eph.privateKey, request.slice())
      return { joiner, request }
    } finally {
      nonceJ?.fill(0)
      kReq?.fill(0)
      body?.fill(0)
      pt?.fill(0)
      if (owned) keys.wipe()
    }
  }

  /**
   * Verifies and decrypts `TokenResp`, checks `host_sig` against `resp.serverPub`,
   * wipes secrets, and marks the session complete (or failed on error).
   */
  async finish(respBytes: Uint8Array): Promise<EnrollResp> {
    if (this.#state !== "awaiting-resp" || this.#ephJPriv === null) {
      throw new TokenPairError("bad_state", `cannot finish in state ${this.#state}`)
    }
    // Claim the single-use session immediately before awaiting to prevent concurrent double-finish.
    const ephJPriv = this.#ephJPriv
    const psk = this.#psk.slice()
    const reqFrame = this.#reqFrame.slice()
    this.#state = "failed"
    this.wipe()

    let dh: Uint8Array | undefined
    let kResp: Uint8Array | undefined
    let pt: Uint8Array | undefined
    try {
      if (respBytes.byteLength > RESP_MAX_LEN) throw new TokenPairError("too_large", "TokenResp exceeds max size")
      if (respBytes.byteLength < RESP_MIN_LEN) throw new TokenPairError("invalid_frame", "TokenResp too short")
      if (respBytes[0] !== WIRE_VERSION || respBytes[1] !== MSG_RESP) {
        throw new TokenPairError("invalid_frame", "invalid TokenResp version or kind")
      }
      const respAad = respBytes.subarray(0, RESP_AAD_LEN)
      const respCt = respBytes.subarray(RESP_AAD_LEN)
      const ephH = respAad.subarray(34, 66)

      dh = await x25519Shared(ephJPriv, ephH)
      const th = await transcriptHash(reqFrame, respAad)
      kResp = await deriveRespKey(psk, dh, th)
      pt = await aes128GcmOpen(kResp, respAad, respCt)
      if (pt.byteLength < MIN_ENROLL_RESP_BODY + SIG_LEN) {
        throw new TokenPairError("invalid_frame", "truncated TokenResp plaintext")
      }
      const bodyEnd = pt.byteLength - SIG_LEN
      const body = pt.subarray(0, bodyEnd)
      const sig = pt.subarray(bodyEnd)
      const resp = decodeEnrollRespBody(body)
      const sigMsg = await hostSigMsg(th, body)
      const ok = await verifyEd25519Strict(resp.serverPub, sigMsg, sig)
      sigMsg.fill(0)
      if (!ok) throw new TokenPairError("bad_signature", "invalid host_sig")
      this.#state = "completed"
      return resp
    } finally {
      psk.fill(0)
      reqFrame.fill(0)
      dh?.fill(0)
      kResp?.fill(0)
      pt?.fill(0)
    }
  }
}

interface TokenSlot {
  occupied: boolean
  gen: number
  state: TokenHostState
  lookupHash: Uint8Array
  psk: Uint8Array
  ephJ: Uint8Array
  reqFrame: Uint8Array
  expiresMs: number
}

function wipeSlot(s: TokenSlot): void {
  s.psk.fill(0)
  s.ephJ.fill(0)
  s.reqFrame.fill(0)
  s.reqFrame = new Uint8Array(0)
}

function checkTime(nowMs: number): number {
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new TokenPairError("invalid_params", "nowMs must be a non-negative finite number")
  }
  return nowMs
}

// An explicit timestamp sets the time origin; crypto still consumes the remaining TTL.
function operationClock(nowMs?: number): () => number {
  if (nowMs === undefined) return () => checkTime(Date.now())
  const start = Date.now()
  const origin = checkTime(nowMs)
  return () => origin + Math.max(0, Date.now() - start)
}

function checkExpiry(slot: TokenSlot, nowMs: number): void {
  if (slot.state === "expired" || nowMs >= slot.expiresMs) {
    wipeSlot(slot)
    slot.state = "expired"
    throw new TokenPairError("expired", "pairing token expired")
  }
}

function isTerminal(st: TokenHostState): boolean {
  return st === "completed" || st === "expired"
}

/**
 * Bounded, generation-stamped host-side table of pending `opencode-pair-token/1` tokens.
 * Indexes entries by `lookupHash` (never storing the raw token) and only consumes a token
 * after `AES-128-GCM` decryption, `EnrollReq` decoding, strict `joiner_sig` verification,
 * and X25519 peer-key validation all succeed.
 */
export class TokenPairTable {
  readonly #maxActive: number
  #nextGen = 1
  #slots: TokenSlot[] = []

  constructor(maxActive = TOKEN_PAIR_DEFAULT_MAX_ACTIVE) {
    if (!Number.isSafeInteger(maxActive) || maxActive < 0) {
      throw new TokenPairError("invalid_params", "maxActive must be a non-negative integer")
    }
    this.#maxActive = maxActive
  }

  activeCount(): number {
    let n = 0
    for (const s of this.#slots) {
      if (s.occupied && !isTerminal(s.state)) n++
    }
    return n
  }

  prune(nowMs = Date.now()): number {
    checkTime(nowMs)
    let freed = 0
    for (const s of this.#slots) {
      if (s.occupied && (isTerminal(s.state) || nowMs >= s.expiresMs)) {
        wipeSlot(s)
        s.lookupHash.fill(0)
        s.occupied = false
        s.gen = 0
        freed++
      }
    }
    return freed
  }

  #validSlot(id: TokenPairId): TokenSlot | undefined {
    if (!Number.isSafeInteger(id.gen) || id.gen < 1) return undefined
    if (!Number.isSafeInteger(id.slot) || id.slot < 0 || id.slot >= this.#slots.length) return undefined
    const s = this.#slots[id.slot]!
    return s.occupied && s.gen === id.gen ? s : undefined
  }

  state(id: TokenPairId): TokenHostState | undefined {
    return this.#validSlot(id)?.state
  }

  /** Inserts a pending token (or pre-derived `TokenLookupKey`) and returns `{ id, keys }`. */
  async insert(
    token: string | Uint8Array | TokenLookupKey,
    options?: TokenTableInsertOptions,
  ): Promise<{ id: TokenPairId; keys: TokenLookupKey }> {
    const timestamp = options?.nowMs
    if (timestamp !== undefined) checkTime(timestamp)
    const rawTtl = options?.ttlMs ?? TOKEN_PAIR_DEFAULT_TTL_MS
    const ttlMs = rawTtl === 0 ? TOKEN_PAIR_DEFAULT_TTL_MS : rawTtl
    if (!Number.isFinite(ttlMs) || ttlMs < 0) {
      throw new TokenPairError("invalid_params", "ttlMs must be a non-negative finite number")
    }
    const { keys, owned } = await resolveKeys(token)
    requireLiveKeys(keys)
    const nowMs = timestamp ?? Date.now()
    this.prune(nowMs)
    for (const s of this.#slots) {
      if (s.occupied && ctEq(s.lookupHash, keys.lookupHash)) {
        if (owned) keys.wipe()
        throw new TokenPairError("already_claimed", "token already present in table")
      }
    }
    if (this.activeCount() >= this.#maxActive) {
      if (owned) keys.wipe()
      throw new TokenPairError("full", "pending token table is full")
    }
    const expiresMs = Math.min(Number.MAX_SAFE_INTEGER, nowMs + ttlMs)
    const gen = this.#nextGen++
    const entry: TokenSlot = {
      occupied: true,
      gen,
      state: "pending",
      lookupHash: new Uint8Array(keys.lookupHash),
      psk: new Uint8Array(keys.psk),
      ephJ: new Uint8Array(32),
      reqFrame: new Uint8Array(0),
      expiresMs,
    }
    for (let i = 0; i < this.#slots.length; i++) {
      if (!this.#slots[i]!.occupied) {
        this.#slots[i] = entry
        return { id: { slot: i, gen }, keys }
      }
    }
    const slot = this.#slots.length
    this.#slots.push(entry)
    return { id: { slot, gen }, keys }
  }

  /**
   * Verifies a `TokenReq` and claims the matching pending token only after decrypt + sig succeed.
   * Failed attempts do NOT burn the pending token. Replays fail with `already_claimed`.
   */
  async claim(reqBytes: Uint8Array, nowMs?: number): Promise<{ id: TokenPairId; req: EnrollReq }> {
    const now = operationClock(nowMs)
    const lookupHash = peekReqLookupHash(reqBytes)
    let foundIdx = -1
    for (let i = 0; i < this.#slots.length; i++) {
      const s = this.#slots[i]!
      if (s.occupied && ctEq(s.lookupHash, lookupHash)) foundIdx = i
    }
    if (foundIdx < 0) throw new TokenPairError("not_found", "unknown lookup_hash")
    const slot = this.#slots[foundIdx]!
    const gen = slot.gen
    checkExpiry(slot, now())
    if (slot.state === "claimed" || slot.state === "completed") {
      throw new TokenPairError("already_claimed", "pairing token already claimed")
    }

    const reqCopy = new Uint8Array(reqBytes)
    const reqAad = reqCopy.subarray(0, REQ_AAD_LEN)
    const reqCt = reqCopy.subarray(REQ_AAD_LEN)
    const nonceJ = reqAad.subarray(34, 66)
    const ephJ = reqAad.subarray(66, 98)
    const psk = slot.psk.slice()
    let kReq: Uint8Array | undefined
    let pt: Uint8Array | undefined
    try {
      kReq = await deriveReqKey(psk, nonceJ, ephJ)
      pt = await aes128GcmOpen(kReq, reqAad, reqCt)
      if (pt.byteLength < MIN_ENROLL_REQ_BODY + SIG_LEN) {
        throw new TokenPairError("invalid_frame", "truncated TokenReq plaintext")
      }
      const bodyEnd = pt.byteLength - SIG_LEN
      const body = pt.subarray(0, bodyEnd)
      const sig = pt.subarray(bodyEnd)
      const req = decodeEnrollReqBody(body)
      const sigMsg = await joinerSigMsg(reqAad, body)
      const ok = await verifyEd25519Strict(req.ed25519Pub, sigMsg, sig)
      sigMsg.fill(0)
      if (!ok) throw new TokenPairError("bad_signature", "invalid joiner_sig")
      await x25519CheckPeer(ephJ)

      // Re-check slot state after async WebCrypto awaits to prevent concurrent double-claim.
      const cur = this.#slots[foundIdx]
      if (!cur || !cur.occupied || cur.gen !== gen) {
        throw new TokenPairError("not_found", "pairing token removed during verification")
      }
      checkExpiry(cur, now())
      if (cur.state !== "pending") {
        throw new TokenPairError("already_claimed", "pairing token already claimed")
      }
      cur.ephJ.set(ephJ)
      cur.reqFrame = reqCopy
      cur.state = "claimed"
      return { id: { slot: foundIdx, gen }, req }
    } finally {
      psk.fill(0)
      kReq?.fill(0)
      pt?.fill(0)
    }
  }

  /** Builds the encrypted, forward-secret, host-signed `TokenResp` and completes `id`. */
  async respond(
    id: TokenPairId,
    serverKey: Identity | Uint8Array,
    resp: EnrollResp,
    options?: TokenTableRespondOptions,
  ): Promise<Uint8Array> {
    const slot = this.#validSlot(id)
    if (!slot) throw new TokenPairError("not_found", "unknown or stale TokenPairId")
    const now = operationClock(options?.nowMs)
    checkExpiry(slot, now())
    if (slot.state !== "claimed") {
      throw new TokenPairError("bad_state", `cannot respond in state ${slot.state}`)
    }
    const serverId = await resolveIdentity(serverKey)
    if (!ctEq(resp.serverPub, serverId.publicKey)) {
      throw new TokenPairError("identity_mismatch", "resp.serverPub does not match serverKey")
    }
    const nonceH = checkNonce32(options?.nonceH)
    const psk = slot.psk.slice()
    const ephJ = slot.ephJ.slice()
    const reqFrame = slot.reqFrame.slice()
    let dh: Uint8Array | undefined
    let kResp: Uint8Array | undefined
    let body: Uint8Array | undefined
    let pt: Uint8Array | undefined
    try {
      const eph = await x25519KeyPair(options?.ephHSeed)
      dh = await x25519Shared(eph.privateKey, ephJ)
      const respAad = new Uint8Array(RESP_AAD_LEN)
      respAad[0] = WIRE_VERSION
      respAad[1] = MSG_RESP
      respAad.set(nonceH, 2)
      respAad.set(eph.publicKey, 34)

      const th = await transcriptHash(reqFrame, respAad)
      kResp = await deriveRespKey(psk, dh, th)
      body = encodeEnrollRespBody(resp)
      const sigMsg = await hostSigMsg(th, body)
      const sig = await serverId.sign(sigMsg)
      sigMsg.fill(0)

      pt = concatBytes(body, sig)
      const ct = await aes128GcmSeal(kResp, respAad, pt)

      const cur = this.#validSlot(id)
      if (cur !== slot || cur.state !== "claimed") {
        throw new TokenPairError("bad_state", "slot changed while building TokenResp")
      }
      checkExpiry(cur, now())
      wipeSlot(cur)
      cur.state = "completed"
      return concatBytes(respAad, ct)
    } finally {
      nonceH.fill(0)
      psk.fill(0)
      ephJ.fill(0)
      reqFrame.fill(0)
      dh?.fill(0)
      kResp?.fill(0)
      body?.fill(0)
      pt?.fill(0)
    }
  }

  /** Cancels and wipes `id`. Returns `true` if `id` was present. */
  cancel(id: TokenPairId): boolean {
    const s = this.#validSlot(id)
    if (!s) return false
    wipeSlot(s)
    s.lookupHash.fill(0)
    s.occupied = false
    s.gen = 0
    return true
  }

  /** Wipes and removes every slot in the table. */
  wipe(): void {
    for (const s of this.#slots) {
      if (s.occupied) {
        wipeSlot(s)
        s.lookupHash.fill(0)
        s.occupied = false
        s.gen = 0
      }
    }
  }
}
