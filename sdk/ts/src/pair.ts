import {
  BP_ERR_AUTH,
  BP_ERR_BAD_STATE,
  BP_ERR_BUF_TOO_SMALL,
  BP_ERR_BURNED,
  BP_ERR_BUSY,
  BP_ERR_CLAIMED,
  BP_ERR_EXPIRED,
  BP_ERR_FULL,
  BP_ERR_IDENTITY,
  BP_ERR_INVALID,
  BP_ERR_INVALID_FORMAT,
  BP_ERR_NOT_FOUND,
  BP_ERR_OVERFLOW,
  BP_OK,
  loadBloodP2p,
  slicePtr,
  type BloodP2pSymbols,
} from "./ffi.ts"

const enc = new TextEncoder()
const dec = new TextDecoder()

export const PAIR_ALPN = "opencode-pair/1"
export const PAIR_DEFAULT_TTL_NS = 300_000_000_000n
export const PAIR_DEFAULT_BUCKET_SECS = 21_600n

export type JoinerState =
  | "awaiting-host-hello"
  | "awaiting-host-confirm"
  | "confirmed"
  | "awaiting-enroll-resp"
  | "completed"
  | "failed"

export type HostState =
  | "pending"
  | "claimed"
  | "confirmed"
  | "enroll-received"
  | "completed"
  | "burned"
  | "expired"

const JOINER_STATES: readonly JoinerState[] = [
  "awaiting-host-hello",
  "awaiting-host-confirm",
  "confirmed",
  "awaiting-enroll-resp",
  "completed",
  "failed",
]

const HOST_STATES: readonly HostState[] = [
  "pending",
  "claimed",
  "confirmed",
  "enroll-received",
  "completed",
  "burned",
  "expired",
]

const ERR_NAMES: Readonly<Record<number, string>> = {
  [BP_ERR_INVALID]: "invalid",
  [BP_ERR_BUF_TOO_SMALL]: "buf_too_small",
  [BP_ERR_BUSY]: "busy",
  [BP_ERR_FULL]: "full",
  [BP_ERR_BAD_STATE]: "bad_state",
  [BP_ERR_INVALID_FORMAT]: "invalid_format",
  [BP_ERR_OVERFLOW]: "overflow",
  [BP_ERR_NOT_FOUND]: "not_found",
  [BP_ERR_AUTH]: "auth",
  [BP_ERR_IDENTITY]: "identity_mismatch",
  [BP_ERR_EXPIRED]: "expired",
  [BP_ERR_BURNED]: "burned",
  [BP_ERR_CLAIMED]: "already_claimed",
}

export class PairError extends Error {
  readonly code: number
  readonly kind: string

  constructor(op: string, code: number) {
    const kind = ERR_NAMES[code] ?? `error_${code}`
    super(`${op} failed: ${kind} (${code})`)
    this.name = "PairError"
    this.code = code
    this.kind = kind
  }
}

function checkRc(op: string, rc: number): number {
  if (rc < 0) throw new PairError(op, rc)
  return rc
}

function defaultNowNs(): bigint {
  return process.hrtime.bigint()
}

export interface LookupKeyOptions {
  /** Argon2id memory cost in KiB (`0`/omitted = default `16384`, 16 MiB). */
  readonly memKib?: number
  /** Argon2id iteration count (`0`/omitted = default `2`). */
  readonly iterations?: number
  /** Argon2id parallelism (`0`/omitted = default `1`). */
  readonly parallelism?: number
  readonly libPath?: string
}

export interface LookupKey {
  readonly bucket: bigint
  /** Secret 32-byte Ed25519 lookup seed; call `wipe()` once no longer needed. */
  readonly seed: Uint8Array
  /** 32-byte Ed25519 lookup public key. */
  readonly publicKey: Uint8Array
  /** 32-byte domain-separated SHA-256 hash of `publicKey`. */
  readonly keyHash: Uint8Array
  wipe(): void
}

export interface EnrollReq {
  readonly ed25519Pub: Uint8Array
  readonly role: string
  readonly name: string
  readonly platform: string
}

export interface EnrollResp {
  readonly serverPub: Uint8Array
  readonly deviceId: string
  readonly assignedName: string
  readonly relayUrls: readonly string[]
  /** Optional human-readable server/host name (UTF-8, `<= 128` bytes, MAC-authenticated). */
  readonly serverName?: string
  /** Optional trailing versioned extension bytes (`<= 1024` bytes, MAC-authenticated). */
  readonly ext?: Uint8Array
}

export interface JoinerStartOptions {
  readonly code: string
  readonly lookupPub: Uint8Array
  readonly joinerPub: Uint8Array
  readonly hostPub: Uint8Array
  /** Optional 64 uniform random bytes for ephemeral scalar `x` (defaults to CSPRNG). */
  readonly xRand64?: Uint8Array
  /** Optional 32-byte nonce (defaults to CSPRNG). */
  readonly nonceA?: Uint8Array
  readonly libPath?: string
}

export interface TableInsertOptions {
  readonly code: string
  readonly lookupPub: Uint8Array
  readonly hostPub: Uint8Array
  /** Session TTL in nanoseconds (`0n`/omitted = default 5 minutes). */
  readonly ttlNs?: bigint
  readonly nowNs?: bigint
}

export interface ClaimHelloOptions {
  /** Optional 64 uniform random bytes for ephemeral scalar `y` (defaults to CSPRNG). */
  readonly yRand64?: Uint8Array
  /** Optional 32-byte nonce (defaults to CSPRNG). */
  readonly nonceB?: Uint8Array
  readonly nowNs?: bigint
}

function encodeEnrollReq(req: EnrollReq): Uint8Array {
  if (req.ed25519Pub.byteLength !== 32) throw new RangeError("ed25519Pub must be 32 bytes")
  const role = enc.encode(req.role)
  const name = enc.encode(req.name)
  const platform = enc.encode(req.platform)
  const out = new Uint8Array(32 + 6 + role.byteLength + name.byteLength + platform.byteLength)
  const view = new DataView(out.buffer)
  out.set(req.ed25519Pub, 0)
  let pos = 32
  for (const s of [role, name, platform]) {
    if (s.byteLength > 0xffff) throw new RangeError("enrollment field exceeds 65535 bytes")
    view.setUint16(pos, s.byteLength, true)
    out.set(s, pos + 2)
    pos += 2 + s.byteLength
  }
  return out
}

function readU16Str(buf: Uint8Array, view: DataView, at: number, end: number): [string, number] {
  if (at + 2 > end) throw new RangeError("truncated u16 string")
  const len = view.getUint16(at, true)
  if (at + 2 + len > end) throw new RangeError("truncated u16 string body")
  return [dec.decode(buf.subarray(at + 2, at + 2 + len)), at + 2 + len]
}

function decodeEnrollReq(buf: Uint8Array, len: number): EnrollReq {
  const view = new DataView(buf.buffer, buf.byteOffset, len)
  const ed25519Pub = buf.slice(0, 32)
  const [role, p1] = readU16Str(buf, view, 32, len)
  const [name, p2] = readU16Str(buf, view, p1, len)
  const [platform] = readU16Str(buf, view, p2, len)
  return { ed25519Pub, role, name, platform }
}

function encodeEnrollResp(resp: EnrollResp): Uint8Array {
  if (resp.serverPub.byteLength !== 32) throw new RangeError("serverPub must be 32 bytes")
  const deviceId = enc.encode(resp.deviceId)
  const assignedName = enc.encode(resp.assignedName)
  const urls = resp.relayUrls.map((u) => enc.encode(u))
  const serverName = resp.serverName ? enc.encode(resp.serverName) : undefined
  const ext = resp.ext && resp.ext.byteLength > 0 ? resp.ext : undefined
  if (serverName && serverName.byteLength > 128) throw new RangeError("serverName exceeds 128 UTF-8 bytes")
  if (ext && ext.byteLength > 1024) throw new RangeError("ext exceeds 1024 bytes")
  const hasTail = (serverName !== undefined && serverName.byteLength > 0) || ext !== undefined
  let total = 32 + 2 + deviceId.byteLength + 2 + assignedName.byteLength + 2
  for (const u of urls) total += 2 + u.byteLength
  if (hasTail) {
    total += 2 + (serverName?.byteLength ?? 0)
    if (ext) total += 2 + ext.byteLength
  }
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  out.set(resp.serverPub, 0)
  let pos = 32
  for (const s of [deviceId, assignedName]) {
    if (s.byteLength > 0xffff) throw new RangeError("enrollment field exceeds 65535 bytes")
    view.setUint16(pos, s.byteLength, true)
    out.set(s, pos + 2)
    pos += 2 + s.byteLength
  }
  view.setUint16(pos, urls.length, true)
  pos += 2
  for (const u of urls) {
    if (u.byteLength > 0xffff) throw new RangeError("relay URL exceeds 65535 bytes")
    view.setUint16(pos, u.byteLength, true)
    out.set(u, pos + 2)
    pos += 2 + u.byteLength
  }
  if (hasTail) {
    const snLen = serverName?.byteLength ?? 0
    view.setUint16(pos, snLen, true)
    if (serverName && snLen > 0) out.set(serverName, pos + 2)
    pos += 2 + snLen
    if (ext) {
      view.setUint16(pos, ext.byteLength, true)
      out.set(ext, pos + 2)
      pos += 2 + ext.byteLength
    }
  }
  return out
}

function decodeEnrollResp(buf: Uint8Array, len: number): EnrollResp {
  const view = new DataView(buf.buffer, buf.byteOffset, len)
  const serverPub = buf.slice(0, 32)
  const [deviceId, p1] = readU16Str(buf, view, 32, len)
  const [assignedName, p2] = readU16Str(buf, view, p1, len)
  const count = view.getUint16(p2, true)
  let pos = p2 + 2
  const relayUrls: string[] = []
  for (let i = 0; i < count; i++) {
    const [u, next] = readU16Str(buf, view, pos, len)
    relayUrls.push(u)
    pos = next
  }
  let serverName: string | undefined
  let ext: Uint8Array | undefined
  if (pos < len) {
    const [sn, next] = readU16Str(buf, view, pos, len)
    if (sn.length > 0) serverName = sn
    pos = next
  }
  if (pos < len) {
    if (pos + 2 > len) throw new RangeError("truncated ext length")
    const elen = view.getUint16(pos, true)
    if (pos + 2 + elen > len) throw new RangeError("truncated ext body")
    if (elen > 0) ext = buf.slice(pos + 2, pos + 2 + elen)
  }
  return {
    serverPub,
    deviceId,
    assignedName,
    relayUrls,
    ...(serverName !== undefined ? { serverName } : {}),
    ...(ext !== undefined ? { ext } : {}),
  }
}

/** Encodes 6 entropy bytes (defaults to CSPRNG) into a canonical four-word BIP-39 pairing code. */
export function encodePairCode(entropy?: Uint8Array, libPath?: string): string {
  const lib = loadBloodP2p(libPath)
  const owned = entropy === undefined
  const ent = entropy ?? crypto.getRandomValues(new Uint8Array(6))
  const out = new Uint8Array(64)
  try {
    const n = checkRc("bp_pair_code_encode", lib.bp_pair_code_encode(slicePtr(ent), BigInt(ent.byteLength), slicePtr(out), 64n))
    return dec.decode(out.subarray(0, n))
  } finally {
    if (owned) ent.fill(0)
    out.fill(0)
  }
}

/** Parses and normalizes a four-word BIP-39 pairing code (or `/auth/connect/<code>` URL). */
export function parsePairCode(input: string, libPath?: string): string {
  const lib = loadBloodP2p(libPath)
  const raw = enc.encode(input)
  const out = new Uint8Array(64)
  try {
    const n = checkRc("bp_pair_code_parse", lib.bp_pair_code_parse(slicePtr(raw), BigInt(raw.byteLength), slicePtr(out), 64n))
    return dec.decode(out.subarray(0, n))
  } finally {
    raw.fill(0)
    out.fill(0)
  }
}

/** Returns the 32-byte domain-separated SHA-256 hash of a normalized four-word code. */
export function hashPairCode(code: string, libPath?: string): Uint8Array {
  const lib = loadBloodP2p(libPath)
  const raw = enc.encode(code)
  const out = new Uint8Array(32)
  try {
    checkRc("bp_pair_code_hash", lib.bp_pair_code_hash(slicePtr(raw), BigInt(raw.byteLength), slicePtr(out), 32n))
    return out
  } finally {
    raw.fill(0)
  }
}

/** Returns `[cur, prev, next]` UTC rendezvous buckets (default 6-hour width). */
export function lookupBuckets(
  unixSecs: number | bigint = Math.floor(Date.now() / 1000),
  bucketSecs: number | bigint = 0n,
  libPath?: string,
): [bigint, bigint, bigint] {
  const lib = loadBloodP2p(libPath)
  const out = new Uint8Array(24)
  checkRc("bp_pair_lookup_buckets", lib.bp_pair_lookup_buckets(BigInt(unixSecs), BigInt(bucketSecs), slicePtr(out), 24n))
  const view = new DataView(out.buffer)
  return [view.getBigUint64(0, true), view.getBigUint64(8, true), view.getBigUint64(16, true)]
}

/** Derives the RFC 9106 Argon2id Ed25519 rendezvous lookup keypair and `keyHash` for `bucket`. */
export function deriveLookupKey(
  code: string,
  bucket: number | bigint,
  options?: LookupKeyOptions,
): LookupKey {
  const lib = loadBloodP2p(options?.libPath)
  const raw = enc.encode(code)
  const out = new Uint8Array(96)
  const b = BigInt(bucket)
  try {
    checkRc(
      "bp_pair_derive_lookup_key",
      lib.bp_pair_derive_lookup_key(
        slicePtr(raw),
        BigInt(raw.byteLength),
        b,
        options?.memKib ?? 0,
        options?.iterations ?? 0,
        options?.parallelism ?? 0,
        slicePtr(out),
        96n,
      ),
    )
    const seed = out.slice(0, 32)
    const publicKey = out.slice(32, 64)
    const keyHash = out.slice(64, 96)
    return {
      bucket: b,
      seed,
      publicKey,
      keyHash,
      wipe() {
        seed.fill(0)
      },
    }
  } finally {
    raw.fill(0)
    out.fill(0)
  }
}

/** Joiner-side (initiator, party A) `opencode-pair/1` SPAKE2 session. */
export class PairJoiner {
  private readonly lib: BloodP2pSymbols
  private handle: bigint

  private constructor(lib: BloodP2pSymbols, handle: bigint) {
    this.lib = lib
    this.handle = handle
  }

  static start(options: JoinerStartOptions): { joiner: PairJoiner; hello: Uint8Array } {
    const lib = loadBloodP2p(options.libPath)
    const code = enc.encode(options.code)
    const ownX = options.xRand64 === undefined
    const ownN = options.nonceA === undefined
    const xRand = options.xRand64 ?? crypto.getRandomValues(new Uint8Array(64))
    const nonceA = options.nonceA ?? crypto.getRandomValues(new Uint8Array(32))
    const out = new Uint8Array(106)
    try {
      const n = checkRc(
        "bp_pair_joiner_start",
        lib.bp_pair_joiner_start(
          slicePtr(code), BigInt(code.byteLength),
          slicePtr(options.lookupPub), BigInt(options.lookupPub.byteLength),
          slicePtr(options.joinerPub), BigInt(options.joinerPub.byteLength),
          slicePtr(options.hostPub), BigInt(options.hostPub.byteLength),
          slicePtr(xRand), BigInt(xRand.byteLength),
          slicePtr(nonceA), BigInt(nonceA.byteLength),
          slicePtr(out), 106n,
        ),
      )
      const handle = new DataView(out.buffer).getBigUint64(0, true)
      return { joiner: new PairJoiner(lib, handle), hello: out.slice(8, n) }
    } finally {
      code.fill(0)
      if (ownX) xRand.fill(0)
      if (ownN) nonceA.fill(0)
      out.fill(0)
    }
  }

  get state(): JoinerState {
    const rc = checkRc("bp_pair_joiner_state", this.lib.bp_pair_joiner_state(this.handle))
    return JOINER_STATES[rc] ?? "failed"
  }

  recvHello(remoteId: Uint8Array, helloFrame: Uint8Array): Uint8Array {
    const out = new Uint8Array(34)
    const n = checkRc(
      "bp_pair_joiner_recv_hello",
      this.lib.bp_pair_joiner_recv_hello(
        this.handle,
        slicePtr(remoteId), BigInt(remoteId.byteLength),
        slicePtr(helloFrame), BigInt(helloFrame.byteLength),
        slicePtr(out), 34n,
      ),
    )
    return n === out.byteLength ? out : out.slice(0, n)
  }

  recvConfirm(remoteId: Uint8Array, confirmFrame: Uint8Array): void {
    checkRc(
      "bp_pair_joiner_recv_confirm",
      this.lib.bp_pair_joiner_recv_confirm(
        this.handle,
        slicePtr(remoteId), BigInt(remoteId.byteLength),
        slicePtr(confirmFrame), BigInt(confirmFrame.byteLength),
      ),
    )
  }

  sendEnroll(req: EnrollReq): Uint8Array {
    const buf = encodeEnrollReq(req)
    const out = new Uint8Array(buf.byteLength + 34)
    const n = checkRc(
      "bp_pair_joiner_send_enroll",
      this.lib.bp_pair_joiner_send_enroll(
        this.handle,
        slicePtr(buf), BigInt(buf.byteLength),
        slicePtr(out), BigInt(out.byteLength),
      ),
    )
    return n === out.byteLength ? out : out.slice(0, n)
  }

  recvEnrollResp(remoteId: Uint8Array, respFrame: Uint8Array): EnrollResp {
    const out = new Uint8Array(Math.max(64, respFrame.byteLength))
    const n = checkRc(
      "bp_pair_joiner_recv_enroll_resp",
      this.lib.bp_pair_joiner_recv_enroll_resp(
        this.handle,
        slicePtr(remoteId), BigInt(remoteId.byteLength),
        slicePtr(respFrame), BigInt(respFrame.byteLength),
        slicePtr(out), BigInt(out.byteLength),
      ),
    )
    return decodeEnrollResp(out, n)
  }

  free(): void {
    if (this.handle === 0n) return
    const h = this.handle
    this.handle = 0n
    this.lib.bp_pair_joiner_free(h)
  }

  [Symbol.dispose](): void {
    this.free()
  }
}

/** Bounded, generation-stamped host-side (responder, party B) `PendingTable`. */
export class PairTable {
  private readonly lib: BloodP2pSymbols
  private handle: bigint

  constructor(maxActive = 8, libPath?: string) {
    this.lib = loadBloodP2p(libPath)
    const h = this.lib.bp_pair_table_new(maxActive)
    if (h === 0n) throw new PairError("bp_pair_table_new", BP_ERR_INVALID)
    this.handle = h
  }

  insert(options: TableInsertOptions): bigint {
    const code = enc.encode(options.code)
    const out = new Uint8Array(8)
    try {
      checkRc(
        "bp_pair_table_insert",
        this.lib.bp_pair_table_insert(
          this.handle,
          slicePtr(code), BigInt(code.byteLength),
          slicePtr(options.lookupPub), BigInt(options.lookupPub.byteLength),
          slicePtr(options.hostPub), BigInt(options.hostPub.byteLength),
          options.ttlNs ?? 0n,
          options.nowNs ?? defaultNowNs(),
          slicePtr(out), 8n,
        ),
      )
      return new DataView(out.buffer).getBigUint64(0, true)
    } finally {
      code.fill(0)
    }
  }

  claimHello(
    remoteId: Uint8Array,
    helloFrame: Uint8Array,
    options?: ClaimHelloOptions,
  ): { pairId: bigint; hostHello: Uint8Array } {
    const ownY = options?.yRand64 === undefined
    const ownN = options?.nonceB === undefined
    const yRand = options?.yRand64 ?? crypto.getRandomValues(new Uint8Array(64))
    const nonceB = options?.nonceB ?? crypto.getRandomValues(new Uint8Array(32))
    const out = new Uint8Array(74)
    try {
      const n = checkRc(
        "bp_pair_table_claim_hello",
        this.lib.bp_pair_table_claim_hello(
          this.handle,
          slicePtr(remoteId), BigInt(remoteId.byteLength),
          slicePtr(helloFrame), BigInt(helloFrame.byteLength),
          slicePtr(yRand), BigInt(yRand.byteLength),
          slicePtr(nonceB), BigInt(nonceB.byteLength),
          options?.nowNs ?? defaultNowNs(),
          slicePtr(out), 74n,
        ),
      )
      const pairId = new DataView(out.buffer).getBigUint64(0, true)
      return { pairId, hostHello: out.slice(8, n) }
    } finally {
      if (ownY) yRand.fill(0)
      if (ownN) nonceB.fill(0)
      out.fill(0)
    }
  }

  recvConfirm(pairId: bigint, remoteId: Uint8Array, confirmFrame: Uint8Array, nowNs = defaultNowNs()): Uint8Array {
    const out = new Uint8Array(34)
    const n = checkRc(
      "bp_pair_table_recv_confirm",
      this.lib.bp_pair_table_recv_confirm(
        this.handle,
        pairId,
        slicePtr(remoteId), BigInt(remoteId.byteLength),
        slicePtr(confirmFrame), BigInt(confirmFrame.byteLength),
        nowNs,
        slicePtr(out), 34n,
      ),
    )
    return n === out.byteLength ? out : out.slice(0, n)
  }

  recvEnroll(pairId: bigint, remoteId: Uint8Array, enrollFrame: Uint8Array, nowNs = defaultNowNs()): EnrollReq {
    const out = new Uint8Array(Math.max(64, enrollFrame.byteLength))
    const n = checkRc(
      "bp_pair_table_recv_enroll",
      this.lib.bp_pair_table_recv_enroll(
        this.handle,
        pairId,
        slicePtr(remoteId), BigInt(remoteId.byteLength),
        slicePtr(enrollFrame), BigInt(enrollFrame.byteLength),
        nowNs,
        slicePtr(out), BigInt(out.byteLength),
      ),
    )
    return decodeEnrollReq(out, n)
  }

  sendEnrollResp(pairId: bigint, resp: EnrollResp, nowNs = defaultNowNs()): Uint8Array {
    const buf = encodeEnrollResp(resp)
    const out = new Uint8Array(buf.byteLength + 34)
    const n = checkRc(
      "bp_pair_table_send_enroll_resp",
      this.lib.bp_pair_table_send_enroll_resp(
        this.handle,
        pairId,
        slicePtr(buf), BigInt(buf.byteLength),
        nowNs,
        slicePtr(out), BigInt(out.byteLength),
      ),
    )
    return n === out.byteLength ? out : out.slice(0, n)
  }

  state(pairId: bigint): HostState {
    const rc = checkRc("bp_pair_table_state", this.lib.bp_pair_table_state(this.handle, pairId))
    return HOST_STATES[rc] ?? "burned"
  }

  cancel(pairId: bigint): boolean {
    const rc = this.lib.bp_pair_table_cancel(this.handle, pairId)
    if (rc === BP_OK) return true
    if (rc === BP_ERR_NOT_FOUND) return false
    throw new PairError("bp_pair_table_cancel", rc)
  }

  prune(nowNs = defaultNowNs()): number {
    return checkRc("bp_pair_table_prune", this.lib.bp_pair_table_prune(this.handle, nowNs))
  }

  free(): void {
    if (this.handle === 0n) return
    const h = this.handle
    this.handle = 0n
    this.lib.bp_pair_table_free(h)
  }

  [Symbol.dispose](): void {
    this.free()
  }
}
