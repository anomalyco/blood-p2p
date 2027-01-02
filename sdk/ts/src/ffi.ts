import { FFIType, dlopen, ptr, suffix, type Pointer } from "bun:ffi"
import { existsSync } from "node:fs"
import { createRequire } from "node:module"
import { fileURLToPath } from "node:url"
import {
  CONN_PHASES,
  PATH_MODES,
  isValidProtocol,
  type CloseReasonCode,
  type ConnPhase,
  type PathMode,
} from "./types.ts"

export const BP_VERSION = 0x0003_0100
export const BP_NO_DEADLINE = 0xffff_ffff_ffff_ffffn

export const BP_OK = 0
export const BP_VALID = 1
export const BP_ERR_INVALID = -1
export const BP_ERR_BUF_TOO_SMALL = -2
export const BP_ERR_BUSY = -3
export const BP_ERR_FULL = -4
export const BP_ERR_WOULD_BLOCK = -5
export const BP_ERR_CLOSED = -6
export const BP_ERR_BAD_STATE = -7
export const BP_ERR_INVALID_FORMAT = -8
export const BP_ERR_OVERFLOW = -9
export const BP_ERR_INTERNAL = -10
export const BP_ERR_NOT_FOUND = -11
export const BP_ERR_AUTH = -12
export const BP_ERR_IDENTITY = -13

export const BP_CAND_HOST = 0
export const BP_CAND_SRFLX = 1
export const BP_CAND_PRFLX = 2
export const BP_CAND_RELAY = 3

export const BP_CFG_MAX_TX_BYTES = 1
export const BP_CFG_MAX_RX_BYTES = 2
export const BP_CFG_MAX_STREAM_TX_BYTES = 3
export const BP_CFG_MAX_STREAM_RX_BYTES = 4
export const BP_CFG_MAX_STREAMS = 5
export const BP_CFG_DRAIN_TIMEOUT_MS = 6
export const BP_CFG_IDLE_TIMEOUT_MS = 7
export const BP_CFG_REQUIRE_DTLS_COOKIE = 8
export const BP_CFG_DTLS_MTU = 9
export const BP_CFG_DATA_CHANNEL_LABEL = 10
export const BP_CFG_PROBE_INTERVAL_MS = 11
export const BP_CFG_MIN_SWITCH_DWELL_MS = 12
export const BP_CFG_FAILOVER_MISSES = 13
export const BP_CFG_CLOCK_JUMP_THRESHOLD_MS = 14
export const BP_CFG_HYSTERESIS_MS = 15
export const BP_CFG_LAN_PREFER_MS = 16
export const BP_CFG_PROTOCOL = 17
export const BP_CFG_MANUAL_RX_CREDIT = 18

export const BP_STATS_LEN = 82
export const BP_DESCRIBE_MAX_LEN = 97
export const BP_PAIR_TOKEN_BYTES = 16
export const BP_PAIR_KEYS_LEN = 96
export const BP_PAIR_JOINER_START_MAX_LEN = 16_809
export const BP_PAIR_ENROLL_RESP_MAX_LEN = 13_741

export const BP_ACT_SEND_UDP = 1
export const BP_ACT_SEND_RELAY = 2
export const BP_ACT_EVENT_CONNECTED = 3
export const BP_ACT_EVENT_PATH_CHANGED = 4
export const BP_ACT_EVENT_FRAME = 5
export const BP_ACT_EVENT_HALF_CLOSED = 6
export const BP_ACT_EVENT_CLOSED = 7
export const BP_ACT_EVENT_NEED_ICE_RESTART = 8
export const BP_ACT_SEND_SIGNAL = 9
export const BP_ACT_EVENT_STREAM_OPENED = 10
export const BP_ACT_EVENT_STREAM_HALF_CLOSED = 11
export const BP_ACT_EVENT_STREAM_RESET = 12

export const BP_POLL_HDR_LEN = 7
export const BP_SEND_HDR_LEN = 6

const U64 = FFIType.u64
const U32 = FFIType.u32
const U16 = FFIType.u16
const U8 = FFIType.u8
const I32 = FFIType.i32
const PTR = FFIType.ptr

const SYMBOLS = {
  bp_version: { args: [], returns: U32 },
  bp_engine_new: { args: [U32], returns: U64 },
  bp_engine_free: { args: [U64], returns: I32 },
  bp_conn_new: { args: [U64, U32, U32, PTR, U64, U64, U64], returns: U64 },
  bp_conn_new_ex: { args: [U64, U32, U32, PTR, U64, PTR, U64, PTR, U64, U64, U64], returns: U64 },
  bp_conn_free: { args: [U64, U64], returns: I32 },
  bp_conn_add_candidate: { args: [U64, U64, U32, U16, U8, U64], returns: I32 },
  bp_conn_add_candidate_ex: { args: [U64, U64, PTR, U64, U16, U8, PTR, U64, U16, U64], returns: I32 },
  bp_conn_replace_local_candidates: { args: [U64, U64, PTR, U64, U64], returns: I32 },
  bp_conn_create_offer: { args: [U64, U64, U64, PTR, U64], returns: I32 },
  bp_conn_on_offer: { args: [U64, U64, PTR, U64, U64, PTR, U64], returns: I32 },
  bp_conn_on_answer: { args: [U64, U64, PTR, U64, U64], returns: I32 },
  bp_conn_on_remote_candidate: { args: [U64, U64, PTR, U64, U64], returns: I32 },
  bp_conn_on_network_change: { args: [U64, U64, PTR, U64, PTR, U64, U64, U64, PTR, U64], returns: I32 },
  bp_conn_set_relay_ready: { args: [U64, U64, U32, U64], returns: I32 },
  bp_conn_set_relay_limits: { args: [U64, U64, U64, U64, U32, U32, U64], returns: I32 },
  bp_conn_on_relay_bp: { args: [U64, U64, U8, U32, U64], returns: I32 },
  bp_conn_on_relay_rate_limited: { args: [U64, U64, U64], returns: I32 },
  bp_conn_update_relay: { args: [U64, U64, U32, U64], returns: I32 },
  bp_conn_on_udp_v4: { args: [U64, U64, U32, U16, U32, U16, PTR, U64, U64], returns: I32 },
  bp_conn_on_udp_v6: { args: [U64, U64, PTR, U64, U16, PTR, U64, U16, PTR, U64, U64], returns: I32 },
  bp_conn_on_relay: { args: [U64, U64, PTR, U64, U64], returns: I32 },
  bp_conn_open_stream: { args: [U64, U64], returns: I32 },
  bp_conn_close_stream: { args: [U64, U64, U16, U64], returns: I32 },
  bp_conn_reset_stream: { args: [U64, U64, U16, U16, U64], returns: I32 },
  bp_conn_stream_rx_consumed: { args: [U64, U64, U16, U64, U64], returns: I32 },
  bp_conn_send: { args: [U64, U64, U16, PTR, U64, U64], returns: I32 },
  bp_conn_send_batch: { args: [U64, U64, PTR, U64, U64], returns: I32 },
  bp_conn_poll_batch: { args: [U64, U64, PTR, U64], returns: I32 },
  bp_conn_on_timer: { args: [U64, U64, U64], returns: I32 },
  bp_conn_next_deadline_ns: { args: [U64, U64], returns: U64 },
  bp_conn_close: { args: [U64, U64, U64], returns: I32 },
  bp_conn_abort: { args: [U64, U64, U8], returns: I32 },
  bp_conn_phase: { args: [U64, U64], returns: I32 },
  bp_conn_stats: { args: [U64, U64, PTR, U64], returns: I32 },
  bp_conn_describe: { args: [U64, U64, PTR, U64], returns: I32 },
  bp_accept_new: { args: [PTR, U64], returns: U64 },
  bp_accept_free: { args: [U64], returns: I32 },
  bp_accept_admit: { args: [U64, PTR, U64, U64, U64, PTR, U64], returns: I32 },
  bp_accept_release: { args: [U64, U64], returns: I32 },
  bp_accept_evict: { args: [U64, U64], returns: I32 },
  bp_accept_pending: { args: [U64, PTR, U64], returns: I32 },
  bp_pair_token_parse: { args: [PTR, U64, PTR, U64], returns: I32 },
  bp_pair_token_derive: { args: [PTR, U64, PTR, U64], returns: I32 },
  bp_pair_record_verify: { args: [U8, PTR, U64, U64, U8, PTR, U64, PTR, U64], returns: I32 },
  bp_pair_joiner_start: { args: [PTR, U64, PTR, U64, PTR, U64, PTR, U64, PTR, U64, PTR, U64, PTR, U64], returns: I32 },
  bp_pair_joiner_finish: { args: [U64, PTR, U64, PTR, U64, PTR, U64], returns: I32 },
  bp_pair_joiner_free: { args: [U64], returns: I32 },
  bp_ep_new: { args: [PTR, U64, PTR, U64, PTR, U64, U64, U64], returns: U64 },
  bp_ep_free: { args: [U64], returns: I32 },
  bp_ep_identity: { args: [U64, PTR, U64], returns: I32 },
  bp_ep_reseed: { args: [U64, PTR, U64], returns: I32 },
  bp_ep_set_relays: { args: [U64, PTR, U64, U64], returns: I32 },
  bp_ep_set_local_addrs: { args: [U64, PTR, U64, PTR, U64, U64], returns: I32 },
  bp_ep_refresh_network: { args: [U64, U32, U64], returns: I32 },
  bp_ep_on_udp: { args: [U64, PTR, U64, PTR, U64, U64], returns: I32 },
  bp_ep_on_ws_open: { args: [U64, U32, U64], returns: I32 },
  bp_ep_on_ws_text: { args: [U64, U32, PTR, U64, U64], returns: I32 },
  bp_ep_on_ws_bin: { args: [U64, U32, PTR, U64, U64], returns: I32 },
  bp_ep_on_ws_closed: { args: [U64, U32, U16, PTR, U64, U64], returns: I32 },
  bp_ep_connect: { args: [U64, PTR, U64, PTR, U64, PTR, U64, PTR, U64, U64, U64, U64, PTR, U64], returns: I32 },
  bp_ep_disconnect: { args: [U64, U64, U8, U32, U64], returns: I32 },
  bp_ep_conn_describe: { args: [U64, U64, PTR, U64], returns: I32 },
  bp_ep_stream_open: { args: [U64, U64], returns: I32 },
  bp_ep_stream_send: { args: [U64, U64, U16, PTR, U64, U64], returns: I32 },
  bp_ep_stream_close: { args: [U64, U64, U16, U64], returns: I32 },
  bp_ep_stream_reset: { args: [U64, U64, U16, U16, U64], returns: I32 },
  bp_ep_stream_credit: { args: [U64, U64, U16, U64, U64], returns: I32 },
  bp_ep_pair_lookup: { args: [U64, PTR, U64, U64, U64, PTR, U64], returns: I32 },
  bp_ep_pair_start: { args: [U64, PTR, U64, PTR, U64, PTR, U64, PTR, U64, U64, U64, U64, PTR, U64], returns: I32 },
  bp_ep_pair_cancel: { args: [U64, U64, U64], returns: I32 },
  bp_ep_tick: { args: [U64, U64], returns: I32 },
  bp_ep_poll: { args: [U64, PTR, U64], returns: I32 },
  bp_ep_next_deadline_ns: { args: [U64], returns: U64 },
  blood_thread_enter: { args: [], returns: I32 },
  blood_last_trap_code: { args: [], returns: I32 },
} as const

export type BloodP2pSymbols = ReturnType<typeof dlopen<typeof SYMBOLS>>["symbols"]

const libCache = new Map<string, BloodP2pSymbols>()
const require = createRequire(import.meta.url)
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()
const EMPTY = new Uint8Array(0)

/**
 * Resolves `libblood_p2p.{so,dylib}` / `blood_p2p.dll` from the matching
 * `@anomaly/p2p-<platform>-<arch>` optional package, falling back to the
 * in-repo `.build/` directory for local development.
 */
export function defaultLibPath(): string {
  const file = process.platform === "win32" ? "blood_p2p.dll" : `libblood_p2p.${suffix}`
  const pkg = `@anomaly/p2p-${process.platform}-${process.arch}`
  const specifier = `${pkg}/${file}`
  const tried: string[] = []

  try {
    const pkgLib = require.resolve(specifier)
    if (existsSync(pkgLib)) return pkgLib
    tried.push(`${pkgLib} (missing)`)
  } catch {
    tried.push(`${specifier} (package not installed)`)
  }

  const repoBuild = fileURLToPath(new URL(`../../../.build/${file}`, import.meta.url))
  if (existsSync(repoBuild)) return repoBuild
  tried.push(`${repoBuild} (missing)`)

  throw new Error(
    `Could not find native blood-p2p library for ${process.platform}-${process.arch}.\n` +
      `Tried:\n${tried.map((t) => `  - ${t}`).join("\n")}\n` +
      `Reinstall @anomaly/p2p with optional dependencies enabled (expected ${pkg}), ` +
      `or set BLOOD_P2P_LIB (or pass libPath) to a built ${file}.`,
  )
}

/** Loads and caches `libblood_p2p.{so,dylib,dll}`, verifying the ABI version. */
export function loadBloodP2p(libPath?: string): BloodP2pSymbols {
  const envPath = process.env.BLOOD_P2P_LIB || undefined
  const resolved = libPath ?? envPath ?? defaultLibPath()
  const cached = libCache.get(resolved)
  if (cached) return cached
  const lib = dlopen(resolved, SYMBOLS)
  lib.symbols.blood_thread_enter()
  const ver = lib.symbols.bp_version()
  assertNoTrap(lib.symbols, "bp_version")
  if (ver !== BP_VERSION) {
    throw new Error(`blood_p2p ABI mismatch: expected 0x${BP_VERSION.toString(16)}, got 0x${ver.toString(16)}`)
  }
  libCache.set(resolved, lib.symbols)
  return lib.symbols
}

/**
 * Throws if the most recent native `blood_p2p` FFI call on this thread trapped.
 * Native Blood cdylib exports return `0` on trap, which collides with `BP_OK` (`0`).
 */
export function assertNoTrap(lib: BloodP2pSymbols, fnName: string): void {
  const code = lib.blood_last_trap_code()
  if (code !== 0) {
    throw new Error(`blood_p2p native trap in ${fnName} (code ${code})`)
  }
}

/** Returns `ptr(buf)` or `null` for empty slices (`bun:ffi`'s `ptr()` throws on 0-length buffers). */
export function slicePtr(buf: Uint8Array): Pointer | null {
  return buf.byteLength === 0 ? null : ptr(buf)
}

/** Zero-allocation dotted-quad IPv4 parser returning big-endian `u32`, or `null`. */
export function parseIpv4Be(ip: string): number | null {
  let acc = 0
  let octet = 0
  let digits = 0
  let parts = 0
  for (let i = 0; i <= ip.length; i++) {
    const ch = i === ip.length ? 46 : ip.charCodeAt(i)
    if (ch >= 48 && ch <= 57) {
      octet = octet * 10 + (ch - 48)
      if (octet > 255) return null
      digits++
      if (digits > 3) return null
    } else if (ch === 46) {
      if (digits === 0 || parts >= 4) return null
      acc = (acc << 8) | octet
      octet = 0
      digits = 0
      parts++
    } else {
      return null
    }
  }
  return parts === 4 ? acc >>> 0 : null
}

/** Converts a big-endian IPv4 `u32` into a 4-byte `Uint8Array`. */
export function ipv4BeToBytes(ipBe: number): Uint8Array {
  const u = ipBe >>> 0
  return new Uint8Array([(u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff])
}

let lastIpBe = -1
let lastIpStr = ""

/** Formats a big-endian IPv4 `u32` with a 1-entry cache for the UDP send hot loop. */
export function formatIpv4Be(ipBe: number): string {
  const u = ipBe >>> 0
  if (u === lastIpBe) return lastIpStr
  const s = `${(u >>> 24) & 0xff}.${(u >>> 16) & 0xff}.${(u >>> 8) & 0xff}.${u & 0xff}`
  lastIpBe = u
  lastIpStr = s
  return s
}

/** Parses an RFC 4291 IPv6 literal (stripping optional `%scope`) into 16 bytes, or `null`. */
export function parseIpv6(ip: string): Uint8Array | null {
  const pct = ip.indexOf("%")
  const s = pct >= 0 ? ip.slice(0, pct) : ip
  if (!s.includes(":")) return null
  const halves = s.split("::")
  if (halves.length > 2) return null

  const parseSide = (part: string): number[] | null => {
    if (part === "") return []
    const tokens = part.split(":")
    const groups: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null
        const v4 = parseIpv4Be(tok)
        if (v4 === null) return null
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff)
      } else {
        if (tok.length < 1 || tok.length > 4 || !/^[0-9a-fA-F]+$/.test(tok)) return null
        groups.push(parseInt(tok, 16))
      }
    }
    return groups
  }

  const left = parseSide(halves[0]!)
  if (left === null) return null
  let groups: number[]
  if (halves.length === 1) {
    if (left.length !== 8) return null
    groups = left
  } else {
    const right = parseSide(halves[1]!)
    if (right === null || left.length + right.length >= 8) return null
    const zeros = 8 - left.length - right.length
    groups = [...left, ...new Array<number>(zeros).fill(0), ...right]
  }
  const out = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i]! >>> 8) & 0xff
    out[i * 2 + 1] = groups[i]! & 0xff
  }
  return out
}

/** Formats a 16-byte IPv6 address in canonical RFC 5952 compressed lowercase form. */
export function formatIpv6(bytes: Uint8Array): string {
  if (bytes.byteLength !== 16) throw new RangeError("IPv6 address must be 16 bytes")
  const g: number[] = new Array(8)
  for (let i = 0; i < 8; i++) g[i] = (bytes[i * 2]! << 8) | bytes[i * 2 + 1]!
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (g[i] === 0) {
      if (curStart < 0) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  if (bestLen < 2) return g.map((x) => x.toString(16)).join(":")
  const left = g.slice(0, bestStart).map((x) => x.toString(16)).join(":")
  const right = g.slice(bestStart + bestLen).map((x) => x.toString(16)).join(":")
  return `${left}::${right}`
}

/** Optional `P2pConfig` knobs passed to `bp_conn_new_ex`. */
export interface ConnConfig {
  readonly maxTxBytes?: number
  readonly maxRxBytes?: number
  readonly maxStreamTxBytes?: number
  readonly maxStreamRxBytes?: number
  readonly maxStreams?: number
  readonly drainTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly requireDtlsCookie?: boolean
  readonly dtlsMtu?: number
  readonly dataChannelLabel?: string
  readonly probeIntervalMs?: number
  readonly minSwitchDwellMs?: number
  readonly failoverMisses?: number
  readonly clockJumpThresholdMs?: number
  readonly hysteresisMs?: number
  readonly lanPreferMs?: number
  /** Optional authenticated protocol/ALPN identifier (`1..=64` printable ASCII `0x21..=0x7e`). */
  readonly protocol?: string
  /** Enable explicit per-stream RX credit replenishment via `bp_conn_stream_rx_consumed`. */
  readonly manualRxCredit?: boolean
}

/** Configuration for `bp_accept_new` (mirrors `p2p_conn.AcceptConfig`). */
export interface AcceptPoolConfig {
  /** Per-protocol pending handshake caps (e.g. `{ "opencode-pair-token/2": 16, "opencode-http/1": 128 }`). */
  readonly budgets: Readonly<Record<string, number>>
  /** Global pending handshake cap across all protocols (default `256`). */
  readonly maxTotal?: number
  /** Per-source (peer Ed25519 key) pending cap; `0` disables (default `8`). */
  readonly maxPerSource?: number
  /** Pre-handshake reservation TTL in milliseconds (default `15000`). */
  readonly ttlMs?: number
}

/** Encodes `AcceptPoolConfig` into `bp_accept_new`'s binary format (empty = OpenCode defaults). */
export function encodeAcceptConfig(cfg?: AcceptPoolConfig | true | "opencode"): Uint8Array {
  if (!cfg || cfg === true || cfg === "opencode") return EMPTY
  const maxTotal = cfg.maxTotal ?? 256
  const maxPerSource = cfg.maxPerSource ?? 8
  const ttlMs = cfg.ttlMs ?? 15_000
  for (const [name, v] of [["maxTotal", maxTotal], ["maxPerSource", maxPerSource], ["ttlMs", ttlMs]] as const) {
    if (!Number.isSafeInteger(v) || v < 0) throw new RangeError(`invalid acceptPool.${name}`)
  }
  const entries = Object.entries(cfg.budgets)
  if (entries.length > 1024) throw new RangeError("acceptPool.budgets exceeds 1024 entries")
  const encoded: Array<[Uint8Array, number]> = []
  let total = 26
  for (const [proto, cap] of entries) {
    if (!isValidProtocol(proto)) throw new RangeError(`invalid protocol "${proto}" in acceptPool.budgets`)
    if (!Number.isSafeInteger(cap) || cap < 0) throw new RangeError(`invalid budget for "${proto}"`)
    const b = textEncoder.encode(proto)
    encoded.push([b, cap])
    total += 2 + b.byteLength + 8
  }
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  view.setBigUint64(0, BigInt(maxTotal), true)
  view.setBigUint64(8, BigInt(maxPerSource), true)
  view.setBigUint64(16, BigInt(ttlMs), true)
  view.setUint16(24, encoded.length, true)
  let pos = 26
  for (const [b, cap] of encoded) {
    view.setUint16(pos, b.byteLength, true)
    out.set(b, pos + 2)
    view.setBigUint64(pos + 2 + b.byteLength, BigInt(cap), true)
    pos += 2 + b.byteLength + 8
  }
  return out
}

/** Encodes `ConnConfig` into `bp_conn_new_ex`'s `[tag: u8][len: u16_le][val]*` TLV buffer. */
export function encodeConnConfig(cfg?: ConnConfig): Uint8Array {
  if (!cfg) return EMPTY
  const parts: Uint8Array[] = []
  const pushU64 = (tag: number, val: number | undefined) => {
    if (val === undefined) return
    if (!Number.isSafeInteger(val) || val < 0) throw new RangeError(`invalid config value for tag ${tag}`)
    const b = new Uint8Array(11)
    const v = new DataView(b.buffer)
    b[0] = tag
    v.setUint16(1, 8, true)
    v.setBigUint64(3, BigInt(val), true)
    parts.push(b)
  }
  pushU64(BP_CFG_MAX_TX_BYTES, cfg.maxTxBytes)
  pushU64(BP_CFG_MAX_RX_BYTES, cfg.maxRxBytes)
  pushU64(BP_CFG_MAX_STREAM_TX_BYTES, cfg.maxStreamTxBytes)
  pushU64(BP_CFG_MAX_STREAM_RX_BYTES, cfg.maxStreamRxBytes)
  pushU64(BP_CFG_MAX_STREAMS, cfg.maxStreams)
  pushU64(BP_CFG_DRAIN_TIMEOUT_MS, cfg.drainTimeoutMs)
  pushU64(BP_CFG_IDLE_TIMEOUT_MS, cfg.idleTimeoutMs)
  if (cfg.requireDtlsCookie !== undefined) {
    parts.push(new Uint8Array([BP_CFG_REQUIRE_DTLS_COOKIE, 1, 0, cfg.requireDtlsCookie ? 1 : 0]))
  }
  pushU64(BP_CFG_DTLS_MTU, cfg.dtlsMtu)
  if (cfg.dataChannelLabel !== undefined) {
    const raw = textEncoder.encode(cfg.dataChannelLabel)
    if (raw.byteLength === 0 || raw.byteLength > 256) {
      throw new RangeError("dataChannelLabel must be 1..=256 UTF-8 bytes")
    }
    const b = new Uint8Array(3 + raw.byteLength)
    b[0] = BP_CFG_DATA_CHANNEL_LABEL
    new DataView(b.buffer).setUint16(1, raw.byteLength, true)
    b.set(raw, 3)
    parts.push(b)
  }
  pushU64(BP_CFG_PROBE_INTERVAL_MS, cfg.probeIntervalMs)
  pushU64(BP_CFG_MIN_SWITCH_DWELL_MS, cfg.minSwitchDwellMs)
  if (cfg.failoverMisses !== undefined) {
    if (!Number.isInteger(cfg.failoverMisses) || cfg.failoverMisses < 1 || cfg.failoverMisses > 0xffff_ffff) {
      throw new RangeError("failoverMisses must be a positive u32")
    }
    const b = new Uint8Array(7)
    const v = new DataView(b.buffer)
    b[0] = BP_CFG_FAILOVER_MISSES
    v.setUint16(1, 4, true)
    v.setUint32(3, cfg.failoverMisses, true)
    parts.push(b)
  }
  pushU64(BP_CFG_CLOCK_JUMP_THRESHOLD_MS, cfg.clockJumpThresholdMs)
  pushU64(BP_CFG_HYSTERESIS_MS, cfg.hysteresisMs)
  pushU64(BP_CFG_LAN_PREFER_MS, cfg.lanPreferMs)
  if (cfg.protocol !== undefined && cfg.protocol.length > 0) {
    if (!isValidProtocol(cfg.protocol)) {
      throw new RangeError("protocol must be 1..=64 printable non-whitespace ASCII bytes")
    }
    const raw = textEncoder.encode(cfg.protocol)
    const b = new Uint8Array(3 + raw.byteLength)
    b[0] = BP_CFG_PROTOCOL
    new DataView(b.buffer).setUint16(1, raw.byteLength, true)
    b.set(raw, 3)
    parts.push(b)
  }
  if (cfg.manualRxCredit !== undefined) {
    parts.push(new Uint8Array([BP_CFG_MANUAL_RX_CREDIT, 1, 0, cfg.manualRxCredit ? 1 : 0]))
  }
  if (parts.length === 0) return EMPTY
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

export interface LocalCandidate {
  readonly kind: number
  /** 4 bytes (IPv4) or 16 bytes (IPv6). */
  readonly ip: Uint8Array
  readonly port: number
  /** Optional 4- or 16-byte related base IP (e.g. for `Srflx`). */
  readonly relatedIp?: Uint8Array
  readonly relatedPort?: number
}

/** Encodes candidates for `bp_conn_replace_local_candidates`. */
export function encodeCandidateList(cands: readonly LocalCandidate[]): Uint8Array {
  if (cands.length === 0) return EMPTY
  let total = 0
  for (const c of cands) {
    if (c.ip.byteLength !== 4 && c.ip.byteLength !== 16) throw new RangeError("candidate ip must be 4 or 16 bytes")
    total += 1 + 1 + c.ip.byteLength + 2
    if (c.relatedIp && c.relatedIp.byteLength > 0) {
      if (c.relatedIp.byteLength !== 4 && c.relatedIp.byteLength !== 16) {
        throw new RangeError("candidate relatedIp must be 4 or 16 bytes")
      }
      total += 1 + c.relatedIp.byteLength + 2
    } else {
      total += 1
    }
  }
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  let pos = 0
  for (const c of cands) {
    out[pos++] = c.kind
    out[pos++] = c.ip.byteLength === 4 ? 4 : 6
    out.set(c.ip, pos)
    pos += c.ip.byteLength
    view.setUint16(pos, c.port, false)
    pos += 2
    if (c.relatedIp && c.relatedIp.byteLength > 0) {
      out[pos++] = c.relatedIp.byteLength === 4 ? 4 : 6
      out.set(c.relatedIp, pos)
      pos += c.relatedIp.byteLength
      view.setUint16(pos, c.relatedPort ?? 0, false)
      pos += 2
    } else {
      out[pos++] = 0
    }
  }
  return out
}

export interface SocketAddr {
  readonly family: 4 | 6
  readonly ip: string
  readonly port: number
}

/** Exact native `p2p_conn.ConnStats` decoded from `bp_conn_stats` (82 bytes). */
export interface NativeConnStats {
  readonly directUpgrades: number
  readonly relayFailovers: number
  readonly iceRestarts: number
  readonly clockJumps: number
  readonly bytesTxDirect: bigint
  readonly bytesTxRelay: bigint
  readonly bytesRxDirect: bigint
  readonly bytesRxRelay: bigint
  readonly firstConnectedNs: bigint | null
  readonly firstDirectNs: bigint | null
  readonly dupFramesDropped: bigint
  readonly txFullCount: bigint
}

/** Decodes the 82-byte output of `bp_conn_stats`. */
export function decodeConnStats(buf: Uint8Array, view: DataView): NativeConnStats {
  if (buf.byteLength < BP_STATS_LEN) throw new RangeError("stats buffer shorter than 82 bytes")
  return {
    directUpgrades: view.getUint32(0, true),
    relayFailovers: view.getUint32(4, true),
    iceRestarts: view.getUint32(8, true),
    clockJumps: view.getUint32(12, true),
    bytesTxDirect: view.getBigUint64(16, true),
    bytesTxRelay: view.getBigUint64(24, true),
    bytesRxDirect: view.getBigUint64(32, true),
    bytesRxRelay: view.getBigUint64(40, true),
    firstConnectedNs: buf[48] === 1 ? view.getBigUint64(49, true) : null,
    firstDirectNs: buf[57] === 1 ? view.getBigUint64(58, true) : null,
    dupFramesDropped: view.getBigUint64(66, true),
    txFullCount: view.getBigUint64(74, true),
  }
}

/** Native `p2p_conn.PathInfo` decoded from `bp_conn_describe`. */
export interface PathInfo {
  readonly mode: PathMode
  readonly phase: ConnPhase
  readonly rttMs: number
  readonly iceGen: number
  readonly unackedBytes: number
  readonly peerId: Uint8Array | null
  readonly localAddr: SocketAddr | null
  readonly remoteAddr: SocketAddr | null
}

function readOptSockAddr(buf: Uint8Array, view: DataView, at: number, end: number): [SocketAddr | null, number] {
  if (at >= end) throw new RangeError("truncated sockaddr")
  const fam = buf[at]!
  if (fam === 0) return [null, at + 1]
  if (fam === 4 && at + 7 <= end) {
    return [{ family: 4, ip: formatIpv4Be(view.getUint32(at + 1, false)), port: view.getUint16(at + 5, false) }, at + 7]
  }
  if (fam === 6 && at + 19 <= end) {
    return [{ family: 6, ip: formatIpv6(buf.subarray(at + 1, at + 17)), port: view.getUint16(at + 17, false) }, at + 19]
  }
  throw new RangeError(`invalid sockaddr family ${fam}`)
}

/** Decodes the `29..=97`-byte output of `bp_conn_describe`. */
export function decodePathInfo(buf: Uint8Array, view: DataView, len: number): PathInfo {
  if (len < 29 || len > buf.byteLength) throw new RangeError(`invalid describe length ${len}`)
  const mode = PATH_MODES[buf[0]!] ?? "none"
  const phase = CONN_PHASES[buf[1]!] ?? "closed"
  const rttMs = Number(view.getBigUint64(2, true))
  const iceGen = Number(view.getBigUint64(10, true))
  const unackedBytes = Number(view.getBigUint64(18, true))
  let pos = 26
  let peerId: Uint8Array | null = null
  if (buf[pos] === 1) {
    if (pos + 33 > len) throw new RangeError("truncated describe peer_key")
    peerId = buf.slice(pos + 1, pos + 33)
    pos += 33
  } else {
    pos += 1
  }
  const [localAddr, p1] = readOptSockAddr(buf, view, pos, len)
  const [remoteAddr] = readOptSockAddr(buf, view, p1, len)
  return { mode, phase, rttMs, iceGen, unackedBytes, peerId, localAddr, remoteAddr }
}

/**
 * Reusable caller-owned scratch buffer for `bp_conn_send_batch`.
 * Wire layout: `[stream_id: u16_le][len: u32_le][payload: len bytes]*`.
 */
export class SendBatchWriter {
  buf: Uint8Array
  view: DataView
  bufPtr: Pointer
  byteLength = 0
  count = 0

  constructor(initialCapacity = 512 * 1024) {
    this.buf = new Uint8Array(Math.max(initialCapacity, 64))
    this.view = new DataView(this.buf.buffer)
    this.bufPtr = ptr(this.buf)
  }

  reset(): void {
    this.byteLength = 0
    this.count = 0
  }

  /**
   * Appends one frame. Returns `false` if the buffer already holds records and cannot
   * fit this one (flush first). Grows the buffer if this is the first record and exceeds capacity.
   */
  push(streamId: number, payload: Uint8Array): boolean {
    const need = BP_SEND_HDR_LEN + payload.byteLength
    if (this.byteLength + need > this.buf.byteLength) {
      if (this.count > 0) return false
      let cap = this.buf.byteLength * 2
      while (cap < need) cap *= 2
      this.buf = new Uint8Array(cap)
      this.view = new DataView(this.buf.buffer)
      this.bufPtr = ptr(this.buf)
    }
    const off = this.byteLength
    this.view.setUint16(off, streamId, true)
    this.view.setUint32(off + 2, payload.byteLength, true)
    this.buf.set(payload, off + BP_SEND_HDR_LEN)
    this.byteLength = off + need
    this.count++
    return true
  }

  /** Drops the first `accepted` records and shifts any unsent tail to offset 0. */
  compact(accepted: number): void {
    if (accepted <= 0) return
    if (accepted >= this.count) {
      this.reset()
      return
    }
    let pos = 0
    for (let i = 0; i < accepted; i++) {
      const len = this.view.getUint32(pos + 2, true)
      pos += BP_SEND_HDR_LEN + len
    }
    const rem = this.byteLength - pos
    this.buf.copyWithin(0, pos, this.byteLength)
    this.byteLength = rem
    this.count -= accepted
  }
}

/** Reusable caller-owned scratch buffer for `bp_conn_poll_batch` (grows on `-2`). */
export class PollBuffer {
  buf: Uint8Array
  view: DataView
  bufPtr: Pointer

  constructor(initialCapacity = 1024 * 1024) {
    this.buf = new Uint8Array(Math.max(initialCapacity, 64))
    this.view = new DataView(this.buf.buffer)
    this.bufPtr = ptr(this.buf)
  }

  grow(): void {
    this.buf = new Uint8Array(this.buf.byteLength * 2)
    this.view = new DataView(this.buf.buffer)
    this.bufPtr = ptr(this.buf)
  }
}

/**
 * Zero-allocation visitor for `bp_conn_poll_batch` records.
 * `data` and IPv6 `Uint8Array` views point directly into the caller's scratch buffer and are
 * only valid until the next `bp_conn_poll_batch` call; copy if retaining past the callback.
 */
export interface PollVisitor {
  onSendUdpV4(ipBe: number, port: number, data: Uint8Array, fromIpBe: number | null, fromPort: number): void
  onSendUdpV6?(ip: Uint8Array, port: number, data: Uint8Array, fromIp: Uint8Array | null, fromPort: number): void
  onSendRelay(data: Uint8Array): void
  onSendSignal(kind: string, value: string): void
  onConnected(mode: PathMode, peerId: Uint8Array | null): void
  onPathChanged(mode: PathMode, rttMs: number): void
  onFrame(streamId: number, data: Uint8Array): void
  onStreamOpened(streamId: number): void
  onStreamHalfClosed(streamId: number): void
  onStreamReset(streamId: number, code: number): void
  onHalfClosed(): void
  onClosed(reason: CloseReasonCode, retryable: boolean): void
  onNeedIceRestart(): void
}

/**
 * Decodes `[kind: u8][stream_id: u16_le][len: u32_le][payload]*` from `buf[0..totalBytes]`.
 * Returns the number of records decoded.
 */
export function decodePollBatch(
  buf: Uint8Array,
  view: DataView,
  totalBytes: number,
  visitor: PollVisitor,
): number {
  let pos = 0
  let records = 0
  while (pos < totalBytes) {
    if (totalBytes - pos < BP_POLL_HDR_LEN) {
      throw new RangeError(`truncated poll batch header at offset ${pos}`)
    }
    const kind = buf[pos]!
    const streamId = view.getUint16(pos + 1, true)
    const len = view.getUint32(pos + 3, true)
    const p = pos + BP_POLL_HDR_LEN
    const end = p + len
    if (end > totalBytes) {
      throw new RangeError(`truncated poll batch payload at offset ${pos}`)
    }
    pos = end
    records++

    switch (kind) {
      case BP_ACT_SEND_UDP: {
        if (len < 8) break
        const toFam = buf[p]!
        if (toFam === 4) {
          const ipBe = view.getUint32(p + 1, false)
          const port = view.getUint16(p + 5, false)
          const f = p + 7
          const fromFam = buf[f]!
          if (fromFam === 0) {
            visitor.onSendUdpV4(ipBe, port, buf.subarray(f + 1, end), null, 0)
          } else if (fromFam === 4 && f + 7 <= end) {
            visitor.onSendUdpV4(ipBe, port, buf.subarray(f + 7, end), view.getUint32(f + 1, false), view.getUint16(f + 5, false))
          } else if (fromFam === 6 && f + 19 <= end) {
            visitor.onSendUdpV4(ipBe, port, buf.subarray(f + 19, end), null, 0)
          }
        } else if (toFam === 6 && len >= 20 && visitor.onSendUdpV6) {
          const ip = buf.subarray(p + 1, p + 17)
          const port = view.getUint16(p + 17, false)
          const f = p + 19
          const fromFam = buf[f]!
          if (fromFam === 0) {
            visitor.onSendUdpV6(ip, port, buf.subarray(f + 1, end), null, 0)
          } else if (fromFam === 6 && f + 19 <= end) {
            visitor.onSendUdpV6(ip, port, buf.subarray(f + 19, end), buf.subarray(f + 1, f + 17), view.getUint16(f + 17, false))
          } else if (fromFam === 4 && f + 7 <= end) {
            visitor.onSendUdpV6(ip, port, buf.subarray(f + 7, end), null, 0)
          }
        }
        break
      }
      case BP_ACT_SEND_RELAY:
        visitor.onSendRelay(buf.subarray(p, end))
        break
      case BP_ACT_EVENT_FRAME:
        visitor.onFrame(streamId, buf.subarray(p, end))
        break
      case BP_ACT_EVENT_CONNECTED: {
        const mode = PATH_MODES[buf[p]!] ?? "none"
        const hasKey = len >= 34 && buf[p + 1] === 1
        visitor.onConnected(mode, hasKey ? buf.subarray(p + 2, p + 34) : null)
        break
      }
      case BP_ACT_EVENT_PATH_CHANGED: {
        const mode = PATH_MODES[buf[p]!] ?? "none"
        const rttMs = Number(view.getBigUint64(p + 1, true))
        visitor.onPathChanged(mode, rttMs)
        break
      }
      case BP_ACT_EVENT_STREAM_OPENED:
        visitor.onStreamOpened(streamId)
        break
      case BP_ACT_EVENT_STREAM_HALF_CLOSED:
        visitor.onStreamHalfClosed(streamId)
        break
      case BP_ACT_EVENT_STREAM_RESET:
        visitor.onStreamReset(streamId, len >= 2 ? view.getUint16(p, true) : 0)
        break
      case BP_ACT_EVENT_HALF_CLOSED:
        visitor.onHalfClosed()
        break
      case BP_ACT_EVENT_CLOSED: {
        const reason = (buf[p] ?? 8) as CloseReasonCode
        const retryable = buf[p + 1] === 1
        visitor.onClosed(reason, retryable)
        break
      }
      case BP_ACT_EVENT_NEED_ICE_RESTART:
        visitor.onNeedIceRestart()
        break
      case BP_ACT_SEND_SIGNAL: {
        if (len >= 2) {
          const klen = view.getUint16(p, true)
          if (2 + klen <= len) {
            const sigKind = textDecoder.decode(buf.subarray(p + 2, p + 2 + klen))
            const sigVal = textDecoder.decode(buf.subarray(p + 2 + klen, end))
            visitor.onSendSignal(sigKind, sigVal)
          }
        }
        break
      }
    }
  }
  return records
}
