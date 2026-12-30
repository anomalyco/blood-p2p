import { FFIType, dlopen, ptr, suffix, type Pointer } from "bun:ffi"
import { existsSync } from "node:fs"
import { createRequire } from "node:module"
import { fileURLToPath } from "node:url"
import {
  PATH_MODES,
  type CloseReasonCode,
  type PathMode,
} from "./types.ts"

export const BP_VERSION = 0x0001_0000
export const BP_NO_DEADLINE = 0xffff_ffff_ffff_ffffn

export const BP_OK = 0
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

export const BP_CAND_HOST = 0
export const BP_CAND_SRFLX = 1
export const BP_CAND_PRFLX = 2
export const BP_CAND_RELAY = 3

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

const SYMBOLS = {
  bp_version: { args: [], returns: FFIType.u32 },
  bp_engine_new: { args: [FFIType.u32], returns: FFIType.u64 },
  bp_engine_free: { args: [FFIType.u64], returns: FFIType.i32 },
  bp_conn_new: {
    args: [FFIType.u64, FFIType.u32, FFIType.u32, FFIType.ptr, FFIType.u64, FFIType.u64, FFIType.u64],
    returns: FFIType.u64,
  },
  bp_conn_free: { args: [FFIType.u64, FFIType.u64], returns: FFIType.i32 },
  bp_conn_add_candidate: {
    args: [FFIType.u64, FFIType.u64, FFIType.u32, FFIType.u16, FFIType.u8, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_create_offer: {
    args: [FFIType.u64, FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_on_offer: {
    args: [FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_on_answer: {
    args: [FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_set_relay_ready: {
    args: [FFIType.u64, FFIType.u64, FFIType.u32, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_update_relay: {
    args: [FFIType.u64, FFIType.u64, FFIType.u32, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_on_udp_v4: {
    args: [
      FFIType.u64, FFIType.u64,
      FFIType.u32, FFIType.u16,
      FFIType.u32, FFIType.u16,
      FFIType.ptr, FFIType.u64,
      FFIType.u64,
    ],
    returns: FFIType.i32,
  },
  bp_conn_on_relay: {
    args: [FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_open_stream: { args: [FFIType.u64, FFIType.u64], returns: FFIType.i32 },
  bp_conn_close_stream: {
    args: [FFIType.u64, FFIType.u64, FFIType.u16, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_reset_stream: {
    args: [FFIType.u64, FFIType.u64, FFIType.u16, FFIType.u16, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_send: {
    args: [FFIType.u64, FFIType.u64, FFIType.u16, FFIType.ptr, FFIType.u64, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_send_batch: {
    args: [FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_poll_batch: {
    args: [FFIType.u64, FFIType.u64, FFIType.ptr, FFIType.u64],
    returns: FFIType.i32,
  },
  bp_conn_on_timer: { args: [FFIType.u64, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
  bp_conn_next_deadline_ns: { args: [FFIType.u64, FFIType.u64], returns: FFIType.u64 },
  bp_conn_close: { args: [FFIType.u64, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
  bp_conn_abort: { args: [FFIType.u64, FFIType.u64, FFIType.u8], returns: FFIType.i32 },
  bp_conn_phase: { args: [FFIType.u64, FFIType.u64], returns: FFIType.i32 },
  blood_thread_enter: { args: [], returns: FFIType.i32 },
} as const

export type BloodP2pSymbols = ReturnType<typeof dlopen<typeof SYMBOLS>>["symbols"]

const libCache = new Map<string, BloodP2pSymbols>()

const require = createRequire(import.meta.url)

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
  if (ver !== BP_VERSION) {
    throw new Error(`blood_p2p ABI mismatch: expected 0x${BP_VERSION.toString(16)}, got 0x${ver.toString(16)}`)
  }
  libCache.set(resolved, lib.symbols)
  return lib.symbols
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
 * `data` views point directly into the caller's scratch buffer and are only valid
 * until the next `bp_conn_poll_batch` call; copy if retaining past the callback.
 */
export interface PollVisitor {
  onSendUdpV4(ipBe: number, port: number, data: Uint8Array): void
  onSendRelay(data: Uint8Array): void
  onSendSignal(kind: string, value: string): void
  onConnected(mode: PathMode, peerKey: Uint8Array | null): void
  onPathChanged(mode: PathMode, rttMs: number): void
  onFrame(streamId: number, data: Uint8Array): void
  onStreamOpened(streamId: number): void
  onStreamHalfClosed(streamId: number): void
  onStreamReset(streamId: number, code: number): void
  onHalfClosed(): void
  onClosed(reason: CloseReasonCode, retryable: boolean): void
  onNeedIceRestart(): void
}

const textDecoder = new TextDecoder()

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
        const fam = buf[p]
        if (fam === 4 && len >= 7) {
          const ipBe = view.getUint32(p + 1, false)
          const port = view.getUint16(p + 5, false)
          visitor.onSendUdpV4(ipBe, port, buf.subarray(p + 7, end))
        }
        // IPv6 SendUdp is skipped until p2p_ffi exports bp_conn_on_udp_v6.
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
