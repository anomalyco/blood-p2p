import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { toArrayBuffer } from "bun:ffi"
import { BROWSER_CHUNK_BYTES, BrowserConn, bindBrowser, splitChunks } from "../src/browser.ts"
import {
  CloseReason,
  ConnClosedError,
  MAX_FRAME_BYTES,
  StreamResetError,
  bind,
  isDirectMode,
  toCarrier,
  type CloseReasonCode,
  type PathMode,
  type PeerConn,
  type PeerStream,
} from "../src/bun.ts"
import {
  BP_ACT_EVENT_CLOSED,
  BP_ACT_EVENT_CONNECTED,
  BP_ACT_EVENT_FRAME,
  BP_ACT_EVENT_HALF_CLOSED,
  BP_ACT_EVENT_NEED_ICE_RESTART,
  BP_ACT_EVENT_PATH_CHANGED,
  BP_ACT_EVENT_STREAM_HALF_CLOSED,
  BP_ACT_EVENT_STREAM_OPENED,
  BP_ACT_EVENT_STREAM_RESET,
  BP_ACT_SEND_RELAY,
  BP_ACT_SEND_SIGNAL,
  BP_ACT_SEND_UDP,
  BP_ERR_AUTH,
  BP_ERR_BAD_STATE,
  BP_ERR_BUF_TOO_SMALL,
  BP_ERR_IDENTITY,
  BP_ERR_INVALID,
  BP_ERR_INVALID_FORMAT,
  BP_OK,
  BP_PAIR_ENROLL_RESP_MAX_LEN,
  BP_VALID,
  BP_PAIR_JOINER_START_MAX_LEN,
  BP_PAIR_KEYS_LEN,
  BP_PAIR_TOKEN_BYTES,
  SendBatchWriter,
  decodePollBatch,
  formatIpv4Be,
  formatIpv6,
  loadBloodP2p,
  parseIpv4Be,
  parseIpv6,
  slicePtr,
} from "../src/ffi.ts"
import {
  PAIR_STATUS_BYTE,
  RELAY_BP_BIN_TAG,
  RELAY_BP_FRAME_BYTES,
  SignalClient,
  SignalRequestError,
  buildPairPublishMessage,
  decodeRelayBpFrame,
  decodeRelayFrame,
  encodeRelayBpFrame,
  encodeRelayFrame,
  identityFromSeed,
  jitteredBackoffMs,
  parseAuthedLimits,
  signPairPublish,
  verifyPairRecord,
  type InboundSignal,
} from "../src/signal.ts"
import { buildStunBindingRequest, parseStunBindingResponse } from "../src/stun.ts"
import {
  MAX_RAW_FRAME_BYTES,
  MAX_RELAY_DATA_BYTES,
  RELAY_BP_FLAG_DROPPED,
  RELAY_BP_FLAG_PAUSE,
  RELAY_BP_FLAG_RESUME,
  toHex,
  type RelayBackpressure,
} from "../src/types.ts"
import { startMockRelay, type MockRelay } from "./mock-relay.ts"

const enc = new TextEncoder()
const dec = new TextDecoder()

function randomSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
}

async function captureError(fn: () => unknown): Promise<unknown> {
  try {
    await fn()
    return undefined
  } catch (err) {
    return err
  }
}

class TestWebSocket {
  readyState = WebSocket.OPEN
  binaryType: BinaryType = "arraybuffer"
  onmessage: ((ev: MessageEvent) => void) | null = null
  onerror: (() => void) | null = null
  onclose: ((ev: CloseEvent) => void) | null = null
  readonly sent: Array<string | Uint8Array> = []
  readonly closeCalls: Array<{ code: number; reason: string }> = []
  private readonly throwOn1008: boolean

  constructor(throwOn1008 = false) {
    this.throwOn1008 = throwOn1008
  }

  send(data: unknown): void {
    if (typeof data === "string") this.sent.push(data)
    else if (data instanceof ArrayBuffer) this.sent.push(new Uint8Array(data).slice())
    else if (ArrayBuffer.isView(data)) {
      this.sent.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice())
    }
  }

  close(code = 1000, reason = ""): void {
    if (this.throwOn1008 && code === 1008) {
      throw new DOMException("browser WebSocket close code 1008 is not allowed", "InvalidAccessError")
    }
    this.closeCalls.push({ code, reason })
  }

  emit(msg: unknown): void {
    this.onmessage?.({ data: typeof msg === "string" ? msg : JSON.stringify(msg) } as MessageEvent)
  }

  emitBinary(bytes: Uint8Array): void {
    const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
    this.onmessage?.({ data: buf } as MessageEvent)
  }
}

function waitForDirect(conn: PeerConn, timeoutMs = 10_000): Promise<PathMode> {
  if (isDirectMode(conn.mode)) return Promise.resolve(conn.mode)
  return new Promise<PathMode>((resolve, reject) => {
    const timer = setTimeout(() => {
      off()
      reject(new Error(`timed out waiting for direct path (mode=${conn.mode})`))
    }, timeoutMs)
    const off = conn.onPathChange((mode) => {
      if (isDirectMode(mode)) {
        clearTimeout(timer)
        off()
        resolve(mode)
      }
    })
  })
}

describe("FFI batch codec & IPv4 helpers", () => {
  test("parseIpv4Be and formatIpv4Be round-trip", () => {
    expect(parseIpv4Be("127.0.0.1")).toBe(0x7f00_0001)
    expect(parseIpv4Be("0.0.0.0")).toBe(0)
    expect(parseIpv4Be("255.255.255.255")).toBe(0xffff_ffff)
    expect(parseIpv4Be("256.0.0.1")).toBeNull()
    expect(parseIpv4Be("1.2.3")).toBeNull()
    expect(parseIpv4Be("1.2.3.4.5")).toBeNull()
    expect(parseIpv4Be("::1")).toBeNull()
    expect(formatIpv4Be(0x7f00_0001)).toBe("127.0.0.1")
    expect(formatIpv4Be(0xffff_ffff)).toBe("255.255.255.255")
    expect(formatIpv6(parseIpv6("::1")!)).toBe("::1")
    expect(formatIpv6(parseIpv6("fd00:0:0:0::2%eth0")!)).toBe("fd00::2")
    expect(formatIpv6(parseIpv6("::")!)).toBe("::")
    expect(parseIpv6("127.0.0.1")).toBeNull()
    expect(parseIpv6("fd00:::1")).toBeNull()
  })

  test("SendBatchWriter packs, refuses overflow when non-empty, grows when empty, and compacts", () => {
    const w = new SendBatchWriter(64)
    expect(w.push(3, enc.encode("hello"))).toBe(true) // 11 bytes
    expect(w.push(7, enc.encode("world!"))).toBe(true) // 12 bytes
    expect(w.count).toBe(2)
    expect(w.byteLength).toBe(23)
    expect(w.push(9, new Uint8Array(50))).toBe(false) // 23 + 56 > 64

    w.compact(1)
    expect(w.count).toBe(1)
    expect(w.byteLength).toBe(12)
    expect(w.view.getUint16(0, true)).toBe(7)
    expect(w.view.getUint32(2, true)).toBe(6)
    expect(dec.decode(w.buf.subarray(6, 12))).toBe("world!")

    w.compact(1)
    expect(w.count).toBe(0)
    expect(w.byteLength).toBe(0)
    expect(w.push(1, new Uint8Array(200))).toBe(true)
    expect(w.buf.byteLength).toBeGreaterThanOrEqual(206)
  })

  test("decodePollBatch decodes all 12 action kinds", () => {
    const buf = new Uint8Array(512)
    const view = new DataView(buf.buffer)
    let pos = 0
    const put = (kind: number, sid: number, payload: Uint8Array) => {
      buf[pos] = kind
      view.setUint16(pos + 1, sid, true)
      view.setUint32(pos + 3, payload.byteLength, true)
      buf.set(payload, pos + 7)
      pos += 7 + payload.byteLength
    }

    // ABI 1.1: [to: sockaddr][from: opt_sockaddr][bytes]
    const udp = new Uint8Array([4, 127, 0, 0, 1, 0x10, 0xe1, 4, 10, 0, 0, 2, 0x13, 0x88, 0xaa, 0xbb])
    put(BP_ACT_SEND_UDP, 0, udp)
    const udp6 = new Uint8Array(19 + 1 + 2)
    udp6[0] = 6; udp6[16] = 1; udp6[17] = 0x20; udp6[18] = 0xfb // ::1:8443
    udp6[19] = 0 // from = None
    udp6[20] = 0xcc; udp6[21] = 0xdd
    put(BP_ACT_SEND_UDP, 0, udp6)
    put(BP_ACT_SEND_RELAY, 0, enc.encode("rel"))
    const connPk = new Uint8Array(34)
    connPk[0] = 4 // direct-lan
    connPk[1] = 1
    connPk.fill(0xcd, 2)
    put(BP_ACT_EVENT_CONNECTED, 0, connPk)
    const pc = new Uint8Array(9)
    pc[0] = 2 // direct-v4
    new DataView(pc.buffer).setBigUint64(1, 42n, true)
    put(BP_ACT_EVENT_PATH_CHANGED, 0, pc)
    put(BP_ACT_EVENT_FRAME, 11, enc.encode("hi"))
    put(BP_ACT_EVENT_HALF_CLOSED, 0, new Uint8Array(0))
    put(BP_ACT_EVENT_CLOSED, 0, new Uint8Array([CloseReason.Revoked, 0]))
    put(BP_ACT_EVENT_NEED_ICE_RESTART, 0, new Uint8Array(0))
    const sig = new Uint8Array(2 + 5 + 3)
    new DataView(sig.buffer).setUint16(0, 5, true)
    sig.set(enc.encode("offer"), 2)
    sig.set(enc.encode("v=0"), 7)
    put(BP_ACT_SEND_SIGNAL, 0, sig)
    put(BP_ACT_EVENT_STREAM_OPENED, 4, new Uint8Array(0))
    put(BP_ACT_EVENT_STREAM_HALF_CLOSED, 4, new Uint8Array(0))
    put(BP_ACT_EVENT_STREAM_RESET, 6, new Uint8Array([0x2a, 0x00]))

    const seen: string[] = []
    const count = decodePollBatch(buf, view, pos, {
      onSendUdpV4: (ip, port, d, fIp, fPort) =>
        seen.push(`udp:${formatIpv4Be(ip)}:${port}:from=${fIp === null ? "none" : `${formatIpv4Be(fIp)}:${fPort}`}:${toHex(d)}`),
      onSendUdpV6: (ip, port, d, fIp) =>
        seen.push(`udp6:[${formatIpv6(ip)}]:${port}:from=${fIp ? formatIpv6(fIp) : "none"}:${toHex(d)}`),
      onSendRelay: (d) => seen.push(`relay:${dec.decode(d)}`),
      onConnected: (m, pk) => seen.push(`conn:${m}:${pk ? pk[0]!.toString(16) : "none"}`),
      onPathChanged: (m, rtt) => seen.push(`path:${m}:${rtt}`),
      onFrame: (sid, d) => seen.push(`frame:${sid}:${dec.decode(d)}`),
      onHalfClosed: () => seen.push("hc"),
      onClosed: (r, ret) => seen.push(`closed:${r}:${ret}`),
      onNeedIceRestart: () => seen.push("restart"),
      onSendSignal: (k, v) => seen.push(`sig:${k}:${v}`),
      onStreamOpened: (sid) => seen.push(`open:${sid}`),
      onStreamHalfClosed: (sid) => seen.push(`shc:${sid}`),
      onStreamReset: (sid, code) => seen.push(`rst:${sid}:${code}`),
    })

    expect(count).toBe(13)
    expect(seen).toEqual([
      "udp:127.0.0.1:4321:from=10.0.0.2:5000:aabb",
      "udp6:[::1]:8443:from=none:ccdd",
      "relay:rel",
      "conn:direct-lan:cd",
      "path:direct-v4:42",
      "frame:11:hi",
      "hc",
      "closed:9:false",
      "restart",
      "sig:offer:v=0",
      "open:4",
      "shc:4",
      "rst:6:42",
    ])
  })
})

describe("STUN & browser chunking helpers", () => {
  test("STUN binding request and XOR-MAPPED-ADDRESS response", () => {
    const txId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
    const req = buildStunBindingRequest(txId)
    expect(req.byteLength).toBe(20)
    expect(req[0]).toBe(0)
    expect(req[1]).toBe(1)

    // Encode 203.0.113.7:54321 as XOR-MAPPED-ADDRESS
    const resp = new Uint8Array(32)
    const v = new DataView(resp.buffer)
    v.setUint16(0, 0x0101, false)
    v.setUint16(2, 12, false)
    v.setUint32(4, 0x2112_a442, false)
    resp.set(txId, 8)
    v.setUint16(20, 0x0020, false)
    v.setUint16(22, 8, false)
    resp[25] = 0x01
    v.setUint16(26, 54321 ^ 0x2112, false)
    v.setUint32(28, (0xcb00_7107 ^ 0x2112_a442) >>> 0, false)

    expect(parseStunBindingResponse(resp, txId)).toEqual({
      ip: "203.0.113.7",
      ipBe: 0xcb00_7107,
      port: 54321,
    })
    const wrongTx = new Uint8Array(12)
    expect(parseStunBindingResponse(resp, wrongTx)).toBeNull()
  })

  test("splitChunks keeps <=60 KiB intact and splits larger payloads", () => {
    const small = new Uint8Array(100)
    expect(splitChunks(small)).toEqual([small])
    const big = new Uint8Array(BROWSER_CHUNK_BYTES * 2 + 17)
    const parts = splitChunks(big)
    expect(parts.map((p) => p.byteLength)).toEqual([BROWSER_CHUNK_BYTES, BROWSER_CHUNK_BYTES, 17])
  })
})

describe("SignalClient", () => {
  let relay: MockRelay
  beforeAll(() => {
    relay = startMockRelay()
  })
  afterAll(() => {
    relay.stop()
  })

  test("binary relay_data framing bounds and jittered backoff", () => {
    const pk = new Uint8Array(32).fill(0x55)
    const scratch = new Uint8Array(33 + MAX_RELAY_DATA_BYTES)
    const empty = encodeRelayFrame(pk, new Uint8Array(0), scratch)
    expect(empty.byteLength).toBe(33)
    expect(decodeRelayFrame(empty)?.payload.byteLength).toBe(0)

    const full = new Uint8Array(MAX_RELAY_DATA_BYTES).fill(0x7a)
    const encoded = encodeRelayFrame(pk, full, scratch)
    expect(encoded.byteLength).toBe(33 + MAX_RELAY_DATA_BYTES)
    expect(decodeRelayFrame(encoded)?.payload.byteLength).toBe(MAX_RELAY_DATA_BYTES)
    expect(() => encodeRelayFrame(pk, new Uint8Array(MAX_RELAY_DATA_BYTES + 1))).toThrow(RangeError)
    expect(decodeRelayFrame(new Uint8Array(32))).toBeNull()
    expect(decodeRelayFrame(new Uint8Array(33).fill(0x02))).toBeNull()

    expect(jitteredBackoffMs(0, 250, 30_000, () => 0)).toBe(125)
    expect(jitteredBackoffMs(0, 250, 30_000, () => 1)).toBe(250)
    expect(jitteredBackoffMs(20, 250, 30_000, () => 1)).toBe(30_000)
  })

  test("auth, JSON signaling, binary relay_data, keepalive, and reconnect", async () => {
    const idA = await identityFromSeed(randomSeed())
    const idB = await identityFromSeed(randomSeed())

    const sigsB: InboundSignal[] = []
    const relaysB: Array<{ from: string; len: number; first: number }> = []
    let reconnects = 0
    let sawDown = false

    const a = new SignalClient({
      url: relay.url,
      identity: idA,
      keepaliveMs: 40,
      minBackoffMs: 20,
      maxBackoffMs: 80,
      onStateChange: (authed) => {
        if (!authed) sawDown = true
        else if (sawDown) reconnects++
      },
    })
    const b = new SignalClient({
      url: relay.url,
      identity: idB,
      keepaliveMs: 0,
      onSignal: (m) => sigsB.push(m),
      onRelay: (from, payload) => relaysB.push({ from: toHex(from), len: payload.byteLength, first: payload[0] ?? -1 }),
    })

    try {
      await Promise.all([a.ready(), b.ready()])
      expect(a.sendSignal({ type: "offer", to: b.id, sdp: "v=0\r\n" })).toBe(true)
      expect(a.sendSignal({ type: "candidate", to: b.id, candidate: "candidate:1", sdpMid: "0" })).toBe(true)
      expect(a.sendRelay(idB.peerId, new Uint8Array(65_536).fill(0x42))).toBe(true)

      await Bun.sleep(100)
      expect(sigsB).toEqual([
        { type: "offer", from: a.id, sdp: "v=0\r\n" },
        { type: "candidate", from: a.id, candidate: "candidate:1", sdpMid: "0" },
      ])
      expect(relaysB).toEqual([{ from: a.id, len: 65_536, first: 0x42 }])
      expect(relay.pings).toBeGreaterThanOrEqual(1)

      relay.kick(a.id)
      await Bun.sleep(120)
      await a.ready(2000)
      expect(reconnects).toBeGreaterThanOrEqual(1)
    } finally {
      a.close()
      b.close()
    }
  })

  test("duplicate_login close frame (1008 eviction and 4xxx) is fatal with no reconnect war", async () => {
    const id = await identityFromSeed(randomSeed())
    const c1Errors: string[] = []
    let c1Opens = 0
    const c1 = new SignalClient({
      url: relay.url,
      identity: id,
      keepaliveMs: 0,
      minBackoffMs: 15,
      maxBackoffMs: 30,
      createWebSocket: (u) => {
        c1Opens++
        return new WebSocket(u)
      },
      onError: (e) => c1Errors.push(e.code),
    })
    await c1.ready(2000)
    expect(c1Opens).toBe(1)

    const c2Errors: string[] = []
    let c2Opens = 0
    const c2 = new SignalClient({
      url: relay.url,
      identity: id,
      keepaliveMs: 0,
      minBackoffMs: 15,
      maxBackoffMs: 30,
      createWebSocket: (u) => {
        c2Opens++
        return new WebSocket(u)
      },
      onError: (e) => c2Errors.push(e.code),
    })
    try {
      await c2.ready(2000)
      await Bun.sleep(120)
      expect(c1.authed).toBe(false)
      expect(c1Opens).toBe(1)
      expect(c1Errors).toEqual(["duplicate_login"])
      await expect(c1.ready(200)).rejects.toThrow(/closed/)
      expect(c2.authed).toBe(true)
      expect(c2Opens).toBe(1)

      // Also verify a 4xxx close code carrying reason "duplicate_login" is treated as fatal.
      relay.kick(id.id, 4001, "duplicate_login")
      await Bun.sleep(120)
      expect(c2.authed).toBe(false)
      expect(c2Opens).toBe(1)
      expect(c2Errors).toEqual(["duplicate_login"])
      await expect(c2.ready(200)).rejects.toThrow(/closed/)
    } finally {
      c1.close()
      c2.close()
    }
  })

  test("relay_bp framing and strict authed limits parsing", () => {
    const pk = new Uint8Array(32).map((_, i) => i)
    const frame = encodeRelayBpFrame(pk, RELAY_BP_FLAG_PAUSE | RELAY_BP_FLAG_DROPPED, 0x0102_0304)
    expect(frame.byteLength).toBe(RELAY_BP_FRAME_BYTES)
    expect(frame[0]).toBe(RELAY_BP_BIN_TAG)
    expect(frame[0]).toBe(0x02)
    expect(Array.from(frame.subarray(1, 33))).toEqual(Array.from(pk))
    expect(frame[33]).toBe(0x05)
    expect(Array.from(frame.subarray(34))).toEqual([0x01, 0x02, 0x03, 0x04])
    const decoded = decodeRelayBpFrame(frame)
    expect(decoded).not.toBeNull()
    expect(decoded!.flags).toBe(0x05)
    expect(decoded!.availBytes).toBe(0x0102_0304)
    expect(Array.from(decoded!.peerId)).toEqual(Array.from(pk))

    expect(decodeRelayBpFrame(new Uint8Array(37))).toBeNull()
    expect(decodeRelayBpFrame(new Uint8Array(39))).toBeNull()
    const wrongTag = frame.slice()
    wrongTag[0] = 0x01
    expect(decodeRelayBpFrame(wrongTag)).toBeNull()
    for (const bad of [0, 0x03, 0x08, 0x81]) {
      const f = frame.slice()
      f[33] = bad
      expect(decodeRelayBpFrame(f)).toBeNull()
    }
    for (const ok of [0x01, 0x02, 0x04, 0x05, 0x06]) {
      const f = frame.slice()
      f[33] = ok
      expect(decodeRelayBpFrame(f)?.flags).toBe(ok)
    }
    expect(() => encodeRelayBpFrame(new Uint8Array(31), 1, 0)).toThrow(RangeError)
    expect(() => encodeRelayBpFrame(pk, 256, 0)).toThrow(RangeError)
    expect(() => encodeRelayBpFrame(pk, 1, -1)).toThrow(RangeError)
    expect(() => encodeRelayBpFrame(pk, 1, 0x1_0000_0000)).toThrow(RangeError)

    const valid = { max_relay_data_bytes: 16_384, max_tx_buf_bytes: 32_768, rate_per_sec: 60, rate_burst: 120 }
    expect(parseAuthedLimits(valid)).toEqual({
      maxRelayDataBytes: 16_384,
      maxTxBufBytes: 32_768,
      ratePerSec: 60,
      rateBurst: 120,
    })
    expect(parseAuthedLimits({ max_relay_data_bytes: 16_384, max_tx_buf_bytes: 16_384, rate_per_sec: 0, rate_burst: 0 })).toEqual({
      maxRelayDataBytes: 16_384,
      maxTxBufBytes: 16_384,
      ratePerSec: 0,
      rateBurst: 0,
    })
    expect(parseAuthedLimits({
      max_relay_data_bytes: 65_536,
      max_tx_buf_bytes: 458_752,
      rate_per_sec: 0xffff_ffff,
      rate_burst: 0xffff_ffff,
    })).not.toBeNull()
    expect(parseAuthedLimits({ max_relay_data_bytes: 16_384, max_tx_buf_bytes: 32_768, rate_per_sec: 60 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, max_relay_data_bytes: 16_383 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, max_relay_data_bytes: 65_537 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, max_tx_buf_bytes: 4095 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, rate_per_sec: -1 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, rate_burst: 0x1_0000_0000 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, rate_burst: 1.5 })).toBeNull()
    expect(parseAuthedLimits({ ...valid, max_relay_data_bytes: "4096" })).toBeNull()
  })

  test("authed missing or invalid relay limits is rejected strictly", async () => {
    const id = await identityFromSeed(randomSeed())
    const variants: Array<Record<string, unknown>> = [
      { type: "authed", peer_id_hex: id.id },
      { type: "authed", peer_id_hex: id.id, max_relay_data_bytes: 16_383, max_tx_buf_bytes: 458_752, rate_per_sec: 60, rate_burst: 120 },
      { type: "authed", peer_id_hex: id.id, max_relay_data_bytes: 65_537, max_tx_buf_bytes: 458_752, rate_per_sec: 60, rate_burst: 120 },
      { type: "authed", peer_id_hex: id.id, max_relay_data_bytes: 16_384, max_tx_buf_bytes: 16_383, rate_per_sec: 60, rate_burst: 120 },
      { type: "authed", peer_id_hex: id.id, max_relay_data_bytes: 16_384, max_tx_buf_bytes: 32_768, rate_per_sec: -1, rate_burst: 120 },
      { type: "authed", peer_id_hex: id.id, max_relay_data_bytes: 16_384, max_tx_buf_bytes: 32_768, rate_per_sec: 60, rate_burst: 0x1_0000_0000 },
    ]
    for (const authedMsg of variants) {
      let closeCode = 0
      let closeReason = ""
      const errors: Array<{ code: string; message: string }> = []
      const server = Bun.serve<Record<string, never>>({
        hostname: "127.0.0.1",
        port: 0,
        fetch(req, srv) {
          const ok = srv.upgrade(req, { data: {} })
          if (ok) return undefined
          return new Response("not found", { status: 404 })
        },
        websocket: {
          open(ws) {
            ws.send(JSON.stringify({ type: "challenge", nonce_hex: "11".repeat(32) }))
          },
          message(ws, message) {
            if (typeof message !== "string") return
            const parsed = JSON.parse(message) as { type?: string }
            if (parsed.type === "auth") ws.send(JSON.stringify(authedMsg))
          },
          close(_ws, code, reason) {
            closeCode = code
            closeReason = reason
          },
        },
      })
      const sc = new SignalClient({
        url: `ws://127.0.0.1:${server.port!}/ws`,
        identity: id,
        keepaliveMs: 0,
        reconnect: false,
        onError: (e) => errors.push(e),
      })
      try {
        await expect(sc.ready(2000)).rejects.toThrow()
        expect(sc.authed).toBe(false)
        expect(sc.limits).toBeNull()
        expect(errors).toEqual([{ code: "invalid_authed", message: "authed missing or invalid relay limits" }])
        await Bun.sleep(30)
        expect(closeCode).toBe(4000)
        expect(closeReason).toBe("invalid_authed")
      } finally {
        sc.close()
        server.stop(true)
      }
    }
  })

  test("SignalClient exposes limits and dispatches relay_bp to onBackpressure", async () => {
    const custom = startMockRelay({
      limits: { maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 },
    })
    const idA = await identityFromSeed(randomSeed())
    const idB = await identityFromSeed(randomSeed())
    const bps: RelayBackpressure[] = []
    const sc = new SignalClient({
      url: custom.url,
      identity: idA,
      keepaliveMs: 0,
      onBackpressure: (bp) => bps.push({ peerId: bp.peerId.slice(), flags: bp.flags, availBytes: bp.availBytes }),
    })
    const sc2 = new SignalClient({ url: custom.url, identity: idB, keepaliveMs: 0 })
    try {
      await Promise.all([sc.ready(2000), sc2.ready(2000)])
      expect(sc.limits).toEqual({ maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 })
      expect(custom.sendBackpressure(sc.id, idB.peerId, RELAY_BP_FLAG_PAUSE, 0)).toBe(true)
      expect(custom.sendBackpressure(sc.id, idB.peerId, RELAY_BP_FLAG_RESUME | RELAY_BP_FLAG_DROPPED, 4096)).toBe(true)
      await Bun.sleep(80)
      expect(bps).toEqual([
        { peerId: idB.peerId, flags: RELAY_BP_FLAG_PAUSE, availBytes: 0 },
        { peerId: idB.peerId, flags: RELAY_BP_FLAG_RESUME | RELAY_BP_FLAG_DROPPED, availBytes: 4096 },
      ])
      expect(custom.sendBackpressure("ff".repeat(32), idB.publicKey, RELAY_BP_FLAG_PAUSE, 0)).toBe(false)
      expect(sc.sendRelay(idB.peerId, new Uint8Array(16_384).fill(1))).toBe(true)
      expect(() => sc.sendRelay(idB.peerId, new Uint8Array(16_385).fill(1))).toThrow(RangeError)
      sc.updateUrls([custom.url])
      expect(sc.limits).toBeNull()
      sc.close()
      expect(sc.limits).toBeNull()
    } finally {
      sc.close()
      sc2.close()
      custom.stop()
    }
  })

  test("pair_published matches publish seq and rate_limited still propagates to onError", async () => {
    const id = await identityFromSeed(randomSeed())
    const lookupId = await identityFromSeed(randomSeed())
    const fake = new TestWebSocket()
    const errors: Array<{ code: string; message: string }> = []
    const sc = new SignalClient({
      url: "ws://relay.invalid/ws",
      identity: id,
      keepaliveMs: 0,
      reconnect: false,
      createWebSocket: () => fake as unknown as WebSocket,
      onError: (e) => errors.push(e),
    })
    try {
      fake.emit({
        type: "authed",
        peer_id_hex: id.id,
        max_relay_data_bytes: 65_536,
        max_tx_buf_bytes: 458_752,
        rate_per_sec: 60,
        rate_burst: 120,
      })
      expect(sc.authed).toBe(true)

      const p1 = sc.pairPublish({ lookupKey: lookupId, seq: 2, status: "open", timeoutMs: 2000 })
      for (let i = 0; i < 100 && fake.sent.length < 1; i++) await Bun.sleep(1)
      expect(fake.sent.length).toBe(1)
      let resolved = false
      void p1.then(() => {
        resolved = true
      })
      fake.emit({ type: "pair_published", lookup_id_hex: lookupId.id, seq: 1, status: "open", ttl_secs: 300 })
      await Bun.sleep(10)
      expect(resolved).toBe(false)
      fake.emit({ type: "pair_published", lookup_id_hex: lookupId.id, seq: 2, status: "open", ttl_secs: 300 })
      await expect(p1).resolves.toEqual({ lookupIdHex: lookupId.id, seq: 2, status: "open", ttlSecs: 300 })

      const p2 = sc.pairPublish({ lookupKey: lookupId, seq: 3, status: "used", timeoutMs: 2000 })
      for (let i = 0; i < 100 && fake.sent.length < 2; i++) await Bun.sleep(1)
      fake.emit({ type: "error", code: "rate_limited", message: "slow down" })
      const err = await p2.catch((e) => e)
      expect(err).toBeInstanceOf(SignalRequestError)
      expect((err as SignalRequestError).code).toBe("rate_limited")
      expect(errors).toEqual([{ code: "rate_limited", message: "slow down" }])
    } finally {
      sc.close()
    }
  })

  test("ignores pre-auth non-auth text frames and ignores challenge once authed", async () => {
    const id = await identityFromSeed(randomSeed())
    const fake = new TestWebSocket()
    const signals: InboundSignal[] = []
    const errors: Array<{ code: string; message: string }> = []
    const sc = new SignalClient({
      url: "ws://relay.invalid/ws",
      identity: id,
      keepaliveMs: 0,
      reconnect: false,
      createWebSocket: () => fake as unknown as WebSocket,
      onSignal: (m) => signals.push(m),
      onError: (e) => errors.push(e),
    })
    try {
      const peer = "aa".repeat(32)
      fake.emit({ type: "offer", from: peer, sdp: "v=0\r\n" })
      fake.emit({ type: "answer", from: peer, sdp: "v=0\r\n" })
      fake.emit({ type: "candidate", from: peer, candidate: "candidate:1" })
      fake.emit({ type: "reject", from: peer, reason: CloseReason.Busy })
      expect(signals).toEqual([])

      // Pre-auth error is still delivered.
      fake.emit({ type: "error", code: "rate_limited", message: "slow" })
      expect(errors).toEqual([{ code: "rate_limited", message: "slow" }])

      // Authenticate, then verify a subsequent challenge is ignored (no signing oracle).
      fake.emit({
        type: "authed",
        peer_id_hex: id.id,
        max_relay_data_bytes: 65_536,
        max_tx_buf_bytes: 458_752,
        rate_per_sec: 60,
        rate_burst: 120,
      })
      expect(sc.authed).toBe(true)
      fake.emit({ type: "challenge", nonce_hex: "22".repeat(32) })
      await Bun.sleep(20)
      expect(fake.sent).toEqual([])
    } finally {
      sc.close()
    }
  })

  test("invalid_authed closes with 4000, invalidates immediately, and never throws InvalidAccessError", async () => {
    const id = await identityFromSeed(randomSeed())
    const fake = new TestWebSocket(true)
    const errors: Array<{ code: string; message: string }> = []
    const sc = new SignalClient({
      url: "ws://relay.invalid/ws",
      identity: id,
      keepaliveMs: 0,
      reconnect: false,
      createWebSocket: () => fake as unknown as WebSocket,
      onError: (e) => errors.push(e),
    })
    try {
      const readyP = sc.ready(500)
      fake.emit({ type: "authed", peer_id_hex: id.id })
      const err = await readyP.catch((e) => e)
      expect(err).toBeInstanceOf(SignalRequestError)
      expect((err as SignalRequestError).code).toBe("invalid_authed")
      expect(sc.authed).toBe(false)
      expect(sc.limits).toBeNull()
      expect(errors).toEqual([{ code: "invalid_authed", message: "authed missing or invalid relay limits" }])
      expect(fake.closeCalls).toEqual([{ code: 4000, reason: "invalid_authed" }])
      expect(fake.onmessage).toBeNull()
      expect(fake.onclose).toBeNull()
      expect(sc.sendRelay(new Uint8Array(32), new Uint8Array(1))).toBe(false)
    } finally {
      sc.close()
    }
  })

  test("binary relay frames are ignored before authentication", async () => {
    const id = await identityFromSeed(randomSeed())
    const fake = new TestWebSocket()
    const relays: Array<{ from: string; len: number }> = []
    const sc = new SignalClient({
      url: "ws://relay.invalid/ws",
      identity: id,
      keepaliveMs: 0,
      reconnect: false,
      createWebSocket: () => fake as unknown as WebSocket,
      onRelay: (from, payload) => relays.push({ from: toHex(from), len: payload.byteLength }),
    })
    try {
      const frame = encodeRelayFrame(new Uint8Array(32).fill(7), new Uint8Array([1, 2, 3]))
      fake.emitBinary(frame)
      expect(relays).toEqual([])
      fake.emit({
        type: "authed",
        peer_id_hex: id.id,
        max_relay_data_bytes: 65_536,
        max_tx_buf_bytes: 458_752,
        rate_per_sec: 60,
        rate_burst: 120,
      })
      fake.emitBinary(frame)
      expect(relays).toEqual([{ from: "07".repeat(32), len: 3 }])
    } finally {
      sc.close()
    }
  })
})

describe("BrowserConn", () => {
  test("relay fallback enforces negotiated maxRelayDataBytes", async () => {
    const custom = startMockRelay({
      limits: { maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 },
    })
    const id = await identityFromSeed(randomSeed())
    const sc = new SignalClient({ url: custom.url, identity: id, keepaliveMs: 0 })
    const globals = globalThis as unknown as { RTCPeerConnection?: unknown }
    const prevRtc = globals.RTCPeerConnection
    globals.RTCPeerConnection = class {
      onicecandidate: unknown = null
      ondatachannel: unknown = null
      oniceconnectionstatechange: unknown = null
      iceConnectionState = "connecting"
      iceGatheringState = "complete"
      localDescription: unknown = null
      remoteDescription: unknown = null
      createDataChannel(): unknown {
        return { binaryType: "", bufferedAmountLowThreshold: 0, readyState: "connecting", close() {} }
      }
      createOffer(): Promise<unknown> {
        return Promise.resolve({ type: "offer", sdp: "v=0\r\n" })
      }
      close(): void {}
    }
    try {
      await sc.ready(2000)
      const conn = new BrowserConn(sc, new Uint8Array(32).fill(3), "b".repeat(64), [], 0, true, () => {})
      conn._onRelay(new Uint8Array([1]))
      expect(conn.mode).toBe("relay")
      const err = await captureError(() => conn.send(new Uint8Array(16_385)))
      expect(err).toBeInstanceOf(RangeError)
      conn.close()
    } finally {
      globals.RTCPeerConnection = prevRtc
      sc.close()
      custom.stop()
    }
  })
})

describe("Bun native PeerEndpoint (bun:ffi)", () => {
  let relay: MockRelay
  beforeAll(() => {
    relay = startMockRelay()
  })
  afterAll(() => {
    relay.stop()
  })

  test("relay-only connection and toCarrier()", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    try {
      const acceptP = b.accept()
      const ca = await a.connect(b.id)
      const cb = (await acceptP)!
      expect(ca.mode).toBe("relay")
      expect(cb.remoteId).toBe(a.id)

      const sa = ca.openStream()
      const carrierA = toCarrier(sa, () => ca.describe())
      await carrierA.send(enc.encode("ping-over-relay"))

      const sb = (await cb.acceptStream())!
      const carrierB = sb.toCarrier()
      expect(dec.decode(await carrierB.receive())).toBe("ping-over-relay")
      expect(carrierA.describe?.()).toEqual({ type: "blood-p2p", route: { path: "relayed", rtt: ca.rttMs } })

      await carrierB.send(enc.encode("pong-over-relay"))
      expect(dec.decode(await carrierA.receive())).toBe("pong-over-relay")
      expect(ca.stats().relayFramesTx).toBeGreaterThan(0)
      expect(ca.stats().udpPacketsTx).toBe(0)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("relayLimits reflects authed limits and relay_bp backpressure is accepted", async () => {
    const custom = startMockRelay({
      limits: { maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 },
    })
    const a = await bind({ secretKey: randomSeed(), relayUrl: custom.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: custom.url, stunAddr: false, udp: false })
    try {
      expect(a.relayLimits).toEqual({ maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 })
      expect(b.relayLimits).toEqual({ maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 })
      const [ca, cb] = await Promise.all([a.connect(b.id), b.accept()])
      expect(ca.mode).toBe("relay")
      expect(custom.sendBackpressure(b.id, a.peerId, RELAY_BP_FLAG_PAUSE, 0)).toBe(true)
      expect(custom.sendBackpressure(b.id, a.peerId, RELAY_BP_FLAG_RESUME, 8192)).toBe(true)
      await Bun.sleep(30)
      const sa = ca.openStream()
      await sa.write(enc.encode("after-backpressure"))
      const sb = (await cb!.acceptStream())!
      expect(dec.decode((await sb.read())!)).toBe("after-backpressure")
    } finally {
      await Promise.all([a.close(), b.close()])
      custom.stop()
    }
    expect(a.relayLimits).toBeNull()
  })

  test("negotiated max frame size is enforced and permanent flush failures reject and drain", async () => {
    const custom = startMockRelay({
      limits: { maxRelayDataBytes: 16_384, maxTxBufBytes: 32_768, ratePerSec: 60, rateBurst: 120 },
    })
    const a = await bind({ secretKey: randomSeed(), relayUrl: custom.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: custom.url, stunAddr: false, udp: false })
    try {
      const [ca, cb] = await Promise.all([a.connect(b.id), b.accept()])
      expect(ca.maxFrameBytes).toBe(16_384 - 39)
      expect(cb!.maxFrameBytes).toBe(16_384 - 39)
      const sa = ca.openStream()
      const errWrite = await captureError(() => sa.write(new Uint8Array(ca.maxFrameBytes + 1)))
      expect(errWrite).toBeInstanceOf(RangeError)
      const errMany = await captureError(() =>
        sa.writeMany([new Uint8Array(1), new Uint8Array(ca.maxFrameBytes + 1)]),
      )
      expect(errMany).toBeInstanceOf(RangeError)
      expect(() => ca.send(new Uint8Array(ca.maxFrameBytes + 1))).toThrow(RangeError)
      await sa.write(new Uint8Array(ca.maxFrameBytes))
      const sb = (await cb!.acceptStream())!
      expect((await sb.read())?.byteLength).toBe(ca.maxFrameBytes)

      type TxItem = { data: Uint8Array; resolve: () => void; reject: (err: unknown) => void }
      type TxQueue = { items: Array<TxItem | undefined>; head: number; finPending: boolean }
      const internals = ca as unknown as {
        txQueues: Map<number, TxQueue>
        _flushTx(): boolean
      }
      let rejected: unknown
      const p = new Promise<void>((resolve, reject) => {
        internals.txQueues.set(sa.id, {
          items: [
            {
              data: new Uint8Array(MAX_FRAME_BYTES + 1),
              resolve: () => resolve(),
              reject: (err) => {
                rejected = err
                reject(err)
              },
            },
            {
              data: new Uint8Array([9, 8, 7]),
              resolve: () => resolve(),
              reject: (err) => reject(err),
            },
          ],
          head: 0,
          finPending: false,
        })
      })
      internals._flushTx()
      const flushErr = await p.catch((err) => err)
      expect(flushErr).toBeInstanceOf(RangeError)
      expect(rejected).toBeInstanceOf(RangeError)
      expect(internals.txQueues.has(sa.id)).toBe(false)
      expect(Array.from((await sb.read()) ?? [])).toEqual([9, 8, 7])
    } finally {
      await Promise.all([a.close(), b.close()])
      custom.stop()
    }
  })

  test("relay-first -> direct UDP upgrade, multi-stream, half-close, reset, and abort(Revoked)", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    try {
      const acceptP = b.accept()
      const ca = await a.connect(b.id)
      const cb = (await acceptP)!

      // Send immediately (relay-first).
      const s1 = ca.openStream()
      expect(s1.id % 2).toBe(0)
      await s1.write(enc.encode("first"))
      const s1b = (await cb.acceptStream())!
      expect(s1b.id).toBe(s1.id)
      expect(dec.decode((await s1b.read())!)).toBe("first")

      // Wait for direct UDP upgrade on both sides.
      const [modeA, modeB] = await Promise.all([waitForDirect(ca), waitForDirect(cb)])
      expect(isDirectMode(modeA)).toBe(true)
      expect(isDirectMode(modeB)).toBe(true)
      expect(ca.describe().route?.path).toBe("direct")

      // Responder opens an odd-numbered stream concurrently.
      const s2b = cb.openStream()
      expect(s2b.id % 2).toBe(1)
      await s2b.write(enc.encode("from-b"))
      const s2a = (await ca.acceptStream())!
      expect(dec.decode((await s2a.read())!)).toBe("from-b")

      // Half-close s1 from A -> B sees EOF (null), reverse B -> A still delivers.
      await s1.write(enc.encode("before-fin"))
      s1.close()
      expect(dec.decode((await s1b.read())!)).toBe("before-fin")
      expect(await s1b.read()).toBeNull()
      await s1b.write(enc.encode("after-a-fin"))
      expect(dec.decode((await s1.read())!)).toBe("after-a-fin")

      // Reset s2 from B -> A sees StreamResetError(42).
      const s2Read = s2a.read()
      s2b.reset(42)
      await expect(s2Read).rejects.toBeInstanceOf(StreamResetError)
      try {
        await s2a.read()
      } catch (e) {
        expect((e as StreamResetError).code).toBe(42)
      }

      // Oversized frame rejected immediately.
      expect(() => ca.send(new Uint8Array(MAX_FRAME_BYTES + 1))).toThrow(RangeError)

      // Hard abort with Revoked (non-retryable).
      const closedEvents: Array<{ reason: number; retryable: boolean }> = []
      ca.onClose((reason, retryable) => {
        closedEvents.push({ reason, retryable })
      })
      const s3 = ca.openStream()
      const s3Read = s3.read()
      ca.abort(CloseReason.Revoked)
      expect(ca.closed).toBe(true)
      expect(ca.closeReason).toBe(CloseReason.Revoked)
      expect(closedEvents).toEqual([{ reason: CloseReason.Revoked, retryable: false }])
      await expect(s3Read).rejects.toBeInstanceOf(ConnClosedError)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("rawDataChannel mode connects directly over UDP", async () => {
    const a = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      bindHost: "127.0.0.1",
      rawDataChannel: true,
    })
    const b = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      bindHost: "127.0.0.1",
      rawDataChannel: true,
    })
    try {
      const acceptP = b.accept()
      const ca = await a.connect(b.id, { rawDataChannel: true })
      const cb = (await acceptP)!
      expect(isDirectMode(ca.mode)).toBe(true)
      expect(ca.send(enc.encode("raw-hello"), 0)).toBe(true)
      const sb = (await cb.acceptStream())!
      expect(dec.decode((await sb.read())!)).toBe("raw-hello")
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("throughput benchmark: 1 MiB and 16 MiB direct UDP loopback", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    try {
      const acceptP = b.accept()
      const ca = await a.connect(b.id)
      const cb = (await acceptP)!
      await Promise.all([waitForDirect(ca), waitForDirect(cb)])

      const runBench = async (label: string, totalBytes: number, chunkSize: number, batched: boolean) => {
        const sa = ca.openStream()
        const count = totalBytes / chunkSize
        const chunk = new Uint8Array(chunkSize)
        for (let i = 0; i < chunkSize; i++) chunk[i] = i & 0xff

        const t0 = performance.now()
        const recvP = (async () => {
          const sb = (await cb.acceptStream())!
          let got = 0
          while (got < totalBytes) {
            const msg = await sb.read()
            if (msg === null) throw new Error(`unexpected EOF at ${got}/${totalBytes}`)
            got += msg.byteLength
          }
          return got
        })()

        if (batched) {
          const chunks = Array.from({ length: count }, () => chunk)
          await sa.writeMany(chunks)
        } else {
          for (let i = 0; i < count; i++) {
            await sa.write(chunk)
          }
        }
        const got = await recvP
        const elapsedMs = performance.now() - t0
        const mibPerSec = (totalBytes / (1024 * 1024)) / (elapsedMs / 1000)
        const mbPerSec = (totalBytes / 1_000_000) / (elapsedMs / 1000)
        expect(got).toBe(totalBytes)
        console.log(`[bench] ${label}: ${(totalBytes / (1024 * 1024)).toFixed(1)} MiB in ${elapsedMs.toFixed(1)} ms (${mibPerSec.toFixed(1)} MiB/s / ${mbPerSec.toFixed(1)} MB/s)`)
        sa.close()
      }

      await runBench("direct 1 MiB (1 KiB, writeMany/send_batch)", 1 * 1024 * 1024, 1024, true)
      await runBench("direct 1 MiB (32 KiB, write)", 1 * 1024 * 1024, 32 * 1024, false)
      await runBench("direct 1 MiB (32 KiB, writeMany/send_batch)", 1 * 1024 * 1024, 32 * 1024, true)
      await runBench("direct 16 MiB (32 KiB, write)", 16 * 1024 * 1024, 32 * 1024, false)
      await runBench("direct 16 MiB (32 KiB, writeMany/send_batch)", 16 * 1024 * 1024, 32 * 1024, true)
      await runBench("direct 16 MiB (60 KiB, writeMany/send_batch)", 16 * 1024 * 1024 - (16 * 1024 * 1024) % (60 * 1024), 60 * 1024, true)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  }, 60_000)
})

describe("Pairing rendezvous (signal.ts) & native FFI", () => {
  let relay: MockRelay
  beforeAll(() => {
    relay = startMockRelay()
  })
  afterAll(() => {
    relay.stop()
  })

  test("buildPairPublishMessage matches exact 64-byte v2 wire layout and status bytes", async () => {
    const hostId = new Uint8Array(32).fill(0xab)
    const mOpen = buildPairPublishMessage(0x0102_0304_0506_0708n, "open", hostId)
    expect(mOpen.byteLength).toBe(64)
    expect(dec.decode(mOpen.subarray(0, 21))).toBe("blood-p2p.v2.pair-pub")
    expect(mOpen[21]).toBe(0x00)
    expect(mOpen[22]).toBe(0x01)
    expect(toHex(mOpen.subarray(23, 31))).toBe("0102030405060708")
    expect(mOpen[31]).toBe(PAIR_STATUS_BYTE.open)
    expect(mOpen[31]).toBe(0x01)
    expect(mOpen.subarray(32)).toEqual(hostId)
    expect(buildPairPublishMessage(1, "used", hostId)[31]).toBe(0x02)
    expect(buildPairPublishMessage(2, "closed", hostId)[31]).toBe(0x03)

    const lookupId = await identityFromSeed(randomSeed())
    const sig = await signPairPublish(lookupId, 7, "open", hostId)
    const base = { lookupId: lookupId.peerId, sigAlg: 1, lookupPub: lookupId.publicKey, peerId: hostId, sig }
    expect(await verifyPairRecord({ ...base, seq: 7, status: "open" })).toBe(true)
    expect(await verifyPairRecord({ ...base, seq: 8, status: "open" })).toBe(false)
    expect(await verifyPairRecord({ ...base, seq: 7, status: "used" })).toBe(false)
    expect(await verifyPairRecord({ ...base, lookupId: hostId, seq: 7, status: "open" })).toBe(false)
  })

  test("SignalClient pairPublish / pairLookup + stale_seq + not_found + TTL clamp", async () => {
    const hostId = await identityFromSeed(randomSeed())
    const joinerId = await identityFromSeed(randomSeed())
    const lookupSeed = randomSeed()
    const lookupId = await identityFromSeed(lookupSeed)
    const host = new SignalClient({ url: relay.url, identity: hostId, keepaliveMs: 0 })
    const joiner = new SignalClient({ url: relay.url, identity: joinerId, keepaliveMs: 0 })
    try {
      await Promise.all([host.ready(), joiner.ready()])
      expect(await joiner.pairLookup(lookupId.peerId)).toBeNull()

      const pub1 = await host.pairPublish({ lookupKey: lookupSeed, seq: 1, status: "open", ttlSecs: 999 })
      expect(pub1).toEqual({ lookupIdHex: lookupId.id, seq: 1, status: "open", ttlSecs: 300 })

      const found = await joiner.pairLookup(lookupId.id)
      expect(found).not.toBeNull()
      expect(found!.peerIdHex).toBe(hostId.id)
      expect(found!.status).toBe("open")
      expect(found!.seq).toBe(1)

      await expect(host.pairPublish({ lookupKey: lookupId, seq: 1, status: "used" })).rejects.toBeInstanceOf(SignalRequestError)

      const pub2 = await host.pairPublish({ lookupKey: lookupId, seq: 2, status: "used", ttlSecs: 60 })
      expect(pub2.status).toBe("used")
      expect((await joiner.pairLookup(lookupId.peerId))?.status).toBe("used")
    } finally {
      host.close()
      joiner.close()
    }
  })

  test("expectedPeerKey pinning, stats/pathInfo, oversized FFI send, and onNetworkChange + trickle ICE", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    try {
      // Wrong expectedPeerKey fails with IdentityMismatch inside p2p_conn.
      const wrongKey = (await identityFromSeed(randomSeed())).publicKey
      let caught: unknown
      try {
        await a.connect(b.id, { expectedPeerId: wrongKey, timeoutMs: 5000 })
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(ConnClosedError)
      expect((caught as ConnClosedError).reason).toBe(CloseReason.IdentityMismatch)
      // Drain and abort B's half of the rejected attempt before re-dialing.
      const staleB = await b.accept()
      await staleB?.abort(CloseReason.Aborted, { lingerMs: 20 })

      // Fresh pinned connection with connConfig.
      const acceptP = b.accept()
      const ca = await a.connect(b.id, { connConfig: { idleTimeoutMs: 45_000, requireDtlsCookie: true } })
      const cb = (await acceptP)!
      await Promise.all([waitForDirect(ca), waitForDirect(cb)])

      // Native bp_conn_send rejects oversized carrier frame with BP_ERR_INVALID_FORMAT (-8).
      const lib = loadBloodP2p()
      const huge = new Uint8Array(MAX_FRAME_BYTES + 1)
      expect(lib.bp_conn_send(a._engine, ca._handle, 0, slicePtr(huge), BigInt(huge.byteLength), process.hrtime.bigint())).toBe(BP_ERR_INVALID_FORMAT)

      // stats() + pathInfo() + JSON-safety.
      const st = ca.stats()
      expect(st.directUpgrades).toBeGreaterThanOrEqual(1)
      expect(st.firstConnectedNs).not.toBeNull()
      expect(st.firstDirectNs).not.toBeNull()
      expect(st.txFullCount).toBe(0)
      expect(() => JSON.stringify(st)).not.toThrow()

      const info = ca.pathInfo()
      expect(isDirectMode(info.mode)).toBe(true)
      expect(info.peerId ? toHex(info.peerId) : null).toBe(b.id)
      expect(info.localAddr?.ip).toBe("127.0.0.1")
      expect(info.remoteAddr?.ip).toBe("127.0.0.1")

      // Local ICE restart via onNetworkChange() + trickle candidate delivery back to direct.
      const prevGen = info.iceGen
      a.onNetworkChange()
      expect(ca.stats().iceRestarts).toBe(1)
      expect(ca.pathInfo().iceGen).toBeGreaterThan(prevGen)
      await Promise.all([waitForDirect(ca), waitForDirect(cb)])

      const sa = ca.openStream()
      await sa.write(enc.encode("after-restart"))
      const sb = (await cb.acceptStream())!
      expect(dec.decode((await sb.read())!)).toBe("after-restart")
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("protocol dispatch, acceptPool, onAuthorize, and signaling reject", async () => {
    const authCalls: Array<{ id: string; protocol: string | undefined }> = []
    let gateResolve: ((r: CloseReasonCode | null) => void) | null = null
    const server = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      udp: false,
      acceptPool: {
        budgets: { "opencode-pair-token/2": 1, "opencode-http/1": 4 },
        maxTotal: 4,
        maxPerSource: 2,
        ttlMs: 5_000,
      },
      onAuthorize: async (peerKey, protocol) => {
        authCalls.push({ id: toHex(peerKey), protocol })
        if (protocol === "opencode-pair-token/2") {
          return new Promise<CloseReasonCode | null>((r) => {
            gateResolve = r
          })
        }
        return null
      },
    })
    const c1 = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const c2 = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    try {
      // Unknown protocol -> PolicyDenied (non-retryable) before onAuthorize runs.
      const badErr = await c1.connect(server.id, { protocol: "unknown/1", timeoutMs: 5_000 }).catch((e) => e)
      expect(badErr).toBeInstanceOf(ConnClosedError)
      expect((badErr as ConnClosedError).reason).toBe(CloseReason.PolicyDenied)
      expect((badErr as ConnClosedError).retryable).toBe(false)
      expect(authCalls.length).toBe(0)

      // Hold the single opencode-pair-token/2 slot in async onAuthorize; a 2nd caller gets Transient (retryable).
      const p1 = c1.connect(server.id, { protocol: "opencode-pair-token/2", timeoutMs: 5_000 }).catch((e) => e)
      while (!gateResolve) await Bun.sleep(5)
      const satErr = await c2.connect(server.id, { protocol: "opencode-pair-token/2", timeoutMs: 5_000 }).catch((e) => e)
      expect(satErr).toBeInstanceOf(ConnClosedError)
      expect((satErr as ConnClosedError).reason).toBe(CloseReason.Transient)
      expect((satErr as ConnClosedError).retryable).toBe(true)

      // Reject c1 from onAuthorize with WrongRole (12, non-retryable).
      ;(gateResolve as unknown as (r: CloseReasonCode | null) => void)(CloseReason.WrongRole)
      gateResolve = null
      const roleErr = await p1
      expect(roleErr).toBeInstanceOf(ConnClosedError)
      expect((roleErr as ConnClosedError).reason).toBe(CloseReason.WrongRole)
      expect((roleErr as ConnClosedError).retryable).toBe(false)

      // Authorized opencode-http/1 succeeds and exposes conn.protocol + conn.remotePeerId.
      const [cc, sc] = await Promise.all([
        c1.connect(server.id, { protocol: "opencode-http/1", timeoutMs: 5_000 }),
        server.accept(),
      ])
      expect(cc.protocol).toBe("opencode-http/1")
      expect(sc!.protocol).toBe("opencode-http/1")
      expect(toHex(sc!.remotePeerId)).toBe(c1.id)
      expect(toHex(cc.remotePeerId)).toBe(server.id)
    } finally {
      if (gateResolve) (gateResolve as (r: CloseReasonCode | null) => void)(CloseReason.Shutdown)
      await Promise.all([c1.close(), c2.close(), server.close()])
    }
  })

  test("repeated offers and reject cannot bypass async onAuthorize concurrency limit", async () => {
    let authCalls = 0
    let gateResolve: ((r: CloseReasonCode | null) => void) | null = null
    const server = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      udp: false,
      acceptPool: {
        budgets: { "opencode-pair-token/2": 1 },
        maxTotal: 1,
        maxPerSource: 2,
        ttlMs: 5_000,
      },
      onAuthorize: async (_peerKey, _protocol) => {
        authCalls++
        if (authCalls === 1) {
          return new Promise<CloseReasonCode | null>((r) => {
            gateResolve = r
          })
        }
        return null
      },
    })
    const attackerId = await identityFromSeed(randomSeed())
    const attackerRejects: CloseReasonCode[] = []
    const attacker = new SignalClient({
      url: relay.url,
      identity: attackerId,
      keepaliveMs: 0,
      onSignal: (msg) => {
        if (msg.type === "reject") attackerRejects.push(msg.reason)
      },
    })
    await attacker.ready()
    const c2 = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    try {
      // 1. First offer enters async onAuthorize and holds the single AcceptPool slot.
      attacker.sendSignal({ type: "offer", to: server.id, sdp: "v=0\r\n", protocol: "opencode-pair-token/2" })
      while (!gateResolve) await Bun.sleep(5)
      expect(authCalls).toBe(1)

      // 2. Duplicate offers from the same peer are rejected with Busy without spawning new callbacks.
      attacker.sendSignal({ type: "offer", to: server.id, sdp: "v=0\r\n", protocol: "opencode-pair-token/2" })
      attacker.sendSignal({ type: "offer", to: server.id, sdp: "v=0\r\n", protocol: "opencode-pair-token/2" })
      while (attackerRejects.length < 2) await Bun.sleep(5)
      expect(attackerRejects).toEqual([CloseReason.Busy, CloseReason.Busy])
      expect(authCalls).toBe(1)

      // 3. Rejecting/cancelling the pending offer keeps the AcceptPool slot and pendingAuth entry
      //    until the in-flight onAuthorize promise actually settles.
      attacker.sendSignal({ type: "reject", to: server.id, reason: CloseReason.LocalClose, protocol: "opencode-pair-token/2" })
      attacker.sendSignal({ type: "offer", to: server.id, sdp: "v=0\r\n", protocol: "opencode-pair-token/2" })
      while (attackerRejects.length < 3) await Bun.sleep(5)
      expect(attackerRejects[2]).toBe(CloseReason.Busy)
      expect(authCalls).toBe(1)

      const satErr = await c2.connect(server.id, { protocol: "opencode-pair-token/2", timeoutMs: 5_000 }).catch((e) => e)
      expect(satErr).toBeInstanceOf(ConnClosedError)
      expect((satErr as ConnClosedError).reason).toBe(CloseReason.Transient)

      // 4. Settling the cancelled onAuthorize releases the slot without accepting the attacker.
      ;(gateResolve as unknown as (r: CloseReasonCode | null) => void)(null)
      gateResolve = null
      await Bun.sleep(20)

      const [cc, sc] = await Promise.all([
        c2.connect(server.id, { protocol: "opencode-pair-token/2", timeoutMs: 5_000 }),
        server.accept(),
      ])
      expect(toHex(sc!.remotePeerId)).toBe(c2.id)
      expect(toHex(cc.remotePeerId)).toBe(server.id)
      expect(authCalls).toBe(2)
    } finally {
      if (gateResolve) (gateResolve as (r: CloseReasonCode | null) => void)(CloseReason.Shutdown)
      attacker.close()
      await Promise.all([c2.close(), server.close()])
    }
  })

  test("relay-rewritten offer.protocol fails closed with IdentityMismatch", async () => {
    const evil = startMockRelay({
      onForward: (msg) => (msg.type === "offer" ? { ...msg, protocol: "opencode-pair-token/2" } : msg),
    })
    const a = await bind({ secretKey: randomSeed(), relayUrl: evil.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: evil.url, stunAddr: false, udp: false })
    try {
      const err = await a.connect(b.id, { protocol: "opencode-http/1", timeoutMs: 5_000 }).catch((e) => e)
      expect(err).toBeInstanceOf(ConnClosedError)
      expect((err as ConnClosedError).reason).toBe(CloseReason.IdentityMismatch)
      expect((err as ConnClosedError).retryable).toBe(false)
    } finally {
      await Promise.all([a.close(), b.close()])
      evil.stop()
    }
  })

  test("wire abort delivers WrongRole/Busy/Shutdown on relay and direct with lingerMs", async () => {
    // 1. Relay-only: WrongRole (non-retryable) and Busy (retryable).
    for (const [reason, wantRetry] of [
      [CloseReason.WrongRole, false],
      [CloseReason.Busy, true],
    ] as const) {
      const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
      const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
      try {
        const [ca, cb] = await Promise.all([a.connect(b.id), b.accept()])
        const closed = new Promise<[CloseReasonCode, boolean]>((r) => cb!.onClose((rc, ret) => r([rc, ret])))
        await ca.abort(reason, { lingerMs: 25 })
        const [got, gotRetry] = await closed
        expect(got).toBe(reason)
        expect(gotRetry).toBe(wantRetry)
      } finally {
        await Promise.all([a.close(), b.close()])
      }
    }

    // 2. Direct path + ep.close({ reason: Shutdown, lingerMs: 50 }).
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1" })
    try {
      const [ca, cb] = await Promise.all([a.connect(b.id), b.accept()])
      await Promise.all([waitForDirect(ca), waitForDirect(cb!)])
      const closed = new Promise<[CloseReasonCode, boolean]>((r) => cb!.onClose((rc, ret) => r([rc, ret])))
      await a.close({ reason: CloseReason.Shutdown, lingerMs: 50 })
      const [got, gotRetry] = await closed
      expect(got).toBe(CloseReason.Shutdown)
      expect(gotRetry).toBe(true)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("Duplex({ allowHalfOpen: true }) half-close, RX backpressure, sibling isolation, and FIN-after-drain", async () => {
    const { Duplex } = await import("node:stream")
    const win = 128 * 1024
    const a = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      udp: false,
      rxHighWaterBytes: win,
    })
    const b = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      udp: false,
      rxHighWaterBytes: win,
    })
    const toDuplex = (s: PeerStream) => {
      let reading = false
      return new Duplex({
        allowHalfOpen: true,
        read() {
          if (reading) return
          reading = true
          void (async () => {
            try {
              while (true) {
                const chunk = await s.read()
                if (chunk === null) {
                  this.push(null)
                  break
                }
                if (!this.push(Buffer.from(chunk))) break
              }
            } catch (err) {
              this.destroy(err instanceof Error ? err : new Error(String(err)))
            } finally {
              reading = false
            }
          })()
        },
        write(chunk, _enc, cb) {
          const u8 = chunk instanceof Uint8Array ? chunk : Buffer.from(chunk)
          s.write(u8).then(() => cb(), (err) => cb(err instanceof Error ? err : new Error(String(err))))
        },
        final(cb) {
          s.close()
          cb()
        },
      })
    }
    try {
      const [ca, cb] = await Promise.all([a.connect(b.id, { protocol: "opencode-http/1" }), b.accept()])

      // 1. Half-close GET -> response over Node Duplex({ allowHalfOpen: true }).
      const clientS = ca.openStream()
      const clientD = toDuplex(clientS)
      const serverTask = (async () => {
        const ss = (await cb!.acceptStream())!
        const sd = toDuplex(ss)
        const reqParts = await new Promise<Buffer[]>((resolve, reject) => {
          const parts: Buffer[] = []
          sd.on("data", (c: Buffer) => parts.push(Buffer.from(c)))
          sd.on("end", () => resolve(parts))
          sd.on("error", reject)
        })
        expect(Buffer.concat(reqParts).toString()).toBe("GET /health HTTP/1.1\r\n\r\n")
        sd.end("HTTP/1.1 200 OK\r\n\r\nok")
      })()
      const respP = new Promise<Buffer[]>((resolve, reject) => {
        const parts: Buffer[] = []
        clientD.on("data", (c: Buffer) => parts.push(Buffer.from(c)))
        clientD.on("end", () => resolve(parts))
        clientD.on("error", reject)
      })
      clientD.end("GET /health HTTP/1.1\r\n\r\n")
      const respParts = await respP
      await serverTask
      expect(Buffer.concat(respParts).toString()).toBe("HTTP/1.1 200 OK\r\n\r\nok")

      // 2. Slow-reader RX backpressure + sibling stream isolation + FIN-after-drain.
      const bulkA = ca.openStream()
      const chunk = new Uint8Array(32 * 1024).fill(0x7a)
      const totalChunks = 10 // 320 KiB > 128 KiB window
      let writesDone = 0
      const writePromises: Promise<void>[] = []
      for (let i = 0; i < totalChunks; i++) {
        const buf = chunk.slice()
        buf[0] = i
        writePromises.push(bulkA.write(buf).then(() => { writesDone++ }))
      }
      // Close while later chunks are still queued in JS TX queue (FIN-after-drain).
      bulkA.close()
      // Subsequent write must reject immediately.
      await expect(bulkA.write(new Uint8Array([1]))).rejects.toBeInstanceOf(ConnClosedError)

      const bulkB = (await cb!.acceptStream())!
      // Wait for the initial window to fill and settle without calling bulkB.read().
      await Bun.sleep(100)
      expect(bulkB.bufferedRxBytes).toBeLessThanOrEqual(win)
      expect(writesDone).toBeLessThan(totalChunks)

      // Sibling stream on the same PeerConn must still flow freely (no JS TX or RX HOL block).
      const sibA = ca.openStream()
      await sibA.write(enc.encode("ping-sibling"))
      const sibB = (await cb!.acceptStream())!
      expect(dec.decode((await sibB.read())!)).toBe("ping-sibling")
      await sibB.write(enc.encode("pong-sibling"))
      expect(dec.decode((await sibA.read())!)).toBe("pong-sibling")

      // Resume reading bulkB: all 10 chunks arrive in order followed by clean EOF (null).
      const received: number[] = []
      while (true) {
        const got = await bulkB.read()
        if (got === null) break
        expect(got.byteLength).toBe(32 * 1024)
        received.push(got[0]!)
      }
      await Promise.all(writePromises)
      expect(received).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
      expect(bulkB.bufferedRxBytes).toBe(0)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("offline mode (relayUrl: false / relayUrls: []) never opens a WebSocket", async () => {
    let wsCalls = 0
    const ep1 = await bind({
      secretKey: randomSeed(),
      relayUrl: false,
      createWebSocket: (u) => {
        wsCalls++
        return new WebSocket(u)
      },
    })
    const ep2 = await bind({
      secretKey: randomSeed(),
      relayUrls: [],
      createWebSocket: (u) => {
        wsCalls++
        return new WebSocket(u)
      },
    })
    try {
      expect(wsCalls).toBe(0)
      expect(ep1.signal.authed).toBe(false)
      expect(ep1.signal.url).toBe("")
      expect(ep1.srflx).toBeNull()
      await expect(ep1.connect(ep2.id)).rejects.toThrow(/offline/)
    } finally {
      await Promise.all([ep1.close(), ep2.close()])
    }
  })

  test("relayUrls failover and updateRelays without disturbing active direct path", async () => {
    const dead = startMockRelay()
    const deadUrl = dead.url
    dead.stop()
    const relay2 = startMockRelay()

    const a = await bind({
      secretKey: randomSeed(),
      relayUrls: [deadUrl, relay.url],
      stunAddr: false,
      bindHost: "127.0.0.1",
    })
    const b = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      bindHost: "127.0.0.1",
    })
    try {
      expect(a.signal.url).toBe(relay.url)
      const [ca, cb] = await Promise.all([a.connect(b.id), b.accept()])
      await Promise.all([waitForDirect(ca), waitForDirect(cb!)])

      // Swap both endpoints to relay2; direct path stays active and usable.
      await Promise.all([a.updateRelays([relay2.url]), b.updateRelays([relay2.url])])
      expect(a.signal.url).toBe(relay2.url)
      expect(b.signal.url).toBe(relay2.url)
      expect(isDirectMode(ca.mode)).toBe(true)
      expect(isDirectMode(cb!.mode)).toBe(true)

      const s1 = ca.openStream()
      await s1.write(enc.encode("still-direct"))
      const s2 = (await cb!.acceptStream())!
      expect(dec.decode((await s2.read())!)).toBe("still-direct")
    } finally {
      await Promise.all([a.close(), b.close()])
      relay2.stop()
    }
  })

  test("conflicting protocol to same peerKey throws/rejects instead of returning wrong conn; sequential reconnect works", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    try {
      const [ca, cb] = await Promise.all([
        a.connect(b.id, { protocol: "opencode-pair-token/2", timeoutMs: 5_000 }),
        b.accept(),
      ])
      expect(ca.protocol).toBe("opencode-pair-token/2")
      expect(cb!.protocol).toBe("opencode-pair-token/2")

      // Same protocol returns the existing connection.
      expect(await a.connect(b.id, { protocol: "opencode-pair-token/2" })).toBe(ca)

      // Different protocol (or omitted protocol) must never silently return opencode-pair-token/2.
      await expect(a.connect(b.id, { protocol: "opencode-link/1" })).rejects.toThrow(/already open with protocol/)
      await expect(a.connect(b.id)).rejects.toThrow(/already open with protocol/)

      // Inbound offer with a conflicting protocol is rejected with Busy without tearing down cb.
      const rejects: Array<{ reason: number; protocol?: string }> = []
      const origOnSignal = (a.signal as unknown as { onSignal?: (m: InboundSignal) => void }).onSignal
      ;(a.signal as unknown as { onSignal?: (m: InboundSignal) => void }).onSignal = (m) => {
        if (m.type === "reject") rejects.push({ reason: m.reason, protocol: m.protocol })
        origOnSignal?.(m)
      }
      a.signal.sendSignal({ type: "offer", to: b.id, sdp: "v=0\r\n", protocol: "opencode-http/1" })
      await Bun.sleep(60)
      expect(rejects).toEqual([{ reason: CloseReason.Busy, protocol: "opencode-http/1" }])
      expect(ca.closed).toBe(false)
      expect(cb!.closed).toBe(false)

      // Sequential reconnect with a different protocol works once the first closes.
      const cbClosed = new Promise<void>((resolve) => {
        cb!.onClose(() => resolve())
      })
      await ca.abort(CloseReason.LocalClose)
      await cbClosed

      const [ca2, cb2] = await Promise.all([
        a.connect(b.id, { protocol: "opencode-link/1", timeoutMs: 5_000 }),
        b.accept(),
      ])
      expect(ca2.protocol).toBe("opencode-link/1")
      expect(cb2!.protocol).toBe("opencode-link/1")
      const s1 = ca2.openStream()
      await s1.write(enc.encode("after-pair"))
      const s2 = (await cb2!.acceptStream())!
      expect(dec.decode((await s2.read())!)).toBe("after-pair")
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })

  test("quick reconnect after peer crash within 30s replaces stale connection and flows data", async () => {
    const aSeed = randomSeed()
    const a1 = await bind({ secretKey: aSeed, relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    let a2: Awaited<ReturnType<typeof bind>> | null = null
    try {
      const [ca1, cb1] = await Promise.all([
        a1.connect(b.id, { protocol: "opencode-link/1", timeoutMs: 5_000 }),
        b.accept(),
      ])
      expect(cb1).not.toBeNull()
      const s1a = ca1.openStream()
      await s1a.write(enc.encode("ping-1"))
      const s1b = (await cb1!.acceptStream())!
      expect(dec.decode((await s1b.read())!)).toBe("ping-1")
      await s1b.write(enc.encode("pong-1"))
      expect(dec.decode((await s1a.read())!)).toBe("pong-1")

      // Simulate abrupt crash of a1: drop its signaling WS before closing so no abort reaches b.
      a1.signal.close()
      await a1.close()
      expect(cb1!.closed).toBe(false)

      const cb1Closed = new Promise<void>((resolve) => {
        cb1!.onClose(() => resolve())
      })

      // Immediately restart with the same identity and redial within the 30s idle timeout.
      a2 = await bind({ secretKey: aSeed, relayUrl: relay.url, stunAddr: false, udp: false })
      const [ca2, cb2] = await Promise.all([
        a2.connect(b.id, { protocol: "opencode-link/1", timeoutMs: 5_000 }),
        b.accept(),
      ])
      await cb1Closed
      expect(cb2).not.toBeNull()
      expect(cb2).not.toBe(cb1)

      const s2a = ca2.openStream()
      await s2a.write(enc.encode("ping-2"))
      const s2b = (await cb2!.acceptStream())!
      expect(dec.decode((await s2b.read())!)).toBe("ping-2")
      await s2b.write(enc.encode("pong-2"))
      expect(dec.decode((await s2a.read())!)).toBe("pong-2")
    } finally {
      await Promise.all([a1.close(), a2?.close(), b.close()])
    }
  })

  test("connect() validates rawDataChannel mode and expectedPeerKey before reusing existing or pending connections", async () => {
    const expectIdentityMismatch = async (p: Promise<unknown>) => {
      let caught: unknown
      try {
        await p
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(ConnClosedError)
      expect((caught as ConnClosedError).reason).toBe(CloseReason.IdentityMismatch)
      expect((caught as ConnClosedError).retryable).toBe(false)
    }

    const wrongKey = (await identityFromSeed(randomSeed())).publicKey
    const otherKey = (await identityFromSeed(randomSeed())).publicKey

    // 1. Pending & established carrier connection reuse, mode mismatch, and pin mismatch.
    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const pendingGhosts: Promise<unknown>[] = []
    try {
      // Pending matching reuse resolves to the same PeerConn; mismatched mode/pin fail immediately.
      const acceptP = b.accept()
      const p1 = a.connect(b.id, { protocol: "reuse/1", timeoutMs: 5_000 })
      const p2 = a.connect(b.id, { protocol: "reuse/1", expectedPeerId: b.id, timeoutMs: 5_000 })
      const p3 = a.connect(b.id, { protocol: "reuse/1", expectedPeerId: false, timeoutMs: 5_000 })
      const pPendingWrong = a.connect(b.id, { protocol: "reuse/1", expectedPeerId: wrongKey })
      const pPendingRaw = a.connect(b.id, { protocol: "reuse/1", rawDataChannel: true })

      await expectIdentityMismatch(pPendingWrong)
      await expect(pPendingRaw).rejects.toThrow(/already open with rawDataChannel=false \(requested true\)/)

      const [ca, ca2, ca3, cb] = await Promise.all([p1, p2, p3, acceptP])
      expect(ca2).toBe(ca)
      expect(ca3).toBe(ca)
      expect(cb).not.toBeNull()

      // Established carrier reuse succeeds when mode and pin match (or pin is disabled).
      expect(await a.connect(b.id, { protocol: "reuse/1" })).toBe(ca)
      expect(await a.connect(b.id, { protocol: "reuse/1", expectedPeerId: b.id })).toBe(ca)
      expect(await a.connect(b.id, { protocol: "reuse/1", expectedPeerId: ca.remoteKey })).toBe(ca)
      expect(await a.connect(b.id, { protocol: "reuse/1", expectedPeerId: false })).toBe(ca)

      // Established carrier rejects invalid pin, mismatched pin, and rawDataChannel mismatch without closing ca.
      await expect(a.connect(b.id, { protocol: "reuse/1", expectedPeerId: "not-a-key" })).rejects.toThrow(RangeError)
      await expectIdentityMismatch(a.connect(b.id, { protocol: "reuse/1", expectedPeerId: wrongKey }))
      await expect(a.connect(b.id, { protocol: "reuse/1", rawDataChannel: true })).rejects.toThrow(
        /already open with rawDataChannel=false \(requested true\)/,
      )
      expect(ca.closed).toBe(false)

      // Pending dial with explicit non-remote pin rejects default remoteKey pin and different explicit pin.
      const ghost1 = (await identityFromSeed(randomSeed())).id
      const g1 = a.connect(ghost1, { expectedPeerId: wrongKey, timeoutMs: 5_000 }).catch(() => {})
      pendingGhosts.push(g1)
      await expectIdentityMismatch(a.connect(ghost1))
      await expectIdentityMismatch(a.connect(ghost1, { expectedPeerId: otherKey }))

      // Pending unpinned dial (expectedPeerId: false) rejects any pinned caller.
      const ghost2 = (await identityFromSeed(randomSeed())).id
      const g2 = a.connect(ghost2, { expectedPeerId: false, timeoutMs: 5_000 }).catch(() => {})
      pendingGhosts.push(g2)
      await expectIdentityMismatch(a.connect(ghost2))
      await expectIdentityMismatch(a.connect(ghost2, { expectedPeerId: wrongKey }))

      // Pending rawDataChannel dial rejects carrier-mode caller.
      const ghost3 = (await identityFromSeed(randomSeed())).id
      const g3 = a.connect(ghost3, { rawDataChannel: true, timeoutMs: 5_000 }).catch(() => {})
      pendingGhosts.push(g3)
      await expect(a.connect(ghost3)).rejects.toThrow(/already open with rawDataChannel=true \(requested false\)/)

      // Established connection originally dialed with expectedPeerId: false still validates the authenticated key.
      const cbClosed = new Promise<void>((resolve) => {
        cb!.onClose(() => resolve())
      })
      await ca.abort(CloseReason.LocalClose)
      await cbClosed
      const [unpinnedA] = await Promise.all([
        a.connect(b.id, { expectedPeerId: false, timeoutMs: 5_000 }),
        b.accept(),
      ])
      expect(await a.connect(b.id)).toBe(unpinnedA)
      await expectIdentityMismatch(a.connect(b.id, { expectedPeerId: wrongKey }))
      expect(unpinnedA.closed).toBe(false)
    } finally {
      await Promise.all([a.close(), b.close()])
      await Promise.all(pendingGhosts)
    }

    // 2. Established rawDataChannel connection must not be returned to a carrier-mode caller.
    const ra = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      bindHost: "127.0.0.1",
      rawDataChannel: true,
    })
    const rb = await bind({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      stunAddr: false,
      bindHost: "127.0.0.1",
      rawDataChannel: true,
    })
    try {
      const acceptRaw = rb.accept()
      const rawConn = await ra.connect(rb.id, { rawDataChannel: true, timeoutMs: 5_000 })
      await acceptRaw
      expect(await ra.connect(rb.id, { rawDataChannel: true })).toBe(rawConn)
      await expect(ra.connect(rb.id)).rejects.toThrow(/already open with rawDataChannel=true \(requested false\)/)
      await expect(ra.connect(rb.id, { rawDataChannel: false })).rejects.toThrow(
        /already open with rawDataChannel=true \(requested false\)/,
      )
      expect(rawConn.closed).toBe(false)
    } finally {
      await Promise.all([ra.close(), rb.close()])
    }
  })

  test("updateRelays invokes bp_conn_update_relay(..., 1) exactly once per swap, including overlapping swaps and close()", async () => {
    const relay2 = startMockRelay()
    const relay3 = startMockRelay()
    const dead = startMockRelay()
    const deadUrl = dead.url
    dead.stop()

    const a = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const updateCalls: number[] = []
    const setReadyCalls: number[] = []
    const origLib = a._lib
    Object.defineProperty(a, "_lib", {
      value: {
        ...origLib,
        bp_conn_update_relay(eng: bigint, conn: bigint, ready: number, now: bigint) {
          updateCalls.push(ready)
          return origLib.bp_conn_update_relay(eng, conn, ready, now)
        },
        bp_conn_set_relay_ready(eng: bigint, conn: bigint, ready: number, now: bigint) {
          setReadyCalls.push(ready)
          return origLib.bp_conn_set_relay_ready(eng, conn, ready, now)
        },
      },
    })

    try {
      await Promise.all([a.connect(b.id, { timeoutMs: 5_000 }), b.accept()])
      updateCalls.length = 0
      setReadyCalls.length = 0

      // Single swap: one 0, one 1, and zero spurious set_relay_ready calls from onStateChange.
      await a.updateRelays([relay2.url])
      expect(updateCalls).toEqual([0, 1])
      expect(setReadyCalls).toEqual([])

      // Overlapping swaps: only the winning swap (relay3) calls bp_conn_update_relay(..., 1).
      updateCalls.length = 0
      setReadyCalls.length = 0
      const p1 = a.updateRelays([relay.url])
      const p2 = a.updateRelays([relay3.url])
      await Promise.all([p1, p2])
      expect(a.signal.url).toBe(relay3.url)
      expect(updateCalls.filter((r) => r === 1)).toEqual([1])
      expect(setReadyCalls).toEqual([])

      // close() while awaiting ready() rejects and never calls bp_conn_update_relay(..., 1).
      updateCalls.length = 0
      const pending = a.updateRelays([deadUrl])
      await a.close()
      await expect(pending).rejects.toThrow()
      expect(updateCalls.filter((r) => r === 1)).toEqual([])
    } finally {
      await Promise.all([a.close(), b.close()])
      relay2.stop()
      relay3.stop()
    }
  })

  test("simultaneous connect() (glare) resolves deterministically on relay-only and UDP", async () => {
    for (const udp of [false, true]) {
      const acceptedA: PeerConn[] = []
      const acceptedB: PeerConn[] = []
      const a = await bind({
        secretKey: randomSeed(),
        relayUrl: relay.url,
        stunAddr: false,
        udp,
        bindHost: "127.0.0.1",
        onConnection: (c) => acceptedA.push(c),
      })
      const b = await bind({
        secretKey: randomSeed(),
        relayUrl: relay.url,
        stunAddr: false,
        udp,
        bindHost: "127.0.0.1",
        onConnection: (c) => acceptedB.push(c),
      })
      try {
        const [ca, cb] = await Promise.all([
          a.connect(b.id, { protocol: "opencode-link/1", timeoutMs: 5_000 }),
          b.connect(a.id, { protocol: "opencode-link/1", timeoutMs: 5_000 }),
        ])
        const aWins = a.id < b.id
        expect(ca.isInitiator).toBe(aWins)
        expect(cb.isInitiator).toBe(!aWins)
        expect(ca.protocol).toBe("opencode-link/1")
        expect(cb.protocol).toBe("opencode-link/1")
        expect(acceptedA).toHaveLength(0)
        expect(acceptedB).toHaveLength(0)

        const sa = ca.openStream()
        await sa.write(enc.encode("from-a"))
        const rb = (await cb.acceptStream())!
        expect(dec.decode((await rb.read())!)).toBe("from-a")

        const sb = cb.openStream()
        await sb.write(enc.encode("from-b"))
        const ra = (await ca.acceptStream())!
        expect(dec.decode((await ra.read())!)).toBe("from-b")
      } finally {
        await Promise.all([a.close(), b.close()])
      }
    }
  })

  test("createConn passes 64-byte (ed_seed || fresh rng) to bp_conn_new_ex and zeroizes scratch", async () => {
    const seedA = randomSeed()
    const a = await bind({ secretKey: seedA, relayUrl: relay.url, stunAddr: false, udp: false })
    const b = await bind({ secretKey: randomSeed(), relayUrl: relay.url, stunAddr: false, udp: false })
    const seenSeeds: Uint8Array[] = []
    const origLib = a._lib
    Object.defineProperty(a, "_lib", {
      value: {
        ...origLib,
        bp_conn_new_ex(...args: Parameters<typeof origLib.bp_conn_new_ex>) {
          expect(args[4]).toBe(64n)
          seenSeeds.push(new Uint8Array(toArrayBuffer(args[3] as never, 0, 64)).slice())
          return origLib.bp_conn_new_ex(...args)
        },
      },
    })
    try {
      const [ca, cb] = await Promise.all([a.connect(b.id, { timeoutMs: 5_000 }), b.accept()])
      const scratch = (a as unknown as { seed64: Uint8Array }).seed64
      expect(scratch.every((x) => x === 0)).toBe(true)

      const cbClosed = new Promise<void>((resolve) => cb!.onClose(() => resolve()))
      await ca.abort(CloseReason.LocalClose)
      await cbClosed

      await Promise.all([a.connect(b.id, { timeoutMs: 5_000 }), b.accept()])
      expect(seenSeeds).toHaveLength(2)
      expect(toHex(seenSeeds[0]!.subarray(0, 32))).toBe(toHex(seedA))
      expect(toHex(seenSeeds[1]!.subarray(0, 32))).toBe(toHex(seedA))
      expect(toHex(seenSeeds[0]!.subarray(32, 64))).not.toBe(toHex(seenSeeds[1]!.subarray(32, 64)))
      expect(scratch.every((x) => x === 0)).toBe(true)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  })
})

describe("BrowserEndpoint & BrowserConn", () => {
  let relay: MockRelay
  beforeAll(() => {
    relay = startMockRelay()
  })
  afterAll(() => {
    relay.stop()
  })

  class FakeDataChannel extends EventTarget {
    label: string
    binaryType = "blob"
    bufferedAmount = 0
    bufferedAmountLowThreshold = 0
    readyState: "connecting" | "open" | "closing" | "closed" = "connecting"
    onopen: (() => void) | null = null
    onmessage: ((ev: { data: ArrayBuffer | string }) => void) | null = null
    onclose: (() => void) | null = null
    peer: FakeDataChannel | null = null
    sent: Uint8Array[] = []

    constructor(label: string) {
      super()
      this.label = label
    }

    open(): void {
      if (this.readyState !== "connecting") return
      this.readyState = "open"
      this.onopen?.()
    }

    send(data: ArrayBufferView): void {
      if (this.readyState !== "open") throw new Error("not open")
      const copy = new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice()
      this.sent.push(copy)
      this.peer?.onmessage?.({ data: copy.buffer })
    }

    close(): void {
      if (this.readyState === "closed") return
      this.readyState = "closed"
      this.onclose?.()
      this.dispatchEvent(new Event("close"))
    }
  }

  function installFakeRtc(opts?: { autoOpen?: boolean; maxMessageSize?: number }) {
    const prev = (globalThis as Record<string, unknown>).RTCPeerConnection
    const pcs = new Map<string, FakePc>()
    let nextId = 1

    class FakePc extends EventTarget {
      id = `pc-${nextId++}`
      iceGatheringState = "complete"
      iceConnectionState = "new"
      localDescription: { type: string; sdp: string } | null = null
      remoteDescription: { type: string; sdp: string } | null = null
      sctp: { maxMessageSize: number } | null =
        opts?.maxMessageSize !== undefined ? { maxMessageSize: opts.maxMessageSize } : null
      onicecandidate: ((ev: { candidate: null }) => void) | null = null
      ondatachannel: ((ev: { channel: FakeDataChannel }) => void) | null = null
      oniceconnectionstatechange: (() => void) | null = null
      localDc: FakeDataChannel | null = null
      remoteDc: FakeDataChannel | null = null
      closed = false

      constructor() {
        super()
        pcs.set(this.id, this)
      }

      createDataChannel(label: string): FakeDataChannel {
        const dc = new FakeDataChannel(label)
        this.localDc = dc
        return dc
      }

      async createOffer(): Promise<{ type: string; sdp: string }> {
        return { type: "offer", sdp: `v=0\r\nfake=${this.id}\r\n` }
      }

      async createAnswer(): Promise<{ type: string; sdp: string }> {
        return { type: "answer", sdp: `v=0\r\nfake=${this.id}\r\n` }
      }

      async setLocalDescription(desc: { type: string; sdp: string }): Promise<void> {
        this.localDescription = desc
      }

      async setRemoteDescription(desc: { type: string; sdp: string }): Promise<void> {
        this.remoteDescription = desc
        if (desc.type === "offer") {
          const m = /fake=(pc-\d+)/.exec(desc.sdp)
          const offerer = m ? pcs.get(m[1]!) : undefined
          if (offerer?.localDc) {
            const rdc = new FakeDataChannel(offerer.localDc.label)
            rdc.peer = offerer.localDc
            offerer.localDc.peer = rdc
            this.remoteDc = rdc
            this.ondatachannel?.({ channel: rdc })
            if (opts?.autoOpen !== false) {
              queueMicrotask(() => {
                offerer.localDc?.open()
                rdc.open()
              })
            }
          }
        }
      }

      async addIceCandidate(): Promise<void> {}

      close(): void {
        this.closed = true
        this.iceConnectionState = "closed"
      }
    }

    ;(globalThis as Record<string, unknown>).RTCPeerConnection = FakePc
    return {
      pcs,
      restore() {
        if (prev === undefined) delete (globalThis as Record<string, unknown>).RTCPeerConnection
        else (globalThis as Record<string, unknown>).RTCPeerConnection = prev
      },
    }
  }

  test("protocol, inbound readiness, 1:1 unsplit framing, and maxMessageSize enforcement", async () => {
    const rtc = installFakeRtc({ autoOpen: false, maxMessageSize: 131_072 })
    const accepted: BrowserConn[] = []
    const a = await bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0 })
    const b = await bindBrowser({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      keepaliveMs: 0,
      onConnection: (c) => accepted.push(c),
    })
    try {
      await expect(a.connect(b.id, { protocol: "bad proto" })).rejects.toBeInstanceOf(RangeError)

      const connectP = a.connect(b.id, { protocol: "opencode-link/1", timeoutMs: 2_000 })
      await Bun.sleep(50)
      // Inbound conn must NOT be delivered before its DataChannel opens.
      expect(accepted).toHaveLength(0)

      // Open both sides of the fake DataChannel.
      const list = [...rtc.pcs.values()]
      const offerer = list.find((p) => p.localDc !== null)!
      const answerer = list.find((p) => p.remoteDc !== null)!
      offerer.localDc!.open()
      answerer.remoteDc!.open()

      const ca = await connectP
      await Bun.sleep(20)
      expect(accepted).toHaveLength(1)
      const cb = accepted[0]!
      expect(ca.protocol).toBe("opencode-link/1")
      expect(cb.protocol).toBe("opencode-link/1")
      await cb.ready()

      // Conflicting protocol on the same peer throws instead of returning ca.
      await expect(a.connect(b.id, { protocol: "opencode-http/1" })).rejects.toThrow(/already open with protocol/)

      // 100 KiB (> 60 KiB BROWSER_CHUNK_BYTES) is sent as ONE unsplit message.
      const big = new Uint8Array(100 * 1024).fill(0xab)
      await cb.send(big)
      expect(answerer.remoteDc!.sent).toHaveLength(1)
      expect(answerer.remoteDc!.sent[0]!.byteLength).toBe(big.byteLength)
      const got = await ca.receive()
      expect(got.byteLength).toBe(big.byteLength)

      // Exceeding negotiated pc.sctp.maxMessageSize (128 KiB) throws RangeError.
      await expect(ca.send(new Uint8Array(131_073))).rejects.toBeInstanceOf(RangeError)
      // Exceeding MAX_RAW_FRAME_BYTES also throws RangeError even when sctp is unset.
      offerer.sctp = null
      await expect(ca.send(new Uint8Array(MAX_RAW_FRAME_BYTES + 1))).rejects.toBeInstanceOf(RangeError)
    } finally {
      a.close()
      b.close()
      rtc.restore()
    }
  })

  test("inbound signaling reject fails pending connect with ConnClosedError and relayFallback enforces 64 KiB cap", async () => {
    const rtc = installFakeRtc({ autoOpen: false })
    const a = await bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0 })
    const peerId = await identityFromSeed(randomSeed())
    let nextReject: CloseReasonCode = CloseReason.Busy
    const peer = new SignalClient({
      url: relay.url,
      identity: peerId,
      keepaliveMs: 0,
      onSignal: (msg) => {
        if (msg.type === "offer") {
          peer.sendSignal({ type: "reject", to: msg.from, reason: nextReject, protocol: msg.protocol })
        }
      },
    })
    const b = await bindBrowser({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      keepaliveMs: 0,
      relayFallback: true,
      acceptTimeoutMs: 60,
    })
    try {
      await peer.ready(2_000)

      const busyErr = await a.connect(peer.id, { protocol: "opencode-link/1", timeoutMs: 2_000 }).catch((e) => e)
      expect(busyErr).toBeInstanceOf(ConnClosedError)
      expect((busyErr as ConnClosedError).reason).toBe(CloseReason.Busy)
      expect((busyErr as ConnClosedError).retryable).toBe(true)

      nextReject = CloseReason.PolicyDenied
      const deniedErr = await a.connect(peer.id, { protocol: "opencode-link/1", timeoutMs: 2_000 }).catch((e) => e)
      expect(deniedErr).toBeInstanceOf(ConnClosedError)
      expect((deniedErr as ConnClosedError).reason).toBe(CloseReason.PolicyDenied)
      expect((deniedErr as ConnClosedError).retryable).toBe(false)

      // Relay fallback activates on timeout, preserves 64 KiB as 1 frame, and rejects > 64 KiB.
      const [ca, cb] = await Promise.all([
        a.connect(b.id, { relayFallback: true, timeoutMs: 60 }),
        b.accept(),
      ])
      expect(ca.mode).toBe("relay")
      expect(cb!.mode).toBe("relay")
      const full = new Uint8Array(MAX_RELAY_DATA_BYTES).fill(0x33)
      await ca.send(full)
      expect((await cb!.receive()).byteLength).toBe(MAX_RELAY_DATA_BYTES)
      await expect(ca.send(new Uint8Array(MAX_RELAY_DATA_BYTES + 1))).rejects.toBeInstanceOf(RangeError)
    } finally {
      a.close()
      b.close()
      peer.close()
      rtc.restore()
    }
  })

  test("inbound connection whose DataChannel never opens times out without being delivered", async () => {
    const rtc = installFakeRtc({ autoOpen: false })
    const accepted: BrowserConn[] = []
    const a = await bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0 })
    const b = await bindBrowser({
      secretKey: randomSeed(),
      relayUrl: relay.url,
      keepaliveMs: 0,
      acceptTimeoutMs: 60,
      onConnection: (c) => accepted.push(c),
    })
    try {
      await expect(a.connect(b.id, { timeoutMs: 80 })).rejects.toThrow(/timed out/)
      await Bun.sleep(40)
      expect(accepted).toHaveLength(0)
    } finally {
      a.close()
      b.close()
      rtc.restore()
    }
  })

  test("enforces maxRxBytes on direct DataChannel and relay fallback, decrementing on receive", async () => {
    const rtc = installFakeRtc({ autoOpen: true })
    await expect(
      bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0, maxRxBytes: 0 }),
    ).rejects.toBeInstanceOf(RangeError)

    const a = await bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0 })
    const b = await bindBrowser({ secretKey: randomSeed(), relayUrl: relay.url, keepaliveMs: 0, maxRxBytes: 100 })
    try {
      const [ac, bc] = await Promise.all([
        a.connect(b.id, { timeoutMs: 2_000, relayFallback: true, maxRxBytes: 50 }),
        b.accept(),
      ])
      expect(bc).not.toBeNull()

      // Direct: queue up to 100 B, drain via receive(), then queue again.
      await ac.send(new Uint8Array(60).fill(1))
      await ac.send(new Uint8Array(40).fill(2))
      expect((await bc!.receive()).byteLength).toBe(60)
      expect((await bc!.receive()).byteLength).toBe(40)
      expect(bc!.closed).toBe(false)

      // Direct overflow (60 + 41 > 100) closes and fails receive() with ConnClosedError(Aborted).
      await ac.send(new Uint8Array(60).fill(3))
      await ac.send(new Uint8Array(41).fill(4))
      expect(bc!.closed).toBe(true)
      const dcErr = await bc!.receive().catch((e) => e)
      expect(dcErr).toBeInstanceOf(ConnClosedError)
      expect((dcErr as ConnClosedError).reason).toBe(CloseReason.Aborted)

      // Relay fallback override (maxRxBytes: 50 on connect).
      ac._onRelay(new Uint8Array(30).fill(5))
      expect(ac.closed).toBe(false)
      ac._onRelay(new Uint8Array(21).fill(6))
      expect(ac.closed).toBe(true)
      const relErr = await ac.receive().catch((e) => e)
      expect(relErr).toBeInstanceOf(ConnClosedError)
      expect((relErr as ConnClosedError).reason).toBe(CloseReason.Aborted)
    } finally {
      a.close()
      b.close()
      rtc.restore()
    }
  })
})

describe("bp_pair_* native FFI (token-pair-v2.json)", () => {
  const lib = loadBloodP2p()
  const te = new TextEncoder()
  const td = new TextDecoder("utf-8", { fatal: true })
  const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"))
  const u16be = (b: Uint8Array, off: number) => (b[off]! << 8) | b[off + 1]!

  function decodeEnrollRespBody(buf: Uint8Array) {
    expect(buf[0]).toBe(1)
    const pkLen = u16be(buf, 1)
    const serverPubHex = toHex(buf.subarray(3, 3 + pkLen))
    let pos = 3 + pkLen
    const readStr = () => {
      const n = u16be(buf, pos)
      pos += 2
      const s = td.decode(buf.subarray(pos, pos + n))
      pos += n
      return s
    }
    const deviceId = readStr()
    const assignedName = readStr()
    const count = u16be(buf, pos)
    pos += 2
    const relayUrls: string[] = []
    for (let i = 0; i < count; i++) relayUrls.push(readStr())
    const serverName = readStr()
    const extLen = u16be(buf, pos)
    pos += 2
    const extHex = toHex(buf.subarray(pos, pos + extLen))
    pos += extLen
    expect(pos).toBe(buf.byteLength)
    return { serverPubHex, deviceId, assignedName, relayUrls, serverName, extHex }
  }

  test("token parse, derive, joiner start/finish/free, and negative vectors via cdylib", async () => {
    const vectors = await Bun.file(new URL("../../../vectors/token-pair-v2.json", import.meta.url)).json()
    const raw = new Uint8Array(BP_PAIR_TOKEN_BYTES)
    const short15 = new Uint8Array(15)

    for (const v of vectors.token_encodings) {
      const inp = te.encode(v.token)
      expect(lib.bp_pair_token_parse(slicePtr(inp), BigInt(inp.byteLength), slicePtr(raw), 16n)).toBe(16)
      expect(toHex(raw)).toBe(v.bytes_hex)
    }
    for (const v of vectors.url_parse_valid) {
      const inp = te.encode(v.input)
      expect(lib.bp_pair_token_parse(slicePtr(inp), BigInt(inp.byteLength), slicePtr(raw), 16n)).toBe(16)
      expect(toHex(raw)).toBe(v.bytes_hex)
    }
    for (const v of vectors.url_parse_invalid) {
      const inp = te.encode(v.input)
      expect(lib.bp_pair_token_parse(slicePtr(inp), BigInt(inp.byteLength), slicePtr(raw), 16n)).toBe(BP_ERR_INVALID_FORMAT)
    }
    // Short output buffer & (NULL, 0) input/output.
    const validTok = te.encode(vectors.session.token)
    expect(lib.bp_pair_token_parse(slicePtr(validTok), BigInt(validTok.byteLength), slicePtr(short15), 15n)).toBe(BP_ERR_BUF_TOO_SMALL)
    expect(lib.bp_pair_token_parse(slicePtr(validTok), BigInt(validTok.byteLength), null, 0n)).toBe(BP_ERR_BUF_TOO_SMALL)
    expect(lib.bp_pair_token_parse(null, 0n, slicePtr(raw), 16n)).toBe(BP_ERR_INVALID_FORMAT)

    // Key derivation.
    const s = vectors.session
    const tokBytes = hex(s.token_hex)
    const keys = new Uint8Array(BP_PAIR_KEYS_LEN)
    const short95 = new Uint8Array(95)
    expect(lib.bp_pair_token_derive(slicePtr(short15), 15n, slicePtr(keys), 96n)).toBe(BP_ERR_INVALID)
    expect(lib.bp_pair_token_derive(slicePtr(tokBytes), 16n, slicePtr(short95), 95n)).toBe(BP_ERR_BUF_TOO_SMALL)
    expect(lib.bp_pair_token_derive(slicePtr(tokBytes), 16n, slicePtr(keys), 96n)).toBe(96)
    expect(toHex(keys.subarray(0, 32))).toBe(s.lookup_pub_hex)
    expect(toHex(keys.subarray(32, 64))).toBe(s.lookup_id_hex)
    expect(toHex(keys.subarray(64, 96))).toBe(s.psk_hex)

    // Joiner start + finish (full session).
    const joinerSk = hex(s.joiner_sk_hex)
    const serverPub = hex(s.server_peer_id_hex)
    const wrongPub = hex(s.joiner_peer_id_hex)
    const rand64 = hex(s.nonce_j_hex + s.eph_j_sk_hex)
    const role = te.encode(s.enroll_req.role)
    const name = te.encode(s.enroll_req.name)
    const platform = te.encode(s.enroll_req.platform)
    const startOut = new Uint8Array(BP_PAIR_JOINER_START_MAX_LEN)
    const respFrame = hex(s.token_resp_hex)
    const bodyOut = new Uint8Array(BP_PAIR_ENROLL_RESP_MAX_LEN)

    const start = () => {
      const n = lib.bp_pair_joiner_start(
        slicePtr(keys), 96n,
        slicePtr(joinerSk), 32n,
        slicePtr(role), BigInt(role.byteLength),
        slicePtr(name), BigInt(name.byteLength),
        slicePtr(platform), BigInt(platform.byteLength),
        slicePtr(rand64), 64n,
        slicePtr(startOut), BigInt(startOut.byteLength),
      )
      expect(n).toBeGreaterThan(8)
      const handle = new DataView(startOut.buffer, startOut.byteOffset, 8).getBigUint64(0, true)
      expect(handle).not.toBe(0n)
      return { handle, req: startOut.slice(8, n) }
    }

    // Short start output buffer.
    expect(
      lib.bp_pair_joiner_start(
        slicePtr(keys), 96n, slicePtr(joinerSk), 32n,
        slicePtr(role), BigInt(role.byteLength),
        slicePtr(name), BigInt(name.byteLength),
        slicePtr(platform), BigInt(platform.byteLength),
        slicePtr(rand64), 64n,
        slicePtr(short95), 95n,
      ),
    ).toBe(BP_ERR_BUF_TOO_SMALL)

    const j1 = start()
    try {
      expect(toHex(j1.req)).toBe(s.token_req_hex)
      // Short finish buffer does not consume the session; retry succeeds.
      expect(
        lib.bp_pair_joiner_finish(j1.handle, slicePtr(respFrame), BigInt(respFrame.byteLength), slicePtr(serverPub), 32n, slicePtr(short15), 15n),
      ).toBe(BP_ERR_BUF_TOO_SMALL)
      const bn = lib.bp_pair_joiner_finish(
        j1.handle, slicePtr(respFrame), BigInt(respFrame.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength),
      )
      expect(bn).toBe(respFrame.byteLength - 152)
      expect(decodeEnrollRespBody(bodyOut.subarray(0, bn))).toEqual({
        serverPubHex: s.server_pub_hex,
        deviceId: s.enroll_resp.device_id,
        assignedName: s.enroll_resp.assigned_name,
        relayUrls: s.enroll_resp.relay_urls,
        serverName: s.enroll_resp.server_name,
        extHex: s.enroll_resp.ext_hex,
      })
      // Replay rejected.
      expect(
        lib.bp_pair_joiner_finish(j1.handle, slicePtr(respFrame), BigInt(respFrame.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength)),
      ).toBe(BP_ERR_BAD_STATE)
    } finally {
      expect(lib.bp_pair_joiner_free(j1.handle)).toBe(BP_OK)
    }
    expect(lib.bp_pair_joiner_free(j1.handle)).toBe(BP_ERR_INVALID)

    // Minimal session (empty name/platform passed as (NULL, 0), no trailing server_name/ext).
    const m = vectors.minimal_session
    const mTok = te.encode(m.token)
    const mRaw = new Uint8Array(16)
    const mKeys = new Uint8Array(96)
    expect(lib.bp_pair_token_parse(slicePtr(mTok), BigInt(mTok.byteLength), slicePtr(mRaw), 16n)).toBe(16)
    expect(lib.bp_pair_token_derive(slicePtr(mRaw), 16n, slicePtr(mKeys), 96n)).toBe(96)
    const workerRole = te.encode("worker")
    const mn = lib.bp_pair_joiner_start(
      slicePtr(mKeys), 96n, slicePtr(joinerSk), 32n,
      slicePtr(workerRole), BigInt(workerRole.byteLength),
      null, 0n, null, 0n,
      slicePtr(rand64), 64n,
      slicePtr(startOut), BigInt(startOut.byteLength),
    )
    expect(mn).toBeGreaterThan(8)
    const mh = new DataView(startOut.buffer, startOut.byteOffset, 8).getBigUint64(0, true)
    try {
      expect(toHex(startOut.subarray(8, mn))).toBe(m.token_req_hex)
      const mResp = hex(m.token_resp_hex)
      const mbn = lib.bp_pair_joiner_finish(
        mh, slicePtr(mResp), BigInt(mResp.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength),
      )
      expect(mbn).toBe(mResp.byteLength - 152)
      expect(decodeEnrollRespBody(bodyOut.subarray(0, mbn))).toEqual({
        serverPubHex: s.server_pub_hex,
        deviceId: "w1",
        assignedName: "",
        relayUrls: [],
        serverName: "",
        extHex: "",
      })
    } finally {
      expect(lib.bp_pair_joiner_free(mh)).toBe(BP_OK)
    }

    // Wrong expected_host_pub, bad host sig, low-order eph_h, and tampered MAC.
    const jWrong = start()
    expect(lib.bp_pair_joiner_finish(jWrong.handle, slicePtr(respFrame), BigInt(respFrame.byteLength), slicePtr(wrongPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength))).toBe(BP_ERR_IDENTITY)
    expect(lib.bp_pair_joiner_free(jWrong.handle)).toBe(BP_OK)

    const badSigResp = hex(vectors.negative_frames.bad_host_sig_resp_hex)
    const jSig = start()
    expect(lib.bp_pair_joiner_finish(jSig.handle, slicePtr(badSigResp), BigInt(badSigResp.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength))).toBe(BP_ERR_AUTH)
    expect(lib.bp_pair_joiner_free(jSig.handle)).toBe(BP_OK)

    const lowOrderResp = hex(vectors.negative_frames.low_order_eph_h_resp_hex)
    const jLo = start()
    expect(lib.bp_pair_joiner_finish(jLo.handle, slicePtr(lowOrderResp), BigInt(lowOrderResp.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength))).toBe(BP_ERR_INVALID)
    expect(lib.bp_pair_joiner_free(jLo.handle)).toBe(BP_OK)

    const badMacResp = respFrame.slice()
    badMacResp[badMacResp.byteLength - 1]! ^= 1
    const jMac = start()
    expect(lib.bp_pair_joiner_finish(jMac.handle, slicePtr(badMacResp), BigInt(badMacResp.byteLength), slicePtr(serverPub), 32n, slicePtr(bodyOut), BigInt(bodyOut.byteLength))).toBe(BP_ERR_AUTH)
    expect(lib.bp_pair_joiner_free(jMac.handle)).toBe(BP_OK)
  })

  test("bp_pair_record_verify checks pair_found strictly via cdylib", async () => {
    const lookupId = await identityFromSeed(randomSeed())
    const hostPub = (await identityFromSeed(randomSeed())).publicKey
    const sig = await signPairPublish(lookupId, 42, "open", hostPub)
    expect(lib.bp_pair_record_verify(1, slicePtr(lookupId.publicKey), 32n, 42n, PAIR_STATUS_BYTE.open, slicePtr(hostPub), 32n, slicePtr(sig), 64n)).toBe(BP_VALID)
    expect(lib.blood_last_trap_code()).toBe(0)
    expect(lib.bp_pair_record_verify(1, slicePtr(lookupId.publicKey), 32n, 43n, PAIR_STATUS_BYTE.open, slicePtr(hostPub), 32n, slicePtr(sig), 64n)).toBe(BP_ERR_AUTH)
    expect(lib.bp_pair_record_verify(1, slicePtr(lookupId.publicKey), 32n, 42n, PAIR_STATUS_BYTE.used, slicePtr(hostPub), 32n, slicePtr(sig), 64n)).toBe(BP_ERR_AUTH)
    expect(lib.bp_pair_record_verify(1, slicePtr(lookupId.publicKey), 32n, 42n, 99, slicePtr(hostPub), 32n, slicePtr(sig), 64n)).toBe(BP_ERR_INVALID)
    // Reject (A = I, R = I, S = 0).
    const idPt = new Uint8Array(32)
    idPt[0] = 1
    const idSig = new Uint8Array(64)
    idSig[0] = 1
    expect(lib.bp_pair_record_verify(1, slicePtr(idPt), 32n, 1n, PAIR_STATUS_BYTE.open, slicePtr(hostPub), 32n, slicePtr(idSig), 64n)).toBe(BP_ERR_AUTH)
  })
})
