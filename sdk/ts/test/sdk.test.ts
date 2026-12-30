import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { BROWSER_CHUNK_BYTES, splitChunks } from "../src/browser.ts"
import {
  CloseReason,
  ConnClosedError,
  MAX_FRAME_BYTES,
  StreamResetError,
  bind,
  isDirectMode,
  toCarrier,
  type PathMode,
  type PeerConn,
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
  SendBatchWriter,
  decodePollBatch,
  formatIpv4Be,
  parseIpv4Be,
} from "../src/ffi.ts"
import {
  SignalClient,
  decodeRelayFrame,
  encodeRelayFrame,
  identityFromSeed,
  jitteredBackoffMs,
  type InboundSignal,
} from "../src/signal.ts"
import { buildStunBindingRequest, parseStunBindingResponse } from "../src/stun.ts"
import { MAX_RELAY_DATA_BYTES, toHex } from "../src/types.ts"
import { startMockRelay, type MockRelay } from "./mock-relay.ts"

const enc = new TextEncoder()
const dec = new TextDecoder()

function randomSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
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

    const udp = new Uint8Array([4, 127, 0, 0, 1, 0x10, 0xe1, 0xaa, 0xbb])
    put(BP_ACT_SEND_UDP, 0, udp)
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
      onSendUdpV4: (ip, port, d) => seen.push(`udp:${formatIpv4Be(ip)}:${port}:${toHex(d)}`),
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

    expect(count).toBe(12)
    expect(seen).toEqual([
      "udp:127.0.0.1:4321:aabb",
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
      expect(a.sendRelay(idB.publicKey, new Uint8Array(65_536).fill(0x42))).toBe(true)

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
