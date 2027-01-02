import { expect, test } from "bun:test"
import { bind, CloseReason, ConnClosedError, StreamResetError, type PeerConn } from "../src/bun.ts"
import { startMockRelay } from "./mock-relay.ts"

async function pair(run: (a: PeerConn, b: PeerConn) => Promise<void>, window = 65536, remoteWindow = window) {
  const relay = startMockRelay()
  const opts = {
    relayUrl: relay.url, stunAddr: false, udp: false,
    rxHighWaterBytes: window, connConfig: { maxRxBytes: 65536 },
  } as const
  const a = await bind({ ...opts, secretKey: crypto.getRandomValues(new Uint8Array(32)) })
  const b = await bind({ ...opts, rxHighWaterBytes: remoteWindow, secretKey: crypto.getRandomValues(new Uint8Array(32)) })
  try {
    const [client, server] = await Promise.all([a.connect(b.id), b.accept()])
    await run(client, server!)
  } finally {
    await Promise.all([a.close(), b.close()])
    relay.stop()
  }
}

test("finished streams leave both maps after the last frame and FIN", () =>
  pair(async (a, b) => {
    for (let i = 0; i < 32; i++) {
      const s = a.openStream()
      await s.write(new Uint8Array([i]))
      s.close()
      const r = (await b.acceptStream())!
      r.close()
      expect(await s.read()).toBeNull()
      expect(a["streams"].size).toBe(0)
      expect(b["streams"].get(r.id)).toBe(r)
      expect(await r.read()).toEqual(new Uint8Array([i]))
      expect(await r.read()).toBeNull()
      expect(b["streams"].size).toBe(0)
    }
  }))

test("reset can still invalidate an empty frame handed to a pending reader after both FINs", () =>
  pair(async (a) => {
    const s = a.openStream()
    const read = s.read()
    expect(a._onFrame(s.id, new Uint8Array())).toBe(true)
    a._onStreamHalfClosed(s.id)
    s.close()
    a._onStreamReset(s.id, 42)
    await expect(read).rejects.toBeInstanceOf(StreamResetError)
    expect(a["streams"].size).toBe(0)
    expect(a["unreadFrames"]).toBe(0)
  }))

test("queued FIN keeps the stream until blocked writes drain", () =>
  pair(async (a, b) => {
    const s = a.openStream()
    await s.write(new Uint8Array(4096))
    const next = s.write(new Uint8Array([9]))
    s.close()
    const r = (await b.acceptStream())!
    r.close()
    expect(await s.read()).toBeNull()
    expect(a["streams"].get(s.id)).toBe(s)
    expect((await r.read())?.length).toBe(4096)
    await next
    expect(await r.read()).toEqual(new Uint8Array([9]))
    expect(await r.read()).toBeNull()
    expect(a["streams"].size).toBe(0)
    expect(b["streams"].size).toBe(0)
  }, 4096))

test("empty frames exhaust the stream budget and abort instead of silently dropping data", () =>
  pair(async (a, b) => {
    const s = a.openStream()
    const empty = new Uint8Array()
    await s.write(empty)
    const r = (await b.acceptStream())!
    const closed = new Promise<number>((resolve) => b.onClose(resolve))
    for (let i = 0; i < 8; i++) await s.writeMany(Array(128).fill(empty))
    expect(await closed).toBe(CloseReason.Aborted)
    expect(r._rx.length).toBe(0)
    await expect(r.read()).rejects.toBeInstanceOf(ConnClosedError)
  }))

test("aggregate unread byte overflow aborts and discards prior streams", () =>
  pair(async (a, b) => {
    await a.openStream().write(new Uint8Array(49152))
    const r = (await b.acceptStream())!
    const closed = new Promise<number>((resolve) => b.onClose(resolve))
    await a.openStream().write(new Uint8Array(49152))
    expect(await closed).toBe(CloseReason.Aborted)
    expect(r.bufferedRxBytes).toBe(0)
    await expect(r.read()).rejects.toBeInstanceOf(ConnClosedError)
  }))

test("aggregate frame budget includes empty frames and returns slots on read and reset", () =>
  pair(async (_, b) => {
    const empty = new Uint8Array()
    for (let i = 0; i < 4096; i++) expect(b._onFrame(i % 4, empty)).toBe(true)
    expect(b._onFrame(4, empty)).toBe(false)
    const r = (await b.acceptStream())!
    expect(await r.read()).toEqual(empty)
    expect(b._onFrame(4, empty)).toBe(true)
    b._onStreamReset(1, 42)
    expect((await b.acceptStream())!.id).toBe(2)
    for (let i = 0; i < 1024; i++) expect(b._onFrame(5, empty)).toBe(true)
    expect(b._onFrame(6, empty)).toBe(false)
  }))

test("both local and remote reset after FIN invalidate unread data and release bytes", () =>
  pair(async (_, b) => {
    const data = new Uint8Array(65536)
    for (const id of [0, 2]) {
      expect(b._onFrame(id, data)).toBe(true)
      const r = (await b.acceptStream())!
      b._onStreamHalfClosed(id)
      expect(r.bufferedRxBytes).toBe(data.length)
      if (id === 0) b._onStreamReset(id, 42)
      else r.reset(42)
      expect(r.bufferedRxBytes).toBe(0)
      await expect(r.read()).rejects.toBeInstanceOf(StreamResetError)
      await expect(r.write(data)).rejects.toBeInstanceOf(StreamResetError)
    }
    expect(b._onFrame(4, data)).toBe(true)
    b._onStreamHalfClosed(4)
    const r = (await b.acceptStream())!
    expect((await r.read())?.length).toBe(data.length)
    expect(await r.read()).toBeNull()
  }))

test("impossible writes and excessive batches reject without blocking valid writes", () =>
  pair(async (a, b) => {
    const s = a.openStream()
    const oversized = new Uint8Array(4097)
    await expect(s.write(oversized)).rejects.toBeInstanceOf(RangeError)
    await expect(s.writeMany([new Uint8Array(1), oversized])).rejects.toBeInstanceOf(RangeError)
    await expect(s.writeMany(Array(16385).fill(new Uint8Array()))).rejects.toBeInstanceOf(RangeError)
    await s.write(new Uint8Array(4096))
    const next = s.write(new Uint8Array([9]))
    const r = (await b.acceptStream())!
    expect((await r.read())?.length).toBe(4096)
    await next
    expect(await r.read()).toEqual(new Uint8Array([9]))
  }, 4096))

test("each peer's receive window limits only incoming frames", () =>
  pair(async (a, b) => {
    const s = a.openStream()
    await s.write(new Uint8Array([1]))
    const r = (await b.acceptStream())!
    expect(await r.read()).toEqual(new Uint8Array([1]))
    const large = new Uint8Array(4097).fill(2)
    await r.write(large)
    expect(await s.read()).toEqual(large)
    await r.writeMany([large, large])
    expect(await s.read()).toEqual(large)
    expect(await s.read()).toEqual(large)
    await expect(s.write(new Uint8Array(4097))).rejects.toBeInstanceOf(RangeError)
    await s.write(new Uint8Array([3]))
    expect(await r.read()).toEqual(new Uint8Array([3]))
  }, 65536, 4096))

test("reset between delivery and the read continuation releases credit exactly once", () =>
  pair(async (_, b) => {
    const r = b._ensureStream(0)
    const read = r.read()
    const data = new Uint8Array(65536)
    expect(b._onFrame(0, data)).toBe(true)
    b._onStreamReset(0, 42)
    await expect(read).rejects.toBeInstanceOf(StreamResetError)
    expect(b._onFrame(2, data)).toBe(true)
    expect(b._onFrame(4, new Uint8Array(1))).toBe(false)
  }))
