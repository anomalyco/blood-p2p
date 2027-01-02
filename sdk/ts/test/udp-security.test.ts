import { expect, test } from "bun:test"
import { bind, isDirectMode, type PeerConn, type PeerEndpoint } from "../src/bun.ts"
import { buildStunBindingRequest } from "../src/stun.ts"
import { startMockRelay } from "../src/testing.ts"

interface UdpInternals {
  udpRoutes: Map<number | string, PeerConn>
  iceUsers: Map<string, PeerConn>
  udpV4ByAddr: Map<number, UdpInternals["udp"]>
  udp: { send(data: Uint8Array): boolean; sendMany(batch: unknown[]): number }
  handleUdp(buf: Uint8Array, port: number, addr: string): void
  handleSignal(msg: { type: "candidate"; from: string; candidate: string }): void
  udpPeer(buf: Uint8Array, key: number | string, now: bigint): PeerConn | undefined
  trackUdp(conn: PeerConn, key: number | string, data: Uint8Array): boolean
  flushUdpBatch(batch: Array<Uint8Array | number | string>): void
}

async function direct(conn: PeerConn): Promise<void> {
  if (isDirectMode(conn.mode)) return
  await new Promise<void>((resolve) => {
    const off = conn.onPathChange((mode) => {
      if (!isDirectMode(mode)) return
      off()
      resolve()
    })
  })
}

async function loopback(run: (a: PeerEndpoint, b: PeerEndpoint, ca: PeerConn, udp: UdpInternals, relayUrl: string) => Promise<void>) {
  const relay = startMockRelay()
  const opts = { relayUrl: relay.url, stunAddr: false, bindHost: "127.0.0.1", ipv6: false, connConfig: { allowLoopback: true } } as const
  const endpoints: PeerEndpoint[] = []
  try {
    for (const seed of [1, 2]) endpoints.push(await bind({ ...opts, secretKey: new Uint8Array(32).fill(seed) }))
    const a = endpoints[0]!
    const b = endpoints[1]!
    const accepted = b.accept()
    const ca = await a.connect(b.id)
    await Promise.all([direct(ca), direct((await accepted)!)])
    await run(a, b, ca, a as unknown as UdpInternals, relay.url)
  } finally {
    await Promise.all(endpoints.map((ep) => ep.close()))
    relay.stop()
  }
}

function iceRequest(udp: UdpInternals, owner: PeerConn): Uint8Array {
  const user = [...udp.iceUsers].find(([, conn]) => conn === owner)![0]
  const name = new TextEncoder().encode(`${user}:fake`)
  const mi = 24 + ((name.length + 3) & ~3)
  const req = new Uint8Array(mi + 24)
  req.set(buildStunBindingRequest(new Uint8Array(12)).subarray(0, 20))
  req[3] = req.length - 20
  req.set([0, 6, 0, name.length], 20)
  req.set(name, 24)
  req.set([0, 8, 0, 20], mi)
  return req
}

test("STUN dispatch isolates peer budgets and prevents fan-out and direct tuple theft", async () => {
  await loopback(async (a, b, ca, udp, relayUrl) => {
    const c = await bind({
      relayUrl, secretKey: new Uint8Array(32).fill(3), udp: false, stunAddr: false,
    })
    try {
      const accepted = c.accept()
      const cc = await a.connect(c.id)
      await accepted
      const key = 0x7f000001 * 65536 + b.udpPort
      const bare = buildStunBindingRequest(new Uint8Array(12))
      const before = ca.stats().udpPacketsTx + cc.stats().udpPacketsTx
      for (let p = 10000; p < 11032; p++) udp.handleUdp(bare, p, "127.0.0.1")
      expect(ca.stats().udpPacketsTx + cc.stats().udpPacketsTx).toBe(before)
      expect(udp.udpRoutes.size).toBe(1)
      udp.handleSignal({ type: "candidate", from: c.id, candidate: `candidate:x 1 udp 1234567 127.0.0.1 ${b.udpPort} typ host` })
      expect(udp.udpRoutes.get(key) === ca).toBe(true)
      const rx = cc.stats().udpPacketsRx
      udp.handleUdp(new Uint8Array([23, 254, 253, 0]), b.udpPort, "127.0.0.1")
      expect(cc.stats().udpPacketsRx).toBe(rx)

      // A matching local username with bogus integrity reaches only its owner.
      const req = iceRequest(udp, cc)
      const tx = cc.stats().udpPacketsTx
      udp.handleUdp(req, b.udpPort, "127.0.0.1")
      expect(cc.stats().udpPacketsRx).toBe(rx + 1)
      expect(cc.stats().udpPacketsTx).toBe(tx)
      expect(udp.udpRoutes.get(key) === ca).toBe(true)
      const now = process.hrtime.bigint() + 2_000_000_000n
      let dispatched = 0
      for (let i = 0; i < 1024; i++) if (udp.udpPeer(req, i, now) === cc) dispatched++
      expect(dispatched).toBe(1024)
      expect(udp.udpPeer(req, "::1:9999", now)).toBeUndefined()
      expect(udp.udpPeer(iceRequest(udp, ca), key, now) === ca).toBe(true)
      expect(udp.udpPeer(req, key, now)).toBeUndefined()
      expect(udp.udpPeer(req, "::1:9999", now + 1_000_000_000n) === cc).toBe(true)
    } finally {
      await c.close()
    }
  })
})

test("ICE responses require a live transaction on the same tuple and cannot install a DTLS route", async () => {
  await loopback(async (_a, _b, ca, udp) => {
    const check = buildStunBindingRequest(new Uint8Array(12))
    const response = check.slice()
    response[0] = 1
    const key = "::1:9999"
    const now = process.hrtime.bigint()
    expect(udp.udpPeer(response, key, now)).toBeUndefined()
    udp.trackUdp(ca, key, check)
    expect(udp.udpPeer(response, "::1:9998", now)).toBeUndefined()
    expect(udp.udpPeer(response, key, now) === ca).toBe(true)
    expect(udp.udpRoutes.has(key)).toBe(false)
    expect(udp.udpPeer(new Uint8Array([23]), key, now)).toBeUndefined()
    expect(udp.udpPeer(response, key, now + 31_000_000_000n)).toBeUndefined()
    expect(udp.udpPeer(new Uint8Array([22]), key, now + 31_000_000_000n)).toBeUndefined()
  })
})

test("backpressure drops ciphertext instead of retrying it after ICE restart", async () => {
  await loopback(async (a, b, ca, udp) => {
    const original = udp.udp
    const key = 0x7f000001 * 65536 + a.udpPort
    const blocked: Uint8Array[] = []
    try {
      udp.udp = {
        send(data) { blocked.push(data.slice()); return false },
        sendMany(batch) {
          for (let i = 0; i < batch.length; i += 3) blocked.push((batch[i] as Uint8Array).slice())
          return 0
        },
      }
      udp.udpV4ByAddr.set(key, udp.udp)
      await ca.openStream().write(new Uint8Array(400))
      expect(blocked.some((data) => data[0] === 23 && data.length > 400)).toBe(true)
      expect(ca.restartIce()).toBe(true)
      const sent: Uint8Array[] = []
      udp.udp.send = (data) => { sent.push(data); return true }
      const fresh = buildStunBindingRequest(new Uint8Array(12))
      udp.flushUdpBatch([fresh, b.udpPort, "127.0.0.1"])
      expect(sent).toEqual([fresh])
      expect(udp.udpRoutes.size).toBe(0)
    } finally {
      udp.udpV4ByAddr.set(key, original)
      udp.udp = original
    }
  })
})
