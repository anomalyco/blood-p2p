import { describe, expect, test } from "bun:test"
import { bind, isDirectMode, type PathMode, type PeerConn } from "../src/bun.ts"
import { deriveLookupKey, encodePairCode, lookupBuckets } from "../src/pair.ts"

const LIVE = process.env.LIVE === "1"
const RELAY_HOST = process.env.P2P_RELAY_HOST ?? "p2p.dev.anoma.ly"
const RELAY_URL = process.env.P2P_RELAY_URL ?? `wss://${RELAY_HOST}/ws`
const STUN_ADDR = process.env.P2P_STUN_ADDR ?? `${RELAY_HOST}:3478`
const EWR_IP = process.env.P2P_EWR_IP ?? "144.202.3.144"
const LHR_IP = process.env.P2P_LHR_IP ?? "104.238.187.112"

const enc = new TextEncoder()
const dec = new TextDecoder()

function randomSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
}

function pinnedWs(ip: string, host: string): (url: string) => WebSocket {
  return () =>
    new WebSocket(`wss://${ip}/ws`, {
      headers: { Host: host },
      tls: { serverName: host },
    } as unknown as string[])
}

function waitForDirect(conn: PeerConn, timeoutMs = 15_000): Promise<PathMode> {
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

describe.skipIf(!LIVE)("live p2p.dev.anoma.ly e2e", () => {
  test("STUN probe + relay-first data + direct UDP upgrade", async () => {
    const a = await bind({ secretKey: randomSeed(), relayUrl: RELAY_URL, stunAddr: STUN_ADDR })
    const b = await bind({ secretKey: randomSeed(), relayUrl: RELAY_URL, stunAddr: STUN_ADDR })
    try {
      console.log(`[live] a.id=${a.id.slice(0, 12)} srflx=${a.srflx ? `${a.srflx.ip}:${a.srflx.port}` : "null"}`)
      console.log(`[live] b.id=${b.id.slice(0, 12)} srflx=${b.srflx ? `${b.srflx.ip}:${b.srflx.port}` : "null"}`)
      expect(a.srflx).not.toBeNull()
      expect(b.srflx).not.toBeNull()

      const acceptP = b.accept()
      const ca = await a.connect(b.id)
      const cb = (await acceptP)!
      console.log(`[live] connected initial mode=${ca.mode}`)

      const sa = ca.openStream()
      await sa.write(enc.encode("hello-live-relay"))
      const sb = (await cb.acceptStream())!
      expect(dec.decode((await sb.read())!)).toBe("hello-live-relay")

      const [modeA, modeB] = await Promise.all([waitForDirect(ca), waitForDirect(cb)])
      console.log(`[live] upgraded modeA=${modeA} modeB=${modeB} rttMs=${ca.rttMs}`)

      const payload = crypto.getRandomValues(new Uint8Array(32 * 1024))
      await sa.write(payload)
      const got = (await sb.read())!
      expect(got).toEqual(payload)
      console.log(`[live] statsA=${JSON.stringify(ca.stats())}`)
    } finally {
      await Promise.all([a.close(), b.close()])
    }
  }, 30_000)

  test("cross-region ewr <-> lhr binary WS relay + direct UDP upgrade", async () => {
    const errors: string[] = []
    const ewr = await bind({
      secretKey: randomSeed(),
      relayUrl: RELAY_URL,
      stunAddr: `${EWR_IP}:3478`,
      createWebSocket: pinnedWs(EWR_IP, RELAY_HOST),
      onSignalError: (e) => errors.push(`ewr:${e.code}:${e.message}`),
    })
    const lhr = await bind({
      secretKey: randomSeed(),
      relayUrl: RELAY_URL,
      stunAddr: `${LHR_IP}:3478`,
      createWebSocket: pinnedWs(LHR_IP, RELAY_HOST),
      onSignalError: (e) => errors.push(`lhr:${e.code}:${e.message}`),
    })
    try {
      console.log(`[live:xregion] ewr srflx=${ewr.srflx ? `${ewr.srflx.ip}:${ewr.srflx.port}` : "null"}`)
      console.log(`[live:xregion] lhr srflx=${lhr.srflx ? `${lhr.srflx.ip}:${lhr.srflx.port}` : "null"}`)
      // Allow cluster Presence delta to propagate across ewr <-> lhr wg0.
      await Bun.sleep(300)

      const acceptP = lhr.accept()
      const cEwr = await ewr.connect(lhr.id)
      const cLhr = (await acceptP)!
      console.log(`[live:xregion] connected initial mode=${cEwr.mode}`)

      const sEwr = cEwr.openStream()
      await sEwr.write(enc.encode("ewr-to-lhr-via-relay"))
      const sLhr = (await cLhr.acceptStream())!
      expect(dec.decode((await sLhr.read())!)).toBe("ewr-to-lhr-via-relay")

      await sLhr.write(enc.encode("lhr-to-ewr-reply"))
      expect(dec.decode((await sEwr.read())!)).toBe("lhr-to-ewr-reply")

      const [m1, m2] = await Promise.all([waitForDirect(cEwr), waitForDirect(cLhr)])
      console.log(`[live:xregion] upgraded ewr=${m1} lhr=${m2} stats=${JSON.stringify(cEwr.stats())}`)
      expect(errors).toEqual([])
    } finally {
      await Promise.all([ewr.close(), lhr.close()])
    }
  }, 30_000)

  test("cross-region ewr <-> lhr relay-only (udp: false) binary WS", async () => {
    const ewr = await bind({
      secretKey: randomSeed(),
      relayUrl: RELAY_URL,
      stunAddr: false,
      udp: false,
      createWebSocket: pinnedWs(EWR_IP, RELAY_HOST),
    })
    const lhr = await bind({
      secretKey: randomSeed(),
      relayUrl: RELAY_URL,
      stunAddr: false,
      udp: false,
      createWebSocket: pinnedWs(LHR_IP, RELAY_HOST),
    })
    try {
      await Bun.sleep(300)
      const acceptP = lhr.accept()
      const cEwr = await ewr.connect(lhr.id)
      const cLhr = (await acceptP)!
      expect(cEwr.mode).toBe("relay")

      const sEwr = cEwr.openStream()
      const payload = crypto.getRandomValues(new Uint8Array(48 * 1024))
      await sEwr.write(payload)
      const sLhr = (await cLhr.acceptStream())!
      expect(await sLhr.read()).toEqual(payload)
      console.log(`[live:xregion-relay] 48 KiB ok relayTx=${cEwr.stats().relayFramesTx} relayRx=${cLhr.stats().relayFramesRx}`)
    } finally {
      await Promise.all([ewr.close(), lhr.close()])
    }
  }, 30_000)

  test("pair_publish + pair_lookup rendezvous lifecycle", async () => {
    const host = await bind({ secretKey: randomSeed(), relayUrl: RELAY_URL, stunAddr: false, udp: false })
    const joiner = await bind({ secretKey: randomSeed(), relayUrl: RELAY_URL, stunAddr: false, udp: false })
    const code = encodePairCode()
    const [bucket] = lookupBuckets()
    const lk = deriveLookupKey(code, bucket)
    try {
      expect(await joiner.signal.pairLookup(lk.publicKey)).toBeNull()
      const pub = await host.signal.pairPublish({ lookupKey: lk.seed, seq: 1, status: "open", ttlSecs: 30 })
      expect(pub.status).toBe("open")
      expect(pub.seq).toBe(1)
      expect(pub.ttlSecs).toBe(30)

      const found = await joiner.signal.pairLookup(lk.publicKey)
      expect(found).not.toBeNull()
      expect(found!.peerKeyHex).toBe(host.id)
      expect(found!.status).toBe("open")
      expect(found!.seq).toBe(1)

      const closed = await host.signal.pairPublish({ lookupKey: lk.seed, seq: 2, status: "closed", ttlSecs: 5 })
      expect(closed.status).toBe("closed")
      expect((await joiner.signal.pairLookup(lk.publicKey))?.status).toBe("closed")
    } finally {
      lk.wipe()
      await Promise.all([host.close(), joiner.close()])
    }
  }, 30_000)
})
