import { expect, test } from "bun:test"
import { bind, CloseReason, type PeerConn } from "../src/bun.ts"
import { startMockRelay } from "./mock-relay.ts"

function options(relayUrl: string) {
  return { relayUrl, udp: false, stunAddr: false, secretKey: crypto.getRandomValues(new Uint8Array(32)) } as const
}

test("stripping the protocol cannot authenticate under an inbound default denied by authorization", async () => {
  let strip = false
  const relay = startMockRelay({
    onForward: (msg) => strip && msg.type === "offer" ? { ...msg, protocol: undefined } : msg,
  })
  const claims: (string | undefined)[] = []
  const delivered: PeerConn[] = []
  const server = await bind({
    ...options(relay.url),
    connConfig: { protocol: "private" },
    onAuthorize: (_, protocol) => {
      claims.push(protocol)
      return protocol === undefined ? null : CloseReason.PolicyDenied
    },
    onConnection: (conn) => delivered.push(conn),
  })
  const client = await bind({ ...options(relay.url), connConfig: { protocol: "private" } })
  try {
    await expect(client.connect(server.id)).rejects.toMatchObject({ reason: CloseReason.PolicyDenied })
    strip = true
    await expect(client.connect(server.id)).rejects.toMatchObject({ reason: CloseReason.IdentityMismatch })
    expect(claims).toEqual(["private", undefined])
    expect(delivered).toHaveLength(0)
  } finally {
    await Promise.all([client.close(), server.close()])
    relay.stop()
  }
})

test("failed connection delivery aborts the peer and throwing close listeners cannot strand shutdown", async () => {
  const relay = startMockRelay()
  const closed = Promise.withResolvers<PeerConn>()
  const fail = () => { throw new Error("observer failed") }
  let first = true
  const server = await bind({
    ...options(relay.url),
    onConnection: (conn) => {
      if (!first) return
      first = false
      conn.onClose(fail)
      conn.onClose(() => closed.resolve(conn))
      fail()
    },
  })
  const a = await bind(options(relay.url))
  const b = await bind(options(relay.url))
  try {
    const dial = a.connect(server.id).catch(() => null)
    const conn = await closed.promise
    expect(conn.closed).toBe(true)
    expect(conn.closeReason).toBe(CloseReason.Aborted)
    await dial
    const live = await b.connect(server.id)
    let notified = false
    live.onClose(fail)
    live.onClose(() => { notified = true })
    await b.close({ reason: CloseReason.Shutdown })
    expect(notified).toBe(true)
    expect(await b.accept()).toBeNull()
  } finally {
    await Promise.all([a.close(), b.close(), server.close()])
    relay.stop()
  }
})

test("bind snapshots the admission TTL and timing out one shared dial leaves the other pending", async () => {
  const relay = startMockRelay()
  const acceptPool = { budgets: { test: 1 }, maxTotal: 1, ttlMs: 3000 }
  const auth = Promise.withResolvers<null>()
  const entered = Promise.withResolvers<void>()
  const binding = bind({
    ...options(relay.url),
    acceptPool,
    onAuthorize: () => {
      entered.resolve()
      return auth.promise
    },
  })
  acceptPool.ttlMs = 1
  const server = await binding
  const client = await bind(options(relay.url))
  try {
    const long = client.connect(server.id, { protocol: "test", timeoutMs: 2000 })
    const short = client.connect(server.id, { protocol: "test", timeoutMs: 40 })
    await Promise.all([entered.promise, expect(short).rejects.toThrow(/timed out/)])
    auth.resolve(null)
    const [outbound, inbound] = await Promise.all([long, server.accept()])
    expect(inbound?.verifiedPeerKey).toEqual(client.publicKey)
    expect(outbound.verifiedPeerKey).toEqual(server.publicKey)
  } finally {
    auth.resolve(null)
    await Promise.all([client.close(), server.close()])
    relay.stop()
  }
})
