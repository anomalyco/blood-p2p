import { afterEach, expect, test } from "bun:test"
import { SignalClient, SignalRequestError, encodeRelayFrame, type SignalClientOptions } from "../src/signal.ts"

const identity = {
  publicKey: new Uint8Array(32),
  id: "00".repeat(32),
  async sign() { return new Uint8Array(64) },
}
const other = "11".repeat(32)
const miss = { type: "error", code: "not_found" }
const offer = { type: "offer", to: other, sdp: "v=0" } as const

class Socket {
  readyState = WebSocket.OPEN
  bufferedAmount = 0
  sent: string[] = []
  reason?: string
  onmessage?: (event: { data: string | Uint8Array }) => void
  onclose?: (event: { code: number; reason: string }) => void

  send(data: string | Uint8Array) {
    this.sent.push(typeof data === "string" ? JSON.parse(data).type : "binary")
    this.bufferedAmount += typeof data === "string" ? new TextEncoder().encode(data).length : data.byteLength
  }
  close(_code: number, reason: string) { this.reason = reason }
  emit(msg: object) { this.onmessage?.({ data: JSON.stringify(msg) }) }
  auth() {
    this.emit({
      type: "authed", peer_key_hex: identity.id, max_relay_data_bytes: 65536,
      max_tx_buf_bytes: 458752, rate_per_sec: 60, rate_burst: 120,
    })
  }
}

const clients: SignalClient[] = []
afterEach(() => {
  for (const client of clients.splice(0)) client.close()
})

function setup(options: Partial<SignalClientOptions> = {}) {
  const sockets: Socket[] = []
  const second = Promise.withResolvers<Socket>()
  const third = Promise.withResolvers<Socket>()
  const client = new SignalClient({
    identity, urls: ["ws://one.invalid", "ws://two.invalid"], keepaliveMs: 0,
    minBackoffMs: 1, maxBackoffMs: 1,
    createWebSocket: () => {
      const socket = new Socket()
      sockets.push(socket)
      if (sockets.length === 2) second.resolve(socket)
      if (sockets.length === 3) third.resolve(socket)
      return socket as unknown as WebSocket
    },
    ...options,
  })
  clients.push(client)
  return { client, sockets, first: sockets[0]!, second: second.promise, third: third.promise }
}

test("synchronous relay replacement from invalid_authed cannot open a third socket", async () => {
  let frames = 0
  const { client, first, sockets } = setup({
    onError: () => client.updateUrls(["ws://new.invalid"]),
    onRelay: () => { frames++ },
  })
  const late = first.onmessage!
  const close = first.onclose!
  first.emit({ type: "authed" })
  sockets[1]!.auth()
  late({ data: encodeRelayFrame(identity.publicKey, new Uint8Array([1])) })
  close({ code: 4000, reason: "duplicate_login" })
  await Bun.sleep(20)
  expect(sockets).toHaveLength(2)
  expect(frames).toBe(0)
  expect(client.authed).toBe(true)
  expect(client.sendSignal(offer)).toBe(true)
  expect(sockets[1]!.sent).toEqual(["offer"])
})

test("silent reconnect expires independently of ready waiters and fails over", async () => {
  const { client, first, second, third } = setup({ authTimeoutMs: 25 })
  first.auth()
  first.onclose!({ code: 1006, reason: "" })
  const silent = await second
  const late = silent.onmessage!
  const replacement = await third
  expect(silent.reason).toBe("auth_timeout")
  replacement.auth()
  late({ data: JSON.stringify({ type: "error", code: "duplicate_login" }) })
  expect(client.authed).toBe(true)
  expect(client.url).toBe("ws://one.invalid")
})

test("disabled reconnect settles ready even on silent or throwing sockets", async () => {
  const { client, first } = setup({ reconnect: false, authTimeoutMs: 10 })
  await expect(client.ready(0)).rejects.toThrow(/auth timed out/)
  expect(first.reason).toBe("auth_timeout")
  const failed = setup({ reconnect: false, createWebSocket() { throw new Error("offline") } })
  await expect(failed.client.ready(0)).rejects.toThrow(/disconnected/)
})

test("a delayed publish signer cannot publish on the replacement relay", async () => {
  const { client, first, sockets } = setup()
  first.auth()
  const gate = Promise.withResolvers<Uint8Array>()
  const lookupKey = { ...identity, sign: () => gate.promise }
  const publish = client.pairPublish({ lookupKey, seq: 1, status: "open" })
  client.updateUrls(["ws://new.invalid"])
  sockets[1]!.auth()
  gate.resolve(new Uint8Array(64))
  await expect(publish).rejects.toThrow(/relay changed/)
  expect(first.sent).toEqual([])
  expect(sockets[1]!.sent).toEqual([])
})

test("a timeout retires uncorrelated replies and rejects siblings", async () => {
  const { client, first, second } = setup()
  first.auth()
  const late = first.onmessage!
  const a = client.pairLookup(identity.id, { timeoutMs: 10 })
  const b = client.pairLookup(other, { timeoutMs: 0 })
  for (const result of await Promise.allSettled([a, b])) {
    expect(result.status).toBe("rejected")
    if (result.status === "rejected") expect(result.reason.message).toContain("timed out")
  }
  expect(first.reason).toBe("pair_timeout")
  const next = await second
  next.auth()
  const lookup = client.pairLookup(other, { verify: false })
  late({ data: JSON.stringify(miss) })
  next.emit({
    type: "pair_found", lookup_pub_hex: other, peer_key_hex: identity.id,
    status: "open", seq: 1, sig_hex: "00".repeat(64),
  })
  expect((await lookup)?.lookupPubHex).toBe(other)
})

for (const code of ["rate_limited", "invalid_message"] as const) {
  test(`ambiguous ${code} retires the socket and rejects all pending pair requests`, async () => {
    const errors: Array<{ code: string; message: string }> = []
    const { client, first, second } = setup({ onError: (err) => errors.push(err) })
    first.auth()
    const late = first.onmessage!
    const a = client.pairLookup(identity.id, { timeoutMs: 0 })
    const b = client.pairLookup(other, { timeoutMs: 0 })
    first.emit({ type: "error", code, message: "ambiguous" })
    for (const result of await Promise.allSettled([a, b])) {
      expect(result.status).toBe("rejected")
      if (result.status === "rejected") {
        expect(result.reason).toBeInstanceOf(SignalRequestError)
        expect(result.reason.code).toBe(code)
      }
    }
    expect(first.reason).toBe(code)
    expect(client.authed).toBe(false)
    expect(errors).toEqual(code === "rate_limited" ? [{ code, message: "ambiguous" }] : [])

    // Ordered late replies from the retired socket must not satisfy a retry on the new socket.
    const next = await second
    next.auth()
    const retry = client.pairLookup(other, { verify: false })
    late({ data: JSON.stringify(miss) })
    late({
      data: JSON.stringify({
        type: "pair_found", lookup_pub_hex: other, peer_key_hex: identity.id,
        status: "closed", seq: 1, sig_hex: "00".repeat(64),
      }),
    })
    next.emit({
      type: "pair_found", lookup_pub_hex: other, peer_key_hex: identity.id,
      status: "open", seq: 2, sig_hex: "00".repeat(64),
    })
    const found = await retry
    expect(found?.status).toBe("open")
    expect(found?.seq).toBe(2)

    // Without pending pair requests, the same generic error leaves the socket open.
    errors.length = 0
    next.emit({ type: "error", code, message: "idle" })
    expect(client.authed).toBe(true)
    expect(next.reason).toBeUndefined()
    expect(errors).toEqual([{ code, message: "idle" }])
  })
}

test("all writes respect the byte cap and repeated attempts cannot defer stall timeout", async () => {
  const { client, first } = setup({ reconnect: false, writeTimeoutMs: 25, keepaliveMs: 2 })
  first.auth()
  const payload = new Uint8Array(65536)
  for (let n = 0; n < 32; n++) client.sendRelay(identity.publicKey, payload)
  expect(first.sent).toHaveLength(15)
  expect(first.bufferedAmount).toBeLessThanOrEqual(1024 * 1024)
  first.bufferedAmount = 1024 * 1024 - 1
  expect(client.sendSignal(offer)).toBe(false)
  await expect(client.pairLookup(other)).rejects.toThrow(/blocked/)
  await expect(client.pairPublish({ lookupKey: identity, seq: 1, status: "open" })).rejects.toThrow(/blocked/)
  await Bun.sleep(40)
  expect(first.sent).toHaveLength(15)
  expect(first.reason).toBe("write_timeout")
  expect(client.authed).toBe(false)
})

test("drain allows new requests without a rejected write stealing a miss", async () => {
  const { client, first } = setup({ writeTimeoutMs: 15 })
  first.auth()
  first.bufferedAmount = 1024 * 1024
  await expect(client.pairLookup(identity.id)).rejects.toThrow(/blocked/)
  first.bufferedAmount = 0
  const lookup = client.pairLookup(other)
  first.emit(miss)
  await expect(lookup).resolves.toBeNull()
  first.bufferedAmount = 0
  await Bun.sleep(30)
  expect(client.authed).toBe(true)
})
