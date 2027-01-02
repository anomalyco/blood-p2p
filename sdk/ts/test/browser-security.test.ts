import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { bindBrowser, type BrowserBindOptions, type BrowserConn } from "../src/browser.ts"
import { SignalClient, encodeRelayBpFrame, identityFromSeed } from "../src/signal.ts"
import { CloseReason, RELAY_BP_FLAG_DROPPED, RELAY_BP_FLAG_PAUSE } from "../src/types.ts"

const peer = "11".repeat(32)
const other = "22".repeat(32)

class Socket {
  readyState = WebSocket.OPEN
  onmessage?: (event: { data: string | ArrayBuffer }) => void
  forward?: (data: string | Uint8Array) => void
  sent: string[] = []
  send(text: string | Uint8Array) {
    if (text instanceof Uint8Array) return this.forward?.(text)
    const msg = JSON.parse(text)
    this.sent.push(msg.type)
    if (msg.type === "auth") {
      this.emit({
        type: "authed", peer_key_hex: msg.peer_key_hex, max_relay_data_bytes: 4096,
        max_tx_buf_bytes: 8192, rate_per_sec: 60, rate_burst: 120,
      })
    } else this.forward?.(text)
  }
  emit(msg: object) {
    this.onmessage?.({ data: msg instanceof Uint8Array ? new Uint8Array(msg).buffer : JSON.stringify(msg) })
  }
  challenge() {
    this.emit({ type: "challenge", nonce_hex: "aa".repeat(32) })
  }
  offer(from = peer) {
    this.emit({ type: "offer", from, sdp: "v=0\r\n" })
  }
  close() {}
}

class Channel {
  label = "p2p"
  readyState = "connecting"
  onopen?: () => void
  onmessage?: (event: { data: ArrayBuffer }) => void
  open() {
    this.readyState = "open"
    this.onopen?.()
  }
  emit(...bytes: number[]) {
    this.onmessage?.({ data: new Uint8Array(bytes).buffer })
  }
  close() {
    this.readyState = "closed"
  }
}

class Pc {
  static all: Pc[] = []
  constructor() { Pc.all.push(this) }
  dc = new Channel()
  delay?: Promise<void>
  iceConnectionState = "new"
  oniceconnectionstatechange?: () => void
  failIce() {
    this.iceConnectionState = "failed"
    this.oniceconnectionstatechange?.()
  }
  localDescription?: RTCSessionDescriptionInit
  ondatachannel?: (event: { channel: Channel }) => void
  createDataChannel() { return this.dc }
  async createOffer() { return { type: "offer", sdp: "v=0\r\n" } }
  async createAnswer() { return { type: "answer", sdp: "v=0\r\n" } }
  async setLocalDescription(desc: RTCSessionDescriptionInit) { this.localDescription = desc }
  async setRemoteDescription(desc: RTCSessionDescriptionInit) {
    if (this.delay) await this.delay
    if (desc.type === "offer") this.ondatachannel?.({ channel: this.dc })
  }
  close() {}
}

async function bind(options: Partial<BrowserBindOptions> = {}) {
  const socket = new Socket()
  const endpoint = await bindBrowser({
    secretKey: new Uint8Array(32),
    keepaliveMs: 0,
    createWebSocket: () => {
      queueMicrotask(() => socket.challenge())
      return socket as unknown as WebSocket
    },
    ...options,
  })
  return { endpoint, socket }
}

async function relayPair(waitForDialTimeout = false) {
  const a = await bind({ relayFallback: true })
  const b = await bind({
    relayFallback: true, listen: true, secretKey: new Uint8Array(32).fill(1),
    acceptTimeoutMs: waitForDialTimeout ? 10 : undefined,
    maxRxBytes: waitForDialTimeout ? 2 : undefined,
  })
  const answer = Promise.withResolvers<void>()
  const commit = Promise.withResolvers<void>()
  const applied = Promise.withResolvers<void>()
  const frames: Uint8Array[] = []
  for (const [src, dst] of [[a, b], [b, a]] as const) {
    src.socket.forward = (data) => {
      if (typeof data === "string") {
        const msg = JSON.parse(data)
        dst.socket.emit({ ...msg, from: src.endpoint.id })
        if (msg.type === "answer") answer.resolve()
        return
      }
      const frame = new Uint8Array(data)
      frame.set(src.endpoint.publicKey, 1)
      dst.socket.emit(frame)
      if (src === b) commit.resolve()
      else frames.push(frame)
    }
  }
  const dial = a.endpoint.connect(b.endpoint.id, { protocol: "link", timeoutMs: waitForDialTimeout ? 40 : undefined })
  const dialer = Pc.all[0]!
  dialer.delay = applied.promise
  await answer.promise
  Pc.all[1]!.failIce()
  await commit.promise
  if (!waitForDialTimeout) dialer.failIce()
  applied.resolve()
  const [sender, receiver] = await Promise.all([dial, b.endpoint.accept()])
  return { a, b, sender, receiver: receiver!, frames, close() { a.endpoint.close(); b.endpoint.close() } }
}

describe("Browser security", () => {
  const globals = globalThis as Record<string, unknown>
  const original = globals.RTCPeerConnection
  beforeEach(() => {
    Pc.all.length = 0
    globals.RTCPeerConnection = Pc
  })
  afterEach(() => {
    if (original === undefined) delete globals.RTCPeerConnection
    else globals.RTCPeerConnection = original
  })

  test("fallback needs peer opt-in for the same protocol", async () => {
    for (const attr of ["", "a=x-blood-relay:seq32:other\r\n"]) {
      const { endpoint, socket } = await bind({ relayFallback: true })
      try {
        const dial = endpoint.connect(peer, { protocol: "link" })
        await Bun.sleep(0)
        socket.emit({ type: "answer", from: peer, sdp: `v=0\r\n${attr}` })
        await Bun.sleep(0)
        endpoint["conns"].get(peer)!._onRelay(new Uint8Array(4))
        Pc.all.at(-1)!.failIce()
        await expect(dial).rejects.toMatchObject({ reason: CloseReason.IceFailed })
      } finally {
        endpoint.close()
      }
    }
  })

  test("peer fallback cannot select the path or disturb a direct connection", async () => {
    const { endpoint, socket } = await bind({ relayFallback: true })
    try {
      const dial = endpoint.connect(peer)
      const pc = Pc.all[0]!
      await Bun.sleep(0)
      socket.emit({ type: "answer", from: peer, sdp: "v=0\r\na=x-blood-relay:seq32:\r\n" })
      await Bun.sleep(0)
      const conn = endpoint["conns"].get(peer)!
      conn._onRelay(new Uint8Array(4))
      expect(conn.mode).toBe("none")
      pc.dc.open()
      expect((await dial).mode).toBe("direct")
      conn._onRelay(Uint8Array.of(0, 0, 0, 1, 42))
      conn._onRelayDropped()
      pc.dc.emit(3)
      expect(await conn.receive()).toEqual(Uint8Array.of(3))
      pc.failIce()
      expect(conn.closed).toBe(true)
    } finally {
      endpoint.close()
    }
  })

  test("ICE failure during answer falls back once and keeps one relay frame per message", async () => {
    const pair = await relayPair()
    const { sender, receiver, frames, b } = pair
    try {
      expect([sender.mode, receiver.mode]).toEqual(["relay", "relay"])
      const pc = Pc.all[1]!
      pc.dc.open()
      pc.dc.emit(1)
      expect(receiver.mode).toBe("relay")
      const full = Uint8Array.from({ length: 4096 - 4 }, (_, i) => i)
      await sender.send(full)
      expect(await receiver.receive()).toEqual(full)
      expect(frames.map(f => f.length)).toEqual([33 + 4, 33 + 4096])
      b.socket.emit(frames.at(-1)!)
      await sender.send(new Uint8Array())
      expect(await receiver.receive()).toEqual(new Uint8Array())
      await expect(sender.send(new Uint8Array(full.length + 1))).rejects.toThrow(RangeError)
    } finally {
      pair.close()
    }
  })

  test("fallback waits for the other peer's timeout and enforces maxRxBytes", async () => {
    const pair = await relayPair(true)
    try {
      await pair.sender.send(Uint8Array.of(1, 2))
      await pair.sender.send(Uint8Array.of(3))
      await expect(pair.receiver.receive()).rejects.toMatchObject({ reason: CloseReason.Aborted })
    } finally {
      pair.close()
    }
  })

  test("DROPPED fails only the matching fallback sender", async () => {
    const pair = await relayPair()
    const { a, b, sender } = pair
    try {
      a.socket.forward = undefined
      await sender.send(Uint8Array.of(1))
      a.socket.emit(encodeRelayBpFrame(b.endpoint.publicKey, RELAY_BP_FLAG_PAUSE, 0))
      a.socket.emit(encodeRelayBpFrame(a.endpoint.publicKey, RELAY_BP_FLAG_DROPPED, 0))
      expect(sender.closed).toBe(false)
      a.socket.emit(encodeRelayBpFrame(b.endpoint.publicKey, RELAY_BP_FLAG_PAUSE | RELAY_BP_FLAG_DROPPED, 0))
      expect(sender.closed).toBe(true)
      await expect(sender.receive()).rejects.toMatchObject({ reason: CloseReason.Transient, retryable: true })
    } finally {
      pair.close()
    }
  })

  test("sequence gap fails the receiver even without DROPPED", async () => {
    const pair = await relayPair()
    const { a, sender, receiver } = pair
    try {
      const forward = a.socket.forward
      a.socket.forward = undefined
      await sender.send(Uint8Array.of(1))
      a.socket.forward = forward
      await sender.send(Uint8Array.of(2))
      await expect(receiver.receive()).rejects.toMatchObject({ reason: CloseReason.Transient, retryable: true })
      expect(receiver.closed).toBe(true)
    } finally {
      pair.close()
    }
  })

  test("close releases a pending ICE restart even if SDP never settles", async () => {
    const { endpoint, socket } = await bind({ listen: true })
    try {
      socket.offer()
      const pc = Pc.all[0]!
      pc.dc.open()
      const conn = (await endpoint.accept())!
      pc.delay = new Promise(() => {})
      socket.emit({ type: "ice_restart", from: peer, sdp: "v=0\r\n" })
      expect(endpoint["describing"].has(conn)).toBe(true)
      conn.close()
      expect(endpoint["describing"].has(conn)).toBe(false)
    } finally {
      endpoint.close()
    }
  })

  test("text signaling dispatch requires an authenticated socket", async () => {
    const socket = new Socket()
    const seen: string[] = []
    const sc = new SignalClient({
      identity: await identityFromSeed(new Uint8Array(32)),
      createWebSocket: () => socket as unknown as WebSocket,
      onSignal: (msg) => seen.push(msg.type),
    })
    try {
      socket.challenge()
      for (const type of ["offer", "answer", "ice_restart", "candidate", "reject"]) {
        socket.emit({ type, from: peer, sdp: "v=0", candidate: "c", reason: 1 })
      }
      expect(seen).toEqual([])
      await sc.ready()
      socket.offer()
      socket.emit({ type: "error", code: "auth_failed" })
      socket.offer()
      expect(seen).toEqual(["offer"])
    } finally {
      sc.close()
    }
  })

  for (const relayFallback of [true, false]) {
    test(`rejects incompatible pending and active reuse (fallback=${relayFallback})`, async () => {
      const { endpoint } = await bind({ relayFallback })
      try {
        const dial = endpoint.connect(peer)
        await expect(endpoint.connect(peer, { relayFallback: !relayFallback })).rejects.toThrow("incompatible")
        Pc.all[0]!.dc.open()
        const conn = await dial
        await expect(endpoint.connect(peer, { relayFallback: !relayFallback })).rejects.toThrow("incompatible")
        await expect(endpoint.connect(peer, { maxRxBytes: 2 })).rejects.toThrow("incompatible")
        expect(await endpoint.connect(peer)).toBe(conn)
      } finally {
        endpoint.close()
      }
    })
  }

  test("binds one channel, rejects off-path frames, caps empty messages and checks inbound reuse", async () => {
    const { endpoint, socket } = await bind({ listen: true, relayFallback: true })
    try {
      socket.offer()
      const pc = Pc.all[0]!
      pc.dc.open()
      const conn = (await endpoint.accept())!
      await expect(endpoint.connect(peer, { relayFallback: false })).rejects.toThrow("incompatible")
      const extra = new Channel()
      extra.open()
      pc.ondatachannel!({ channel: extra })
      expect(extra.readyState).toBe("closed")
      extra.emit(1)
      conn._onRelay(new Uint8Array([2]))
      pc.dc.emit(3)
      expect(await conn.receive()).toEqual(new Uint8Array([3]))
      for (let i = 0; i < 1025; i++) pc.dc.emit()
      expect(conn.closed).toBe(true)
      await expect(conn.receive()).rejects.toMatchObject({ reason: CloseReason.Aborted })
    } finally {
      endpoint.close()
    }
  })

  test("dial-only and denied offers allocate no WebRTC resources", async () => {
    for (const options of [{}, { onAuthorize: () => CloseReason.PolicyDenied }]) {
      const { endpoint, socket } = await bind(options)
      try {
        socket.offer()
        await Bun.sleep(0)
        expect(socket.sent).toEqual(["auth", "reject"])
        expect(Pc.all).toHaveLength(0)
      } finally {
        endpoint.close()
      }
    }
  })

  test("limits authorization work and never commits expired or canceled approvals", async () => {
    const approvals: Array<() => void> = []
    const signals: AbortSignal[] = []
    const { endpoint, socket } = await bind({
      maxInbound: 1, acceptTimeoutMs: 20,
      onAuthorize: (_, __, signal) => {
        signals.push(signal)
        return new Promise<null>((resolve) => approvals.push(() => resolve(null)))
      },
    })
    try {
      socket.offer()
      socket.offer(other)
      expect(approvals).toHaveLength(1)
      await Bun.sleep(40)
      expect(signals[0]!.aborted).toBe(true)
      socket.offer(other)
      approvals[0]!()
      await Bun.sleep(0)
      expect(Pc.all).toHaveLength(0)
      expect(approvals).toHaveLength(2)
      socket.emit({ type: "reject", from: other, reason: 1 })
      expect(signals[1]!.aborted).toBe(true)
      approvals[1]!()
      await Bun.sleep(0)
      expect(Pc.all).toHaveLength(0)
      expect(socket.sent).not.toContain("answer")
    } finally {
      endpoint.close()
    }
  })

  test("a closed inbound connection releases its queue slot", async () => {
    const { endpoint, socket } = await bind({ listen: true, maxInbound: 1 })
    try {
      socket.offer()
      Pc.all[0]!.dc.open()
      await Bun.sleep(0)
      socket.offer(other)
      expect(Pc.all).toHaveLength(1)
      const first: BrowserConn = await endpoint.connect(peer)
      first.close()
      socket.offer(other)
      Pc.all[1]!.dc.open()
      expect((await endpoint.accept())?.remoteId).toBe(other)
    } finally {
      endpoint.close()
    }
  })

  test("canceled callbacks that ignore abort cannot accumulate without bound", async () => {
    const approvals: Array<() => void> = []
    const { endpoint, socket } = await bind({
      maxInbound: 1,
      onAuthorize: () => new Promise<null>((resolve) => approvals.push(() => resolve(null))),
    })
    try {
      for (let i = 0; i < 100; i++) {
        socket.offer()
        socket.emit({ type: "reject", from: peer, reason: 1 })
      }
      expect(approvals.length).toBe(32)
      for (const approve of approvals) approve()
      await Bun.sleep(0)
      expect(Pc.all).toHaveLength(0)
    } finally {
      endpoint.close()
    }
  })
})
