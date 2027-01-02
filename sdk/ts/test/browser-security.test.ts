import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { bindBrowser, type BrowserBindOptions, type BrowserConn } from "../src/browser.ts"
import { SignalClient, identityFromSeed } from "../src/signal.ts"
import { CloseReason } from "../src/types.ts"

const peer = "11".repeat(32)
const other = "22".repeat(32)

class Socket {
  readyState = WebSocket.OPEN
  onmessage?: (event: { data: string }) => void
  sent: string[] = []
  send(text: string) {
    const msg = JSON.parse(text)
    this.sent.push(msg.type)
    if (msg.type === "auth") {
      this.emit({
        type: "authed", peer_key_hex: msg.peer_key_hex, max_relay_data_bytes: 4096,
        max_tx_buf_bytes: 8192, rate_per_sec: 60, rate_burst: 120,
      })
    }
  }
  emit(msg: object) {
    this.onmessage?.({ data: JSON.stringify(msg) })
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
  localDescription?: RTCSessionDescriptionInit
  ondatachannel?: (event: { channel: Channel }) => void
  createDataChannel() { return this.dc }
  async createOffer() { return { type: "offer", sdp: "v=0\r\n" } }
  async createAnswer() { return { type: "answer", sdp: "v=0\r\n" } }
  async setLocalDescription(desc: RTCSessionDescriptionInit) { this.localDescription = desc }
  async setRemoteDescription() { this.ondatachannel?.({ channel: this.dc }) }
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
