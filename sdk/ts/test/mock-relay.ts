import type { ServerWebSocket } from "bun"
import {
  buildAuthMessage,
  decodeRelayFrame,
  encodeRelayFrame,
  verifyEd25519,
} from "../src/signal.ts"
import { fromHex, toHex } from "../src/types.ts"

interface PeerData {
  nonce: Uint8Array
  authed: boolean
  id: string
  key: Uint8Array
}

export interface MockRelay {
  readonly url: string
  readonly port: number
  pings: number
  relayFrames: number
  kick(peerId: string, code?: number, reason?: string): void
  stop(): void
}

/** Tiny local WebSocket relay matching `p2p_relay/signal.blood` for unit tests. */
export function startMockRelay(): MockRelay {
  const peers = new Map<string, ServerWebSocket<PeerData>>()
  const relay: MockRelay = {
    url: "",
    port: 0,
    pings: 0,
    relayFrames: 0,
    kick(peerId, code = 1012, reason = "restart") {
      const ws = peers.get(peerId)
      if (ws) ws.close(code, reason)
    },
    stop() {
      for (const ws of peers.values()) ws.close(1000, "shutdown")
      peers.clear()
      server.stop(true)
    },
  }

  const server = Bun.serve<PeerData>({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, srv) {
      const url = new URL(req.url)
      if (url.pathname === "/health") return new Response("ok\n")
      if (url.pathname === "/ws" || url.pathname === "/") {
        const nonce = crypto.getRandomValues(new Uint8Array(32))
        const ok = srv.upgrade(req, {
          data: { nonce, authed: false, id: "", key: new Uint8Array(0) },
        })
        if (ok) return undefined
      }
      return new Response("not found", { status: 404 })
    },
    websocket: {
      open(ws) {
        ws.send(JSON.stringify({ type: "challenge", nonce_hex: toHex(ws.data.nonce) }))
      },
      async message(ws, message) {
        if (typeof message !== "string") {
          if (!ws.data.authed) {
            ws.send(JSON.stringify({ type: "error", code: "unauthenticated", message: "auth required" }))
            ws.close(1008, "unauthenticated")
            return
          }
          const raw = new Uint8Array(message.buffer, message.byteOffset, message.byteLength)
          const decoded = decodeRelayFrame(raw)
          if (!decoded) {
            ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "bad binary frame" }))
            return
          }
          const dst = peers.get(toHex(decoded.peerKey))
          if (!dst) {
            ws.send(JSON.stringify({ type: "error", code: "peer_not_found", message: "target offline" }))
            return
          }
          relay.relayFrames++
          dst.sendBinary(encodeRelayFrame(ws.data.key, decoded.payload))
          return
        }

        const msg = JSON.parse(message) as Record<string, unknown>
        if (msg.type === "ping") {
          relay.pings++
          ws.send('{"type":"pong"}')
          return
        }
        if (!ws.data.authed) {
          if (msg.type !== "auth" || typeof msg.peer_key_hex !== "string" || typeof msg.sig_hex !== "string") {
            ws.send(JSON.stringify({ type: "error", code: "unauthenticated", message: "auth required" }))
            ws.close(1008, "unauthenticated")
            return
          }
          const pk = fromHex(msg.peer_key_hex)
          const sig = fromHex(msg.sig_hex)
          const ok = await verifyEd25519(pk, buildAuthMessage(ws.data.nonce), sig)
          if (!ok) {
            ws.send(JSON.stringify({ type: "error", code: "auth_failed", message: "invalid signature" }))
            ws.close(1008, "auth_failed")
            return
          }
          const id = toHex(pk)
          const prev = peers.get(id)
          if (prev && prev !== ws) prev.close(1008, "duplicate_login")
          ws.data.authed = true
          ws.data.id = id
          ws.data.key = pk
          peers.set(id, ws)
          ws.send(JSON.stringify({ type: "authed", peer_key_hex: id }))
          return
        }

        if (
          msg.type === "offer" ||
          msg.type === "answer" ||
          msg.type === "ice_restart" ||
          msg.type === "candidate"
        ) {
          const to = typeof msg.to === "string" ? msg.to.toLowerCase() : ""
          const dst = peers.get(to)
          if (!dst) {
            ws.send(JSON.stringify({ type: "error", code: "peer_not_found", message: "target offline" }))
            return
          }
          dst.send(JSON.stringify({ ...msg, from: ws.data.id, to }))
          return
        }
        ws.send(JSON.stringify({ type: "error", code: "unknown_type", message: "unsupported" }))
      },
      close(ws) {
        if (ws.data.authed && peers.get(ws.data.id) === ws) {
          peers.delete(ws.data.id)
        }
      },
    },
  })

  ;(relay as { port: number }).port = server.port!
  ;(relay as { url: string }).url = `ws://127.0.0.1:${server.port}/ws`
  return relay
}
