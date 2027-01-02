import type { ServerWebSocket } from "bun"
import {
  buildAuthMessage,
  buildPairPublishMessage,
  decodeRelayFrame,
  encodeRelayBpFrame,
  encodeRelayFrame,
  verifyIdSig,
  type PairStatus,
} from "./signal.ts"
import {
  DEFAULT_MAX_TX_BUF_BYTES,
  MAX_PUBKEY_BYTES,
  MAX_RELAY_DATA_BYTES,
  MAX_SIG_BYTES,
  SigAlg,
  computePeerId,
  fromHex,
  isValidProtocol,
  toHex,
  type RelayLimits,
} from "./types.ts"

interface PeerData {
  nonce: Uint8Array
  authed: boolean
  id: string
  key: Uint8Array
}

export interface MockRelayOptions {
  /** Bind hostname (default `"127.0.0.1"`). */
  readonly hostname?: string
  /** Bind port (default `0`, ephemeral). */
  readonly port?: number
  /**
   * Optional hook invoked before forwarding a JSON signaling message (`offer`,
   * `answer`, `ice_restart`, `candidate`, `reject`). Return a modified object to
   * rewrite in transit (e.g. simulating a malicious relay), or `null` to drop it.
   */
  readonly onForward?: (msg: Record<string, unknown>) => Record<string, unknown> | null
  /**
   * Relay limits advertised in the `authed` reply. Defaults to
   * `{ maxRelayDataBytes: 65536, maxTxBufBytes: 458752, ratePerSec: 10000, rateBurst: 10000 }`
   * because the mock relay does not throttle; pass `{ ratePerSec: 60, rateBurst: 120 }`
   * when testing production pacing.
   */
  readonly limits?: Partial<RelayLimits>
}

export interface MockRelay {
  readonly url: string
  readonly port: number
  pings: number
  relayFrames: number
  kick(peerId: string, code?: number, reason?: string): void
  /** Sends a binary `relay_bp` frame to `toId` naming `peerKey` as the congested peer. */
  sendBackpressure(toId: string, peerKey: Uint8Array, flags: number, availBytes: number): boolean
  stop(): void
}

/** Local in-process WebSocket relay matching `pkg/p2p_relay/signal.blood` for deterministic tests. */
export function startMockRelay(options?: MockRelayOptions): MockRelay {
  const peers = new Map<string, ServerWebSocket<PeerData>>()
  const pairs = new Map<string, { sigAlg: number; lookupPubHex: string; peerIdHex: string; seq: number; status: PairStatus; sigHex: string; expiresAt: number }>()
  const onForward = options?.onForward
  const limits = {
    maxRelayDataBytes: options?.limits?.maxRelayDataBytes ?? MAX_RELAY_DATA_BYTES,
    maxTxBufBytes: options?.limits?.maxTxBufBytes ?? DEFAULT_MAX_TX_BUF_BYTES,
    ratePerSec: options?.limits?.ratePerSec ?? 10_000,
    rateBurst: options?.limits?.rateBurst ?? 10_000,
  }
  const relay: MockRelay = {
    url: "",
    port: 0,
    pings: 0,
    relayFrames: 0,
    kick(peerId, code = 1012, reason = "restart") {
      const ws = peers.get(peerId)
      if (ws) ws.close(code, reason)
    },
    sendBackpressure(toId, peerKey, flags, availBytes) {
      const dst = peers.get(toId)
      if (!dst) return false
      dst.sendBinary(encodeRelayBpFrame(peerKey, flags, availBytes))
      return true
    },
    stop() {
      for (const ws of peers.values()) ws.close(1000, "shutdown")
      peers.clear()
      server.stop(true)
    },
  }

  const hostname = options?.hostname ?? "127.0.0.1"
  const server = Bun.serve<PeerData>({
    hostname,
    port: options?.port ?? 0,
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
          const dst = peers.get(toHex(decoded.peerId))
          if (!dst) {
            ws.send(JSON.stringify({ type: "error", code: "peer_not_found", message: "target offline" }))
            return
          }
          relay.relayFrames++
          dst.sendBinary(encodeRelayFrame(ws.data.key, decoded.payload))
          return
        }

        let msg: Record<string, unknown>
        try {
          msg = JSON.parse(message) as Record<string, unknown>
        } catch {
          ws.send(JSON.stringify({ type: "error", code: "invalid_json", message: "malformed json" }))
          if (!ws.data.authed) ws.close(1008, "invalid_json")
          return
        }
        if (msg.type === "ping") {
          relay.pings++
          ws.send('{"type":"pong"}')
          return
        }
        if (!ws.data.authed) {
          if (
            msg.type !== "auth" ||
            typeof msg.sig_alg !== "number" ||
            !Number.isInteger(msg.sig_alg) ||
            typeof msg.pub_key_hex !== "string" ||
            typeof msg.sig_hex !== "string"
          ) {
            ws.send(JSON.stringify({ type: "error", code: "unauthenticated", message: "auth required" }))
            ws.close(1008, "unauthenticated")
            return
          }
          if (
            msg.sig_alg !== SigAlg.Ed25519 ||
            msg.pub_key_hex.length > MAX_PUBKEY_BYTES * 2 ||
            msg.sig_hex.length > MAX_SIG_BYTES * 2
          ) {
            ws.send(JSON.stringify({ type: "error", code: "auth_failed", message: "unsupported sig_alg" }))
            ws.close(1008, "auth_failed")
            return
          }
          const pk = fromHex(msg.pub_key_hex)
          const sig = fromHex(msg.sig_hex)
          const ok = await verifyIdSig(msg.sig_alg, pk, buildAuthMessage(ws.data.nonce, msg.sig_alg), sig)
          if (!ok) {
            ws.send(JSON.stringify({ type: "error", code: "auth_failed", message: "invalid signature" }))
            ws.close(1008, "auth_failed")
            return
          }
          const peerId = await computePeerId(msg.sig_alg, pk)
          const id = toHex(peerId)
          const prev = peers.get(id)
          if (prev && prev !== ws) prev.close(1008, "duplicate_login")
          ws.data.authed = true
          ws.data.id = id
          ws.data.key = peerId
          peers.set(id, ws)
          ws.send(JSON.stringify({
            type: "authed",
            peer_id_hex: id,
            max_relay_data_bytes: limits.maxRelayDataBytes,
            max_tx_buf_bytes: limits.maxTxBufBytes,
            rate_per_sec: limits.ratePerSec,
            rate_burst: limits.rateBurst,
          }))
          return
        }

        if (
          msg.type === "offer" ||
          msg.type === "answer" ||
          msg.type === "ice_restart" ||
          msg.type === "candidate" ||
          msg.type === "reject"
        ) {
          const to = typeof msg.to === "string" ? msg.to.toLowerCase() : ""
          if (!to) {
            ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "missing to" }))
            return
          }
          let fwd: Record<string, unknown>
          if (msg.type === "offer" || msg.type === "answer" || msg.type === "ice_restart") {
            if (typeof msg.sdp !== "string") {
              ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "missing sdp" }))
              return
            }
            fwd = { type: msg.type, from: ws.data.id, to, sdp: msg.sdp }
            if (msg.type === "offer" && msg.protocol !== undefined) {
              if (typeof msg.protocol !== "string" || !isValidProtocol(msg.protocol)) {
                ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "invalid protocol" }))
                return
              }
              fwd.protocol = msg.protocol
            }
          } else if (msg.type === "candidate") {
            if (typeof msg.candidate !== "string") {
              ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "missing candidate" }))
              return
            }
            fwd = {
              type: "candidate",
              from: ws.data.id,
              to,
              candidate: msg.candidate,
              ...(typeof msg.sdp_mid === "string" ? { sdp_mid: msg.sdp_mid } : {}),
            }
          } else {
            if (typeof msg.reason !== "number" || !Number.isInteger(msg.reason) || msg.reason < 0 || msg.reason > 255) {
              ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "invalid reason" }))
              return
            }
            fwd = { type: "reject", from: ws.data.id, to, reason: msg.reason }
            if (msg.protocol !== undefined) {
              if (typeof msg.protocol !== "string" || !isValidProtocol(msg.protocol)) {
                ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "invalid protocol" }))
                return
              }
              fwd.protocol = msg.protocol
            }
          }
          const dst = peers.get(to)
          if (!dst) {
            ws.send(JSON.stringify({ type: "error", code: "peer_not_found", message: "target offline" }))
            return
          }
          const out = onForward ? onForward(fwd) : fwd
          if (out !== null) dst.send(JSON.stringify(out))
          return
        }
        if (msg.type === "pair_publish") {
          const sigAlg = typeof msg.sig_alg === "number" ? msg.sig_alg : -1
          const lpHex = typeof msg.lookup_pub_hex === "string" ? msg.lookup_pub_hex.toLowerCase() : ""
          const sigHex = typeof msg.sig_hex === "string" ? msg.sig_hex.toLowerCase() : ""
          const seq = typeof msg.seq === "number" ? msg.seq : -1
          const status = msg.status
          const ttl = typeof msg.ttl_secs === "number" ? msg.ttl_secs : 0
          if (
            sigAlg !== SigAlg.Ed25519 ||
            lpHex.length === 0 || (lpHex.length & 1) !== 0 || lpHex.length > MAX_PUBKEY_BYTES * 2 ||
            sigHex.length === 0 || (sigHex.length & 1) !== 0 || sigHex.length > MAX_SIG_BYTES * 2 ||
            !Number.isSafeInteger(seq) || seq < 0 ||
            (status !== "open" && status !== "used" && status !== "closed") ||
            !Number.isInteger(ttl) || ttl < 1
          ) {
            ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "bad pair_publish" }))
            return
          }
          const lp = fromHex(lpHex)
          const ok = await verifyIdSig(
            sigAlg,
            lp,
            buildPairPublishMessage(seq, status, ws.data.key, sigAlg),
            fromHex(sigHex),
          )
          if (!ok) {
            ws.send(JSON.stringify({ type: "error", code: "invalid_signature", message: "bad sig" }))
            return
          }
          const liHex = toHex(await computePeerId(sigAlg, lp))
          const prev = pairs.get(liHex)
          const now = Date.now()
          if (prev && now < prev.expiresAt && seq <= prev.seq) {
            ws.send(JSON.stringify({ type: "error", code: "stale_seq", message: "stale seq" }))
            return
          }
          const clamped = Math.min(ttl, 300)
          pairs.set(liHex, { sigAlg, lookupPubHex: lpHex, peerIdHex: ws.data.id, seq, status, sigHex, expiresAt: now + clamped * 1000 })
          ws.send(JSON.stringify({ type: "pair_published", lookup_id_hex: liHex, seq, status, ttl_secs: clamped }))
          return
        }
        if (msg.type === "pair_lookup") {
          const liHex = typeof msg.lookup_id_hex === "string" ? msg.lookup_id_hex.toLowerCase() : ""
          if (liHex.length !== 64) {
            ws.send(JSON.stringify({ type: "error", code: "invalid_message", message: "bad lookup_id_hex" }))
            return
          }
          const rec = pairs.get(liHex)
          if (!rec || Date.now() >= rec.expiresAt) {
            pairs.delete(liHex)
            ws.send(JSON.stringify({ type: "error", code: "not_found", message: "pairing record not found" }))
            return
          }
          ws.send(JSON.stringify({
            type: "pair_found",
            lookup_id_hex: liHex,
            sig_alg: rec.sigAlg,
            lookup_pub_hex: rec.lookupPubHex,
            peer_id_hex: rec.peerIdHex,
            status: rec.status,
            seq: rec.seq,
            sig_hex: rec.sigHex,
          }))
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
  ;(relay as { url: string }).url = `ws://${hostname}:${server.port}/ws`
  return relay
}
