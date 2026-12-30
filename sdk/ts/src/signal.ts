import { DEFAULT_RELAY_URL, MAX_RELAY_DATA_BYTES, fromHex, toHex } from "./types.ts"

export const SIG_AUTH_DOMAIN = "blood-p2p.v1.sig-auth"
export const RELAY_BIN_TAG = 0x01
export const RELAY_BIN_HDR_BYTES = 33
export const MAX_RELAY_BIN_BYTES = RELAY_BIN_HDR_BYTES + MAX_RELAY_DATA_BYTES

const AUTH_DOMAIN_BYTES = new TextEncoder().encode(SIG_AUTH_DOMAIN)
// ASN.1 DER prefix for an RFC 8410 Ed25519 PKCS#8 private key wrapping a 32-byte seed.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])

export interface Identity {
  readonly publicKey: Uint8Array
  /** Lowercase 64-char hex Ed25519 public key. */
  readonly id: string
  sign(data: Uint8Array): Promise<Uint8Array>
}

function base64UrlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length & 3)) & 3)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/**
 * Derives an Ed25519 `Identity` from a 32-byte seed using standard WebCrypto
 * (works in Bun, Node, and modern browsers with zero dependencies).
 */
export async function identityFromSeed(seed: Uint8Array): Promise<Identity> {
  if (seed.byteLength !== 32) throw new RangeError("Ed25519 secretKey seed must be 32 bytes")
  const pkcs8 = new Uint8Array(48)
  pkcs8.set(ED25519_PKCS8_PREFIX, 0)
  pkcs8.set(seed, 16)
  try {
    const tmp = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"])
    const jwk = await crypto.subtle.exportKey("jwk", tmp)
    if (!jwk.x) throw new Error("WebCrypto Ed25519 JWK export missing public key")
    const publicKey = base64UrlToBytes(jwk.x)
    if (publicKey.byteLength !== 32) throw new Error("invalid Ed25519 public key length")
    const signKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"])
    const id = toHex(publicKey)
    return {
      publicKey,
      id,
      async sign(data: Uint8Array): Promise<Uint8Array> {
        const sig = await crypto.subtle.sign("Ed25519", signKey, data as BufferSource)
        return new Uint8Array(sig)
      },
    }
  } finally {
    pkcs8.fill(0)
  }
}

/** Builds the 53-byte challenge preimage `"blood-p2p.v1.sig-auth" || nonce[32]`. */
export function buildAuthMessage(nonce: Uint8Array): Uint8Array {
  if (nonce.byteLength !== 32) throw new RangeError("challenge nonce must be 32 bytes")
  const msg = new Uint8Array(AUTH_DOMAIN_BYTES.length + 32)
  msg.set(AUTH_DOMAIN_BYTES, 0)
  msg.set(nonce, AUTH_DOMAIN_BYTES.length)
  return msg
}

/** Verifies an Ed25519 signature using WebCrypto. */
export async function verifyEd25519(
  publicKey: Uint8Array,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (publicKey.byteLength !== 32 || signature.byteLength !== 64) return false
  const key = await crypto.subtle.importKey("raw", publicKey as BufferSource, { name: "Ed25519" }, false, ["verify"])
  return crypto.subtle.verify("Ed25519", key, signature as BufferSource, data as BufferSource)
}

/**
 * Encodes a binary `relay_data` frame (`0x01 || peer_key[32] || payload[..<=65536]`).
 * Writes into `scratch` (returning a `subarray`) when provided and large enough.
 */
export function encodeRelayFrame(
  peerKey: Uint8Array,
  payload: Uint8Array,
  scratch?: Uint8Array,
): Uint8Array {
  if (peerKey.byteLength !== 32) throw new RangeError("peerKey must be 32 bytes")
  if (payload.byteLength > MAX_RELAY_DATA_BYTES) {
    throw new RangeError(`relay_data payload exceeds ${MAX_RELAY_DATA_BYTES} bytes`)
  }
  const total = RELAY_BIN_HDR_BYTES + payload.byteLength
  const buf = scratch && scratch.byteLength >= total ? scratch : new Uint8Array(total)
  buf[0] = RELAY_BIN_TAG
  buf.set(peerKey, 1)
  buf.set(payload, RELAY_BIN_HDR_BYTES)
  return buf.byteLength === total ? buf : buf.subarray(0, total)
}

/** Decodes a binary `relay_data` frame into zero-copy `subarray` views, or `null` if malformed. */
export function decodeRelayFrame(
  frame: Uint8Array,
): { peerKey: Uint8Array; payload: Uint8Array } | null {
  if (frame.byteLength < RELAY_BIN_HDR_BYTES || frame.byteLength > MAX_RELAY_BIN_BYTES) return null
  if (frame[0] !== RELAY_BIN_TAG) return null
  return {
    peerKey: frame.subarray(1, RELAY_BIN_HDR_BYTES),
    payload: frame.subarray(RELAY_BIN_HDR_BYTES),
  }
}

export type InboundSignal =
  | { readonly type: "offer" | "answer" | "ice_restart"; readonly from: string; readonly sdp: string }
  | { readonly type: "candidate"; readonly from: string; readonly candidate: string; readonly sdpMid?: string }

export type OutboundSignal =
  | { readonly type: "offer" | "answer" | "ice_restart"; readonly to: string; readonly sdp: string }
  | { readonly type: "candidate"; readonly to: string; readonly candidate: string; readonly sdpMid?: string }

export interface SignalError {
  readonly code: string
  readonly message: string
}

export interface SignalClientOptions {
  readonly url?: string
  readonly identity: Identity
  /** Interval for JSON `ping` keepalives while authenticated (default 30s; server idle timeout is 120s). */
  readonly keepaliveMs?: number
  /** Automatically reconnect with jittered exponential backoff (default true). */
  readonly reconnect?: boolean
  readonly minBackoffMs?: number
  readonly maxBackoffMs?: number
  /** Optional WebSocket factory (e.g. for custom headers/TLS SNI in Bun). */
  readonly createWebSocket?: (url: string) => WebSocket
  readonly onSignal?: (msg: InboundSignal) => void
  readonly onRelay?: (fromKey: Uint8Array, payload: Uint8Array) => void
  readonly onError?: (err: SignalError) => void
  readonly onStateChange?: (authed: boolean) => void
}

interface RawSigMsg {
  type?: unknown
  nonce_hex?: unknown
  peer_key_hex?: unknown
  from?: unknown
  sdp?: unknown
  candidate?: unknown
  sdp_mid?: unknown
  code?: unknown
  message?: unknown
}

/**
 * Computes equal-jittered exponential backoff in `[cap/2, cap]` to avoid
 * thundering herds on relay restarts without spinning at 0 ms.
 */
export function jitteredBackoffMs(
  attempt: number,
  minMs: number,
  maxMs: number,
  rand: () => number = Math.random,
): number {
  const exp = Math.min(attempt, 30)
  const cap = Math.min(maxMs, minMs * 2 ** exp)
  return Math.floor(cap * (0.5 + rand() * 0.5))
}

export class SignalClient {
  readonly url: string
  readonly identity: Identity

  private readonly keepaliveMs: number
  private readonly shouldReconnect: boolean
  private readonly minBackoffMs: number
  private readonly maxBackoffMs: number
  private readonly createWs: (url: string) => WebSocket
  private readonly onSignal?: (msg: InboundSignal) => void
  private readonly onRelay?: (fromKey: Uint8Array, payload: Uint8Array) => void
  private readonly onError?: (err: SignalError) => void
  private readonly onStateChange?: (authed: boolean) => void

  private readonly txScratch = new Uint8Array(MAX_RELAY_BIN_BYTES)
  private ws: WebSocket | null = null
  private _authed = false
  private closed = false
  private fatal = false
  private attempt = 0
  private pingTimer: ReturnType<typeof setInterval> | null = null
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private readyWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = []

  constructor(options: SignalClientOptions) {
    this.url = options.url ?? DEFAULT_RELAY_URL
    this.identity = options.identity
    this.keepaliveMs = options.keepaliveMs ?? 30_000
    this.shouldReconnect = options.reconnect ?? true
    this.minBackoffMs = options.minBackoffMs ?? 250
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000
    this.createWs = options.createWebSocket ?? ((u) => new WebSocket(u))
    this.onSignal = options.onSignal
    this.onRelay = options.onRelay
    this.onError = options.onError
    this.onStateChange = options.onStateChange
    this.open()
  }

  get authed(): boolean {
    return this._authed
  }

  get id(): string {
    return this.identity.id
  }

  /** Resolves once the WebSocket is connected and Ed25519-authenticated. */
  ready(timeoutMs = 15_000): Promise<void> {
    if (this._authed) return Promise.resolve()
    if (this.closed || this.fatal) return Promise.reject(new Error("signal client closed"))
    return new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const waiter = {
        resolve: () => {
          if (timer !== null) clearTimeout(timer)
          resolve()
        },
        reject: (err: Error) => {
          if (timer !== null) clearTimeout(timer)
          reject(err)
        },
      }
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.readyWaiters.indexOf(waiter)
          if (idx >= 0) this.readyWaiters.splice(idx, 1)
          reject(new Error(`signal auth timed out after ${timeoutMs}ms`))
        }, timeoutMs)
      }
      this.readyWaiters.push(waiter)
    })
  }

  /** Sends a JSON signaling envelope. Returns `false` if not currently authenticated. */
  sendSignal(msg: OutboundSignal): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    if (msg.type === "candidate") {
      ws.send(
        JSON.stringify(
          msg.sdpMid !== undefined
            ? { type: "candidate", to: msg.to, candidate: msg.candidate, sdp_mid: msg.sdpMid }
            : { type: "candidate", to: msg.to, candidate: msg.candidate },
        ),
      )
    } else {
      ws.send(JSON.stringify({ type: msg.type, to: msg.to, sdp: msg.sdp }))
    }
    return true
  }

  /** Sends a binary `relay_data` frame using a reused scratch buffer. Returns `false` if not authed. */
  sendRelay(dstKey: Uint8Array, payload: Uint8Array): boolean {
    const ws = this.ws
    if (!this._authed || !ws || ws.readyState !== WebSocket.OPEN) return false
    const frame = encodeRelayFrame(dstKey, payload, this.txScratch)
    ws.send(frame as BufferSource)
    return true
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.clearTimers()
    const wasAuthed = this._authed
    this._authed = false
    const ws = this.ws
    this.ws = null
    if (ws) {
      ws.onmessage = null
      ws.onclose = null
      ws.onerror = null
      try {
        ws.close(1000, "closed")
      } catch {
        // Ignore close errors on half-open sockets.
      }
    }
    this.rejectWaiters(new Error("signal client closed"))
    if (wasAuthed) this.onStateChange?.(false)
  }

  private open(): void {
    if (this.closed || this.fatal) return
    let ws: WebSocket
    try {
      ws = this.createWs(this.url)
    } catch {
      this.scheduleReconnect()
      return
    }
    ws.binaryType = "arraybuffer"
    this.ws = ws

    ws.onmessage = (ev) => {
      if (this.ws !== ws) return
      const data = ev.data
      if (typeof data === "string") {
        this.handleText(ws, data)
      } else if (data instanceof ArrayBuffer) {
        const decoded = decodeRelayFrame(new Uint8Array(data))
        if (decoded) this.onRelay?.(decoded.peerKey, decoded.payload)
      } else if (ArrayBuffer.isView(data)) {
        const decoded = decodeRelayFrame(new Uint8Array(data.buffer, data.byteOffset, data.byteLength))
        if (decoded) this.onRelay?.(decoded.peerKey, decoded.payload)
      }
    }

    ws.onerror = () => {
      // `onclose` always follows and drives reconnect.
    }

    ws.onclose = (ev) => {
      if (this.ws !== ws) return
      this.ws = null
      this.stopPing()
      const wasAuthed = this._authed
      this._authed = false
      if (ev.reason === "duplicate_login" || ev.reason === "auth_failed") {
        this.fatal = true
        this.rejectWaiters(new Error(`signal rejected: ${ev.reason}`))
      }
      if (wasAuthed) this.onStateChange?.(false)
      if (!this.closed && !this.fatal) {
        if (this.shouldReconnect) this.scheduleReconnect()
        else this.rejectWaiters(new Error(`signal closed (${ev.code})`))
      }
    }
  }

  private handleText(ws: WebSocket, raw: string): void {
    let parsed: RawSigMsg
    try {
      parsed = JSON.parse(raw) as RawSigMsg
    } catch {
      return
    }
    if (!parsed || typeof parsed !== "object" || typeof parsed.type !== "string") return

    switch (parsed.type) {
      case "challenge": {
        if (typeof parsed.nonce_hex !== "string" || parsed.nonce_hex.length !== 64) return
        let nonce: Uint8Array
        try {
          nonce = fromHex(parsed.nonce_hex)
        } catch {
          return
        }
        const msg = buildAuthMessage(nonce)
        void this.identity.sign(msg).then((sig) => {
          msg.fill(0)
          if (this.ws !== ws || this.closed || ws.readyState !== WebSocket.OPEN) return
          ws.send(
            JSON.stringify({
              type: "auth",
              peer_key_hex: this.identity.id,
              sig_hex: toHex(sig),
            }),
          )
        })
        return
      }
      case "authed": {
        this._authed = true
        this.attempt = 0
        this.startPing(ws)
        const waiters = this.readyWaiters
        this.readyWaiters = []
        for (const w of waiters) w.resolve()
        this.onStateChange?.(true)
        return
      }
      case "offer":
      case "answer":
      case "ice_restart": {
        if (typeof parsed.from !== "string" || typeof parsed.sdp !== "string") return
        this.onSignal?.({ type: parsed.type, from: parsed.from.toLowerCase(), sdp: parsed.sdp })
        return
      }
      case "candidate": {
        if (typeof parsed.from !== "string" || typeof parsed.candidate !== "string") return
        const sdpMid = typeof parsed.sdp_mid === "string" ? parsed.sdp_mid : undefined
        this.onSignal?.({
          type: "candidate",
          from: parsed.from.toLowerCase(),
          candidate: parsed.candidate,
          ...(sdpMid !== undefined ? { sdpMid } : {}),
        })
        return
      }
      case "error": {
        const code = typeof parsed.code === "string" ? parsed.code : "unknown"
        const message = typeof parsed.message === "string" ? parsed.message : ""
        if (code === "auth_failed" || code === "duplicate_login") {
          this.fatal = true
          this.rejectWaiters(new Error(`signal ${code}: ${message}`))
        }
        this.onError?.({ code, message })
        return
      }
      case "pong":
        return
    }
  }

  private startPing(ws: WebSocket): void {
    this.stopPing()
    if (this.keepaliveMs <= 0) return
    this.pingTimer = setInterval(() => {
      if (this.ws === ws && this._authed && ws.readyState === WebSocket.OPEN) {
        ws.send('{"type":"ping"}')
      }
    }, this.keepaliveMs)
  }

  private stopPing(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer)
      this.pingTimer = null
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || this.fatal || this.reconnectTimer !== null) return
    const delay = jitteredBackoffMs(this.attempt++, this.minBackoffMs, this.maxBackoffMs)
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      this.open()
    }, delay)
  }

  private clearTimers(): void {
    this.stopPing()
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  private rejectWaiters(err: Error): void {
    const waiters = this.readyWaiters
    this.readyWaiters = []
    for (const w of waiters) w.reject(err)
  }
}
