const STUN_BINDING_REQUEST = 0x0001
const STUN_BINDING_SUCCESS = 0x0101
const STUN_MAGIC_COOKIE = 0x2112_a442
const STUN_ATTR_MAPPED_ADDR = 0x0001
const STUN_ATTR_XOR_MAPPED_ADDR = 0x0020

export interface StunMappedAddr {
  readonly ip: string
  readonly ipBe: number
  readonly port: number
}

export function parseHostPort(addr: string): { host: string; port: number } {
  const idx = addr.lastIndexOf(":")
  if (idx <= 0 || idx === addr.length - 1) throw new RangeError(`invalid host:port "${addr}"`)
  const host = addr.slice(0, idx)
  const port = Number(addr.slice(idx + 1))
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(`invalid port in "${addr}"`)
  }
  return { host, port }
}

/** Builds a 20-byte RFC 5389 STUN Binding Request with the given 12-byte transaction ID. */
export function buildStunBindingRequest(txId: Uint8Array): Uint8Array {
  if (txId.byteLength !== 12) throw new RangeError("STUN transaction ID must be 12 bytes")
  const pkt = new Uint8Array(20)
  const view = new DataView(pkt.buffer)
  view.setUint16(0, STUN_BINDING_REQUEST, false)
  view.setUint16(2, 0, false)
  view.setUint32(4, STUN_MAGIC_COOKIE, false)
  pkt.set(txId, 8)
  return pkt
}

/**
 * Parses an RFC 5389 STUN Binding Success Response for `expectedTxId`, returning
 * the IPv4 `XOR-MAPPED-ADDRESS` (or `MAPPED-ADDRESS` fallback), or `null` if unmatched.
 */
export function parseStunBindingResponse(
  pkt: Uint8Array,
  expectedTxId: Uint8Array,
): StunMappedAddr | null {
  if (pkt.byteLength < 20 || expectedTxId.byteLength !== 12) return null
  const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength)
  if (view.getUint16(0, false) !== STUN_BINDING_SUCCESS) return null
  const msgLen = view.getUint16(2, false)
  if (20 + msgLen > pkt.byteLength) return null
  if (view.getUint32(4, false) !== STUN_MAGIC_COOKIE) return null
  for (let i = 0; i < 12; i++) {
    if (pkt[8 + i] !== expectedTxId[i]) return null
  }

  let fallback: StunMappedAddr | null = null
  let pos = 20
  const end = 20 + msgLen
  while (pos + 4 <= end) {
    const type = view.getUint16(pos, false)
    const len = view.getUint16(pos + 2, false)
    const val = pos + 4
    if (val + len > end) break
    if ((type === STUN_ATTR_XOR_MAPPED_ADDR || type === STUN_ATTR_MAPPED_ADDR) && len >= 8) {
      const family = pkt[val + 1]
      if (family === 0x01) {
        const xor = type === STUN_ATTR_XOR_MAPPED_ADDR
        const port = view.getUint16(val + 2, false) ^ (xor ? STUN_MAGIC_COOKIE >>> 16 : 0)
        const ipBe = (view.getUint32(val + 4, false) ^ (xor ? STUN_MAGIC_COOKIE : 0)) >>> 0
        const ip = `${(ipBe >>> 24) & 0xff}.${(ipBe >>> 16) & 0xff}.${(ipBe >>> 8) & 0xff}.${ipBe & 0xff}`
        const mapped = { ip, ipBe, port }
        if (xor) return mapped
        fallback = mapped
      }
    }
    pos = val + ((len + 3) & ~3)
  }
  return fallback
}
