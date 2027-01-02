import { describe, expect, spyOn, test } from "bun:test"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import {
  PAIR_TOKEN_BYTES,
  PAIR_TOKEN_LENGTH,
  TOKEN_PAIR_PROTOCOL,
  TokenPairError,
  type TokenPairErrorCode,
  TokenPairJoiner,
  TokenPairTable,
  deriveTokenLookupKey,
  encodePairToken,
  generatePairToken,
  parsePairToken,
} from "../src/pair-token.ts"
import { SignalClient, identityFromSeed } from "../src/signal.ts"
import { startMockRelay } from "../src/testing.ts"
import { fromHex, toHex } from "../src/types.ts"

const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dir, "../../../vectors/token-pair-v1.json"), "utf8"),
)

async function expectCode(p: Promise<unknown> | (() => unknown), code: TokenPairErrorCode) {
  try {
    if (typeof p === "function") await p()
    else await p
  } catch (e) {
    expect(e).toBeInstanceOf(TokenPairError)
    expect((e as TokenPairError).code).toBe(code)
    return
  }
  throw new Error(`expected TokenPairError(${code})`)
}

describe("opencode-pair-token/1 (pure WebCrypto)", () => {
  test("host and joiner snapshot raw tokens before the caller wipes them", async () => {
    const s = vectors.session
    const table = new TokenPairTable()
    const host = Buffer.from(parsePairToken(s.token))
    const pending = table.insert(host)
    host.fill(0)
    const { keys, id } = await pending
    expect(keys.lookupPubHex).toBe(s.lookup_pub_hex)
    const token = parsePairToken(s.token)
    const joining = TokenPairJoiner.start({
      token,
      joinerKey: fromHex(s.joiner_sk_hex),
      req: { ...s.enroll_req, ed25519Pub: fromHex(s.joiner_pub_hex) },
    })
    token.fill(0)
    const { joiner, request } = await joining
    expect((await table.claim(request)).id).toEqual(id)
    joiner.wipe()
    keys.wipe()
  })

  test("encode, generate, and URL parsing match vectors/token-pair-v1.json", async () => {
    expect(TOKEN_PAIR_PROTOCOL).toBe("opencode-pair-token/1")
    expect(PAIR_TOKEN_BYTES).toBe(16)
    expect(PAIR_TOKEN_LENGTH).toBe(22)

    for (const c of vectors.token_encodings) {
      expect(encodePairToken(fromHex(c.bytes_hex))).toBe(c.token)
      expect(toHex(parsePairToken(c.token))).toBe(c.bytes_hex)
    }
    for (const c of vectors.url_parse_valid) {
      expect(toHex(parsePairToken(c.input))).toBe(c.bytes_hex)
    }
    for (const c of vectors.url_parse_invalid) {
      await expectCode(() => parsePairToken(c.input), c.reason)
    }

    const fresh = generatePairToken()
    expect(fresh.length).toBe(22)
    expect(encodePairToken(parsePairToken(fresh))).toBe(fresh)
    await expectCode(() => encodePairToken(new Uint8Array(15)), "invalid_token")
  })

  test("full and minimal sessions match vectors/token-pair-v1.json byte-for-byte", async () => {
    const s = vectors.session
    const keys = await deriveTokenLookupKey(s.token)
    expect(toHex(keys.lookupSeed)).toBe(s.lookup_seed_hex)
    expect(toHex(keys.lookupPub)).toBe(s.lookup_pub_hex)
    expect(keys.lookupPubHex).toBe(s.lookup_pub_hex)
    expect(toHex(keys.lookupHash)).toBe(s.lookup_hash_hex)
    expect(toHex(keys.psk)).toBe(s.psk_hex)

    const joinerSk = fromHex(s.joiner_sk_hex)
    const serverSk = fromHex(s.server_sk_hex)
    const joinerPub = fromHex(s.joiner_pub_hex)
    const serverPub = fromHex(s.server_pub_hex)
    const nonceJ = fromHex(s.nonce_j_hex)
    const ephJSeed = fromHex(s.eph_j_sk_hex)
    const nonceH = fromHex(s.nonce_h_hex)
    const ephHSeed = fromHex(s.eph_h_sk_hex)

    const { joiner, request } = await TokenPairJoiner.start({
      token: keys,
      joinerKey: joinerSk,
      req: {
        ed25519Pub: joinerPub,
        role: s.enroll_req.role,
        name: s.enroll_req.name,
        platform: s.enroll_req.platform,
      },
      nonceJ,
      ephJSeed,
    })
    expect(toHex(request)).toBe(s.token_req_hex)

    const table = new TokenPairTable()
    const { id } = await table.insert(keys, { ttlMs: 300_000, nowMs: 1_000 })
    expect(table.state(id)).toBe("pending")
    expect(table.activeCount()).toBe(1)

    const claimed = await table.claim(request, 2_000)
    expect(claimed.id).toEqual(id)
    expect(claimed.req.role).toBe(s.enroll_req.role)
    expect(claimed.req.name).toBe(s.enroll_req.name)
    expect(claimed.req.platform).toBe(s.enroll_req.platform)
    expect(table.state(id)).toBe("claimed")

    // Replay while claimed.
    await expectCode(table.claim(request, 2_500), "already_claimed")

    const response = await table.respond(
      id,
      serverSk,
      {
        serverPub,
        deviceId: s.enroll_resp.device_id,
        assignedName: s.enroll_resp.assigned_name,
        relayUrls: s.enroll_resp.relay_urls,
        serverName: s.enroll_resp.server_name,
        ext: fromHex(s.enroll_resp.ext_hex),
      },
      { nonceH, ephHSeed, nowMs: 3_000 },
    )
    expect(toHex(response)).toBe(s.token_resp_hex)
    expect(table.state(id)).toBe("completed")
    expect(table.activeCount()).toBe(0)

    // Replay after completion (before & after prune).
    await expectCode(table.claim(request, 3_500), "already_claimed")
    expect(table.prune(4_000)).toBe(1)
    await expectCode(table.claim(request, 4_000), "not_found")

    const got = await joiner.finish(response)
    expect(joiner.state).toBe("completed")
    expect(toHex(got.serverPub)).toBe(s.server_pub_hex)
    expect(got.deviceId).toBe("dev_01")
    expect(got.assignedName).toBe("web-browser-1")
    expect(got.relayUrls).toEqual(s.enroll_resp.relay_urls)
    expect(got.serverName).toBe("home-box")
    expect(toHex(got.ext!)).toBe("0102cafe")

    // Replay of TokenResp is rejected.
    await expectCode(joiner.finish(response), "bad_state")

    // Minimal session.
    const m = vectors.minimal_session
    const { joiner: j2, request: req2 } = await TokenPairJoiner.start({
      token: m.token,
      joinerKey: joinerSk,
      req: { ed25519Pub: joinerPub, role: "worker", name: "", platform: "" },
      nonceJ,
      ephJSeed,
    })
    expect(toHex(req2)).toBe(m.token_req_hex)
    const ins2 = await table.insert(m.token, { nowMs: 5_000 })
    expect(ins2.id.slot).toBe(id.slot)
    expect(ins2.id.gen).toBeGreaterThan(id.gen)
    ins2.keys.wipe()
    const c2 = await table.claim(req2, 5_100)
    const resp2 = await table.respond(
      c2.id,
      serverSk,
      { serverPub, deviceId: "w1", assignedName: "", relayUrls: [] },
      { nonceH, ephHSeed, nowMs: 5_200 },
    )
    expect(toHex(resp2)).toBe(m.token_resp_hex)
    const got2 = await j2.finish(resp2)
    expect(got2.serverName).toBeUndefined()
    expect(got2.ext).toBeUndefined()

    keys.wipe()
    expect(keys.lookupSeed.every((b) => b === 0)).toBe(true)
    expect(keys.psk.every((b) => b === 0)).toBe(true)
    table.wipe()
  })

  test("wipe revokes retained and pending signers and prevents key reuse", async () => {
    const s = vectors.session
    const table = new TokenPairTable()
    const keys = await deriveTokenLookupKey(s.token)
    const sign = keys.lookupIdentity.sign
    const data = new Uint8Array(1)
    const pending = sign(data)
    const insert = table.insert(keys)
    keys.wipe()
    keys.wipe()
    await Promise.all([expectCode(pending, "bad_state"), expectCode(insert, "bad_state")])
    await expectCode(sign(data), "bad_state")
    await expectCode(table.insert({ ...keys }), "invalid_params")
    keys.psk.fill(1)
    await expectCode(table.insert(keys), "bad_state")
    await expectCode(TokenPairJoiner.start({
      token: keys,
      joinerKey: fromHex(s.joiner_sk_hex),
      req: { ed25519Pub: fromHex(s.joiner_pub_hex), role: "client", name: "", platform: "" },
    }), "bad_state")
    expect(table.activeCount()).toBe(0)
  })

  test("expiry during verification or signing prevents committing the result", async () => {
    const s = vectors.session
    const table = new TokenPairTable()
    const request = fromHex(s.token_req_hex)
    const server = await identityFromSeed(fromHex(s.server_sk_hex))
    let now = 100
    const clock = spyOn(Date, "now").mockImplementation(() => now)
    try {
      const first = await table.insert(s.token, { ttlMs: 10 })
      first.keys.wipe()
      const claim = table.claim(request)
      now += 10
      await expectCode(claim, "expired")
      expect(table.state(first.id)).toBe("expired")

      const second = await table.insert(s.token, { ttlMs: 10, nowMs: 500 })
      second.keys.wipe()
      await table.claim(request, 500)
      const signer = {
        ...server,
        sign(data: Uint8Array) {
          now += 10
          return server.sign(data)
        },
      }
      await expectCode(table.respond(second.id, signer, {
        serverPub: server.publicKey, deviceId: "d", assignedName: "", relayUrls: [],
      }, { nowMs: 500 }), "expired")
      expect(table.state(second.id)).toBe("expired")
      expect(table.activeCount()).toBe(0)
    } finally {
      clock.mockRestore()
      table.wipe()
    }
  })

  test("anti-griefing, tampered frames, bad sigs, low-order X25519, expiry, concurrency", async () => {
    const s = vectors.session
    const neg = vectors.negative_frames
    const joinerSk = fromHex(s.joiner_sk_hex)
    const serverSk = fromHex(s.server_sk_hex)
    const joinerPub = fromHex(s.joiner_pub_hex)
    const serverPub = fromHex(s.server_pub_hex)
    const nonceJ = fromHex(s.nonce_j_hex)
    const ephJSeed = fromHex(s.eph_j_sk_hex)
    const req = { ed25519Pub: joinerPub, role: "client", name: "web-browser", platform: "browser-webrtc" }

    const table = new TokenPairTable(1)
    const { id, keys } = await table.insert(s.token, { ttlMs: 1_000, nowMs: 100 })
    keys.wipe()

    await expectCode(table.insert(s.token, { nowMs: 100 }), "already_claimed")
    await expectCode(table.insert(vectors.minimal_session.token, { nowMs: 100 }), "full")

    const validReq = fromHex(s.token_req_hex)
    const { request: wrongReq } = await TokenPairJoiner.start({
      token: vectors.minimal_session.token,
      joinerKey: joinerSk,
      req,
      nonceJ,
      ephJSeed,
    })

    await expectCode(table.claim(wrongReq, 200), "not_found")
    const spoof = wrongReq.slice()
    spoof.set(validReq.subarray(2, 34), 2)
    await expectCode(table.claim(spoof, 200), "bad_mac")

    const badCt = validReq.slice()
    badCt[badCt.length - 1]! ^= 1
    await expectCode(table.claim(badCt, 200), "bad_mac")

    const badAad = validReq.slice()
    badAad[34]! ^= 1
    await expectCode(table.claim(badAad, 200), "bad_mac")

    await expectCode(table.claim(fromHex(neg.bad_joiner_sig_req_hex), 200), "bad_signature")
    await expectCode(table.claim(fromHex(neg.low_order_eph_j_req_hex), 200), "invalid_point")
    await expectCode(table.claim(new Uint8Array(600), 200), "too_large")
    await expectCode(table.claim(new Uint8Array(10), 200), "invalid_frame")

    // Still pending after all invalid attempts; concurrent double-claim lets exactly one win.
    expect(table.state(id)).toBe("pending")
    const [r1, r2] = await Promise.allSettled([table.claim(validReq, 300), table.claim(validReq, 300)])
    const okCount = [r1, r2].filter((r) => r.status === "fulfilled").length
    expect(okCount).toBe(1)
    const failed = [r1, r2].find((r) => r.status === "rejected") as PromiseRejectedResult
    expect((failed.reason as TokenPairError).code).toBe("already_claimed")

    await expectCode(
      table.respond(id, serverSk, { serverPub: joinerPub, deviceId: "d", assignedName: "", relayUrls: [] }, { nowMs: 400 }),
      "identity_mismatch",
    )
    expect(table.cancel(id)).toBe(true)
    expect(table.cancel(id)).toBe(false)

    // Exact-boundary expiry.
    const exp = await table.insert(s.token, { ttlMs: 1_000, nowMs: 100 })
    exp.keys.wipe()
    await expectCode(table.claim(validReq, 1_100), "expired")
    expect(table.state(exp.id)).toBe("expired")

    // Joiner negative cases.
    const mkJoiner = async () =>
      (await TokenPairJoiner.start({ token: s.token, joinerKey: joinerSk, req, nonceJ, ephJSeed })).joiner

    const j1 = await mkJoiner()
    await expectCode(j1.finish(fromHex(neg.bad_host_sig_resp_hex)), "bad_signature")
    expect(j1.state).toBe("failed")

    const j2 = await mkJoiner()
    await expectCode(j2.finish(fromHex(neg.low_order_eph_h_resp_hex)), "invalid_point")
    expect(j2.state).toBe("failed")

    const j3 = await mkJoiner()
    const tamResp = fromHex(s.token_resp_hex)
    tamResp[tamResp.length - 1]! ^= 1
    await expectCode(j3.finish(tamResp), "bad_mac")

    await expectCode(
      TokenPairJoiner.start({
        token: s.token,
        joinerKey: joinerSk,
        req: { ed25519Pub: serverPub, role: "client", name: "", platform: "" },
      }),
      "identity_mismatch",
    )
    table.wipe()
  })

  test("deriveTokenLookupKey works directly with SignalClient.pairPublish / pairLookup", async () => {
    const relay = startMockRelay()
    const hostId = await identityFromSeed(new Uint8Array(32).fill(0x31))
    const joinerId = await identityFromSeed(new Uint8Array(32).fill(0x32))
    const hostSig = new SignalClient({ url: relay.url, identity: hostId })
    const joinerSig = new SignalClient({ url: relay.url, identity: joinerId })
    try {
      await Promise.all([hostSig.ready(), joinerSig.ready()])
      const token = generatePairToken()
      const lk = await deriveTokenLookupKey(token)
      await hostSig.pairPublish({ lookupKey: lk.lookupIdentity, seq: 1, status: "open", ttlSecs: 300 })
      const found = await joinerSig.pairLookup(lk.lookupPub)
      expect(found).not.toBeNull()
      expect(found!.peerKeyHex).toBe(hostId.id)
      expect(found!.status).toBe("open")
      lk.wipe()
    } finally {
      hostSig.close()
      joinerSig.close()
      relay.stop()
    }
  })
})
