# `@anomaly/p2p`

Minimal, zero-dependency TypeScript SDK for `blood-p2p` (ABI `1.2.0`, `0x00010200`):

- `@anomaly/p2p` / `@anomaly/p2p/signal` — shared WebSocket signaling + binary `relay_data` client (`0x01 || peer_key[32] || payload[..<=65536]`) with WebCrypto Ed25519 challenge auth (`blood-p2p.v1.sig-auth || nonce[32]`), `pair_publish` / `pair_lookup` rendezvous (`blood-p2p.v1.pair-pub`, WebCrypto Ed25519 signing and verification), keepalive pings, and equal-jittered exponential backoff. Runs in Bun, Node, and modern browsers (no `bun:ffi` or `node:*` imports).
- `@anomaly/p2p/ffi` + `@anomaly/p2p/bun` — native Bun endpoint over `libblood_p2p.{so,dylib,dll}` via `bun:ffi`, using reused caller-owned scratch buffers for `bp_conn_send_batch` and `bp_conn_poll_batch`, IPv4 + optional IPv6 `Bun.udpSocket` (with `from`-address steering), trickle ICE, local ICE restart (`ep.onNetworkChange()` / `conn.restartIce()` / `NeedIceRestart`), native `expectedPeerKey` pinning and `ConnConfig` TLV knobs, `conn.stats()` (`bp_conn_stats`) and `conn.pathInfo()` / `conn.describe()` (`bp_conn_describe`), a single timer driven by `bp_conn_next_deadline_ns`, and RFC 5389 STUN `srflx` discovery (`@anomaly/p2p/stun`) with `related` `raddr`/`rport`.
- `@anomaly/p2p/pair` — thin typed Bun-FFI wrapper over `p2p_pair` (`opencode-pair/1`): `encodePairCode`, `parsePairCode`, `hashPairCode`, `lookupBuckets`, `deriveLookupKey` (RFC 9106 Argon2id), `PairJoiner`, and `PairTable` (generation-stamped handles, single-guess SPAKE2, MAC-authenticated `EnrollReq`/`EnrollResp`, secret zeroization on `free()` / `wipe()`).
- `@anomaly/p2p/pair-token` — pure WebCrypto 128-bit token pairing (`opencode-pair-token/1`, zero `bun:ffi` / `node:*` / WASM, works in browsers and Bun): `generatePairToken`, `encodePairToken`, `parsePairToken`, `deriveTokenLookupKey`, `TokenPairJoiner`, `TokenPairTable`, and `TokenPairError`.
- `@anomaly/p2p/browser` — thin `RTCPeerConnection` wrapper (DataChannel `"p2p"`, default `stun:p2p.anoma.ly:3478`, optional TURN `iceServers`, 1:1 message framing up to `min(MAX_RAW_FRAME_BYTES, pc.sctp.maxMessageSize)` on direct / `MAX_RELAY_DATA_BYTES` on relay fallback, `protocol` + signaling `reject`, trickle ICE, ICE restart, optional raw binary WS `relayFallback`).
- `@anomaly/p2p/testing` — local in-process `startMockRelay(options?)` / `MockRelay` matching `pkg/p2p_relay/signal.blood` (including `offer.protocol`, `reject`, binary `relay_data`, `pair_publish`/`pair_lookup`, and an optional `onForward` rewrite/drop hook) for deterministic Bun tests.

## Install

```sh
bun add @anomaly/p2p
```

Prebuilt native libraries (plus `blood_p2p.h`) are installed automatically via `optionalDependencies`:

- `@anomaly/p2p-linux-x64` (glibc)
- `@anomaly/p2p-linux-arm64` (glibc)
- `@anomaly/p2p-darwin-arm64`
- `@anomaly/p2p-darwin-x64`
- `@anomaly/p2p-win32-x64`

Native library resolution order: explicit `libPath` argument, `BLOOD_P2P_LIB`, `@anomaly/p2p-<platform>-<arch>`, then the in-repo `.build/` directory. Set `BLOOD_P2P_LIB` (or pass `libPath` to `bind()`) to load a custom build.

`blood_p2p.wasm`, `BloodP2P.xcframework.zip`, and `libblood_p2p-android-arm64.so` are attached to GitHub Releases rather than bundled into `@anomaly/p2p` (browsers use `RTCPeerConnection`).

## Build native library & run tests

```sh
blood build p2p_ffi.main --emit cdylib --release --emit-header .build/blood_p2p.h -o .build/libblood_p2p.so
cd sdk/ts
bun install
bun run typecheck
bun run build
bun test test/sdk.test.ts
LIVE=1 bun test test/live.test.ts
```

## OpenCode `Link.Carrier` integration

```ts
import { Effect } from "effect"
import { bind, toCarrier } from "@anomaly/p2p/bun"
import { Link } from "./link.js"

const ep = await bind({ secretKey: seed, relayUrl: "wss://p2p.anoma.ly/ws" })
const conn = await ep.connect(homeKey) // or `await ep.accept()`
const stream = conn.openStream()       // or `await conn.acceptStream()`
const c = toCarrier(stream, () => conn.describe())
const carrier: Link.Carrier = {
  describe: c.describe,
  send: (msg) => Effect.tryPromise(() => c.send(msg)).pipe(Effect.orDie),
  receive: Effect.tryPromise(() => c.receive()).pipe(Effect.mapError(() => new Link.Closed())),
}
```

Unlike `iroh`'s byte stream, `PeerStream` is already message-framed (no 2-byte length prefix needed). In carrier mode the max single frame is `MAX_FRAME_BYTES = 65_497` (`65536 - 25` relay AEAD `- 14` carrier header); oversized frames return `BP_ERR_INVALID_FORMAT` (`-8`) from `bp_conn_send` / `bp_conn_send_batch` and throw `RangeError` in `PeerConn`.

### Connection options, telemetry & ICE restart

- `bind({ connConfig, ipv6, bindHostV6, bindPortV6, ... })` and `ep.connect(peerKey, { expectedPeerKey, connConfig, ... })` pass `expectedPeerKey` (defaults to `peerKey` in carrier mode; `false` disables native pinning) and `P2pConfig` TLV knobs (`maxTxBytes`, `maxRxBytes`, `maxStreamTxBytes`, `maxStreamRxBytes`, `maxStreams`, `drainTimeoutMs`, `idleTimeoutMs`, `requireDtlsCookie`, `dtlsMtu`, `dataChannelLabel`, `probeIntervalMs`, `minSwitchDwellMs`, `failoverMisses`, `clockJumpThresholdMs`, `hysteresisMs`, `lanPreferMs`) to `bp_conn_new_ex`.
- `conn.stats()` returns combined SDK-tracked and native `bp_conn_stats` counters (JSON-safe `number`s; use `decodeConnStats` in `@anomaly/p2p/ffi` for exact `bigint` timestamps).
- `conn.describe()` returns a `Link.Carrier`-compatible `CarrierDescription` backed by `bp_conn_describe`; `conn.pathInfo()` returns the full `PathInfo` (`mode`, `phase`, `rttMs`, `iceGen`, `unackedBytes`, `peerKey`, `localAddr`, `remoteAddr`).
- `ep.onNetworkChange()` refreshes local IPv4/IPv6 interfaces, triggers `bp_conn_on_network_change` + `bp_conn_replace_local_candidates` on live connections, and trickles the refreshed candidate set. `conn.restartIce()` restarts a single connection (also triggered automatically on `BP_ACT_EVENT_NEED_ICE_RESTART`).
- **Protocol dispatch, admission & auth:** `ep.connect(peerKey, { protocol })` sends `protocol` (`1..=64` printable ASCII `0x21..=0x7e`) on `offer` and binds it into the authenticated relay/DTLS identity exchange (relay rewrites fail closed with `CloseReason.IdentityMismatch`). `conn.protocol` and `conn.remotePeerKey` (alias of `conn.remoteKey`) expose the negotiated values. `bind({ acceptPool, onAuthorize })` enforces `p2p_conn.AcceptPool` (`true` / `"opencode"` or `{ budgets, maxTotal?, maxPerSource?, ttlMs? }`) and an optional sync/async `onAuthorize(peerKey, protocol)` before `bp_conn_new_ex`, replying with signaling `reject` on refusal.
- **Typed close reasons & linger:** `CloseReason` includes `WrongRole` (12, non-retryable), `Busy` (13, retryable), and `Shutdown` (14, retryable). `conn.abort(reason, { lingerMs })` and `ep.close({ reason, lingerMs })` emit carrier `ABORT` (kind 9) on verified direct/relay paths (plus signaling `reject` when pre-handshake) and optionally keep sockets open for `lingerMs` to flush.
- **Per-stream flow control & TX isolation:** carrier-mode connections enable `BP_CFG_MANUAL_RX_CREDIT` with `rxHighWaterBytes` (default 2 MiB, configurable on `bind`/`connect`), replenishing cumulative `WINDOW_UPDATE` (kind 10) credit as `stream.read()` / `for await` consumes frames (inspect via `stream.bufferedRxBytes`). Backpressured writes use independent per-stream TX queues, and `stream.close()` defers FIN until that stream's queued frames drain.
- **Offline mode, multi-relay & runtime swap:** pass `relayUrl: false` or `relayUrls: []` for an offline endpoint that never opens a WebSocket (`stunAddr` defaults to `false` when offline). Pass `relayUrls: [primary, fallback, ...]` for ordered failover, and call `await ep.updateRelays(urls)` to swap relays at runtime (calling `bp_conn_update_relay` on live connections without disturbing active direct paths).
- **`EnrollResp` extensions:** `PairTable.sendEnrollResp` and `PairJoiner.recvEnrollResp` support optional MAC-authenticated `serverName?: string` (`<= 128` B UTF-8) and `ext?: Uint8Array` (`<= 1024` B).
- `ep.signal` exposes the underlying `SignalClient` (including `pairPublish` and `pairLookup`).

## Four-word pairing (`opencode-pair/1`)

```ts
import { encodePairCode, lookupBuckets, deriveLookupKey, PairTable, PairJoiner } from "@anomaly/p2p/pair"

const code = encodePairCode()
const [bucket] = lookupBuckets()
const lk = deriveLookupKey(code, bucket)
await hostEp.signal.pairPublish({ lookupKey: lk.seed, seq: 1, status: "open", ttlSecs: 300 })

const found = await joinerEp.signal.pairLookup(lk.publicKey) // verifies Ed25519 sig under lookup_pub
// Then dial found.peerKeyHex and exchange PairJoiner / PairTable frames over a PeerStream.
lk.wipe()
```

## Token pairing (`opencode-pair-token/1`)

Use `opencode-pair/1` (`@anomaly/p2p/pair`, Bun FFI) for human-typed 4-word codes (Argon2id + SPAKE2), and `opencode-pair-token/1` (`@anomaly/p2p/pair-token`, pure WebCrypto) for copy/paste or link-based 22-char 128-bit tokens in browsers and Bun (HKDF-SHA256 + X25519 + AES-128-GCM + Ed25519, 1-RTT, zero relay changes, safe over unauthenticated transports):

```ts
import { generatePairToken, deriveTokenLookupKey, TokenPairTable, TokenPairJoiner } from "@anomaly/p2p/pair-token"

const token = generatePairToken()
const table = new TokenPairTable()
const { keys } = await table.insert(token)
await hostEp.signal.pairPublish({ lookupKey: keys.lookupIdentity, seq: 1, status: "open", ttlSecs: 300 })
keys.wipe()

const lk = await deriveTokenLookupKey(`https://opencode.ai/pair#${token}`)
const found = await joinerEp.signal.pairLookup(lk.lookupPub)
const { joiner, request } = await TokenPairJoiner.start({ token: lk, joinerKey, req })
// Send `request` to found.peerKeyHex; host runs table.claim(request) -> table.respond(id, serverKey, resp).
const enrolled = await joiner.finish(response)
lk.wipe()
```

## Browser mode & `raw_datachannel_mode`

`BrowserEndpoint` (`src/browser.ts`) talks plain WebRTC DataChannel `"p2p"` without `p2p_conn`'s carrier or relay-AEAD envelope. Pair it with `rawDataChannel: true` on the native `PeerEndpoint` and run an end-to-end encrypted layer such as OpenCode's Noise XX `Link` on top (especially if enabling `relayFallback: true`). Inbound trickle ICE `candidate` messages are handled directly by `src/bun.ts` via `bp_conn_on_remote_candidate`.

## Runtime scope

- **Node native FFI is intentionally out of scope.** `@anomaly/p2p` targets Bun (via `bun:ffi` and `Bun.udpSocket`), browsers (via `RTCPeerConnection`), and C/Blood/WASM32 callers. `@anomaly/p2p` and `@anomaly/p2p/signal` still run directly in Node using standard WebSocket and WebCrypto.
