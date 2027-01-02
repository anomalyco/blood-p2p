# `@anomaly/p2p`

Minimal, zero-dependency TypeScript SDK for `blood-p2p` (ABI `2.1.0`, `0x00020100`):

- `@anomaly/p2p` / `@anomaly/p2p/signal` — shared WebSocket signaling + binary `relay_data` client (`0x01 || peer_key[32] || payload[..<=65536]`) with WebCrypto Ed25519 challenge auth (`blood-p2p.v1.sig-auth || nonce[32]`), `pair_publish` / `pair_lookup` rendezvous (`blood-p2p.v1.pair-pub`, WebCrypto Ed25519 signing and verification), keepalive pings, and equal-jittered exponential backoff. Runs in Bun, Node, and modern browsers (no `bun:ffi` or `node:*` imports).
- `@anomaly/p2p/ffi` + `@anomaly/p2p/bun` — native Bun endpoint over `libblood_p2p.{so,dylib,dll}` via `bun:ffi`, using reused caller-owned scratch buffers for `bp_conn_send_batch` and `bp_conn_poll_batch`, IPv4 + optional IPv6 `Bun.udpSocket` (with `from`-address steering), trickle ICE, local ICE restart (`ep.onNetworkChange()` / `conn.restartIce()` / `NeedIceRestart`), native `expectedPeerKey` pinning and `ConnConfig` TLV knobs, `conn.stats()` (`bp_conn_stats`) and `conn.pathInfo()` / `conn.describe()` (`bp_conn_describe`), a single timer driven by `bp_conn_next_deadline_ns`, and RFC 5389 STUN `srflx` discovery (`@anomaly/p2p/stun`) with `related` `raddr`/`rport`.
- `@anomaly/p2p/pair-token` — pure WebCrypto 128-bit token pairing (`opencode-pair-token/1`, zero `bun:ffi` / `node:*` / WASM, works in browsers and Bun): `generatePairToken`, `encodePairToken`, `parsePairToken`, `deriveTokenLookupKey`, `TokenPairJoiner`, `TokenPairTable`, and `TokenPairError`.
- `@anomaly/p2p/browser` — thin `RTCPeerConnection` wrapper (DataChannel `"p2p"`, default `stun:p2p.anoma.ly:3478`, optional TURN `iceServers`, 1:1 message framing up to `min(MAX_RAW_FRAME_BYTES, pc.sctp.maxMessageSize)` on direct / negotiated relay maximum minus 64 bytes on fallback, `protocol` + signaling `reject`, trickle ICE, ICE restart, optional signed WS `relayFallback`).
- `@anomaly/p2p/testing` — local in-process `startMockRelay(options?)` / `MockRelay` matching `pkg/p2p_relay/signal.blood` (including `offer.protocol`, `reject`, binary `relay_data`, `pair_publish`/`pair_lookup`, and an optional `onForward` rewrite/drop hook) for deterministic Bun tests.

## Security and migration

- Use `listen: false` for a dial-only endpoint. For incoming connections, set `listen: true`, provide an inbound handler, or call `accept()` before the peer dials. In Bun, starting acceptance enables listening; an `acceptPool` also enables it. In browsers, a pending accept reserves an opening; `maxInbound` defaults to 32.
- `onAuthorize(peerKey, protocol, signal)` receives signaling claims. Honor the abort signal and perform sensitive operations only after peer authentication. Bun's `accept()` and `onConnection` wait for connection establishment. `verifiedPeerKey` is null before carrier verification and always null on raw connections; `remotePeerKey` throws when unverified. `remoteKey` is the signaling address.
- Reusing an existing connection with an incompatible policy now fails. For trusted native networks, explicitly opt into `connConfig.allowLan` or `connConfig.allowLoopback`. Both default to false. Reconnect when the carrier runs out of stream IDs.
- Browser `relayFallback` defaults to false. Both peers must opt into signed fallback v2. Each frame carries a 64-byte signature and an 8-byte sequence number. The largest eight message sizes use two frames to preserve the previous message limit. A reported drop or authenticated sequence gap closes the connection; reconnect and let the application decide which operations to retry. The relay can read the payload; use authenticated end-to-end encryption above the transport. A direct connection ignores relay frames and accepts only its primary DataChannel.
- Bun caps unread data at 1,024 frames per stream and 4,096 frames per connection, including empty messages. `connConfig.maxRxBytes` also caps aggregate unread bytes. Overflow aborts the connection. Drain streams promptly. Pending writes are limited to 16,384 frames and 32 MiB per connection; split larger batches. Size writes to fit both endpoints' stream windows.
- Signaling limits queued WebSocket writes to 1 MiB. A timed-out pairing request retires that socket and rejects other pending pair requests because the v1 relay cannot identify which request a late miss belongs to.
- Treat `TokenLookupKey.wipe()` as final. Discard the object and any signing references after wiping. Bun FFI calls throw on runtime traps; discard the affected buffers and state.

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

Native library resolution order: explicit `libPath` argument, `BLOOD_P2P_LIB`, then `@anomaly/p2p-<platform>-<arch>`. Only the repository's TypeScript source also checks `.build/`. For custom builds, supply a trusted absolute path.

`blood_p2p.wasm`, `BloodP2P.xcframework.zip`, and `libblood_p2p-android-arm64.so` are attached to GitHub Releases rather than bundled into `@anomaly/p2p` (browsers use `RTCPeerConnection`).

## Build native library & run tests

On Linux with glibc, use the repository build script. It keeps the library mapped until process exit so that worker cleanup can run safely after `dlclose`. Direct `blood build` skips this linker setting and the unload test.

```sh
bash scripts/build-linux.sh
cd sdk/ts
bun install
bun run typecheck
bun run build
LIVE=0 bun test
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
- **Protocol dispatch, admission & auth:** `ep.connect(peerKey, { protocol })` sends `protocol` (`1..=64` printable ASCII `0x21..=0x7e`) on `offer` and binds it into the authenticated relay/DTLS identity exchange (relay rewrites fail closed with `CloseReason.IdentityMismatch`). After carrier verification, `conn.protocol` and `conn.remotePeerKey` expose the negotiated values. `bind({ acceptPool, onAuthorize })` enforces `p2p_conn.AcceptPool` (`true` / `"opencode"` or `{ budgets, maxTotal?, maxPerSource?, ttlMs? }`) and an optional sync/async `onAuthorize(peerKey, protocol, signal)` before `bp_conn_new_ex`, replying with signaling `reject` on refusal.
- **Typed close reasons & linger:** `CloseReason` includes `WrongRole` (12, non-retryable), `Busy` (13, retryable), and `Shutdown` (14, retryable). `conn.abort(reason, { lingerMs })` and `ep.close({ reason, lingerMs })` emit carrier `ABORT` (kind 9) on verified direct/relay paths (plus signaling `reject` when pre-handshake) and optionally keep sockets open for `lingerMs` to flush.
- **Per-stream flow control & TX isolation:** carrier-mode connections enable `BP_CFG_MANUAL_RX_CREDIT` with `rxHighWaterBytes` (default 2 MiB, configurable on `bind`/`connect`), replenishing cumulative `WINDOW_UPDATE` (kind 10) credit as `stream.read()` / `for await` consumes frames (inspect via `stream.bufferedRxBytes`). Backpressured writes use independent per-stream TX queues, and `stream.close()` defers FIN until that stream's queued frames drain.
- **Offline mode, multi-relay & runtime swap:** pass `relayUrl: false` or `relayUrls: []` for an offline endpoint that never opens a WebSocket (`stunAddr` defaults to `false` when offline). Pass `relayUrls: [primary, fallback, ...]` for ordered failover, and call `await ep.updateRelays(urls)` to swap relays at runtime (calling `bp_conn_update_relay` on live connections without disturbing active direct paths).
- **`EnrollResp` extensions:** `TokenPairTable.respond` and `TokenPairJoiner.finish` support optional authenticated `serverName?: string` (`<= 128` B UTF-8) and `ext?: Uint8Array` (`<= 1024` B).
- `ep.signal` exposes the underlying `SignalClient` (including `pairPublish` and `pairLookup`).

## Token pairing (`opencode-pair-token/1`)

`@anomaly/p2p/pair-token` implements 22-char 128-bit token pairing in pure WebCrypto for browsers and Bun (HKDF-SHA256 + X25519 + AES-128-GCM + Ed25519, 1-RTT, safe over unauthenticated transports):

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
