# `@anomaly/p2p`

Minimal, zero-dependency TypeScript SDK for `blood-p2p`:

- `@anomaly/p2p` / `@anomaly/p2p/signal` — shared WebSocket signaling + binary `relay_data` client (`0x01 || peer_key[32] || payload[..<=65536]`) with WebCrypto Ed25519 challenge auth (`blood-p2p.v1.sig-auth || nonce[32]`), keepalive pings, and equal-jittered exponential backoff. Runs in Bun, Node, and modern browsers (no `bun:ffi` or `node:*` imports).
- `@anomaly/p2p/ffi` + `@anomaly/p2p/bun` — native Bun endpoint over `libblood_p2p.{so,dylib,dll}` via `bun:ffi`, using reused caller-owned scratch buffers for `bp_conn_send_batch` and `bp_conn_poll_batch`, `Bun.udpSocket` (`sendMany`), a single timer driven by `bp_conn_next_deadline_ns`, and RFC 5389 STUN `srflx` discovery (`@anomaly/p2p/stun`).
- `@anomaly/p2p/browser` — thin `RTCPeerConnection` wrapper (DataChannel `"p2p"`, default `stun:p2p.anoma.ly:3478`, optional TURN `iceServers`, 60 KiB chunking, trickle ICE, ICE restart, optional raw binary WS `relayFallback`).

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

Unlike `iroh`'s byte stream, `PeerStream` is already message-framed (no 2-byte length prefix needed). In carrier mode the max single frame is `MAX_FRAME_BYTES = 65_497` (`65536 - 25` relay AEAD `- 14` carrier header).

## Browser mode & `raw_datachannel_mode`

`BrowserEndpoint` (`src/browser.ts`) talks plain WebRTC DataChannel `"p2p"` without `p2p_conn`'s carrier or relay-AEAD envelope. Pair it with `rawDataChannel: true` on the native `PeerEndpoint` and run an end-to-end encrypted layer such as OpenCode's Noise XX `Link` on top (especially if enabling `relayFallback: true`). Pass `gatherTimeoutMs: 1500` when dialing a `p2p_ffi` peer so ICE candidates are embedded in the SDP until `bp_conn_on_remote_candidate` is exported.

## `p2p_ffi` gaps noted

`bp_conn_on_relay` and `raw_datachannel_mode` (`raw_dc` on `bp_conn_new`) are already exported. The remaining gaps in `pkg/p2p_ffi` (left untouched here):

1. **`bp_conn_stats` / `bp_conn_describe`** — `mn_stats` (`ConnStats`) and `mn_describe` (`PathInfo`) are not exported. `conn.stats()` reports SDK-tracked byte/frame/packet counters plus `mode`, `phase`, and `rttMs` from `Connected`/`PathChanged` events.
2. **`bp_conn_on_remote_candidate`** — `mn_on_remote_candidate` is not exported, so inbound trickle ICE `candidate` messages are ignored by `src/bun.ts`; candidates must be present in the SDP offer/answer.
3. **`bp_conn_on_network_change` / `bp_conn_replace_local_candidates`** — not exported; `NeedIceRestart` cannot trigger a local ICE restart yet (remote `ice_restart` offers are handled via `bp_conn_on_offer`).
4. **`bp_conn_add_candidate` `related` address & IPv6** — always sets `related: .None` (so `Srflx` candidates don't carry their local `raddr`/`rport` base for `mi_base`), and both `bp_conn_add_candidate` and `bp_conn_on_udp_v4` are IPv4-only (no `bp_conn_on_udp_v6`).
5. **`expected_peer_key` & `P2pConfig` knobs** — `bp_conn_new` does not accept `expected_peer_key` or buffer/timeout config. `src/bun.ts` enforces peer-key pinning in carrier mode on `BP_ACT_EVENT_CONNECTED` and aborts with `CloseReason.IdentityMismatch` on mismatch.
6. **`BP_ACT_SEND_UDP` omits `from`** — only `to` is encoded, so multi-homed hosts cannot steer outbound packets to a specific interface socket.
7. **Oversized `mn_send` returns `BP_ERR_FULL`** — in carrier mode, frames `> 65_497` bytes return `Full` rather than `InvalidFormat`; `src/bun.ts` rejects them up front with `RangeError` so `write()` never stalls on backpressure.
8. **No Node native FFI** — `src/bun.ts` uses `bun:ffi` and `Bun.udpSocket`. `src/signal.ts` works in Node directly; native Node support would need an N-API/koffi or WASM32 wrapper.
