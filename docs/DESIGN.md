# blood-p2p Design

## 1. What `blood-p2p` is (and isn't)

`blood-p2p` is a standalone, 1-to-1, key-addressed P2P transport written in pure Blood (pinned at
`v0.0.30`). It replaces `iroh` for OpenCode (`Link.Carrier`) and Deadbolt, using standard WebRTC
protocols (STUN/TURN, ICE, DTLS 1.2, SCTP/DCEP) so browsers are first-class direct peers from day
one alongside native desktop, server, and mobile binaries.

What it is **not**:
- **Not a multi-hop mesh network.** Peers never route traffic for other peers. Connections are
  strictly 1-to-1 between two Ed25519 keys, either directly over UDP or via a relay.
- **Not a VPN or IP overlay.** There is no TUN/TAP device, subnet assignment, or arbitrary IP
  forwarding. WireGuard stays in the VPN/infrastructure layer (for example, Inferno's `wg0` mesh
  linking `p2p-relay` boxes).

## 2. Architecture & package layers

The workspace has 16 packages split between a pure sans-IO protocol core (8 packages) and
verification / host adapters (8 packages):

```text
  Host / Verify:   p2p_io (CLI/UDP)   p2p_ffi (C ABI / WASM32)   p2p_verify   p2p_relay_srv
                          \                  |                      /              |
  Carrier:                 +--------> p2p_conn (Link.Carrier) <----+               |
                                     /     |        |       \                      |
  Protocol core:             p2p_dtls  p2p_sctp  p2p_ice  p2p_relay <--------------+
                                 |         |        \        /      (also uses ice & stun)
                                 |         |         p2p_stun
                                  \        |            /
                                   +---> p2p_core <----+         p2p_pair (standalone, deps: [crypto])
```

| Package | Layer | Role |
|---|---|---|
| `p2p_core` | Core | IPv4/IPv6 + SSRF checks, generation-stamped IDs, saturating deadlines, RFC 1982 seq math, RFC 7983 demux, Ed25519 identity binding, crypto/hash helpers |
| `p2p_stun` | Core | RFC 5389/8489 STUN codec + RFC 8656 TURN client allocation FSM (`ChannelData`, 401/438 retry) |
| `p2p_dtls` | Core | RFC 6347 DTLS 1.2 client/server (AES-128-GCM, ChaCha20-Poly1305, X25519/P-256, stateless HVR cookie, EMS RFC 7627, 64-bit replay window) |
| `p2p_sctp` | Core | RFC 9260 SCTP + RFC 8832 DCEP + 60 KiB Safari-safe chunker (LE CRC-32C, fast retransmit, `T3-rtx`, `RE-CONFIG`, `SHUTDOWN` drain) |
| `p2p_ice` | Core | RFC 8445/8838 dual-stack ICE, trickle, 487 role conflict, `prflx` discovery, RFC 7675 consent, ICE restart, DataChannel SDP codec |
| `p2p_relay` | Core | Ed25519 challenge-auth signaling, binary WS `relay_data`, cross-box cluster protocol, and RFC 8656 TURN server |
| `p2p_conn` | Core | Unified `Link.Carrier`: encrypted relay carrier, lossless relay-to-direct upgrade, multi-stream framing, failover, `AcceptPool`, `ConnTable` |
| `p2p_pair` | Core | 22-char 128-bit token pairing, HKDF-SHA256, ephemeral X25519 + PSK AES-256-GCM, strict Ed25519 PoP, single-use `TokenTable` (`opencode-pair-token/2`) |
| `p2p_verify` | Verify | BFS model checking, Tarjan liveness, real-code conformance, deterministic NAT/WAN simulator, fuzzing, and 33-mutant `break_gate` |
| `p2p_io` | Host | Single-poll OS IPv4/IPv6 UDP, clock, and random adapter; builds the `p2p-peer` CLI (`control`, `doctor`, SDP interop) |
| `p2p_endpoint` | Host | Reusable pure-Blood `Endpoint` runtime library (no C FFI, empty `ffi` block for `std.os.Libc` socket tuning, no `entry`, `needs { crypto.Crypto, dtls.Dtls, tls.Tls }`): shared IPv4/IPv6 UDP mux, STUN `srflx` + trickle ICE + refresh, optional TURN, `ws://`/`wss://` signaling, negotiated relay limits + `relay_bp`, carrier & `raw_datachannel` modes |
| `p2p_probe` | Host | Standalone `p2p-probe` CLI (`listen`, `dial`, `keygen`, `stun`) wrapping `p2p_endpoint` with `crypto.awslc.Live`, `dtls.awslc.Live`, and `tls.awslc.Live` |
| `p2p_ffi_core` | Host | Shared, backend-agnostic handle registry and batched wire codec (zero FFI, `needs { crypto.Crypto }`) |
| `p2p_ffi` | Host | Native batched C ABI (48 `bp_*` exports, ABI `3.0.0`, `--rt-prefix`, `cdylib`/`staticlib`) backed by `crypto.awslc.Live` |
| `p2p_ffi_wasm` | Host | 0-import `wasm32-unknown-unknown` cdylib (48 `bp_*` exports, ABI `3.0.0`) backed by `crypto.Unaudited` |
| `p2p_relay_srv` | Host | Deployable `p2p-relay` binary: STUN/TURN UDP (with Linux `IP_PKTINFO`), HTTP `/health`, WebSocket `/ws`, and `wg0` cluster TCP |

**Sans-IO contract:** Core packages accept explicit `now_ns`, packets, commands, and caller-seeded
entropy, and return `Vec<Action>` plus `next_deadline_ns()`. They have no hidden threads, sockets,
or ambient clock, and enforce `test_caps: []`, zero `unsafe`, zero `@intrinsic`, zero `std.rt.*`,
and zero C FFI. `p2p_pair` declares `caps: []` and depends only on pure `crypto`; the other 7 core
packages carry `caps: [.Fs]` solely because Blood `v0.0.30`'s `pkg/tls` widens `std.sys.TlsRoots`
from `.Fs` (zero `Fs`/`TlsRoots` calls exist in core).

**Crypto and TLS backend split (`crypto.Crypto`, `tls.Tls`):** Core packages stay zero-FFI by
declaring `needs { crypto.Crypto }` (from `pkg/crypto`, `caps: []`, pinned to `91eb6f8c07`
post-`#15139`/`#15150`) for all cryptographic primitives: `AES-128-GCM`, `ChaCha20-Poly1305`, `X25519`,
NIST `P-256` ECDH and ECDSA-SHA256 (with strict DER <-> IEEE P1363 conversion), `Ed25519`,
`HKDF-SHA256` (including `p2p_pair` and `McPrng`'s fast-key-erasure ratchet), `HMAC-SHA256`
(including TLS 1.2 PRF-SHA256), `HMAC-SHA1`, `SHA-256`, `SHA-1`, `MD5` (TURN RFC 8656), and
`ct_eq`. `p2p_endpoint` stays zero-FFI and declares `needs { tls.Tls }` for `wss://` TLS 1.3.
Native entry points (`p2p_io`, `p2p_probe`, `p2p_relay_srv`, `p2p_ffi`, and `p2p_verify`) wire
`crypto.awslc.Sys` + `crypto.awslc.Live` (and `p2p_probe` / `p2p_verify` wire `tls.awslc.Sys` +
`tls.awslc.Live`), using pinned, SHA-256-verified, symbol-prefixed static archives for AWS-LC
`v5.19.0` and `phc-winner-argon2` `20190702` across all 8 native targets (no dynamic
`libcrypto`/`libssl`). Because `crypto.awslc` publishes no `wasm32` archive and Blood rejects an
unsupported `Ffi.archives` dependency even when unused, `p2p_ffi_wasm` wraps `p2p_ffi_core` with
`crypto.Unaudited` (which returns `crypto.Error.Unsupported` for P-256, so P-256 cert signing and
DTLS handshakes fail closed in `blood_p2p.wasm`; `@anomaly/p2p/browser` uses `RTCPeerConnection` +
WebCrypto instead). Pure core unit tests and pure `verify.Sut` impls in `p2p_verify` wire
`crypto.Unaudited` (or the test-only `p2p_core.McTestCrypto` wrapper adding `pkg/tls` P-256 where
DTLS/P-256 is exercised). Because AWS-LC's `ED25519_verify` performs cofactorless
`S*B - k*A == R` without rejecting small-order/identity public keys, `mc_ed25519_verify` keeps a
strict pre-check rejecting `y >= p`, `-0`, all 8 small-order torsion points (on both `A` and `R`),
and `S >= L`. `p2p_conn` calls `dtls.Dtls` (from `pkg/dtls`, `caps: []`) for ephemeral self-signed P-256
leaf certificate generation (`generate_cert`) and DTLS 1.2 sessions, holding the linear `dtls.Conn`
in a `std.hot` slot (`pkg/p2p_conn/dtls_box.blood`) so `P2pConn` remains `Discard` (preserving
`mn_wipe(mut c)` and `verify.Spec.try_conform`). `p2p_io`, `p2p_probe`, and `p2p_verify` wire
`dtls.awslc.Sys` + `dtls.awslc.Live`; `p2p_ffi` keeps one `dtls.awslc.Store` per engine in
`std.hot` and borrows it with `dtls.awslc.WithStore` across `@export` calls. AWS-LC `v5.19.0-1`
does not export `DTLSv1_listen` or cookie callbacks, so `dtls.awslc` does not send
`HelloVerifyRequest` cookies (ICE connectivity checks validate return-routability before DTLS
starts); `require_dtls_cookie` is retained for ABI/CLI compatibility. `pkg/p2p_dtls` (exposed as
`p2p_dtls.Unaudited` / `p2p_dtls.WithStore`) and `pkg/p2p_core/cert.blood` stay off the native
runtime path and serve only zero-FFI tests, pure `verify.Sut` impls, and `p2p_ffi_wasm`. Only
`std.crypto.Wipe`, `std.crypto.SipKey`, and streaming `std.crypto.Sha256` (for `p2p_probe`
benchmark receipts) remain on `std.crypto`. Every handle is generation-stamped (`ConnId`, `PeerId`,
`StreamId`, `AllocId`, `TokenPairId`), every deadline saturates at `u64::MAX`, queues are bounded with
explicit `SendResult.Full`, and secrets are zeroized via `defer`/`errdefer`.

## 3. How a connection works

1. **Identity:** A peer's address is its canonical 32-byte hashed `peer_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || sig_alg:u8 || pubkey)` (currently `sig_alg = 0x01` Ed25519 with strict canonical verification: rejects `y >= p`, `S >= L`, and small-order points). On a direct path, each peer sends a tagged, length-prefixed `id_proof` signing `blood-p2p.v2.dtls-bind || 0x00 || sig_alg || role || fp_local || fp_remote` (plus optional `protocol`) to pin its identity to the DTLS SHA-256 certificate fingerprint. On the relay path, the identity is pinned to the versioned, suite-tagged `blood-p2p.v2.relay-hs` transcript.
2. **Pairing (optional, `opencode-pair-token/2`):** `p2p_pair` (and `@anomaly/p2p/pair-token` in
   pure WebCrypto) encodes 128 bits of entropy as a canonical 22-char unpadded base64url token
   (5 min default TTL), derives an Ed25519 lookup key and independent PSK via RFC 5869 HKDF-SHA256
   (no UTC bucket), resolves the host via `p2p_relay`'s `pair_publish`/`pair_lookup` rendezvous,
   and completes a 1-RTT (2-message) ephemeral X25519 + PSK AES-256-GCM + strict Ed25519
   proof-of-possession `EnrollReq`/`EnrollResp` exchange (see [`PAIRING.md`](PAIRING.md)).
3. **Signaling / doorbell:** Peers connect to `wss://p2p.anoma.ly/ws` (dev:
   `wss://p2p.dev.anoma.ly/ws`) and complete an Ed25519 challenge-response (`challenge` -> `auth` ->
   `authed`). JSON text frames (capped at 192 KiB) carry `offer`, `answer`, `ice_restart`,
   `candidate`, `ping`/`pong`, and `error`. The server always overwrites `from` with the
   authenticated sender key.
4. **Relay-first -> direct upgrade:** As soon as the relay socket is ready, `p2p_conn` runs an
   ephemeral X25519 + Ed25519 handshake (`pkg/p2p_conn/relay_sec.blood`) and sends
   ChaCha20-Poly1305 AEAD-encrypted carrier frames over binary WebSocket `relay_data` frames
   (`0x01 || pub[32] || payload`, up to 64 KiB). In parallel, `p2p_ice` gathers host and STUN
   `srflx` candidates, exchanges them via trickle ICE, demuxes UDP by RFC 7983 first byte, and
   handles `prflx` discovery (including browser mDNS `.local` peers) and 487 role conflicts. Once
   ICE selects a pair, DTLS 1.2 (with optional stateless `HelloVerifyRequest` cookie) and SCTP/DCEP
   come up. After identity verification and `min_switch_dwell_ms`, `p2p_conn` switches traffic to
   the direct path. Per-stream sequence-numbered carrier envelopes guarantee zero loss, duplication,
   or reordering across the switch. For plain browser `RTCDataChannel` callers,
   `raw_datachannel_mode` omits the carrier envelope and binds a single primary channel.
5. **Multi-stream SCTP & admission:** In carrier mode, `mn_open_stream` / `mn_close_stream` /
   `mn_reset_stream` provide 0-RTT bidirectional streams (RFC 8832 even/odd parity) with
   independent sequence spaces, dedicated physical SCTP streams on the direct path, and an
   unordered control stream for ACKs, probes, and resets. Each stream has bounded TX/RX caps
   (512 KiB default) and round-robin replay. `mn_close` drains queued TX with a bounded deadline;
   `mn_abort` terminates immediately. `CloseReason` separates `Revoked` and `PolicyDenied`
   (non-retryable) from `Transient` (retryable). `AcceptPool` caps pre-handshake slots per
   protocol (`opencode-pair-token/2`, `opencode-link/1`, `opencode-http/1`, `opencode-peer/1`), source,
   and TTL.
6. **Failover & ICE restart:** Keepalive probes and RFC 7675 consent freshness monitor the direct
   path. If it drops, `p2p_conn` fails back to the relay immediately (bypassing dwell) and replays
   unacknowledged carrier frames. Uplink changes and large forward clock jumps (`>= 15 s`, e.g.
   iOS suspend) trigger ICE restart instead of a false `IdleTimeout`. `mn_update_relay` swaps the
   relay endpoint with fresh ephemeral keys without disturbing an active direct path.
7. **TURN fallback & `IP_PKTINFO`:** `p2p-relay` serves RFC 8656 TURN on UDP `3478` (relay ports
   `49152-65535`) with stateless expiring nonces, 3x anti-amplification (TURN 401 responses fit
   within 84 bytes), and SSRF blocking for loopback, RFC 1918, link-local, multicast, unspecified,
   and `::ffff:`-mapped private peers. On Linux, `pkg/p2p_relay_srv/pktinfo_linux.c` enables
   `IP_PKTINFO` via `recvmsg`/`sendmsg` so a wildcard-bound socket receiving traffic on a BGP VIP
   replies from that exact VIP rather than the host's primary interface IP.

## 4. Cross-region `p2p-relay` clustering

`p2p-relay` keeps all presence in memory and connects boxes across regions with persistent,
non-blocking TCP links over Inferno's `wg0` mesh (default `${INFERNO_MESH_IP}:7946`, peer list
refreshed every 10 s from `/run/inferno/peers.hosts` or set via `CLUSTER_PEERS`). See
[`RELAY_WIRE.md`](RELAY_WIRE.md) for exact framing.

- **Mutual HMAC auth:** Both sides exchange `Hello` (16-byte `node_id`, 32-byte nonce, advertised
  address) and `Auth` containing a role-separated `HMAC-SHA256` under `CLUSTER_SECRET` (verified in
  constant time; clustering fails closed if the secret is missing). Simultaneous dials keep the
  link initiated by the lexicographically smaller `node_id`.
- **Ephemeral presence:** On `Auth`, nodes exchange chunked `Snapshot`s of local authenticated
  peers, then broadcast `Presence` deltas stamped with a Lamport `epoch` (floored to Unix ms on
  startup). Ties break on `(epoch, node_id)`. A newer remote `Presence` kicks a stale local session
  (`duplicate_login`). There is no database or durable routing state.
- **Strict 1-hop forwarding:** `FwdJson` (signaling) and `FwdBin` (binary WS `relay_data`)
  arriving over a cluster link are delivered only to a locally connected peer and are never
  re-forwarded, preventing routing loops. `FwdJson` re-validates the message type and re-stamps
  `from`/`to`. Per-link buffers are capped at 256 KiB RX and 2 MiB TX (top 256 KiB reserved for
  control frames; data drops on overflow, control overflow closes the link).
- **Scaling path:** Full-mesh presence broadcast is simple and fast for a small multi-region fleet.
  At millions of concurrent devices, replicating every connect/disconnect to every node becomes the
  bottleneck; the planned path is **home-region hints** (clients prefer dialing the target's
  advertised region directly) paired with **sharded presence lookup** (partitioning peer-to-node
  ownership by key hash instead of broadcasting full-table snapshots).

## 5. Deployment & CI

- **Inferno hosting:** `thermite.js` deploys `p2p-relay` to `p2p.anoma.ly` (`production`) and
  `p2p.dev.anoma.ly` (`dev`) with HTTPS/WSS routing plus UDP `3478` and `49152-65535`. Inferno
  auto-reconciles DNS and TLS and rolls out updates across 3 waves.
- **Deploy pipeline (`.github/workflows/deploy.yml`, `deploy.sh`):** Path-filtered pushes to `dev`
  deploy to `dev`; `workflow_dispatch` deploys `dev` or `production`. Jobs authenticate via GitHub
  OIDC into a per-app least-privilege IAM role (no static keys) and fetch the hash-pinned Inferno
  Thermite plugin pack from S3, verifying it against `thermite.lock`. Builds run on Ubuntu 24.04
  (glibc 2.39) and `scripts/build-relay.sh` rejects any symbol above `GLIBC_2.41` to match Inferno's
  Debian 13 hosts. A post-deploy job probes `/health`, `/ws` (`101`), STUN, and TURN `401` across
  the resolved IPs.
- **CI workflows:**
  - `.github/workflows/ci.yml`: Linux check/lint/scrubbed native tests (all 12 packages), 680-line
    production file cap, 50-seed chaos sweep, ASan/UBSan/`--guard`, 0-import WASM32 cdylib,
    `linux-relay-release` (`GLIBC <= 2.41`), `str0m` loopback + 72-cell `netns` NAT matrix,
    `linux-patchbay`, `android-arm64` (16 KiB `PT_LOAD`), `macos-apple-slices` (including
    `x86_64-apple-darwin` dylib and arm64 `BloodP2P.xcframework`), `webkit-interop` (headless
    `WKWebView` on `macos-15`), and `blood-windows` (`windows-2025` build, tests, loopback smoke).
  - `.github/workflows/iroh-parity.yml`: head-to-head `patchbay` comparison against `iroh` 1.7
    (34/34 parity, gated with `--gate-parity`) on schedule, dispatch, and relevant PRs.
  - `.github/workflows/bench.yml`: `blood.app-bench/1` throughput/latency benchmarks.

## 6. Key decisions & tradeoffs

- **WebRTC baseline vs optional native QUIC fast path:** Building on ICE/DTLS 1.2/SCTP lets
  Chromium and Safari/WebKit connect directly with no proxy or second protocol. The tradeoff is
  more framing and lower peak single-flow throughput than native QUIC (e.g. in local `veth`
  `patchbay` runs, `iroh` 1.7 is significantly faster on 2 MiB bulk transfer). A native-only QUIC
  fast path can be added later behind the same `Link.Carrier` and Ed25519 identity if needed.
- **Multi-stream vs single channel:** Mapping logical streams to separate SCTP streams (plus an
  unordered control stream) prevents a lost bulk-transfer fragment from stalling latency-sensitive
  streams like SSE on direct paths. `raw_datachannel_mode` stays single-primary-channel for
  unmodified browser `RTCDataChannel` peers.
- **TCP relay head-of-line blocking:** On the WebSocket/TCP relay fallback, all logical streams
  share a single TCP socket (the same caveat as `iroh`'s HTTP/WS DERP relay). Loss stalls every
  relayed stream together, and long burst losses can hit TCP exponential RTO backoff. TURN/UDP
  avoids TCP-layer HoL when outbound UDP is permitted.
- **`p2p_conn` relay handshake vs Noise:** `relay_sec.blood` uses a compact, bespoke ephemeral
  X25519 + Ed25519-signed transcript handshake with ChaCha20-Poly1305 and a 64-bit replay window
  instead of a standard Noise pattern (such as `Noise_XX` or `Noise_IK`). It avoids adding a
  separate handshake framework and reuses existing primitives for forward secrecy and mutual
  authentication, but it is custom protocol glue; replacing or formally aligning it with a standard
  Noise pattern should be weighed before 1.0 and external audit.
- **Pre-1.0 / unaudited notice:** `blood-p2p` is pre-1.0 alpha. Its custom protocol and crypto
  glue (including `p2p_dtls`, `p2p_conn`'s relay handshake, and `p2p_pair`'s
  `opencode-pair-token/2` composition) has **not** yet been independently audited by an external firm.

## 7. Post-quantum readiness & algorithm agility

To prepare for the NIST post-quantum transition without breaking wire formats again later, all
identity, signaling, rendezvous, relay-handshake, and token-pairing formats are versioned,
algorithm-tagged, and length-prefixed (zero legacy v1 shims; C ABI `3.1.0` / `0x00030100`).

### Canonical algorithm registry (`pkg/p2p_core/identity.blood`, `sdk/ts/src/types.ts`)

| Kind | ID | Name | Status | Notes |
|---|---|---|---|---|
| `SigAlg` | `0x01` | `Ed25519` | **Active** | 32 B pubkey, 64 B sig (strict canonical check) |
| `SigAlg` | `0x02` | `EcdsaP384Sha384` | Reserved | Rejected as unsupported until enabled |
| `SigAlg` | `0x03` | `MlDsa65` | Reserved | 1,952 B pubkey, 3,309 B sig |
| `SigAlg` | `0x04` | `MlDsa87` | Reserved | 2,592 B pubkey, 4,627 B sig |
| `SigAlg` | `0x05` | `Ed25519MlDsa65` | Reserved | Composite |
| `SigAlg` | `0x06` | `P384MlDsa65` | Reserved | Composite |
| `KexSuite` | `0x01` | `X25519` | **Active** | 32 B init / 32 B resp |
| `KexSuite` | `0x02` | `X25519MlKem768` | Reserved | 1,216 B `ek` / 1,120 B `ct` |
| `KexSuite` | `0x03` | `SecP384r1MlKem1024` | Reserved | Hybrid KEM |
| `KexSuite` | `0x04` | `MlKem768` | Reserved | Pure KEM |
| `KexSuite` | `0x05` | `MlKem1024` | Reserved | Pure KEM |
| `AeadAlg` | `0x01` | `ChaCha20Poly1305` | **Active** | 256-bit key (`relay_sec`) |
| `AeadAlg` | `0x02` | `Aes256Gcm` | **Active** | 256-bit key (`opencode-pair-token/2`) |

Wire bounds: `MC_MAX_PUBKEY_BYTES = 4096`, `MC_MAX_SIG_BYTES = 8192`, `MC_MAX_KEX_BYTES = 4096`,
`MC_MAX_ID_PROOF_BYTES = 12_293`. `MR_SIG_MIN_RELAY_DATA` is `16_384` (16 KiB) so future
`ML-DSA-87` + `SecP384r1MLKEM1024` handshake frames always fit inside the minimum configurable
relay payload limit (default remains `65_536`).

### Hashed 32-byte `peer_id` & what is ready now

- **Fixed-size routing & pinning address:**
  `peer_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || sig_alg:u8 || pubkey_bytes)`
  (`p2p_core.mc_peer_id`, `p2p_pair.mp_peer_id`, `computePeerId` in `@anomaly/p2p`). Binary `0x01`
  `relay_data` and `0x02` `relay_bp` headers, `wg0` cluster presence/forwarding, `SigServer` slots
  (full `pub_key` is discarded after `auth` so idle RSS stays constant), and `p2p_conn` pinning all
  stay 32 bytes forever even with 2–4 KiB ML-DSA keys.
- **Signaling & rendezvous:** `auth` carries `(sig_alg, pub_key_hex, sig_hex)` over
  `blood-p2p.v2.sig-auth || 0x00 || sig_alg || nonce[32]` and `authed` returns `peer_id_hex`.
  `pair_publish` / `pair_lookup` key records by `lookup_id = mc_peer_id(sig_alg, lookup_pub)`,
  store length-prefixed `lookup_pub`/`sig` capped at `MR_PAIR_MAX_BYTES = 8 MiB`, and replicate via
  variable-length cluster `PairPub` (`MR_CL_VERSION = 2`).
- **Carrier `id_proof` & KEM-friendly `relay_sec`:** Carrier kind `6` carries
  `0x02 || sig_alg || u16_be(pk_len) || pk || u16_be(sig_len) || sig` over
  `blood-p2p.v2.dtls-bind || 0x00 || sig_alg || role || fp_local || fp_remote [|| 0x00 || len || protocol]`.
  `relay_sec` `Init` (`0x01`) is `0x01 || 0x02 || kex_suite || aead_alg || suites_len (1..=8) || suites_offered || nonce[32] || u16_be(share_len) || share`:
  for symmetric `X25519`, both sides send a 32-byte share in 1-RTT; for future asymmetric KEM
  suites (e.g. `X25519MlKem768`), the initiator's `Init` carries `ek` and the responder's `Init`
  reply (built after observing `ek`) carries `ct`. Both full `Init` frames (including
  `suites_offered`) are length-prefixed into `blood-p2p.v2.relay-hs`, and `version`, `kex_suite`,
  `aead_alg`, `sig_alg`, `transcript`, `role`, and optional `protocol` are bound into
  `blood-p2p.v2.relay-id` to prevent downgrade/cross-suite attacks. `Data` (`0x03`) is unchanged
  (`MN_RELAY_OVERHEAD = 25`, `MAX_FRAME_BYTES = 65_497`).
- **Token pairing (`opencode-pair-token/2`):** Keeps the 22-char (128-bit) base64url token,
  upgrades AEAD from AES-128-GCM to **AES-256-GCM** (32-byte key), uses canonical `lookup_id`,
  suite-tagged length-prefixed `eph_j`/`eph_h` (`ek`/`ct`-ready), and tagged length-prefixed
  `device_pub`/`server_pub` and signatures (see [`PAIRING.md`](PAIRING.md)).

### Remaining external blockers

1. **`anomalyco/blood` `pkg/crypto` & `pkg/tls`:** `crypto.Crypto` does not yet expose AWS-LC
   ML-KEM or ML-DSA. Also, while `pkg/p2p_endpoint/signal_tls.blood` passes `groups = []` (no
   local restriction), Blood `v0.0.30`'s `pkg/tls` (`enum Group { X25519, Secp256r1, Secp384r1 }`)
   and `pkg/tls/awslc/tls_shim.c` (`MAX_GROUPS = 3`, `build_group_prefs` defaulting to
   `[0x001d, 0x0017, 0x0018]`) explicitly restrict TLS 1.3 away from `X25519MLKEM768` (`0x11ec`),
   so native `wss://` clients cannot negotiate `X25519MLKEM768` until upstream adds it.
2. **AWS-LC DTLS 1.3 (or an inner hybrid-KEM envelope):** Direct WebRTC paths currently run
   DTLS 1.2 over `dtls.awslc` with ephemeral P-256 leaf certs (retained because browsers require
   P-256). PQ key exchange on direct paths needs DTLS 1.3 with `X25519MLKEM768` or an inner
   hybrid-KEM envelope over the carrier.
3. **Browser WebRTC / WebCrypto PQC:** Browsers must ship ML-KEM/ML-DSA in WebCrypto (for
   `@anomaly/p2p/signal` and `@anomaly/p2p/pair-token`) and PQ DTLS in `RTCPeerConnection`.

## 8. Related docs

- [`INTERFACE.md`](INTERFACE.md) — locked `v0.1` `p2p_core` contract and sans-IO conventions.
- [`RELAY_WIRE.md`](RELAY_WIRE.md) — WebSocket signaling, binary `relay_data`, and `wg0` cluster wire formats.
- [`PAIRING.md`](PAIRING.md) — `p2p_pair` (`opencode-pair-token/2`) spec, test vectors, and `pair_publish`/`pair_lookup` rendezvous.
- [`SOUNDNESS.md`](SOUNDNESS.md) — safety invariants (I1–I16) and formal/DST verification ledger.
- [`INTEROP.md`](INTEROP.md) — live wire interop (OpenSSL, `str0m`, Chromium/Brave, Safari/WebKit 26.2) and `netns` receipts.
- [`PATCHBAY_SCENARIOS.md`](PATCHBAY_SCENARIOS.md) — `patchbay` NAT/WAN scenarios and `iroh` 1.7 parity suite.
- [`DEVICES_PLAN_GAP.md`](DEVICES_PLAN_GAP.md) — alignment and remaining gaps against `opencode-devices-plan`.
