# blood-p2p

Standalone, pure-Blood P2P transport replacing `iroh` for OpenCode (`Link.Carrier`) and Deadbolt, built on WebRTC standards so browsers are first-class direct peers from day one.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full architecture and design overview.

## Architecture

16 packages total: 8 pure sans-IO core packages and 8 verification/host adapters.

- **Pure sans-IO core (`test_caps: []`, zero `unsafe`, zero `@intrinsic`, zero `std.rt.*`, zero C FFI; `p2p_pair` has `caps: []` and depends only on pure `crypto`, while the other 7 carry `caps: [.Fs]` solely because Blood `v0.0.30`'s `pkg/tls` maps `std.sys.TlsRoots` under `.Fs`, with zero `std.sys.Fs` / `TlsRoots` calls in core):**
  - `pkg/p2p_core` — dual-stack IPv4/IPv6 + SSRF checks, generation-stamped IDs (`ConnId`, `PeerId`, `StreamId`, `AllocId`), saturating deadlines, RFC 1982 wrap-safe sequence helpers, RFC 7983 demux, Ed25519 identity binding, and RFC crypto/hash helpers (MD5, HMAC-SHA1, CRC-32C + bit oracle, TLS 1.2 PRF-SHA256).
  - `pkg/p2p_stun` — RFC 5389/8489 STUN + RFC 8656 TURN client allocation FSM (`ChannelData`, 401/438 retry, all 4 RFC 5769 test vectors).
  - `pkg/p2p_dtls` — RFC 6347 DTLS 1.2 client and server (`0xC02B` AES-128-GCM, `0xCCA9` ChaCha20-Poly1305, X25519/P-256, stateless HVR cookie, EMS RFC 7627, handshake fragmentation/reassembly, flight backoff, 64-bit replay window, self-signed `digitalSignature` leaf cert).
  - `pkg/p2p_sctp` — RFC 9260 SCTP + RFC 8832 DCEP + 60 KiB Safari-safe chunker (LE CRC-32C, simultaneous open, TSN/SSN wrap, 3-dup fast retransmit, `T3-rtx`, delayed SACK, `RE-CONFIG`, `SHUTDOWN` drain).
  - `pkg/p2p_ice` — RFC 8445/8838 dual-stack ICE + trickle + 487 role conflict + `prflx` discovery + RFC 7675 consent freshness + ICE restart + RFC 4566/8841 WebRTC DataChannel SDP codec.
  - `pkg/p2p_relay` — Ed25519 challenge-auth signaling server (`@derive(std.Json)`), binary WebSocket `relay_data` frames, cross-box cluster forwarding protocol ([`docs/RELAY_WIRE.md`](docs/RELAY_WIRE.md)), and RFC 8656 TURN server (stateless expiring nonces, private-IP/`::ffff:` SSRF blocking, 3x anti-amplification).
  - `pkg/p2p_conn` — unified `Link.Carrier` layer (ephemeral X25519+Ed25519 forward-secret relay handshake + AEAD-encrypted relay carrier frames, zero-loss/dup/reorder upgrade to direct via sequence-numbered envelope, independent multi-stream bi-streams, `raw_datachannel_mode` for plain `RTCDataChannel`, immediate failover back to relay, ICE restart, clock-jump detection, acknowledged half-close/SHUTDOWN TX drain + hard `mn_abort`, `AcceptPool`, Ed25519 identity pinning, path telemetry `mn_stats`, generation-stamped `ConnTable`).
  - `pkg/p2p_pair` — 22-char 128-bit token pairing (`opencode-pair-token/2`): RFC 5869 HKDF-SHA256 key derivation, ephemeral X25519 + PSK AES-256-GCM, strict Ed25519 proof-of-possession, and anti-griefing single-use `TokenTable` ([`docs/PAIRING.md`](docs/PAIRING.md)).
- **Verification & host adapters:**
  - `pkg/p2p_verify` — exhaustive BFS model checking, Tarjan temporal liveness, real-code conformance, deterministic 16-cell NAT + 6 extended NAT + 9-rung degradation simulator, differential codec/tamper + structure-aware fuzzing, and 33-mutant `break_gate` suite (using Blood's `pkg/verify`).
  - `pkg/p2p_io` — thin single-poll OS IPv4/IPv6 UDP/Clock/Random adapter (`p2p_io.main` builds the `p2p-peer` live WebRTC interop CLI).
  - `pkg/p2p_endpoint` — reusable pure-Blood `Endpoint` runtime library (no `entry`, no C FFI, `needs { crypto.Crypto, dtls.Dtls, tls.Tls }`): single shared IPv4/IPv6 UDP socket multiplexing, RFC 5389 STUN `srflx` discovery + periodic refresh + bidirectional trickle ICE, optional RFC 8656 TURN, non-blocking `ws://`/`wss://` (TLS 1.3 via `tls.Tls`) signaling & binary `relay_data` client with negotiated `authed` limits and `0x02` `relay_bp` backpressure, ICE restart while relayed, carrier multi-stream + `raw_datachannel` modes, `AcceptPool` + authorization, pairing rendezvous, and path/pacing telemetry.
  - `pkg/p2p_probe` — standalone `p2p-probe` CLI (`listen`, `dial`, `keygen`, `stun`) built on `p2p_endpoint`, `crypto.awslc.Live`, `dtls.awslc.Live`, and `tls.awslc.Live` with JSON telemetry and SHA-256 verification.
  - `pkg/p2p_ffi_core` — shared, backend-agnostic handle registry and batched wire codec around `p2p_conn` (zero FFI).
  - `pkg/p2p_ffi` — native batched zero-hop C ABI (`--emit cdylib` / `--staticlib --emit-header`) wiring `p2p_ffi_core` to `crypto.awslc.Live`.
  - `pkg/p2p_ffi_wasm` — freestanding `wasm32-unknown-unknown` (`--emit cdylib`, 0 imports) wrapper wiring `p2p_ffi_core` to `crypto.Unaudited` (`crypto.awslc` has no `wasm32` archive).
  - `pkg/p2p_relay_srv` — deployable STUN/TURN (with Linux `IP_PKTINFO` for BGP VIPs) + HTTP `/health` + WebSocket `/ws` signaling + binary `relay_data` + cross-box `wg0` clustering relay server (`p2p-relay`), deployed on Inferno at `p2p.anoma.ly` (production) and `p2p.dev.anoma.ly` (dev).

## Quickstart

Requires Blood `v0.0.30` (see `workspace.blood` and `scripts/blood-rev`). First-party dependencies are fetched from public `anomalyco/blood` and pinned by commit and BLAKE3 hash in `package.lock`: `crypto`, `crypto.awslc`, `dtls`, and `dtls.awslc` at `91eb6f8c07` (post-`#15139` and `#15150`), and `tls`, `tls.awslc`, and `verify` at `v0.0.30` (`c28f09053c`, since `origin/dev`'s `pkg/tls` references `std.sys` helpers added after `v0.0.30`).

### Crypto, DTLS, and TLS backend split

On all native targets, 100% of cryptographic primitives, DTLS 1.2 (including self-signed P-256 X.509v3 leaf certificate generation), and `wss://` TLS 1.3 run through AWS-LC (`v5.19.0-1` + `phc-winner-argon2` `20190702`, statically linked, symbol-prefixed archives, no dynamic `libcrypto`/`libssl`). Core packages and `p2p_endpoint` stay zero-FFI by depending only on the pluggable `crypto.Crypto`, `dtls.Dtls`, and `tls.Tls` services.

- **Via `crypto.Crypto` (`crypto.awslc.Live` on native):** `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`, `X25519`, NIST `P-256` ECDH and ECDSA-SHA256 (with strict canonical ASN.1 DER <-> IEEE P1363 conversion in `p2p_core`), `Ed25519` (with a strict pre-check in `mc_ed25519_verify` and `p2p_pair` rejecting `y >= p`, `-0`, all 8 small-order torsion points on `A` and `R`, and `S >= L`), `HKDF-SHA256` (including `p2p_pair` and `McPrng`'s fast-key-erasure ratchet), `HMAC-SHA256` (including TLS 1.2 PRF-SHA256), `HMAC-SHA1` (STUN/TURN `MESSAGE-INTEGRITY`), `SHA-256`, `SHA-1` (RFC 6455 WebSocket accept key), `MD5` (TURN RFC 8656), and constant-time `ct_eq`.
- **Via `dtls.Dtls` (`dtls.awslc.Live` / `WithStore` on native):** `p2p_conn` generates ephemeral self-signed P-256 WebRTC leaf certificates (`dtls.Dtls.generate_cert`) and runs DTLS 1.2 handshakes and record sealing/opening via `dtls.Dtls`. `p2p_io`, `p2p_probe`, and `p2p_verify` wire `dtls.awslc.Live`; `p2p_ffi` stores one `dtls.awslc.Store` per engine in `std.hot` and borrows it with `dtls.awslc.WithStore` across exported calls. **Note on `require_dtls_cookie`:** AWS-LC `v5.19.0-1` does not export `DTLSv1_listen` or cookie callbacks, so `dtls.awslc` does **not** send `HelloVerifyRequest` cookies (in WebRTC, ICE connectivity checks validate return-routability before DTLS starts); the config flag and `--cookie` CLI flag are retained for ABI/CLI compatibility and only `p2p_dtls.Unaudited` sends HVR cookies.
- **Via `tls.Tls` (`tls.awslc.Live` on native):** `p2p_endpoint`'s `wss://` TLS 1.3 client (`tls.awslc.Live` in `p2p_probe`; `tls.Unaudited` / `tls.Disabled` in `p2p_endpoint` unit tests).
- **Remaining non-secret `std.crypto` helpers:** `std.crypto.Wipe` (zeroization), `std.crypto.SipKey` (`std.SecureMap` hash-DoS keying), and streaming `std.crypto.Sha256` in `p2p_probe/main.blood` for benchmark payload receipts (`crypto.Crypto` is one-shot only). `pkg/p2p_dtls` and `pkg/p2p_core/cert.blood` (`tls.cert_ca_p256`, `tls.Cert.parse`) remain in the repo solely as the pure-Blood `p2p_dtls.Unaudited` / `WithStore` layer for zero-FFI tests and `p2p_ffi_wasm`; they are not on the native runtime path.
- **WASM32, browsers, and pure tests:** `p2p_ffi_wasm` wires `crypto.Unaudited` + `p2p_dtls.WithStore` (since `crypto.Unaudited` intentionally returns `crypto.Error.Unsupported` for P-256, P-256 cert signing and DTLS handshakes fail closed in `blood_p2p.wasm`). Browsers do not use `blood_p2p.wasm`: `@anomaly/p2p/browser` uses native `RTCPeerConnection` + WebCrypto. Zero-FFI core unit tests and pure `verify.Sut` impls in `p2p_verify` wire `p2p_core.McTestCrypto` (`crypto.Unaudited` + `pkg/tls` P-256) and `p2p_dtls.Unaudited` / `p2p_dtls.WithStore`.

### Linux and macOS

```sh
# Install the SHA-256-verified Blood v0.0.30 compiler and fetch package.lock deps
export PATH="$(bash scripts/install-toolchain.sh):$PATH"

# Or, with Blood v0.0.30 already installed, fetch locked deps directly
blood pkg fetch

# Run workspace check, lint (all 16 packages), scrubbed native tests, and hygiene checks
bash scripts/check-all.sh

# Sweep randomized chaos seeds in p2p_verify
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 blood test --engine native --seeds 0:100 'p2p_verify.mv_tape_swarm_chaos'

# Build artifacts
blood build p2p_io.main --release -o .build/p2p-peer
blood build p2p_probe.main --release -o .build/p2p-probe
blood build p2p_relay_srv.main --release -o .build/p2p-relay
blood build p2p_ffi.main --emit cdylib --release --emit-header .build/blood_p2p.h -o .build/libblood_p2p.dylib
blood build p2p_ffi.main --target x86_64-apple-darwin --emit cdylib --release --emit-header .build/blood_p2p-x64.h -o .build/libblood_p2p-x64.dylib
blood build p2p_ffi_wasm.main --target wasm32-unknown-unknown --emit cdylib --release -o .build/blood_p2p.wasm
# Android arm64 (API 28+, 16 KiB PT_LOAD alignment; requires ANDROID_NDK_HOME)
blood build p2p_ffi.main --target android-arm64 --emit cdylib --release --emit-header .build/blood_p2p.h -o .build/libblood_p2p.so
```

### Windows x64

Requires Windows 10/11 x64, PowerShell 5.1 or 7, LLVM/Clang 16+ (with `lld-link`), MSVC C++ Build Tools, and the Windows SDK.

```powershell
# Download and SHA-256-verify Blood v0.0.30, fetch package.lock deps, check, lint,
# run scrubbed native tests, and build p2p-peer.exe, p2p-relay.exe, and blood_p2p.dll
pwsh -NoProfile -File scripts/build-windows.ps1

# Reuse a pre-installed blood.exe or pre-downloaded zip, and write outputs elsewhere
pwsh -NoProfile -File scripts/build-windows.ps1 -BloodBin C:\path\to\blood.exe -OutDir .build
```

Notes on Windows:
- `scripts/build-windows.ps1` keeps `BLOOD_CACHE_DIR` and the Blood store outside the checkout (under `$env:RUNNER_TEMP` or `$env:TEMP` by default) and makes no global `PATH` or registry changes.
- `p2p-peer.exe` and `p2p-peer.exe control` probe `stdin` without blocking via Win32 `PeekNamedPipe` / `WaitForSingleObject` because `std.sys.Poll` wraps `WSAPoll` (sockets only).
- `p2p-relay.exe` requires `HTTP_LISTEN_ADDR` (for example `127.0.0.1:8080` or `127.0.0.1:0`) on Windows because Unix domain sockets and `LISTEN_FDS` are POSIX-only. Set `TURN_BIND_IP=127.0.0.1` to bind STUN/TURN UDP sockets to loopback instead of the default `0.0.0.0`.
- `blood_p2p.dll` is built alongside `blood_p2p.lib` and `blood_p2p.h`; release binaries dynamically link `VCRUNTIME140.dll` (MSVC `/MD`).

## CI, Interop & Deployment

- **CI (`.github/workflows/ci.yml`):** Linux check/lint/scrubbed tests (all 14 packages), ASan/UBSan/`--guard`, 50-seed chaos sweep, 0-import WASM32 cdylib, `p2p-relay` release build (`GLIBC <= 2.41`), `str0m` + 72-cell `netns` NAT matrix, `patchbay` suite, `android-arm64` (16 KiB `PT_LOAD`), `macos-apple-slices` (arm64 `BloodP2P.xcframework` + `x86_64-apple-darwin` dylib), `webkit-interop` (headless `WKWebView` on `macos-15`), and `windows-2025`.
- **Browser & Iroh parity:** Verified live against OpenSSL 3/4, `str0m`, Chromium/Brave, and Safari/WebKit 26.2 (10/10 `interop/webkit-interop.py` matrix). `.github/workflows/iroh-parity.yml` runs head-to-head `patchbay` parity against Iroh 1.7 (34/34).
- **Relay (`.github/workflows/deploy.yml`):** Deploys `p2p-relay` to Inferno (`p2p.dev.anoma.ly` on `dev` pushes, `p2p.anoma.ly` via `workflow_dispatch`) using GitHub OIDC and Thermite, with cross-box `wg0` clustering and binary WS `relay_data` ([`docs/RELAY_WIRE.md`](docs/RELAY_WIRE.md)).
- **Releases & npm (`.github/workflows/release.yml`):** Dispatched from `dev` (`version`, optional `dry_run`). Builds all 5 native `cdylib` targets plus `android-arm64`, `BloodP2P.xcframework.zip`, and `blood_p2p.wasm`, publishes `@anomaly/p2p` ([`sdk/ts/README.md`](sdk/ts/README.md)) and `@anomaly/p2p-{linux-x64,linux-arm64,darwin-arm64,darwin-x64,win32-x64}` via npm OIDC trusted publishing (`release` environment), and attaches native artifacts + `SHA256SUMS.txt` to the GitHub Release.

## Docs

- [`docs/DESIGN.md`](docs/DESIGN.md) — canonical architecture, connection lifecycle, clustering, deployment, and tradeoffs.
- [`docs/INTERFACE.md`](docs/INTERFACE.md) — locked `v0.1` contract for `p2p_core` and sans-IO conventions.
- [`docs/RELAY_WIRE.md`](docs/RELAY_WIRE.md) — WebSocket signaling, binary `relay_data`, and `wg0` cluster wire formats.
- [`docs/PAIRING.md`](docs/PAIRING.md) — `p2p_pair` (`opencode-pair-token/2`) 128-bit token pairing spec and relay rendezvous.
- [`docs/SOUNDNESS.md`](docs/SOUNDNESS.md) — safety invariants (I1–I16) and verification ledger.
- [`docs/PATCHBAY_SCENARIOS.md`](docs/PATCHBAY_SCENARIOS.md) — `iroh/tests/patchbay/` scenarios, extended NAT/WAN cells, and Iroh 1.7 parity.
- [`docs/INTEROP.md`](docs/INTEROP.md) — live interop (including Safari/WebKit 26.2) and Linux `netns` receipts and harnesses.
- [`docs/DEVICES_PLAN_GAP.md`](docs/DEVICES_PLAN_GAP.md) — gap map against `opencode-devices-plan`.

## Status

Pre-1.0 alpha. Custom protocol and crypto glue has not yet undergone an independent external security audit. Default branch is `dev` (squash-only PRs).
