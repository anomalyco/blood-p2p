# Live Interop & Linux Namespace Receipts

Pinned toolchain: Blood `v0.0.12` (`0b543387`).

## Built Artifacts

| Artifact | Target | Size | Notes |
|---|---|---:|---|
| `p2p-peer` | macOS arm64 (`--release`) | 732 KB | SDP stdin/stdout WebRTC CLI |
| `p2p-peer` | Linux x86-64 (`--release`) | 789 KB | SDP stdin/stdout WebRTC CLI |
| `libblood_p2p.dylib` + `blood_p2p.h` | macOS arm64 (`--cdylib --release`) | 779 KB + 3.5 KB | Batched C ABI (`bp_send_batch` / `bp_poll_batch`) |
| `blood_p2p.wasm` | `wasm32-unknown-unknown` (`--cdylib --release`) | 767 KB | 0 imports, 25 exports |
| `libblood_p2p_ios.a` + `blood_p2p_ios.h` | `ios-arm64` (`--staticlib --release --rt-prefix blood_p2p`) | 1.5 MB + 3.5 KB | `LC_BUILD_VERSION` iOS, `minos 17.0` |
| `libblood_p2p_iossim.a` | `ios-sim-arm64` (`--staticlib --release --rt-prefix blood_p2p`) | 1.5 MB | Ready for `XCFramework` |
| `libblood_p2p_macos.a` | `macos-arm64` (`--staticlib --release --rt-prefix blood_p2p`) | 1.5 MB | Ready for `XCFramework` |

## Live Wire Interop

| Peer | Case / Roles | Payload | Result | Notes |
|---|---|---|---|---|
| OpenSSL 3 & 4 | DTLS 1.2 client & server (both) | Mutual-auth handshake | Pass | Self-signed `digitalSignature` leaf cert (`md_cert_generate`) |
| Rust `str0m 0.26.0` | `p2p` offer ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | `interop/run-interop.py` over real UDP |
| Rust `str0m 0.26.0` | `str0m` offer ↔ `p2p` answer | 16 B, 18 B, 16,384 B | Pass | RFC 8841 §4.3: DTLS client initiates SCTP `INIT` |
| Rust `str0m 0.26.0` | `p2p` offer (`--cookie`) ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | Stateless DTLS `HelloVerifyRequest` cookie |
| `p2p-peer` | `p2p` (`--cookie`) ↔ `p2p` (`--cookie`) | 15 B, 18 B, 16,384 B | Pass | Dual-cookie loopback |
| Brave (Chromium) headless | Brave offer ↔ `p2p` answer (no-mDNS flag) | 18 B, 20 B, 16,384 B | Pass | `interop/browser-interop.py --mode browser-offer` |
| Brave (Chromium) headless | `p2p` offer ↔ Brave answer (no-mDNS flag) | 15 B, 18 B, 16,384 B | Pass | `interop/browser-interop.py --mode p2p-offer` |
| Brave (Chromium) headless | `p2p` offer (`--cookie`) ↔ Brave answer (no-mDNS flag) | 15 B, 18 B, 16,384 B | Pass | Stateless HVR over Chromium's 2-fragment 1,463 B `ClientHello` |
| Brave (Chromium) headless | Brave offer ↔ `p2p` answer (**default mDNS, no flags**) | 18 B, 20 B, 16,384 B | Pass | `mdns: 2` `.local` candidates; discovered via inbound `prflx` during 5 s grace window |
| Brave (Chromium) headless | `p2p` offer ↔ Brave answer (**default mDNS, no flags**) | 15 B, 18 B, 16,384 B | Pass | `mdns: 2` `.local` candidates; discovered via inbound `prflx` during 5 s grace window |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | WebKit offer ↔ `p2p` answer (**default mDNS, no flags**) | 18 B (text), 20 B, 16,384 B | Pass | `interop/webkit-interop.py`; `mdns: 2` `.local` candidates, `prflx` on loopback (`host` on LAN IP); text echoed as binary |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | `p2p` offer ↔ WebKit answer (**default mDNS, no flags**) | 14 B, 18 B, 16,384 B | Pass | `mdns: 2` `.local` candidates; WebKit DTLS client (`a=setup:active`), `p2p` opens DCEP `"p2p"` |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | WebKit offer ↔ `p2p` answer (`--cookie`) | 18 B, 20 B, 16,384 B | Pass | `p2p` answers `a=setup:active` (DTLS client) |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | `p2p` offer (`--cookie`) ↔ WebKit answer | 14 B, 18 B, 16,384 B | Pass | Stateless DTLS `HelloVerifyRequest` at epoch-0 record `seq=0` (no `ServerHello` collision) |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | WebKit offer ↔ `p2p` answer (large/edge payloads) | 0 B, 60 KiB, 64 KiB, 200 KiB, 256 KiB | Pass | Byte-for-byte echo in both directions; both sides advertise `a=max-message-size:262144` |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | `p2p` offer ↔ WebKit answer (+60 KiB, +200 KiB) | 14 B, 18 B, 16 KiB + 61,440 B / 204,800 B | Pass | WebKit → `p2p` extra frames after echo burst |
| Safari 26.2 / WebKit `21623.1.14.11.9` (`WKWebView`) | WebKit offer ↔ `p2p` answer (+2 extra DataChannels) | 18 B, 20 B, 16,384 B on `"p2p"` | Pass | `extra-1` and `extra-2` open via DCEP; `p2p-peer` binds only the first primary channel and ignores extra-channel frames |

### Safari / WebKit (`interop/webkit-interop.py`)

Verified on macOS 26.2 (`25C56`, arm64), Safari 26.2, `WebKit.framework` `21623.1.14.11.9` (`AppleWebKit/605.1.15`), built with Blood `v0.0.23` (`f3fc22cb`). The harness compiles a headless `WKWebView` driver via `swiftc` (`NSApplication.ActivationPolicy.prohibited`), so it runs against the system's real WebKit + libwebrtc with no GUI, `safaridriver --enable`, or Playwright download:

```sh
blood build p2p_io.main --release -o .build/p2p-peer
python3 interop/webkit-interop.py --p2p-bin .build/p2p-peer --mode matrix --timeout 15
```

Observed results (10/10 matrix cases passed, plus non-loopback LAN `--bind` in both roles and the 256 KiB + 1 negative check):

- **DTLS / SDP:** DTLS 1.2 (`FEFD`), `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `a=sctp-port:5000`, `a=max-message-size:262144` (`pc.sctp.maxMessageSize === 262144`, `maxChannels === 65535`). In `p2p-offer`, WebKit sends a single 153 B `ClientHello` (record version `0xfeff`, `a=setup:active`); in `browser-offer`, `p2p-peer` answers `a=setup:active`.
- **ICE / mDNS:** Default mDNS emits 2 `.local` UUID host candidates. Against `--bind 127.0.0.1:0`, WebKit pairs via a `prflx` local candidate; against a LAN IPv4 `--bind`, it pairs as `host`/`host`.
- **Message-size limit:** `262144` B (256 KiB) succeeds byte-for-byte in `raw_datachannel_mode` (carrier mode advertises `65511`). Sending `262145` B does not throw synchronously in WebKit; it buffers and asynchronously fires `data-channel-failure` and closes the channel.
- **Multiple DataChannels:** `p2p_conn` in `raw_datachannel_mode` binds a single primary DataChannel (`"p2p"`, `"opencode"`, or `"data"`) and drops frames on other stream IDs; extra channels still complete DCEP open without disrupting `"p2p"`.
- **HVR record sequence number:** In `p2p-offer`, WebKit sends its first `ClientHello` (`seq=0`) immediately after receiving the STUN Binding Response, slightly before `p2p-peer` finishes ICE nomination and starts DTLS, then retransmits `ClientHello` (`seq=1`) ~220–250 ms later. Stateless `HelloVerifyRequest` now always uses epoch-0 record `seq=0` (instead of echoing the client's `seq`) so it cannot collide with `ServerHello` (`seq=1`) in WebKit's epoch-0 replay window and trigger a 500 ms retransmit stall.

## Linux `ip netns` + `nftables` NAT Matrix (`interop/netns-matrix.sh`)

Uses `n0-computer/patchbay`'s `nftables` `@fullcone` EIM map (`open` = EIM/EIF, `moderate` = EIM/APDF, `strict` = `masquerade random` + APDF) with a 1-packet STUN-gather prime into the WAN router. Covers all 13 direct-punchable cells (expected pass), the 3 `moderate×strict` / `strict×moderate` / `strict×strict` cells (expected fail without relay), plus `cgnat_x_cgnat` (2-hop `100.64.x.0/24` ISP + `moderate` home router on both sides) and `hairpin_same_nat` (two isolated LAN subnets behind one hairpinning NAT):

| Pairing | Passed | Failed |
|---|---:|---:|
| `p2p ↔ p2p` | 18 | 0 |
| `p2p → str0m` | 18 | 0 |
| `str0m → p2p` | 18 | 0 |
| `str0m ↔ str0m` (control) | 18 | 0 |

**Total: 72 / 72 passed.**

## Bidirectional Gilbert-Elliott Loss Proxy (`interop/ge-proxy.py`, `mtu=1200`, `seed=42`)

Both offer and answer SDP host candidates are rewritten onto the proxy's two sockets so neither peer can bypass impairment. With `COOKIE-ACK` emitted before `Connected`, DTLS 1.2 flight coalescing + bounded early `CCS`/`Finished` buffering, `mtu - 96` headroom, and `--flush-ms 8000` graceful `mn_close` drain on the answerer (`mtu=0` drops on every rung):

| Rung | Profile | `p2p ↔ p2p` (connect / total) | `p2p → str0m` |
|---|---|---|---|
| 0 | `broadband` (16 ms, 0.1%) | Pass (352 ms / 0.59 s, `mtu=0`) | Pass (0.62 s, `mtu=0`) |
| 1 | `wifi_4g` (40 ms, 12 ms jit, 1.0%, burst 6) | Pass (243 ms / 0.54 s, `mtu=0`) | Pass (0.88 s, `mtu=0`) |
| 2 | `cong_4g` (90 ms, 15 ms jit, 2.0%, burst 8) | Pass (584 ms / 1.25 s, `mtu=0`) | Pass (1.32 s, `mtu=0`) |
| 3 | `weak_3g` (200 ms, 30 ms jit, 3.0%, burst 10) | Pass (1,174 ms / 2.63 s, `mtu=0`) | Pass (3.30 s, `mtu=0`) |
| 4 | `poor_cell` (300 ms, 40 ms jit, 5.0%, burst 12) | Pass (1,750 ms / 10.52 s, `mtu=0`) | — |
| 5 | `edge` (450 ms, 60 ms jit, 8.0%, burst 20) | Pass (2,623 ms / 11.77 s, `mtu=0`) | — |
| 6 | `satellite` (600 ms, 40 ms jit, 1.5%, burst 6) | Pass (4,077 ms / 13.59 s, `mtu=0`) | — |

## Real Linux Kernel `n0-computer/patchbay` `0.8.0` Suite (`interop/patchbay-runner`)

Drives `p2p-peer control` (full `p2p_conn` carrier mode: authenticated ephemeral X25519+Ed25519 relay + ChaCha20-Poly1305 AEAD + lossless 14-byte seq-numbered carrier envelope + DTLS 1.2 + SCTP/DCEP) and `p2p-peer doctor` inside unprivileged `patchbay` Linux network namespaces against a real RFC 5389 STUN responder and blind TCP relay (verifying every delivered frame's IEEE CRC-32):

| Suite | Cases | Result |
|---|---:|---|
| `doctor` (`None` → `DIRECT`, `Moderate` → `EIM`, `Strict` → `EDM` + TCP relay) | 1 | **Pass** (0.41 s) |
| `nat` (4×4 `None`/`Open`/`Moderate`/`Strict`: 13 direct + 3 relay, plus `cgnat_x_cgnat` & host-stripped `hairpin_same_nat`) | 18 | **18 / 18** |
| `relay` (UDP blocked both/client/server on port 443, `Strict×Strict` link outage client/server, relay server kill/restart, runtime relay hot-swap) | 7 | **7 / 7** |
| `switch` (`switch-uplink` client & server `replug` across routers with ICE restart) | 2 | **2 / 2** |
| `nowan` (`network-switch-no-wan`, double LAN switch with zero relay & zero stale-IP leak, `< 8 s`) | 1 | **1 / 1** (1.18 s) |
| `affinity` (`Firewall::Corporate` TCP relay + LAN UDP direct, `link_down` failover → `link_up` re-upgrade) | 1 | **1 / 1** (25.36 s, `upgrades=2 failovers=1`) |
| `bench` (2 MiB encrypted direct transfer over `veth`) | 1 | **1 / 1** (`50.71 MB/s` on CI; 8 MiB loopback `56.15 MiB/s` Linux, `71.23 MiB/s` macOS arm64) |
| `degrade` (`tc netem` Gilbert-Elliott bursty loss rungs 0–6, `Moderate×Moderate`) | 7 | **7 / 7** on `ubuntu-latest` (all 7 reached `DirectV4`, 8/8 CRC-verified frames) |