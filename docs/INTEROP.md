# Live Interop & Linux Namespace Receipts

Pinned toolchain: Blood `v0.0.11` (`8b268275`).

## Built Artifacts

| Artifact | Target | Size | Notes |
|---|---|---:|---|
| `mesh-peer` | macOS arm64 (`--release`) | 732 KB | SDP stdin/stdout WebRTC CLI |
| `mesh-peer` | Linux x86-64 (`--release`) | 789 KB | SDP stdin/stdout WebRTC CLI |
| `libblood_mesh.dylib` + `blood_mesh.h` | macOS arm64 (`--cdylib --release`) | 779 KB + 3.5 KB | Batched C ABI (`bm_send_batch` / `bm_poll_batch`) |
| `blood_mesh.wasm` | `wasm32-unknown-unknown` (`--cdylib --release`) | 767 KB | 0 imports, 25 exports |
| `libblood_mesh_ios.a` + `blood_mesh_ios.h` | `ios-arm64` (`--staticlib --release --rt-prefix blood_mesh`) | 1.5 MB + 3.5 KB | `LC_BUILD_VERSION` iOS, `minos 17.0` |
| `libblood_mesh_iossim.a` | `ios-sim-arm64` (`--staticlib --release --rt-prefix blood_mesh`) | 1.5 MB | Ready for `XCFramework` |
| `libblood_mesh_macos.a` | `macos-arm64` (`--staticlib --release --rt-prefix blood_mesh`) | 1.5 MB | Ready for `XCFramework` |

## Live Wire Interop

| Peer | Case / Roles | Payload | Result | Notes |
|---|---|---|---|---|
| OpenSSL 3 & 4 | DTLS 1.2 client & server (both) | Mutual-auth handshake | Pass | Self-signed `digitalSignature` leaf cert (`md_cert_generate`) |
| Rust `str0m 0.26.0` | `mesh` offer ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | `interop/run-interop.py` over real UDP |
| Rust `str0m 0.26.0` | `str0m` offer ↔ `mesh` answer | 16 B, 18 B, 16,384 B | Pass | RFC 8841 §4.3: DTLS client initiates SCTP `INIT` |
| Rust `str0m 0.26.0` | `mesh` offer (`--cookie`) ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | Stateless DTLS `HelloVerifyRequest` cookie |
| `mesh-peer` | `mesh` (`--cookie`) ↔ `mesh` (`--cookie`) | 15 B, 18 B, 16,384 B | Pass | Dual-cookie loopback |
| Brave (Chromium) headless | Brave offer ↔ `mesh` answer (no-mDNS flag) | 18 B, 20 B, 16,384 B | Pass | `interop/browser-interop.py --mode browser-offer` |
| Brave (Chromium) headless | `mesh` offer ↔ Brave answer (no-mDNS flag) | 15 B, 18 B, 16,384 B | Pass | `interop/browser-interop.py --mode mesh-offer` |
| Brave (Chromium) headless | `mesh` offer (`--cookie`) ↔ Brave answer (no-mDNS flag) | 15 B, 18 B, 16,384 B | Pass | Stateless HVR over Chromium's 2-fragment 1,463 B `ClientHello` |
| Brave (Chromium) headless | Brave offer ↔ `mesh` answer (**default mDNS, no flags**) | 18 B, 20 B, 16,384 B | Pass | `mdns: 2` `.local` candidates; discovered via inbound `prflx` during 5 s grace window |
| Brave (Chromium) headless | `mesh` offer ↔ Brave answer (**default mDNS, no flags**) | 15 B, 18 B, 16,384 B | Pass | `mdns: 2` `.local` candidates; discovered via inbound `prflx` during 5 s grace window |
| Safari / WebKit | — | — | Pending | Requires `safaridriver` Remote Automation or CI WebKit host |

## Linux `ip netns` + `nftables` 4×4 NAT Matrix (`interop/netns-matrix.sh`)

Uses `n0-computer/patchbay`'s `nftables` `@fullcone` EIM map (`open` = EIM/EIF, `moderate` = EIM/APDF, `strict` = `masquerade random` + APDF) with a 1-packet STUN-gather prime into the WAN router. Covers all 13 direct-punchable cells (expected pass) plus the 3 `moderate×strict`, `strict×moderate`, `strict×strict` cells (expected fail without relay, verifying the NAT does not leak):

| Pairing | Passed | Failed |
|---|---:|---:|
| `mesh ↔ mesh` | 16 | 0 |
| `mesh → str0m` | 16 | 0 |
| `str0m → mesh` | 16 | 0 |
| `str0m ↔ str0m` (control) | 16 | 0 |

**Total: 64 / 64 passed.**

## Bidirectional Gilbert-Elliott Loss Proxy (`interop/ge-proxy.py`, `mtu=1200`, `seed=42`)

Both offer and answer SDP host candidates are rewritten onto the proxy's two sockets so neither peer can bypass impairment. After tightening `mesh_conn`'s SCTP MTU headroom (`mtu - 96`) and `INIT-ACK` `ssthresh`, zero packets were dropped for MTU overflow (`mtu=0`):

| Rung | Profile | `mesh ↔ mesh` | `mesh → str0m` |
|---|---|---|---|
| 0 | `broadband` (16 ms, 0.1%) | Pass (0.77 s, 223 ms connect, `mtu=0`) | Pass (0.62 s, `mtu=0`) |
| 1 | `wifi_4g` (40 ms, 12 ms jit, 1.0%, burst 6) | Pass (5.45 s, 1 drop recovered, `mtu=0`) | Pass (0.88 s, `mtu=0`) |
| 2 | `cong_4g` (90 ms, 15 ms jit, 2.0%, burst 8) | Pass (6.06 s, `mtu=0`) | Pass (1.32 s, `mtu=0`) |
| 3 | `weak_3g` (200 ms, 30 ms jit, 3.0%, burst 10) | Pass (6.12 s, `mtu=0`) | Pass (3.30 s, `mtu=0`) |