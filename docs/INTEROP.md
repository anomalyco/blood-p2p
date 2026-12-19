# Live Interop & Linux Namespace Receipts

Pinned toolchain: Blood `v0.0.11` (`8b268275`).

## Built Artifacts

| Artifact | Target | Size | Notes |
|---|---|---:|---|
| `mesh-peer` | macOS arm64 (`--release`) | 715 KB | SDP stdin/stdout WebRTC CLI |
| `libblood_mesh.dylib` + `blood_mesh.h` | macOS arm64 (`--cdylib --release`) | 730 KB + 3.5 KB | Batched C ABI (`bm_send_batch` / `bm_poll_batch`) |
| `blood_mesh.wasm` | `wasm32-unknown-unknown` (`--cdylib --release`) | 718 KB | 0 imports, 25 exports |

## Live Wire Interop

| Peer | Roles | Payload | Result | Notes |
|---|---|---|---|---|
| OpenSSL 3 & 4 | DTLS 1.2 client & server (both) | Mutual-auth handshake | Pass | Self-signed `digitalSignature` leaf cert (`md_cert_generate`) |
| Rust `str0m 0.26.0` | `mesh` offer ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | `interop/run-interop.py` over real UDP |
| Rust `str0m 0.26.0` | `str0m` offer ↔ `mesh` answer | 16 B, 18 B, 16,384 B | Pass | Caught RFC 8841 §4.3 bug: DTLS client (not SDP offerer) sends SCTP `INIT` |
| Rust `str0m 0.26.0` | `mesh` offer (`--cookie`) ↔ `str0m` answer | 15 B, 18 B, 16,384 B | Pass | Stateless DTLS `HelloVerifyRequest` cookie |
| Brave (Chromium) headless | Brave offer ↔ `mesh` answer | 18 B, 20 B, 16,384 B | Pass | Run with `--disable-features=WebRtcHideLocalIpsWithMdns` for loopback host candidates; `mesh` offer ↔ browser answer and mDNS-enabled runs still ahead |
| Safari / WebKit | — | — | Pending | Next up |

## Linux `ip netns` + `iptables` Matrix (`interop/netns-matrix.sh`)

Run across all 4 pairings on a Linux 6.12 x86-64 host:

| Cell | `mesh ↔ mesh` | `mesh → str0m` | `str0m → mesh` | `str0m ↔ str0m` (control) |
|---|---|---|---|---|
| `none × none` | Pass | Pass | Pass | Pass |
| `none × moderate` | Pass | Pass | Pass | Pass |
| `moderate × none` | Pass | Pass | Pass | Pass |
| `open × moderate` | Timeout* | Timeout* | Timeout* | Timeout* |
| `moderate × moderate` | Timeout* | Timeout* | Timeout* | Timeout* |
| `none × strict` | Pass | Pass | Pass | Pass |
| `strict × none` | Pass | Pass | Pass | Pass |

`*` Both `mesh` and the `str0m ↔ str0m` control timed out identically in `open × moderate` and `moderate × moderate` due to the hand-rolled `iptables MASQUERADE` script lacking `nftables` `@fullcone` EIM mapping (an early inbound packet hits `INPUT`, creating an `UNREPLIED` conntrack entry that forces source-port remapping on simultaneous open). Next step is replacing `iptables MASQUERADE` with `nftables` rules (or `n0-computer/patchbay` directly on a Linux kernel with `sch_netem`).