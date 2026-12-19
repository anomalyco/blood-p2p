# OpenCode Devices Plan vs `anomalyco/mesh`

Gap map against `opencode-devices-plan` (Dec 2026) for dropping `mesh` in under OpenCode workers, clients, desktop, mobile (`client-core-rs`), and browsers.

## Already Aligned
- **Raw Ed25519 identity (`remoteId`):** `mesh_conn` pins the peer's raw Ed25519 key to the DTLS certificate fingerprint (direct) and to an ephemeral X25519+Ed25519 handshake transcript (relay), so paired devices migrate off `iroh` without re-pairing.
- **Per-instance state:** `ConnTable` and `mesh_ffi` take explicit engine/connection handles with no global singleton (`OnceLock`), supporting clean failed-bind retry.
- **Zero-per-chunk-hop FFI:** `mesh_ffi` exposes batched `bm_send_batch` / `bm_poll_batch` over caller-owned buffers (avoiding the ~69 MB/s per-chunk `napi-rs` copy/Promise bottleneck), plus `--rt-prefix` for co-linking multiple Blood libraries.
- **Compact client artifacts:** iOS arm64 staticlib (`--staticlib --release --rt-prefix blood_mesh`, `minos 17.0`) is ~1.8 MB (no leftover `.prelink` files in `v0.0.12`), macOS arm64 dylib ~892 KB, and WASM32 ~982 KB with 0 imports and 24 exports.
- **Hard abort, typed close reasons & path telemetry:** `mn_abort` / `bm_conn_abort` terminate immediately without draining; `CloseReason` distinguishes `Revoked` (9, non-retryable), `PolicyDenied` (10, non-retryable), and `Transient` (11, retryable) so callers never treat transient refusal as a tombstone; `mn_stats` reports payload-free path-transition and delivery counters (`direct_upgrades`, `relay_failovers`, `ice_restarts`, `clock_jumps`, direct/relay bytes, first-connected/first-direct timestamps, duplicate drops, `tx_full_count`).
- **Protocol / ALPN accept budgets:** `mesh_conn.AcceptPool` (`pkg/mesh_conn/accept.blood`, `mn_accept_opencode_defaults`) bounds pre-handshake admission per protocol (`opencode-pair/1`, `opencode-link/1`, `opencode-http/1`, `opencode-peer/1`), per source, globally, and by TTL — rejecting unknown protocols as `PolicyDenied` and saturated budgets as `Transient`.
- **Runtime relay swap & strict Ed25519 validation:** `mn_update_relay` / `bm_conn_update_relay` wipe ephemeral relay keys and start a fresh X25519+Ed25519 handshake without disturbing an active direct path; `mc_ed25519_verify` (via Blood `std.crypto.ed25519_verify_bytes`) enforces canonical encodings, `S < L`, and prime-order keys (tested against all 8 torsion points, `y >= p`, and `S >= L`).

## Open Gaps
1. **Four-word pairing + rendezvous (`mesh_pair`):** 4 BIP-39 words (44 bits), 5 min TTL, Argon2id (16 MiB, t=2, 6h UTC bucket), Ed25519 SPAKE2 (awaiting Phase 1 pinned M/N test vectors, single-guess claim-before-answer), MAC'd enrollment (`machine` | `client`, name, platform), and server-side lookup on `mesh_relay` (replacing pkarr/BEP44/DNS-TXT).
2. **Multi-stream bi-streams (`opencode-http/1`, `opencode-peer/1`):** Expose logical bi-stream open/half-close/reset on `mesh_conn` (backed by per-stream SCTP sequencing or a single-channel mux; `mesh_sctp` already supports multiple streams + `RE-CONFIG`).
3. **Platform targets & OS UDP IPv6:**
   - `aarch64-linux-android` (`--cdylib` `.so`, 16 KB page alignment) is not yet in Blood's compiler (`target.blood`, Bionic `std/os`/`std/sys`, NDK `link_policy`).
   - `x86_64-apple-darwin` `--cdylib` currently fails at link time (`unsupported relocation with subtraction expression`) on Blood `v0.0.12` (and `--staticlib` supports arm64 Apple slices only).
   - Native IPv6 UDP and UDP sockopts (`IP_DONTFRAG`/`IP_PKTINFO`) await Blood `b134` Part 2 (`mesh_*` core is already dual-stack IPv4/IPv6).