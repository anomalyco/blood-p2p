# blood-mesh Soundness & Verification Ledger

Inspired by Rattle/AnTT's soundness ledger, Blood's `pkg/verify`, and `n0-computer/iroh`'s `patchbay` suite.

## Core Safety Invariants (I1–I16)
- **I1 — Zero ambient authority:** All 7 protocol packages (`mesh_core`, `mesh_stun`, `mesh_dtls`, `mesh_sctp`, `mesh_ice`, `mesh_relay`, `mesh_conn`) declare `caps: []`, `test_caps: []`, zero `unsafe`, zero `@intrinsic`, zero `std.rt.*`, zero C FFI.
- **I2 — No lost / duplicated / reordered frames:** Across relay-only, relay→direct upgrade, direct→relay failover, ICE restart, and duplicate overlapping delivery, every accepted `Carrier` frame is delivered at most once, in strict `seq` order (wrap-safe RFC 1982).
- **I3 — Peer identity pinning:** Ed25519 identity and DTLS SHA-256 certificate fingerprint cannot silently change across a path upgrade or ICE restart; mismatch closes immediately with `IdentityMismatch`.
- **I4 — DTLS anti-replay monotonicity:** Forged packets failing AEAD verification never advance the 64-bit sliding replay window; duplicate/too-old packets are rejected; 48-bit sequence overflow is rejected.
- **I5 — DTLS transcript & EMS binding:** Extended Master Secret (RFC 7627) binds the master secret to the session hash; `HelloVerifyRequest` resets the transcript per RFC 6347 §4.2.6; retransmitted flights increment record sequence numbers.
- **I6 — SCTP integrity & wrap safety:** Little-endian CRC-32C matches RFC 9260; 32-bit TSN and 16-bit SSN comparisons are wrap-safe across `0xFFFFFFFF -> 0` and `0xFFFF -> 0`.
- **I7 — Anti-amplification:** Unvalidated remote addresses receive at most `3 * bytes_in` bytes of STUN/TURN response traffic.
- **I8 — TURN SSRF & loop prevention:** Under `block_private_peers`, `CreatePermission` and `ChannelBind` reject loopback, RFC 1918 private, link-local, multicast, unspecified, and `::ffff:`-mapped private targets with `403 Forbidden`.
- **I9 — Signaling sender authenticity:** `from` is always overwritten with the Ed25519-verified sender key; unauthenticated messages are rejected and disconnected.
- **I10 — Generation-stamped ABA immunity:** Stale `ConnId`, `PeerId`, and `AllocId` handles after slot reuse can never send to, mutate, or close a recycled slot.
- **I11 — Bounded memory & explicit backpressure:** TX/RX queues, SCTP reassembly, DTLS out-of-order buffers, ICE pair checklists, and signaling/TURN tables are all strictly bounded; full queues return explicit `SendResult.Full` (never silent drop of accepted frames).
- **I12 — Half-closed TX drain & finite termination:** Receiving remote `HalfClose` never discards queued local TX; calling `mn_close` enters `Draining` with a mandatory saturating fallback drain deadline even when `idle_timeout_ms == 0`.
- **I13 — Saturating deadlines:** Every `now_ns + ttl_ns` saturates at `u64::MAX`; no unsigned overflow or wrap-around.
- **I14 — iOS clock-jump resilience:** Large forward clock jumps (`>= 15s`) trigger `NeedIceRestart` rather than falsely declaring `IdleTimeout`.
- **I15 — No infinite flapping:** Path switches respect `min_switch_dwell_ms` except immediate failover when the active direct path drops.
- **I16 — Secret zeroization:** Ephemeral/static keys, PMS, master secrets, AEAD keys, HMAC pads, cookies, and ICE/TURN passwords are wiped via `defer`/`errdefer` and `*_wipe`.

## Verification Layers & Ledger

Full workspace gate (`scripts/check-all.sh` on Blood `v0.0.11`, `BLOOD_DEV_JIT=0 BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`): `check --all-errors` pass, **0 lint findings** across all 10 packages, **136/136** native tests pass (15 core, 14 stun, 15 dtls, 20 sctp, 18 ice, 6 relay, 19 conn, 18 verify, 6 io, 5 ffi), plus **100/100** randomized seeds on `mesh_verify.mv_tape_swarm_chaos` (128 fault steps/seed).

| Layer | Engine | Target | Status |
|---|---|---|---|
| 1. Exhaustive BFS model check | `verify.space.explore` | `PathConnModel` (836/2,617), `SlotAbaModel` (17/280), `DtlsReplayModel` (34/527), `SctpLifecycleModel` (17/47) | **Proved** (states/edges) |
| 2. Temporal liveness proofs | `verify.liveness.check_liveness` | Drain termination, relay failover, direct upgrade, SCTP shutdown (weak fairness) | **Proved** (4/4) |
| 3. Real-code conformance | `verify.conform` | Real `PathState`/`CarrierState`, `ConnTable`, `DtlsReplay` vs BFS models | **Proved** |
| 4. Antithesis reachability + NAT/WAN DST | `verify.ReachTracker` + `std.Tape` | 16-cell NAT (13 direct, 3 TURN) + 6 ext + 9 `degrade.rs` rungs (direct to rung 7, relay on 8, 48/48 frames) + 4 always / 12 sometimes sites + 100/100 chaos seeds | **Pass** |
| 5. Differential codecs & tamper matrices | `verify.compare` + bit-flip + splits | CRC-32C vs oracle (256 trials), chunk splits, STUN/DTLS/SCTP bit-flip tamper, malformed fuzz, zero-alloc wrappers | **Pass** |
| 6. Planted-bug mutation gate | `verify.break_gate` | 22 real-world mutants (`verify_all_break`) | **Pass (22/22 killed)** |
| 7. Live interop + Linux `netns` + `v0.0.12` | OpenSSL 3/4, `str0m 0.26.0`, Brave, `ip netns` | Dual-role real UDP WebRTC + NAT matrix (see `docs/INTEROP.md`) | **Partial** (OpenSSL, `str0m` dual-role+cookie, Brave pass; `netns` 5/7 matches `str0m` control; Safari, `patchbay` CI & `v0.0.12` next) |
| 8. External human crypto audit | Independent firm | Pre-production gate | Open (pre-1.0) |