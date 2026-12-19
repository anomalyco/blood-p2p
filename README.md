# mesh

Standalone, pure-Blood P2P transport replacing `iroh` for OpenCode (`Link.Carrier`) and Deadbolt, built on WebRTC standards so browsers are first-class direct peers from day one.

## Architecture

- **Pure sans-IO core (`caps: []`, `test_caps: []`, zero `unsafe`, zero `@intrinsic`, zero `std.rt.*`, zero C FFI):**
  - `pkg/mesh_core` — dual-stack IPv4/IPv6 + SSRF checks, generation-stamped IDs (`ConnId`, `PeerId`, `AllocId`), saturating deadlines, RFC 1982 wrap-safe sequence helpers, RFC 7983 demux, Ed25519 identity binding, and RFC crypto/hash helpers (MD5, HMAC-SHA1, CRC-32C + bit oracle, TLS 1.2 PRF-SHA256; MD5/HMAC-SHA1/CRC-32C will switch to stdlib once Blood `v0.0.12` ships).
  - `pkg/mesh_stun` — RFC 5389/8489 STUN + RFC 8656 TURN client allocation FSM (`ChannelData`, 401/438 retry, all 4 RFC 5769 test vectors).
  - `pkg/mesh_dtls` — RFC 6347 DTLS 1.2 client and server (`0xC02B` AES-128-GCM, `0xCCA9` ChaCha20-Poly1305, X25519/P-256, stateless HVR cookie, EMS RFC 7627, handshake fragmentation/reassembly, flight backoff, 64-bit replay window, self-signed `digitalSignature` leaf cert).
  - `pkg/mesh_sctp` — RFC 9260 SCTP + RFC 8832 DCEP + 60 KiB Safari-safe chunker (LE CRC-32C, simultaneous open, TSN/SSN wrap, 3-dup fast retransmit, `T3-rtx`, delayed SACK, `RE-CONFIG`, `SHUTDOWN` drain).
  - `pkg/mesh_ice` — RFC 8445/8838 dual-stack ICE + trickle + 487 role conflict + `prflx` discovery + RFC 7675 consent freshness + ICE restart + RFC 4566/8841 WebRTC DataChannel SDP codec.
  - `pkg/mesh_relay` — Ed25519 challenge-auth signaling server (`@derive(std.Json)`) + RFC 8656 TURN server (stateless expiring nonces, private-IP/`::ffff:` SSRF blocking, 3x anti-amplification).
  - `pkg/mesh_conn` — unified `Link.Carrier` layer (ephemeral X25519+Ed25519 forward-secret relay handshake + AEAD-encrypted relay carrier frames, zero-loss/dup/reorder upgrade to direct via sequence-numbered envelope, `raw_datachannel_mode` for plain `RTCDataChannel`, immediate failover back to relay, ICE restart, clock-jump detection, acknowledged half-close/SHUTDOWN TX drain + hard `mn_abort`, Ed25519 identity pinning, path telemetry `mn_stats`, generation-stamped `ConnTable`).
- **Verification & host adapters:**
  - `pkg/mesh_verify` — exhaustive BFS model checking, Tarjan temporal liveness, real-code conformance, deterministic 16-cell NAT + 6 extended NAT + 9-rung degradation simulator, differential codec/tamper + structure-aware fuzzing, and 33-mutant `break_gate` suite (using Blood's `pkg/verify`).
  - `pkg/mesh_io` — thin single-poll OS UDP/Clock/Random adapter (`mesh_io.main` builds the `mesh-peer` live WebRTC interop CLI).
  - `pkg/mesh_ffi` — batched zero-hop C ABI (`--cdylib --emit-header`) and `wasm32-unknown-unknown` (`--cdylib`, 0 imports) wrapper around `mesh_conn`.

## Quickstart

Requires Blood `v0.0.11` (see `scripts/blood-rev`).

```sh
# Sync staged pkg/{tls,diff,verify} from anomalyco/blood-private (gitignored)
bash scripts/sync-blood.sh

# Run workspace check, lint (all 10 packages), scrubbed native tests, and hygiene checks
bash scripts/check-all.sh

# Sweep randomized chaos seeds in mesh_verify
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 blood test --engine native --seeds 0:100 'mesh_verify.mv_tape_swarm_chaos'

# Build artifacts
blood build mesh_io.main --release -o .build/mesh-peer
blood build mesh_ffi.main --cdylib --release --emit-header .build/blood_mesh.h -o .build/libblood_mesh.dylib
blood build mesh_ffi.main --target wasm32-unknown-unknown --cdylib --release -o .build/blood_mesh.wasm
```

## Docs

- `docs/INTERFACE.md` — locked `v0.1` contract for `mesh_core` and sans-IO conventions.
- `docs/SOUNDNESS.md` — safety invariants (I1–I16) and verification ledger.
- `docs/PATCHBAY_SCENARIOS.md` — `iroh/tests/patchbay/` scenarios and extended NAT/WAN cells.
- `docs/INTEROP.md` — live interop and Linux `netns` receipts and harnesses.
- `docs/DEVICES_PLAN_GAP.md` — gap map against `opencode-devices-plan`.

## Status

Pre-1.0 alpha. Custom protocol and crypto glue has not yet undergone an independent external security audit. Default branch is `dev` (squash-only PRs).