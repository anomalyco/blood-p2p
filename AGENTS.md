# blood-mesh

Standalone, pure-Blood P2P transport replacing `iroh` with first-class browser WebRTC peers
(STUN/TURN, ICE + Trickle + Restart + Consent, DTLS 1.2, SCTP + DCEP + 64 KiB chunking,
relay-first -> direct path migration, Ed25519 identity pinning, `Link.Carrier` contract).

## Hard invariants
- **Pure sans-IO core:** `mesh_core`, `mesh_stun`, `mesh_dtls`, `mesh_sctp`,
  `mesh_ice`, `mesh_relay`, and `mesh_conn` have `test_caps: []`, zero `unsafe`,
  zero `@intrinsic`, zero `std.rt.*`, zero C FFI (`allow_ffi` forbidden), and zero
  `std.sys.Fs` / `std.sys.TlsRoots` / `TrustStore` usage. They currently declare `caps: [.Fs]`
  solely because Blood `v0.0.23`'s `pkg/tls` widens `std.sys.TlsRoots` from `.Fs`.
- **Verified Blood `v0.0.23` discipline:**
  - Never call `str.clear()` in pure code (taints `Pure` to `HostEffectful`); use `Bytes` or `""`.
  - Never put `@budget(max_heap_allocs: 0)` on production hot leaves (only on `priv fn` test wrappers).
  - Never use `/* */` comments (Blood uses `//` and `///` only).
  - `region` and `recur` are reserved keywords.
  - Zero `blood lint` findings (0 errors, 0 warnings, 0 advice, 0 `unused_needs`).
  - Keep every production `.blood` file `<= 680` lines.
  - Saturate every deadline (`now_ns + ttl_ns`); never wrap.
  - Generation-stamp every slot/handle ID (`ConnId`, `PeerId`, `StreamId`, `AllocId`); never bare indices.
  - Zeroize all secret keys, nonces, and handshake/master secrets via `defer` / `errdefer`.
  - Keep tracked files free of private hostnames, home paths, accounts, and secrets.
- **No external network/clock in core tests:** all `mesh_*` core tests run under `TestTier.Pure`
  and must pass under `BLOOD_DEV_JIT=0 BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`.
- **Pre-1.0 custom crypto notice:** not yet independently audited by an external firm.

## Shipping
- Default branch is `dev`. Branch from `dev`, keep commits focused, and open squash-only PRs against `dev`.