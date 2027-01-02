# blood-p2p

Standalone, pure-Blood P2P transport replacing `iroh` with first-class browser WebRTC peers
(STUN/TURN, ICE + Trickle + Restart + Consent, DTLS 1.2, SCTP + DCEP + 60 KiB chunking,
relay-first -> direct path migration, algorithm-agile hashed `peer_id` identity pinning, 128-bit token pairing (`opencode-pair-token/2`),
`Link.Carrier` contract).

## Hard invariants
- **Pure sans-IO core:** `p2p_core`, `p2p_stun`, `p2p_dtls`, `p2p_sctp`,
  `p2p_ice`, `p2p_relay`, `p2p_conn`, and `p2p_pair` (8 of 16 workspace packages) have
  `test_caps: []`, zero `unsafe`, zero `@intrinsic`, zero `std.rt.*`, zero C FFI (`allow_ffi`
  forbidden), and zero `std.sys.Fs` / `std.sys.TlsRoots` / `TrustStore` usage. Core packages
  request `needs { crypto.Crypto }` via pure `pkg/crypto` (`caps: []`, zero FFI); only native
  adapter/verify packages (`p2p_io`, `p2p_probe`, `p2p_relay_srv`, `p2p_ffi`, `p2p_verify`) depend on
  `crypto.awslc` (`allow_ffi: true, caps: [.Random]`), `p2p_io`/`p2p_probe`/`p2p_ffi`/`p2p_verify`
  depend on `dtls.awslc` (`allow_ffi: true, caps: [.Random]`), and only `p2p_probe` and `p2p_verify`
  depend on `tls.awslc` (`allow_ffi: true, caps: [.Fs, .Random]`); `p2p_conn` (`needs { crypto.Crypto, dtls.Dtls }`)
  and `p2p_endpoint` (`needs { crypto.Crypto, dtls.Dtls, tls.Tls }`) stay zero-FFI. `p2p_pair` declares `caps: []` (depending only on
  `crypto`); the other 7 core packages currently declare `caps: [.Fs]` solely because Blood
  `v0.0.30`'s `pkg/tls` widens `std.sys.TlsRoots` from `.Fs`.
- **Verified Blood `v0.0.30` discipline:**
  - Never call `str.clear()` in pure code (taints `Pure` to `HostEffectful`); use `Bytes` or `""`.
  - Never put `@budget(max_heap_allocs: 0)` on production hot leaves (only on `priv fn` test wrappers).
  - Never use `/* */` comments (Blood uses `//` and `///` only).
  - `region` and `recur` are reserved keywords.
  - Zero `blood lint` findings (0 errors, 0 warnings, 0 advice, 0 `unused_needs`).
  - Keep every production `.blood` file `<= 680` lines.
  - Saturate every deadline (`now_ns + ttl_ns`); never wrap.
  - Generation-stamp every slot/handle ID (`ConnId`, `PeerId`, `StreamId`, `AllocId`, `TokenPairId`); never bare indices.
  - Zeroize all secret keys, nonces, and handshake/master secrets via `defer` / `errdefer`.
  - Keep tracked files free of private hostnames, home paths, accounts, and secrets.
- **No external network/clock in core tests:** all `p2p_*` core tests run under `TestTier.Pure`
  and must pass under `BLOOD_DEV_JIT=0 BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`.
- **Pre-1.0 custom crypto notice:** not yet independently audited by an external firm.

## Shipping
- Default branch is `dev`. Branch from `dev`, keep commits focused, and open squash-only PRs against `dev`.
