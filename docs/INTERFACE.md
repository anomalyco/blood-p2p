# blood-mesh Locked Interface Contract (v0.1)

## 1. `pkg/mesh_core` (prefix `mc_`, `caps: []`)
- `IpAddr` (`@derive(Copy, Eq, Show)`): `V4 { octets: [u8; 4] } | V6 { octets: [u8; 16] }` (with `from_v4_u32`, `to_v4_u32`, `is_loopback`, `is_private`, `is_unspecified`, `is_link_local`, `is_multicast`, `is_v4`, `is_v6`).
- `SocketAddr` (`@derive(Copy, Eq, Show)`): `{ ip: IpAddr, port: u16 }`.
- `ConnId` / `PeerId` / `StreamId` / `AllocId` (`@derive(Copy, Eq, Show)`): `{ slot: u32, gen: u64 }` (generation-stamped, `gen >= 1`, `0` invalid/null).
- `PathMode` (`@derive(Copy, Eq, Show)`): `None | Relay | DirectV4 | DirectV6 | DirectLan`.
- `SendResult` (`@derive(Copy, Eq, Show)`): `Sent | WouldBlock | Full | Closed`.
- `DemuxKind` (`@derive(Copy, Eq, Show)`): `Stun | Dtls | ChannelData | Unknown` (RFC 7983: `0..=3` Stun, `20..=63` Dtls, `64..=79` ChannelData).
- `MeshErr` (`@derive(Copy, Eq, Show)`): `InvalidFormat | Truncated | TooLarge | BadAuth | BadChecksum | BadState | Replay | Expired | Unsupported | Full | Closed | NotFound | Crypto | RateLimited | Forbidden | RoleConflict | UnknownAttr`.
- Time & sequence helpers: `mc_sat_add(a: u64, b: u64) -> u64`, `mc_sat_sub(a: u64, b: u64) -> u64`, `mc_seq32_lt(a: u32, b: u32) -> bool`, `mc_seq32_le(a: u32, b: u32) -> bool`, `mc_seq16_lt(a: u16, b: u16) -> bool`, `mc_seq16_le(a: u16, b: u16) -> bool`.
- Cursor helpers: `McReader` (`mc_reader`, `mc_rem`, `mc_u8`, `mc_u16_be`, `mc_u24_be`, `mc_u32_be`, `mc_u48_be`, `mc_u64_be`, `mc_take`, `mc_skip`, `mc_u16_le`, `mc_u32_le`, `mc_u64_le`) + big-endian write helpers (`mc_put_u16_be`, `mc_put_u24_be`, `mc_put_u32_be`, `mc_put_u48_be`, `mc_put_u64_be`).
- Hex/Base64/CT/Wipe: `mc_ct_eq`, `mc_wipe`, `mc_wipe_vec`, `mc_hex_encode`, `mc_hex_decode`, `mc_fingerprint_format` (`AA:BB:...` uppercase colon-separated 32-byte SHA-256), `mc_fingerprint_parse`.
- Crypto primitives (all `caps: []`):
  - `mc_hmac_sha1(key: [u8], data: [u8]) -> [u8; 20]` (RFC 2104 over `std.crypto.sha1`).
  - `mc_hmac_sha256(key: [u8], data: [u8]) -> [u8; 32]` (over `std.crypto` / `tls`).
  - `mc_md5(data: [u8]) -> [u8; 16]` (RFC 1321, strictly for TURN RFC 8656 long-term auth key).
  - `mc_crc32c(data: [u8]) -> u32` & `mc_crc32c_oracle(data: [u8]) -> u32` (Castagnoli `0x82F63B78`, slicing-by-8 + bit-by-bit reference, for SCTP RFC 9260).
  - `mc_crc32_ieee(data: [u8]) -> u32` (for STUN `FINGERPRINT` RFC 5389, XOR `0x5354554E`).
  - `mc_tls12_prf_sha256(secret: [u8], label: str, seed: [u8], out_len: u64) -> Vec<u8>` (RFC 5246 §5 P_SHA256).
  - `McDtlsCert { key_p256: [u8; 32], cert_der: Vec<u8>, fingerprint: [u8; 32] }`, `mc_dtls_cert_generate(seed_key: [u8; 32], serial: [u8; 16], now_secs: u64) -> McDtlsCert`, `mc_cert_fingerprint(cert_der: [u8]) -> [u8; 32]`, `mc_wipe_cert(mut c: McDtlsCert)`.
  - `mc_aes128_gcm_seal` / `mc_aes128_gcm_open`, `mc_chacha20_poly1305_seal` / `mc_chacha20_poly1305_open`, `mc_x25519_public`, `mc_x25519_shared`, `mc_p256_public`, `mc_p256_shared`, `mc_p256_sign`, `mc_p256_verify`, `mc_ed25519_public`, `mc_ed25519_sign`, `mc_ed25519_verify`, `mc_sha256`.
  - `mc_demux(pkt: [u8]) -> DemuxKind`.
  - `McIdentityProof`: Ed25519 signature over `"blood-mesh.v1.dtls-bind" || role_byte || fp_local[32] || fp_remote[32]`, with `mc_sign_identity` / `mc_verify_identity`.
  - `McPrng`: deterministic SplitMix64/ChaCha-style PRNG seeded from `[u8; 32]` for sans-IO tx_ids/cookies/nonces without ambient randomness.

## 2. Wire/State-Machine Conventions
- All packages return `Vec<Action>` (or explicit output structs) and `next_deadline_ns() -> Option<u64>`.
- Single-poll reactor friendly; zero hidden threads, zero sleeping, zero ambient clock.
- `Link.Carrier` framing: `open_stream() -> Result<u16, MeshErr>`, `close_stream(stream_id)`, `reset_stream(stream_id, code)`, `send(stream_id, bytes) -> SendResult`, `poll_event() -> Option<ConnEvent>`, `describe() -> PathInfo`.