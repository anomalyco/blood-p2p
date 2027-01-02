# `p2p_pair` — `opencode-pair-token/2`

Pure sans-I/O 128-bit, 2-message (1-RTT) device token pairing for `blood-p2p` (`pkg/p2p_pair`) and
`@anomaly/p2p/pair-token` (pure WebCrypto — zero WASM, zero FFI, works in browsers and Bun).

`pkg/p2p_pair` has `caps: []`, `test_caps: []`, `deps: [crypto]`, zero `unsafe`, zero `@intrinsic`,
and zero FFI.

> **Pre-1.0 custom crypto notice:** The `opencode-pair-token/2` composition has not yet been
> independently audited by an external firm.

## 1. Token format (`token_codec.blood`)

- 16 random bytes (128 bits) encoded as 22-character unpadded base64url (`A-Za-z0-9-_`, no `=`).
- `mp_parse_token` / `parsePairToken` rejects non-ASCII bytes (`>= 0x80`), trims ASCII whitespace,
  and for URLs/paths (containing `/`) prefers a non-empty `#fragment` (e.g.
  `https://opencode.ai/pair#<token>`), otherwise strips `?query`/`#fragment` and trailing `/` and
  takes the final path segment (e.g. `https://host/auth/connect/<token>?x=1`; scheme-only URLs like
  `https://<token>` are rejected).
- Strictly requires length `22`, valid base64url characters, and **zero unused trailing 4 bits** in
  the 22nd character (`A`, `Q`, `g`, or `w`) so encodings are canonical and non-malleable.

## 2. Key derivation (RFC 5869 HKDF-SHA256)

```text
prk         = HMAC-SHA256(key = "opencode-pair-token.v2.salt", data = token[16])
lookup_seed = HKDF-Expand(prk, "opencode-pair-token.v2.lookup", 32)
lookup_pub  = Ed25519.public(lookup_seed)
lookup_id   = SHA-256("blood-p2p.v2.peer-id" || 0x00 || 0x01 || lookup_pub)
psk         = HKDF-Expand(prk, "opencode-pair-token.v2.psk", 32)
```

There is no UTC time bucket. `lookup_id` uses the same canonical `peer_id` hash as `p2p_core` and
plugs directly into `pair_publish` / `pair_lookup` (§5). Hosts index pending entries by `lookup_id`
(never storing the raw token), and `psk` is domain-separated from `lookup_seed`.

## 3. Enrollment body encoding (`wire.blood`)

`u16_str(s)` is `u16_be(len) || utf8(s)` (strict RFC 3629 UTF-8). `u16_bytes(b)` is
`u16_be(len) || b`. Both bodies are strictly self-delimiting ahead of `sig_len:u16_be || sig`.

- **`EnrollReq`:** `device_sig_alg(1) || u16_bytes(device_pub) || u16_str(role) || u16_str(name) || u16_str(platform)`
- **`EnrollResp`:** `server_sig_alg(1) || u16_bytes(server_pub) || u16_str(device_id) || u16_str(assigned_name) || u16_be(n) || u16_str(url)*n || u16_str(server_name) || u16_bytes(ext)`

`server_name` and `ext` are always length-prefixed (`0x0000` when empty) so `EnrollResp` has no
ambiguity before the variable-length `host_sig`.

Bounds: `device_pub`/`server_pub` `1..=4096` (32 B for `SigAlg.Ed25519 = 0x01`), `role` `1..=64`,
`name` `0..=128`, `platform` `0..=128`, `device_id` `1..=128`, `assigned_name` `0..=128`,
`relay_urls` `0..=16` entries of `1..=512` bytes each, `server_name` `0..=128` (UTF-8), `ext`
`0..=1024` bytes, signatures `1..=8192` (64 B for Ed25519), ephemeral shares `1..=4096` (32 B for
`KexSuite.X25519 = 0x01`).

## 4. Wire format & 1-RTT flow (`token.blood`, `token_table.blood`)

Active suite: `kex_suite = 0x01` (`X25519`), `aead_alg = 0x02` (`AES-256-GCM`, 32-byte key),
`sig_alg = 0x01` (`Ed25519`). Unknown/reserved IDs or req/resp suite mismatches fail with
`PairErr.UnsupportedAlg` / `unsupported_alg`. Safe over unauthenticated transports (such as a
browser `raw_datachannel_mode` DataChannel or raw WebSocket `relayFallback`).

1. **`TokenReq` (joiner -> host):**
   ```text
   req_aad    = 0x02 || 0x01 || kex_suite(1) || aead_alg(1) || lookup_id[32]
                  || nonce_j[32] || u16_be(eph_len) || eph_j                 // 70 + eph_len B (102 B for X25519)
   k_req      = HKDF-Expand(psk, "opencode-pair-token.v2.req" || kex_suite || aead_alg || nonce_j || eph_j, 32)
   joiner_sig = Sign(joiner_sk,
                  "opencode-pair-token.v2.joiner-sig" || 0x00 || SHA-256(req_aad || enroll_req_body))
   req_ct     = AES-256-GCM(key = k_req, nonce = 0^12, aad = req_aad,
                  pt = enroll_req_body || u16_be(sig_len) || joiner_sig)
   frame      = req_aad || req_ct
   ```
   - **Anti-griefing:** `TokenTable` (default `MP_DEFAULT_MAX_ACTIVE = 8`, generation-stamped
     `TokenPairId { slot, gen }`) only transitions `Pending -> Claimed` **after** AES-256-GCM
     decryption, `EnrollReq` decoding, strict `joiner_sig` verification (rejecting `y >= p`, `-0`,
     all 8 small-order torsion points on `A` and `R`, and `S >= L`), and the non-low-order `eph_j`
     check all succeed. Returns `TokenClaim { id, req, device_peer_id }`.

2. **`TokenResp` (host -> joiner):**
   ```text
   resp_aad = 0x02 || 0x02 || kex_suite(1) || aead_alg(1) || nonce_h[32]
                || u16_be(eph_len) || eph_h                                  // 38 + eph_len B (70 B for X25519)
   dh       = X25519(eph_h_sk, eph_j)                                        // reject all-zero
   th       = SHA-256("opencode-pair-token.v2.transcript" || 0x00 || req_frame || resp_aad)
   k_resp   = HKDF-Expand(HKDF-Extract(salt = psk, ikm = dh),
                "opencode-pair-token.v2.resp" || th, 32)
   host_sig = Sign(server_sk,
                "opencode-pair-token.v2.host-sig" || 0x00 || th || SHA-256(enroll_resp_body))
   resp_ct  = AES-256-GCM(key = k_resp, nonce = 0^12, aad = resp_aad,
                pt = enroll_resp_body || u16_be(sig_len) || host_sig)
   frame    = resp_aad || resp_ct
   ```
   - For future KEM suites, `eph_j` carries `ek` and `eph_h` carries `ct` with zero framing change.
   - The joiner checks `kex_suite`/`aead_alg` match `TokenReq`, rejects low-order `eph_h`, verifies
     AES-256-GCM and strict `host_sig`, wipes all session secrets, transitions to `Completed` (or
     `Failed` on error), and returns `TokenJoinResult { resp, server_peer_id }`.

- Default TTL is 5 minutes (`MP_DEFAULT_TTL_NS` / `TOKEN_PAIR_DEFAULT_TTL_MS`), saturating on
  overflow. `mn_accept_opencode_defaults()` registers `opencode-pair-token/2` with
  `max_pending: 16`.

## 5. Relay rendezvous (`pair_publish` / `pair_lookup`)

Implemented in `pkg/p2p_relay/rendezvous.blood` and `signal.blood` (with strict 1-hop cluster
replication via `PairPub` `0x09`; see [`RELAY_WIRE.md`](RELAY_WIRE.md)) and in
`@anomaly/p2p/signal`:

1. **`pair_publish`** (authenticated host -> relay):
   `{ type: "pair_publish", sig_alg, lookup_pub_hex, seq, status, ttl_secs, sig_hex }` signed over
   `"blood-p2p.v2.pair-pub" || 0x00 || sig_alg:u8 || u64_be(seq) || status_byte || peer_id(32)`
   (using the authenticated sender's `peer_id`). Replies
   `{ type: "pair_published", lookup_id_hex, seq, status, ttl_secs }`.
2. **`pair_lookup`** (authenticated joiner -> relay):
   `{ type: "pair_lookup", lookup_id_hex }`. Replies
   `{ type: "pair_found", lookup_id_hex, sig_alg, lookup_pub_hex, peer_id_hex, seq, status, sig_hex }`
   (joiner checks `mc_peer_id(sig_alg, lookup_pub) == lookup_id` and verifies `sig`), or `error`
   (`code: "not_found"`). Once resolved, the joiner dials `peer_id_hex` and runs
   `opencode-pair-token/2`.

## 6. Test vectors (`vectors/token-pair-v2.json`)

Cross-language byte-identical test vectors live in `vectors/token-pair-v2.json` and are verified by
`pkg/p2p_pair/token_tests.blood`, `pkg/p2p_ffi/pair_tests.blood`, `pkg/p2p_verify/awslc_tests.blood`
(including rejection of `(A = I, R = I, S = 0)` under AWS-LC), `sdk/ts/test/token-pair.test.ts`, and
`sdk/ts/test/sdk.test.ts` (via `libblood_p2p` FFI).

## 7. C / WASM FFI (`bp_pair_*`, ABI `3.0.0`)

`pkg/p2p_ffi` (native AWS-LC) and `pkg/p2p_ffi_wasm` (`crypto.Unaudited`) export 6 pure sans-I/O
joiner and rendezvous-verification helpers (implemented in `pkg/p2p_ffi_core/pair.blood`, C11
prototypes emitted into `blood_p2p.h`):

| Symbol | Purpose | Output / return |
|---|---|---|
| `bp_pair_token_parse(input, out)` | Parse 22-char base64url token or URL/path | 16 B raw token (`16`) |
| `bp_pair_token_derive(token, out)` | HKDF-SHA256 key derivation from 16 B token | `[lookup_pub: 32][lookup_id: 32][psk: 32]` (`96`); `lookup_seed` wiped and omitted |
| `bp_pair_record_verify(sig_alg, lookup_pub, seq, status, host_peer_id, sig)` | Strict tagged signature check on v2 `pair_found` (`status`: `1=open, 2=used, 3=closed`) | `1` (`BP_VALID`; never `0` so traps cannot look valid), `-1` (`BP_ERR_INVALID`), or `-12` (`BP_ERR_AUTH`) |
| `bp_pair_joiner_start(keys, client_seed, role, name, platform, rand64, out)` | Build v2 `TokenReq` and allocate generation-stamped `std.hot` joiner handle | `[handle: u64_le][token_req_frame]` (`<= 553` B for Ed25519/X25519; `BP_PAIR_JOINER_START_MAX_LEN = 16_809`) |
| `bp_pair_joiner_finish(joiner, resp_frame, expected_host_peer_id, out)` | Verify v2 `TokenResp` + `server_peer_id == expected_host_peer_id` (32 B hashed `peer_id`), wipe secrets | Canonical unframed v2 `EnrollResp` body (§3, `<= 13_741` B) |
| `bp_pair_joiner_free(joiner)` | Wipe and release joiner handle (always call, even after `finish`) | `0` (`BP_OK`) or `-1` (`BP_ERR_INVALID`) |

`bp_pair_joiner_finish` returns `BP_ERR_BUF_TOO_SMALL` (`-2`) without consuming the session when
`out` is smaller than `resp_frame.len() - (38 + eph_len + 3 + 16)`, so callers may retry with a
larger buffer.
