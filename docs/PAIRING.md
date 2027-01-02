# `p2p_pair` — `opencode-pair-token/1`

Pure sans-I/O 128-bit, 2-message (1-RTT) device token pairing for `blood-p2p` (`pkg/p2p_pair`) and
`@anomaly/p2p/pair-token` (pure WebCrypto — zero WASM, zero FFI, works in browsers and Bun).

`pkg/p2p_pair` has `caps: []`, `test_caps: []`, `deps: [crypto]`, zero `unsafe`, zero `@intrinsic`,
and zero FFI.

> **Pre-1.0 custom crypto notice:** The `opencode-pair-token/1` composition has not yet been
> independently audited by an external firm.

## 1. Token format (`token.blood`)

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
prk         = HMAC-SHA256(key = "opencode-pair-token.v1.salt", data = token[16])
lookup_seed = HKDF-Expand(prk, "opencode-pair-token.v1.lookup", 32)
lookup_pub  = Ed25519.public(lookup_seed)
lookup_hash = SHA-256("opencode-pair-token.v1.lookup-hash" || 0x00 || lookup_pub)
psk         = HKDF-Expand(prk, "opencode-pair-token.v1.psk", 32)
```

There is no UTC time bucket. `lookup_seed` / `lookup_pub` plug directly into the `pair_publish` /
`pair_lookup` relay rendezvous messages (§5). Hosts index pending entries by `lookup_hash` (never
storing the raw token), and `psk` is domain-separated from `lookup_seed`.

## 3. Enrollment body encoding (`wire.blood`)

`u16_str(s)` is `u16_be(len) || utf8(s)` (strict RFC 3629 UTF-8). `u16_bytes(b)` is
`u16_be(len) || b`.

- **`EnrollReq`:** `ed25519_pub(32) || u16_str(role) || u16_str(name) || u16_str(platform)`
- **`EnrollResp`:** `server_pub(32) || u16_str(device_id) || u16_str(assigned_name) || u16_be(n) || u16_str(url)*n || [u16_str(server_name) || [u16_bytes(ext)]]`

Trailing `EnrollResp` fields are omitted when both `server_name` and `ext` are empty;
`u16_bytes(ext)` is omitted when `ext` is empty. Decoders accept bodies with 0, 1, or both trailing
fields present.

Bounds: `role` `1..=64` (open string, e.g. `"worker"` or `"client"`), `name` `0..=128`, `platform`
`0..=128`, `device_id` `1..=128`, `assigned_name` `0..=128`, `relay_urls` `0..=16` entries of
`1..=512` bytes each, `server_name` `0..=128` (UTF-8), `ext` `0..=1024` bytes.

## 4. Wire format & 1-RTT flow (`token.blood`, `token_table.blood`)

Safe over unauthenticated transports (such as a browser `raw_datachannel_mode` DataChannel or raw
WebSocket `relayFallback` through an untrusted relay).

1. **`TokenReq` (joiner -> host, `217..=536` B):**
   ```text
   req_aad    = 0x01 || 0x01 || lookup_hash[32] || nonce_j[32] || eph_j[32]   // 98 B
   k_req      = HKDF-Expand(psk, "opencode-pair-token.v1.req" || nonce_j || eph_j, 16)
   joiner_sig = Ed25519.sign(joiner_sk,
                  "opencode-pair-token.v1.joiner-sig" || 0x00 || SHA-256(req_aad || enroll_req_body))
   req_ct     = AES-128-GCM(key = k_req, nonce = 0^12, aad = req_aad,
                  pt = enroll_req_body || joiner_sig[64])
   frame      = req_aad || req_ct
   ```
   - `TokenReq` is encrypted under `psk` so the relay never observes `ed25519_pub`, `role`, `name`,
     or `platform`.
   - **Anti-griefing:** `TokenTable` (bounded, default `MP_DEFAULT_MAX_ACTIVE = 8`,
     generation-stamped `TokenPairId { slot, gen }`) only transitions `Pending -> Claimed` **after**
     AES-128-GCM decryption, `EnrollReq` decoding, strict Ed25519 `joiner_sig` verification
     (rejecting `y >= p`, `-0`, all 8 small-order torsion points on `A` and `R`, and `S >= L`
     before calling `crypto.Crypto.ed25519_verify`), and the non-low-order `eph_j` check all
     succeed. Junk or wrong-token requests never burn a valid token. Once claimed (or completed),
     replays fail with `AlreadyClaimed` (or `UnknownLookup` after prune).

2. **`TokenResp` (host -> joiner, `185..=9820` B):**
   ```text
   resp_aad = 0x01 || 0x02 || nonce_h[32] || eph_h[32]                        // 66 B
   dh       = X25519(eph_h_sk, eph_j)                                         // reject all-zero
   th       = SHA-256("opencode-pair-token.v1.transcript" || 0x00 || req_aad || req_ct || resp_aad)
   k_resp   = HKDF-Expand(HKDF-Extract(salt = psk, ikm = dh),
                "opencode-pair-token.v1.resp" || th, 16)
   host_sig = Ed25519.sign(server_sk,
                "opencode-pair-token.v1.host-sig" || 0x00 || th || SHA-256(enroll_resp_body))
   resp_ct  = AES-128-GCM(key = k_resp, nonce = 0^12, aad = resp_aad,
                pt = enroll_resp_body || host_sig[64])
   frame    = resp_aad || resp_ct
   ```
   - Forward-secret under ephemeral X25519 `dh` combined with `psk`, and bound to the exact
     `TokenReq` via `th`.
   - The joiner rejects low-order `eph_h`, verifies AES-128-GCM and strict `host_sig` against
     `enroll_resp.server_pub`, wipes all session secrets, and transitions to `Completed` (or
     `Failed` on error) so a second `TokenResp` is always rejected.

- Default TTL is 5 minutes (`MP_DEFAULT_TTL_NS` / `TOKEN_PAIR_DEFAULT_TTL_MS`), saturating on
  overflow. `mn_accept_opencode_defaults()` registers `opencode-pair-token/1` with
  `max_pending: 16`.

## 5. Relay rendezvous (`pair_publish` / `pair_lookup`)

Implemented in `pkg/p2p_relay/rendezvous.blood` and `signal.blood` (with strict 1-hop cluster
replication via `PairPub` `0x09`; see [`RELAY_WIRE.md`](RELAY_WIRE.md)) and in
`@anomaly/p2p/signal`:

1. **`pair_publish`** (authenticated host -> relay):
   - Fields: `lookup_pub_hex` (32 B), `seq` (monotonic `u64`), `status` (`"open" | "used" | "closed"`),
     `peer_key_hex` (host's Ed25519 identity, must equal the authenticated signaling peer),
     `ttl_secs` (clamped to `<= 300`), `sig_hex` (Ed25519 signature under `lookup_seed` over
     `"blood-p2p.v1.pair-pub" || 0x00 || u64_be(seq) || status_byte || host_pub(32)`).
   - Relay verifies `sig_hex` against `lookup_pub` (strict canonical Ed25519) and `seq > prev_seq`,
     stores `(host_pub, status, seq, expires_ns)`, and replies `pair_published` (or `error`).
     Because the record is signed by `lookup_seed`, only a holder of the token can publish or
     overwrite it with `"used"` / `"closed"`.
2. **`pair_lookup`** (authenticated joiner -> relay):
   - Fields: `lookup_pub_hex` (32 B).
   - Relay replies `pair_found` with `{ lookup_pub_hex, peer_key_hex, status, seq, sig_hex }` (so
     the joiner verifies the signature under `lookup_pub` and distinguishes `"open"`, `"used"`, and
     `"closed"`), or `error` (`code: "not_found"`) when absent/expired.
   - Once resolved, the joiner dials `peer_key_hex` and runs `opencode-pair-token/1`.

## 6. Test vectors (`vectors/token-pair-v1.json`)

Cross-language byte-identical test vectors live in `vectors/token-pair-v1.json` and are verified by
`pkg/p2p_pair/token_tests.blood`, `pkg/p2p_ffi/pair_tests.blood`, `pkg/p2p_verify/awslc_tests.blood`
(including rejection of `(A = I, R = I, S = 0)` under AWS-LC), `sdk/ts/test/token-pair.test.ts`, and
`sdk/ts/test/sdk.test.ts` (via `libblood_p2p` FFI).

## 7. C / WASM FFI (`bp_pair_*`, ABI `2.2.0`)

`pkg/p2p_ffi` (native AWS-LC) and `pkg/p2p_ffi_wasm` (`crypto.Unaudited`) export 6 pure sans-I/O
joiner and rendezvous-verification helpers (implemented in `pkg/p2p_ffi_core/pair.blood`, C11
prototypes emitted into `blood_p2p.h`; full doc comments in `pkg/p2p_ffi/pair.blood`):

| Symbol | Purpose | Output / return |
|---|---|---|
| `bp_pair_token_parse(input, out)` | Parse 22-char base64url token or URL/path | 16 B raw token (`16`) |
| `bp_pair_token_derive(token, out)` | HKDF-SHA256 key derivation from 16 B token | `[lookup_pub: 32][lookup_hash: 32][psk: 32]` (`96`); `lookup_seed` wiped and omitted |
| `bp_pair_record_verify(lookup_pub, seq, status, host_pub, sig)` | Strict Ed25519 check on `pair_found` (`status`: `1=open, 2=used, 3=closed`) | `0` (`BP_OK`) or `-12` (`BP_ERR_AUTH`) |
| `bp_pair_joiner_start(keys, client_seed, role, name, platform, rand64, out)` | Build `TokenReq` and allocate generation-stamped `std.hot` joiner handle | `[handle: u64_le][token_req_frame]` (`225..=544` B) |
| `bp_pair_joiner_finish(joiner, resp_frame, expected_host_pub, out)` | Verify `TokenResp` + `server_pub == expected_host_pub` (32 B, required), wipe secrets | Canonical unframed `EnrollResp` body (§3, `39..=9674` B) |
| `bp_pair_joiner_free(joiner)` | Wipe and release joiner handle (always call, even after `finish`) | `0` (`BP_OK`) or `-1` (`BP_ERR_INVALID`) |

Error codes added in `2.2.0`: `BP_ERR_AUTH = -12` (bad MAC or Ed25519 signature) and
`BP_ERR_IDENTITY = -13` (`server_pub != expected_host_pub`). `bp_pair_joiner_finish` returns
`BP_ERR_BUF_TOO_SMALL` (`-2`) without consuming the session when `out` is smaller than
`resp_frame.len() - 146`, so callers may retry with a larger buffer.
