# `p2p_pair` — `opencode-pair/1`

Pure sans-I/O four-word device pairing for `blood-p2p` (`pkg/p2p_pair`).
`caps: []`, `test_caps: []`, `deps: []`, zero `unsafe`, zero `@intrinsic`, zero FFI.

> **Pre-1.0 custom crypto notice:** `ed25519_group.blood` and the `opencode-pair/1` composition
> have not yet been independently audited by an external firm.

No existing OpenCode Phase 1 SPAKE2 implementation or test vectors existed in `anomalyco/opencode`
(or across `anomalyco/*`) when this package was written, so this follows **RFC 9382**
(`SPAKE2-EDWARDS25519-SHA256-HKDF-HMAC`) with `M`, `N`, domain labels, and Argon2id parameters
cleanly exposed in `LookupConfig`, `Spake2Config`, and `PairConfig` so swapping any constant is a
one-line change.

## 1. Four-word BIP-39 codes (`wordlist.blood`, `words.blood`)

- Official 2048-word English BIP-39 wordlist (strictly sorted lowercase ASCII).
  - Canonical LF-terminated `english.txt` SHA-256 (verified against `bitcoin/bips` `bip-0039/english.txt`
    and `anomalyco/deadbolt/crates/net/src/words.txt`, and asserted in `pair_tests.blood`):
    `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
- `mp_encode_code(entropy: [u8; 6])` takes the first (MSB-first) 44 bits as four 11-bit indices and
  joins them with `'-'` (e.g. `violin-garden-tiger-lamp`). The trailing 4 bits of `entropy[5]` are
  ignored. `mp_encode_code_u64(bits44)` takes the low 44 bits.
- `mp_parse_code(input)` normalizes to canonical lowercase `-`-joined form:
  - Rejects any non-ASCII byte (`>= 0x80`) with `PairErr.NonAscii`.
  - Accepts `-` or ASCII whitespace separators (collapsing whitespace runs; rejecting leading,
    trailing, or adjacent `-` with `PairErr.WrongWordCount`), any ASCII case.
  - Accepts full URLs/paths such as `https://host/auth/connect/violin-garden-tiger-lamp?x=1#frag`:
    strips query (`?`) and fragment (`#`), strips trailing `/`, and takes the final path segment.
    Scheme-only URLs with no path (`https://violin-garden-tiger-lamp`) fail `WrongWordCount`.
  - Reports unknown words with their 0-based position: `PairErr.UnknownWord { pos }`.
- `mp_code_hash(canon) = SHA-256("opencode-pair.v1.code-hash" || 0x00 || canon)`.

## 2. Argon2id lookup key (`lookup.blood`)

Reuses Blood `v0.0.23`'s built-in pure `std.crypto.argon2_into` (RFC 9106 Argon2id, `v = 0x13`)
and `std.crypto.ed25519_public` (no duplicated Argon2id/BLAKE2b implementation).

- Default `LookupConfig`: `mem_kib = 16384` (16 MiB), `iterations = 2`, `parallelism = 1`,
  `bucket_secs = 21600` (6-hour UTC bucket), `domain = "opencode-pair.v1.lookup"`.
- Bucket: `cur = unix_secs / 21600`; `mp_lookup_buckets(unix_secs)` returns `[cur, prev, next]`
  using saturating subtraction/addition.
- Salt: `domain || 0x00 || u64_be(bucket)` (32 bytes with the default domain).
- `seed = Argon2id(password = canon_code, salt = salt, m, t, p, tag_len = 32)` (empty secret/AD).
- `pub_key = Ed25519.public(seed)`.
- `key_hash = SHA-256("opencode-pair.v1.lookup-hash" || 0x00 || pub_key)` for pending-record storage.

## 3. RFC 9382 SPAKE2 over `edwards25519` (`ed25519_group.blood`, `spake2.blood`)

- **Group:** `edwards25519` (RFC 8032 compressed 32-byte encoding, cofactor `h = 8`, prime order
  `L = 2^252 + 27742317777372353535851937790883648493`).
  - 4x64-bit `GF(2^255 - 19)` arithmetic and 512-bit constant-time reduction mod `L` adapted from
    Blood `v0.0.23`'s `std/crypto/ed25519.blood` (its curve primitives are `priv`).
  - Complete extended twisted Edwards addition (HWCD) and constant-time 256-bit
    double-and-always-add scalar multiplication with branchless `fe_cmov`.
  - `mp_ed_decode_strict` rejects `y >= p`, non-canonical `-0` (`x == 0 && sign == 1`), off-curve
    points, identity, all 8 torsion/small-order points (`8 * P == I`), and mixed-order points
    (`L * P != I`).
- **RFC 9382 §6 constants** (reproduced from Appendix A both in Python and in `pair_tests.blood`):
  - `M = d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf` (seed `"edwards25519 point generation seed (M)"`, iter 21)
  - `N = d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab` (seed `"edwards25519 point generation seed (N)"`, iter 7)
- **Password-to-scalar `w`:**
  ```text
  lp(S) = u64_le(len(S)) || S
  w = OS2IP_LE(SHA-512(lp("opencode-pair.v1.spake2-pw") || lp(canon_code))) mod L
  ```
  512-bit input reduces modular bias below `2^-252` (RFC 9382 §3.2 / NIST SP 800-56Ar3).
  `w` is stored internally as 32-byte little-endian and encoded in `TT` as 32-byte **big-endian**
  per RFC 9382 §3.3.
- **Messages & shared point** (Joiner = A, Host = B):
  - `x, y` reduced from 64 uniform caller-supplied bytes mod `L` (rejecting `0`).
  - `pA = w * M + x * P`, `pB = w * N + y * P` (rejecting `I`).
  - `K = h * x * (pB - w * N) = h * y * (pA - w * M)` with `h = 8` (rejecting `K == I`).
- **Transcript & key schedule (RFC 9382 §3.3–§4):**
  ```text
  TT  = lp(joiner_pub) || lp(host_pub) || lp(pA) || lp(pB) || lp(K) || lp(w_be)
  AAD = lp("opencode-pair/1") || lp(lookup_pub) || lp(nonce_a) || lp(nonce_b)
  Ke || Ka = SHA-256(TT)   // 16 + 16 bytes
  ```
  `mp_spake2_derive_keys` also computes standard RFC 9382 `KcA || KcB` (`"ConfirmationKeys" || AAD`),
  verified against all 4 official RFC 9382 Appendix B vectors.

  For `opencode-pair/1`, keeping `Ka` strictly for confirmation and `Ke` strictly for enrollment
  (RFC 9382 §4), four distinct 32-byte HMAC-SHA256 subkeys are derived:
  ```text
  conf_prk = HKDF-Extract(salt = "", ikm = Ka)
  enr_prk  = HKDF-Extract(salt = "", ikm = Ke)

  k_confirm_joiner = HKDF-Expand(conf_prk, "opencode-pair.v1.confirm-joiner" || 0x00 || AAD, 32)
  k_confirm_host   = HKDF-Expand(conf_prk, "opencode-pair.v1.confirm-host"   || 0x00 || AAD, 32)
  k_enroll_req     = HKDF-Expand(enr_prk,  "opencode-pair.v1.enroll-req"     || 0x00 || AAD, 32)
  k_enroll_resp    = HKDF-Expand(enr_prk,  "opencode-pair.v1.enroll-resp"    || 0x00 || AAD, 32)

  confirm_joiner = HMAC-SHA256(k_confirm_joiner, TT)
  confirm_host   = HMAC-SHA256(k_confirm_host,   TT)
  ```

## 4. Wire format (`wire.blood`)

Every frame starts with `version (0x01) || msg_type (1B)`. `u16_str(s)` is `u16_be(len) || utf8(s)`
(strict RFC 3629 UTF-8).

| Type | Name | Length | Payload |
|---|---|---|---|
| `0x01` | `JoinerHello` | 98 B | `lookup_pub(32) \|\| nonce_a(32) \|\| pA(32)` |
| `0x02` | `HostHello` | 66 B | `nonce_b(32) \|\| pB(32)` |
| `0x03` | `JoinerConfirm` | 34 B | `confirm_joiner(32)` |
| `0x04` | `HostConfirm` | 34 B | `confirm_host(32)` |
| `0x05` | `EnrollReq` | var | `ed25519_pub(32) \|\| u16_str(role) \|\| u16_str(name) \|\| u16_str(platform) \|\| mac(32)` |
| `0x06` | `EnrollResp` | var | `server_pub(32) \|\| u16_str(device_id) \|\| u16_str(assigned_name) \|\| u16_be(n) \|\| u16_str(url)*n \|\| [u16_str(server_name) \|\| [u16_bytes(ext)]] \|\| mac(32)` |

- `mac = HMAC-SHA256(k_enroll_*, version || msg_type || body)`, verified in constant time before
  parsing body fields (covering optional trailing `server_name` and `ext`).
- Trailing `EnrollResp` fields are omitted when both `server_name` and `ext` are empty (preserving
  byte-for-byte compatibility with v1 vectors); `u16_bytes(ext)` (`u16_be(len) || bytes`) is omitted
  when `ext` is empty. Decoders accept frames with 0, 1, or both trailing fields present.
- Bounds: `role` `1..=64` (open string, e.g. `"worker"` or `"client"`), `name` `0..=128`,
  `platform` `0..=128`, `device_id` `1..=128`, `assigned_name` `0..=128`, `relay_urls` `0..=16`
  entries of `1..=512` bytes each, `server_name` `0..=128` (UTF-8), `ext` `0..=1024` bytes.

## 5. Single-guess state machine (`pair.blood`, `table.blood`)

- **Host states:** `Pending -> Claimed -> Confirmed -> EnrollReceived -> Completed`, plus terminal
  `Burned` and `Expired`.
- **Claim-before-answer:** `mp_host_accept_hello` checks expiry (`now_ns >= expires_ns`, saturating
  `now_ns + ttl_ns`, default 5 min), checks `lookup_pub` in constant time (returning `UnknownLookup`
  **without** burning on mismatch), and immediately transitions `Pending -> Claimed` before
  validating `pA` or emitting `pB`. Any subsequent failure (invalid `pA`, `K == I`, wrong
  `remote_id`, bad `JoinerConfirm`, bad `EnrollReq` MAC, or `ed25519_pub != remote_id`)
  transitions to `Burned` and wipes all secrets.
- **Joiner confirms first:** `JoinerConfirm` is verified before `HostConfirm` is emitted;
  `EnrollReq` cannot be sent or accepted until both confirmations pass.
- **`PendingTable`:** bounded (default `MP_DEFAULT_MAX_ACTIVE = 8`) slot table with
  generation-stamped `PairId { slot, gen }`, routing `JoinerHello` by `lookup_pub`, pruning
  expired/terminal slots, and wiping secrets on cancel/prune/drop.

## 6. Test vectors (`vectors/spake2-pair-v1.json`)

Cross-verified with Python (`argon2-cffi`, `cryptography` Ed25519, pure-Python RFC 8032/9382) and
Bun `1.4.4` (`node:crypto.argon2Sync`), and asserted in `pkg/p2p_pair/vector_tests.blood` (including
a real 16 MiB `m=16384, t=2, p=1` lookup key vector, RFC 9106 §5.3, full `worker` and `client`
sessions, all 8 torsion points, 2 mixed-order points, 5 non-canonical encodings, off-curve point,
`pA == w*M`, wrong word, tampered `pA`/`pB`/confirm/MAC, mismatched `remote_id`, replay after burn,
second guess while claimed, and exact-boundary expiry).

## 7. Follow-ups (outside `p2p_pair` file ownership)

### 7.1 Two-message rendezvous hook in `pkg/p2p_relay` (`signal.blood`)

To replace pkarr/BEP44/DNS-TXT with `p2p_relay`, add two `SigMsg` `type`s (plus a bounded,
TTL-capped in-memory map keyed by `lookup_pub_hex`, max TTL 300 s, per-peer rate limit):

1. **`pair_publish`** (authenticated host -> relay):
   - Fields: `lookup_pub_hex` (32 B), `seq` (monotonic `u64`), `status` (`"open" | "used" | "closed"`),
     `peer_key_hex` (host's Ed25519 identity, must equal the authenticated signaling peer),
     `ttl_secs` (clamped to `<= 300`), `sig_hex` (Ed25519 signature under the **lookup** `seed`
     over `"blood-p2p.v1.pair-pub" || 0x00 || u64_be(seq) || status_byte || host_pub(32)`).
   - Relay verifies `sig_hex` against `lookup_pub` (strict canonical Ed25519) and `seq > prev_seq`,
     stores `(host_pub, status, seq, expires_ns)`, and replies `pair_published` (or `error`).
     Because the record is signed by `LookupKey.seed`, only a holder of the four words can publish
     or overwrite it with `"used"` / `"closed"`.
2. **`pair_lookup`** (authenticated joiner -> relay):
   - Fields: `lookup_pub_hex` (32 B). Joiner queries `[cur, prev, next]` from `mp_lookup_buckets`.
   - Relay replies `pair_found` with `{ lookup_pub_hex, peer_key_hex, status, seq, sig_hex }`
     (so the joiner can also verify the signature under `lookup_pub` and distinguish `"open"`,
     `"used"`, and `"closed"`), or `error` (`code: "not_found"`) when absent/expired.
   - Once resolved, the joiner dials `peer_key_hex` over `p2p_conn` and runs `opencode-pair/1`
     (`p2p_pair`).

### 7.2 CI / Windows package lists

- `.github/workflows/ci.yml`: add `pkg/p2p_pair` to `PKGS` in the `Sanitizer and guard tests` step
  (and to the `--guard` list if desired). `scripts/check-all.sh` already includes `pkg/p2p_pair`
  in `CORE_PKGS`.
- `scripts/build-windows.ps1`: add `'pkg/p2p_pair'` to the package list (lines ~262–272).

## 8. Full-strength token pairing — `opencode-pair-token/1` (`token.blood`, `token_table.blood`)

Alongside `opencode-pair/1` (4-word human-typed SPAKE2), `p2p_pair` and `@anomaly/p2p/pair-token`
provide a 128-bit, 2-message (1-RTT) token pairing protocol for environments without Argon2id or
SPAKE2 (such as browsers using plain WebCrypto — zero WASM, zero FFI, zero relay changes).

| | `opencode-pair/1` | `opencode-pair-token/1` |
|---|---|---|
| Secret | 4 BIP-39 words (44 bits) | 22-char unpadded base64url (128 bits) |
| KDF | Argon2id (16 MiB, `t=2`) + 6 h UTC bucket | HKDF-SHA256 (no bucket) |
| Key exchange | RFC 9382 SPAKE2 (`edwards25519`) | PSK + ephemeral X25519 |
| Round trips | 3 (6 messages) | 1 (2 messages) |
| Claim policy | Claim-before-answer (single guess) | Claim-on-valid-`TokenReq` (anti-griefing) |
| TS entrypoint | `@anomaly/p2p/pair` (Bun FFI) | `@anomaly/p2p/pair-token` (pure WebCrypto) |

### 8.1 Token format

- 16 random bytes (128 bits) encoded as 22-character unpadded base64url (`A-Za-z0-9-_`, no `=`).
- `mp_parse_token` / `parsePairToken` rejects non-ASCII bytes (`>= 0x80`), trims ASCII whitespace,
  and for URLs/paths (containing `/`) prefers a non-empty `#fragment` (e.g.
  `https://opencode.ai/pair#<token>`), otherwise strips `?query`/`#fragment` and trailing `/` and
  takes the final path segment (e.g. `https://host/auth/connect/<token>?x=1`; scheme-only URLs like
  `https://<token>` are rejected).
- Strictly requires length `22`, valid base64url characters, and **zero unused trailing 4 bits** in
  the 22nd character (`A`, `Q`, `g`, or `w`) so encodings are canonical and non-malleable.

### 8.2 Key derivation (RFC 5869 HKDF-SHA256)

```text
prk         = HMAC-SHA256(key = "opencode-pair-token.v1.salt", data = token[16])
lookup_seed = HKDF-Expand(prk, "opencode-pair-token.v1.lookup", 32)
lookup_pub  = Ed25519.public(lookup_seed)
lookup_hash = SHA-256("opencode-pair-token.v1.lookup-hash" || 0x00 || lookup_pub)
psk         = HKDF-Expand(prk, "opencode-pair-token.v1.psk", 32)
```

`lookup_seed` / `lookup_pub` plug directly into the existing `pair_publish` / `pair_lookup` relay
messages with zero relay changes. Hosts index pending entries by `lookup_hash` (never storing the
raw token), and `psk` is domain-separated from `lookup_seed`.

### 8.3 Wire format & 1-RTT flow

Safe over unauthenticated transports (such as a browser `raw_datachannel_mode` DataChannel or raw
WebSocket `relayFallback` through an untrusted relay). `EnrollReq` and `EnrollResp` reuse the exact
unframed body encodings and bounds from §4 (`wire.blood`), including optional trailing `server_name`
and `ext`.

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
   - **Anti-griefing:** the host only transitions `Pending -> Claimed` **after** AES-128-GCM
     decryption, `EnrollReq` decoding, strict Ed25519 `joiner_sig` verification, and the
     non-low-order `eph_j` check all succeed. Junk/wrong-token requests never burn a valid token.
     Once claimed (or completed), replays fail with `AlreadyClaimed` (or `UnknownLookup` after prune).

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
- Cross-language byte-identical test vectors live in `vectors/token-pair-v1.json` and are verified
  by `pkg/p2p_pair/token_tests.blood`, `pkg/p2p_verify/awslc_tests.blood`, and
  `sdk/ts/test/token-pair.test.ts`.
