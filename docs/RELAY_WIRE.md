# `p2p-relay` Wire Formats

## 1. WebSocket client protocol (`/` or `/ws`, RFC 6455)

- **Text frames (`WS_OP_TEXT = 0x1`):** JSON signaling envelopes (`challenge`, `auth`, `authed`,
  `offer`, `answer`, `ice_restart`, `candidate`, `reject`, `pair_publish`, `pair_published`, `pair_lookup`,
  `pair_found`, `ping`, `pong`, `error`), capped at 192 KiB
  (`MR_SIG_MAX_JSON_BYTES = 196_608`). Legacy JSON `relay_data` / `payload_hex` is removed and
  returns `error` with `code: "unknown_type"`.
- **Binary frames (`WS_OP_BINARY = 0x2`):** compact `relay_data` carrier plus server-emitted
  `relay_bp` backpressure notifications (fragmented frames are reassembled before dispatch):

```
client -> server:  tag: u8 (0x01) || dst_id: [u8; 32] || payload: [u8; 0..=65536]
server -> client:  tag: u8 (0x01) || src_id: [u8; 32] || payload: [u8; 0..=65536]
server -> client:  tag: u8 (0x02) || peer_id: [u8; 32] || flags: u8 || avail_bytes: u32_be
```

Every 32-byte peer address is the canonical hashed
`peer_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || sig_alg:u8 || pubkey_bytes)`.

The server rejects unauthenticated binary frames (`error` `unauthenticated` + close), applies the
per-peer token-bucket rate limit, enforces the configured payload cap
(`max_relay_data_bytes`, clamped to `16_384..=65_536`, default `MR_SIG_MAX_RELAY_DATA = 65_536`,
total frame `<= 65_569` bytes), and always stamps `src_id` from the sender's verified `peer_id`.
Client-originated `0x02` (`relay_bp`) frames are rejected with `error` `unknown_type`.

### Authentication (`challenge` / `auth` / `authed`)

- `challenge` (server -> client): `{ type: "challenge", nonce_hex }` (32 B).
- `auth` (client -> server): `{ type: "auth", sig_alg, pub_key_hex, sig_hex }` (`sig_alg = 1` for
  Ed25519; `pub_key <= 4096` B, `sig <= 8192` B). Signature covers the 55-byte preimage
  `"blood-p2p.v2.sig-auth" || 0x00 || sig_alg:u8 || nonce[32]`. After verification, `SigServer`
  derives and stores **only** the 32-byte `peer_id` (discarding the raw `pub_key` so idle RSS
  stays constant for future multi-KB PQ keys).
- `authed` (server -> client): `{ type: "authed", peer_id_hex, max_relay_data_bytes, max_tx_buf_bytes, rate_per_sec, rate_burst }`.

#### Backpressure frames (`relay_bp`, `0x02`)

Server-to-client `relay_bp` is 38 bytes (`MR_SIG_BP_FRAME_BYTES`):
`tag(0x02) || peer_id[32] || flags[1] || avail_bytes[4 be]`. `peer_id` is the congested
destination peer ID; flags are `PAUSE = 0x01`, `RESUME = 0x02`, `DROPPED = 0x04`
(`flags` must be a non-zero subset of `0x07`, never both `PAUSE` and `RESUME`).
`avail_bytes` is the destination's remaining writable data budget in bytes.

### Negotiated authed limits

Every `authed` JSON reply always populates `peer_id_hex` and all four limit fields (and clients
must strictly reject an `authed` message missing any field, carrying a mismatched `peer_id_hex`,
or carrying an out-of-range value):

- `max_relay_data_bytes`: max `relay_data` payload in bytes, `16_384..=65_536` (minimum
  `MR_SIG_MIN_RELAY_DATA = 16_384` so `MC_MAX_ID_PROOF_BYTES` = 12,293 B and future `ML-DSA-87` +
  `SecP384r1MLKEM1024` handshake frames always fit).
- `max_tx_buf_bytes`: per-connection TX buffer budget, `>= max_relay_data_bytes`
  (default `MR_SIG_DEFAULT_MAX_TX_BUF = 458_752`).
- `rate_per_sec`: per-peer signaling token-bucket refill rate (tokens/s, default `60`).
- `rate_burst`: per-peer signaling token-bucket burst capacity (default `120`).

### Protocol/ALPN on `offer` and pre-handshake `reject`

- **`offer`**: `{ type: "offer", to, sdp, protocol? }` — optional `protocol` is `1..=64` printable
  non-whitespace ASCII bytes (`0x21..=0x7e`, `MR_SIG_MAX_PROTOCOL_BYTES = 64`). Invalid values return
  `error` (`code: "invalid_message"`). Forwarded verbatim (with `from`/`to` stamped) both locally
  and across cluster `FwdJson`. Note that `p2p_conn` also binds a non-empty `protocol` into both
  the relay (`blood-p2p.v2.relay-id`) and direct DTLS (`blood-p2p.v2.dtls-bind`) Ed25519 identity
  signatures (`|| 0x00 || len:u8 || protocol`), so a relay rewriting `offer.protocol` fails closed
  with `CloseReason.IdentityMismatch` (`7`, non-retryable).
- **`reject`**: `{ type: "reject", to, reason, protocol? }` — lets a peer refuse an inbound `offer`
  pre-handshake with an exact numeric `CloseReason` code (`reason`: integer `0..=255`, matching
  `p2p_conn.CloseReason` `0..=14`; unknown future codes map to `Aborted` on receivers) and optional
  `protocol` (`1..=64` bytes, `0x21..=0x7e`). Forwarded with verified `from`/`to` both locally and
  across cluster `FwdJson`. Receivers only honor signaling `reject` pre-handshake.

### Pairing rendezvous (`pair_publish` / `pair_lookup`)

Two authenticated JSON signaling messages (see `docs/PAIRING.md` §5), sharing the per-peer
token-bucket rate limit:

- **`pair_publish`** (host -> relay): `{ type: "pair_publish", sig_alg, lookup_pub_hex, seq, status, ttl_secs, sig_hex }`
  - `sig_alg`: signature algorithm ID (`1` = Ed25519; `lookup_pub <= 4096` B, `sig <= 8192` B).
  - `status`: `"open"` (`0x01`), `"used"` (`0x02`), or `"closed"` (`0x03`).
  - `ttl_secs`: `>= 1`, clamped to `300` (`MR_PAIR_MAX_TTL_SECS`). `0` returns `error` (`invalid_message`).
  - `sig_hex`: signature under `lookup_pub` over the 64-byte message
    `"blood-p2p.v2.pair-pub" || 0x00 || sig_alg:u8 || u64_be(seq) || status_byte || peer_id(32)`
    (using the authenticated sender's `peer_id`), strictly verified (else `invalid_signature`).
  - Keyed by `lookup_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || sig_alg:u8 || lookup_pub)`.
  - Updates to a live record require `seq > prev_seq` (else `stale_seq`).
  - Bounded to `16_384` total records (`MR_PAIR_MAX_RECORDS`), `8 MiB` total `lookup_pub + sig`
    bytes (`MR_PAIR_MAX_BYTES`, `table_full`), and `16` per host `peer_id` (`quota_exceeded`);
    expired entries are pruned lazily, on cap pressure, and every 10 s on timer ticks. Records
    survive host disconnect/reconnect until `ttl_secs` expires.
  - Replies `pair_published`: `{ type: "pair_published", lookup_id_hex, seq, status, ttl_secs }`.
- **`pair_lookup`** (joiner -> relay): `{ type: "pair_lookup", lookup_id_hex }`
  - Replies `pair_found`: `{ type: "pair_found", lookup_id_hex, sig_alg, lookup_pub_hex, peer_id_hex, seq, status, sig_hex }`
    (joiner checks `mc_peer_id(sig_alg, lookup_pub) == lookup_id` and verifies `sig`), or `error`
    (`code: "not_found"`) when absent or expired.

### Close frames & limits

- **Close frames (`WS_OP_CLOSE = 0x8`):** server-initiated disconnects carry an RFC 6455 payload
  `u16_be(code) || utf8(reason)` (`reason` truncated on a UTF-8 boundary to `<= 123` bytes):
  - `1008` (Policy Violation): `duplicate_login`, `auth_failed`, `unauthenticated`, `invalid_json`,
    `auth_timeout` (clients treat `duplicate_login` and `auth_failed` as fatal and do not reconnect).
  - `1009` (Message Too Big): `too_large`.
  - `1000` (Normal Closure): `idle_timeout`.
- **Pre-upgrade & close timeouts:** connections stuck in HTTP header parsing before `\r\n\r\n` close
  after 10 s; draining `Closing` connections close after 5 s (swept at most once per second).
- **Pre-auth cap:** `SigConfig.max_unauthed` defaults to `4096` (`MR_SIG_DEFAULT_MAX_UNAUTHED`,
  clamped to `max_peers`), returning `503 Service Unavailable` when exceeded so unauthenticated
  connections cannot exhaust `max_peers`.
- **Per-client TX cap & backpressure:** configurable via `RELAY_MAX_DATA_TX_BYTES`
  (`65_600..=16_777_216`, default `458_752` = 448 KiB). Total per-connection TX capacity is
  `max_data_tx_bytes + 65_536` (`MRS_TX_CTRL_RESERVE`), so at least 64 KiB stays reserved for
  control/text/close frames. A single 64 KiB `relay_data` frame is `65_536 + 33 + 10 = 65_579`
  bytes on the wire, which is why the accepted minimum `max_data_tx_bytes` is `65_600`.
  Whole discardable `relay_data` / forwarded-JSON frames are dropped before writing when
  `pending + frame > max_data_tx_bytes` or the process-wide retained-buffer budget
  (`MRS_DEFAULT_MAX_BUF_BYTES = 256 MiB`) would be exceeded; drops increment `dropped_data_tx`
  and never disconnect a slow receiver.
- **Watermarks & `relay_bp` pacing:** `high_water = 3/4 * max_data_tx_bytes`,
  `low_water = 1/4 * max_data_tx_bytes`. When a forwarded `relay_data` frame pushes a
  destination's pending TX to `>= high_water`, the relay sends `PAUSE` to the authenticated
  sender key; when a frame is dropped with destination backlog above low-water it sends
  `PAUSE | DROPPED` (when dropped on global buffer-budget exhaustion while destination backlog is
  at or below low-water, it sends a rate-limited `DROPPED` without retaining a paused entry).
  Notices are rate-limited per
  `(sender, dest)` to one per `20 ms` (`MRS_BP_MIN_INTERVAL_NS`), except the first
  unpaused-to-paused transition is immediate and a `DROPPED` upgrade after a plain `PAUSE` is
  immediate. On flush, once pending TX drains to `<= low_water`, paused entries are removed and
  `RESUME` is emitted immediately with the remaining `avail_bytes`. Paused state is bounded to
  `64` senders per destination and `16_384` total entries, and is cleared when the destination
  closes. Notifications route locally or over a 1-hop cluster link. Outbound `relay_bp` frames
  have their own cap of `max_data_tx_bytes + 16_384` (leaving 48 KiB of the control reserve
  untouched) and are silently dropped when over cap or global budget without ever disconnecting
  the sender; `relay_bp` delivery never recurses into further `relay_bp` notices.

### Server scaling & environment

- `MAX_CONNS`: maximum concurrent HTTP/WebSocket connections, validated `1..=1_048_576` (default
  `131_072`). Idle connections retain 0 heap bytes of RX/TX/fragment buffers.
- `RELAY_MAX_DATA_TX_BYTES`: per-connection data TX buffer, `65_600..=16_777_216` (default
  `458_752`). Total TX capacity is this plus the `65_536` control reserve.
- `RELAY_RATE_PER_SEC`: signaling token-bucket refill per peer, `1..=100_000` (default `60`).
- `RELAY_RATE_BURST`: signaling token-bucket burst per peer, `1..=100_000` (default `120`).
- `RELAY_STATS_INTERVAL_SECS`: `0..=86_400` (default `0` = disabled). When `> 0`, the server
  logs to stderr every N seconds:
  `p2p-relay stats: dropped_data_tx=... bp_pause=... bp_resume=... bp_drop=...`
  (`bp_pause` counts emitted notices carrying `PAUSE`, including `PAUSE | DROPPED`; `bp_drop`
  counts emitted notices carrying `DROPPED`; `bp_resume` counts emitted `RESUME` notices).

## 2. Inter-node cluster protocol (TCP over Inferno `wg0`)

Persistent, non-blocking TCP links between `p2p-relay` boxes, enabled when `CLUSTER_BIND_ADDR` or
`INFERNO_MESH_IP` is set.

### Framing

```
len: u32_be   // byte length of (tag || body); 1 <= len <= 200_000
tag: u8
body: [u8; len - 1]
```

| Tag | Name | Body |
| --- | --- | --- |
| `0x01` | `Hello` | `version: u8 (2) \|\| node_id: [u8; 16] \|\| nonce: [u8; 32] \|\| adv_len: u8 (<= 64) \|\| adv: [u8; adv_len]` |
| `0x02` | `Auth` | `mac: [u8; 32]` |
| `0x03` | `Presence` | `present: u8 (0\|1) \|\| peer_key: [u8; 32] \|\| epoch: u64_be` |
| `0x04` | `Snapshot` | `count: u32_be (<= 4096) \|\| (peer_key: [u8; 32] \|\| epoch: u64_be) * count` |
| `0x05` | `FwdJson` | `from_key: [u8; 32] \|\| to_key: [u8; 32] \|\| json: [u8; 1..=196_608]` |
| `0x06` | `FwdBin` | `from_key: [u8; 32] \|\| to_key: [u8; 32] \|\| payload: [u8; 0..=65_536]` |
| `0x07` | `Ping` | empty |
| `0x08` | `Pong` | empty |
| `0x09` | `PairPub` | `sig_alg: u8 \|\| peer_id: [u8; 32] \|\| seq: u64_be \|\| status: u8 (1..=3) \|\| ttl_secs: u16_be (>= 1) \|\| pk_len: u16_be (1..=4096) \|\| lookup_pub \|\| sig_len: u16_be (1..=8192) \|\| sig` (144 B for Ed25519) |
| `0x0A` | `RelayBp` | `from_key: [u8; 32] \|\| to_key: [u8; 32] \|\| flags: u8 \|\| avail_bytes: u32_be` (69 B) |

### Mutual authentication & tie-breaking

Both sides send `Hello` on TCP connect (10 s handshake timeout). Upon receiving the peer's `Hello`,
each side sends `Auth` with:

```
HMAC-SHA256(
  CLUSTER_SECRET,
  "blood-p2p.v1.cluster-auth"
    || role_byte          // 0x01 = outbound dialer, 0x02 = inbound acceptor
    || sender_node_id[16] || peer_node_id[16]
    || sender_nonce[32]   || peer_nonce[32]
    || len(sender_adv):u8 || sender_adv
    || len(peer_adv):u8   || peer_adv
)
```

MACs are verified in constant time (`mc_ct_eq`). Self-connections (`node_id == self`) and any
non-handshake frame prior to `Auth` close the link immediately. Simultaneous dials between two
nodes are deterministically broken by keeping the link initiated by the lexicographically smaller
`node_id` (same-direction duplicates keep the newer link).

### Presence, routing, and 1-hop rule

- On `Auth`, each node sends a `Snapshot` of its authenticated local peers (chunked at 1024 entries),
  followed by one `PairPub` frame per live non-expired pairing record (carrying its remaining TTL in
  seconds, clamped to `1..=300`). Each link is capped at `MR_CL_MAX_ROUTES_PER_LINK = 131_072`
  remote peer routes (excess new routes are dropped cleanly without kicking local peers).
- Local auth/disconnect events broadcast `Presence` deltas carrying a Lamport `epoch` (floored to
  Unix ms on startup). Ties break on `(epoch, node_id)`. A newer remote `Presence` kicks a stale
  local session (`duplicate_login`) without emitting a `Gone`. A `Gone` removes a remote route only
  if it comes from the owning `node_id` with `epoch >= cur.epoch`.
- **Strict 1-hop:** `FwdJson` and `FwdBin` received from a cluster link are delivered to a locally
  connected peer only and are never re-forwarded to another cluster link. `FwdJson` re-validates
  `type` (`offer`, `answer`, `ice_restart`, `candidate`, `reject`), `protocol` (on `offer`/`reject`),
  and `reason` (on `reject`), and re-stamps `from`/`to` from the envelope.
- **`PairPub` replication (strict 1-hop):** accepted local `pair_publish` records are broadcast as
  `PairPub` deltas to every authenticated link. Receivers re-verify `sig`, enforce `seq > prev_seq`
  and table/per-peer caps, and never re-forward.
- **`RelayBp` (strict 1-hop, `0x0A`):** carries a backpressure notice across the mesh.
  `from_key` is the congested destination peer, `to_key` is the sender to notify, and `flags`
  follows the same validation as `relay_bp` (`0x01..=0x07`, never both `PAUSE` and `RESUME`;
  invalid flags or a body other than 69 bytes are a protocol error). On receipt, if `to_key` is
  locally connected the node emits `SigOut.SendBinary` with
  `mr_sig_encode_relay_bp(from_key, flags, avail_bytes)` to that peer; non-local `to_key` is
  dropped and never re-forwarded.
- **Buffers & keepalives:** 256 KiB RX cap and 16 MiB TX cap per link (data frames capped at 2 MiB
  and dropped on overflow; remaining headroom covers control frames and full 131k-peer + 16k-pair
  snapshots, closing the link on control overflow; drained buffers shrink above 64 KiB). `Ping` every
  15 s of TX idleness; 45 s RX idle timeout.

### Environment & Inferno discovery

- `CLUSTER_BIND_ADDR`: `ip:port` to bind. Defaults to `${INFERNO_MESH_IP}:7946` when
  `INFERNO_MESH_IP` is set; clustering is disabled when both are unset.
- `CLUSTER_SECRET`: required 64-char hex (32 bytes) whenever clustering is enabled (fails closed).
- `CLUSTER_PEERS`: optional comma-separated `ip:port` static peers (non-zero port).
- `CLUSTER_PEERS_FILE`: optional `addn-hosts` file path. Defaults to `/run/inferno/peers.hosts`
  when `INFERNO_MESH_IP` is set, refreshed every 10 s for `global.${INFERNO_APP:-p2p-relay}.app.internal`
  (excluding self). Reconnects use exponential backoff from 250 ms to 30 s.