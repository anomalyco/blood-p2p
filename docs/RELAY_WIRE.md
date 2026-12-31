# `p2p-relay` Wire Formats

## 1. WebSocket client protocol (`/` or `/ws`, RFC 6455)

- **Text frames (`WS_OP_TEXT = 0x1`):** JSON signaling envelopes (`challenge`, `auth`, `authed`,
  `offer`, `answer`, `ice_restart`, `candidate`, `reject`, `pair_publish`, `pair_published`, `pair_lookup`,
  `pair_found`, `ping`, `pong`, `error`), capped at 192 KiB
  (`MR_SIG_MAX_JSON_BYTES = 196_608`). Legacy JSON `relay_data` / `payload_hex` is removed and
  returns `error` with `code: "unknown_type"`.
- **Binary frames (`WS_OP_BINARY = 0x2`):** compact `relay_data` carrier (fragmented frames are
  reassembled before dispatch):

```
client -> server:  tag: u8 (0x01) || dst_pub: [u8; 32] || payload: [u8; 0..=65536]
server -> client:  tag: u8 (0x01) || src_pub: [u8; 32] || payload: [u8; 0..=65536]
```

The server rejects unauthenticated binary frames (`error` `unauthenticated` + close), applies the
per-peer token-bucket rate limit, enforces the 64 KiB payload cap (`MR_SIG_MAX_RELAY_DATA = 65_536`,
total frame `<= 65_569` bytes), and always stamps `src_pub` from the sender's verified Ed25519 key.

### Protocol/ALPN on `offer` and pre-handshake `reject`

- **`offer`**: `{ type: "offer", to, sdp, protocol? }` — optional `protocol` is `1..=64` printable
  non-whitespace ASCII bytes (`0x21..=0x7e`, `MR_SIG_MAX_PROTOCOL_BYTES = 64`). Invalid values return
  `error` (`code: "invalid_message"`). Forwarded verbatim (with `from`/`to` stamped) both locally
  and across cluster `FwdJson`. Note that `p2p_conn` also binds a non-empty `protocol` into both
  the relay (`blood-p2p.v1.relay-id`) and direct DTLS (`blood-p2p.v1.dtls-bind`) Ed25519 identity
  signatures (`|| 0x00 || len:u8 || protocol`), so a relay rewriting `offer.protocol` fails closed
  with `CloseReason.IdentityMismatch` (`7`, non-retryable).
- **`reject`**: `{ type: "reject", to, reason, protocol? }` — lets a peer refuse an inbound `offer`
  pre-handshake with an exact numeric `CloseReason` code (`reason`: integer `0..=255`, matching
  `p2p_conn.CloseReason` `0..=14`; unknown future codes map to `Aborted` on receivers) and optional
  `protocol` (`1..=64` bytes, `0x21..=0x7e`). Forwarded with verified `from`/`to` both locally and
  across cluster `FwdJson`. Receivers only honor signaling `reject` pre-handshake.

### Pairing rendezvous (`pair_publish` / `pair_lookup`)

Two authenticated JSON signaling messages (see `docs/PAIRING.md` §7.1), sharing the per-peer
token-bucket rate limit:

- **`pair_publish`** (host -> relay): `{ type: "pair_publish", lookup_pub_hex, seq, status, peer_key_hex, ttl_secs, sig_hex }`
  - `status`: `"open"` (`0x01`), `"used"` (`0x02`), or `"closed"` (`0x03`).
  - `ttl_secs`: `>= 1`, clamped to `300` (`MR_PAIR_MAX_TTL_SECS`). `0` returns `error` (`invalid_message`).
  - `peer_key_hex` must match the authenticated sender (else `peer_mismatch`).
  - `sig_hex`: Ed25519 signature under `LookupKey.seed` over the 63-byte message
    `"blood-p2p.v1.pair-pub" || 0x00 || u64_be(seq) || status_byte || host_pub(32)`, strictly verified
    against `lookup_pub` (else `invalid_signature`).
  - Updates to a live record require `seq > prev_seq` (else `stale_seq`).
  - Bounded to `16_384` total records (`table_full`) and `16` per host peer key (`quota_exceeded`);
    expired entries are pruned lazily, on cap pressure, and every 10 s on timer ticks. Records
    survive host disconnect/reconnect until `ttl_secs` expires.
  - Replies `pair_published`: `{ type: "pair_published", lookup_pub_hex, seq, status, ttl_secs }`.
- **`pair_lookup`** (joiner -> relay): `{ type: "pair_lookup", lookup_pub_hex }`
  - Replies `pair_found`: `{ type: "pair_found", lookup_pub_hex, peer_key_hex, status, seq, sig_hex }`
    (preserving the host's signature for joiner verification), or `error` (`code: "not_found"`)
    when absent or expired.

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
- **Per-client TX cap:** 512 KiB total (`MRS_MAX_TX_BYTES`), with the last 64 KiB reserved for
  control/text/close frames. Whole outbound binary `relay_data` frames past 448 KiB
  (`MRS_MAX_DATA_TX_BYTES`) are dropped before writing so a flooding sender cannot disconnect a
  slow receiver.

### Server scaling & environment

- `MAX_CONNS`: maximum concurrent HTTP/WebSocket connections, validated `1..=1_048_576` (default
  `131_072`). Idle connections retain 0 heap bytes of RX/TX/fragment buffers.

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
| `0x01` | `Hello` | `version: u8 (1) \|\| node_id: [u8; 16] \|\| nonce: [u8; 32] \|\| adv_len: u8 (<= 64) \|\| adv: [u8; adv_len]` |
| `0x02` | `Auth` | `mac: [u8; 32]` |
| `0x03` | `Presence` | `present: u8 (0\|1) \|\| peer_key: [u8; 32] \|\| epoch: u64_be` |
| `0x04` | `Snapshot` | `count: u32_be (<= 4096) \|\| (peer_key: [u8; 32] \|\| epoch: u64_be) * count` |
| `0x05` | `FwdJson` | `from_key: [u8; 32] \|\| to_key: [u8; 32] \|\| json: [u8; 1..=196_608]` |
| `0x06` | `FwdBin` | `from_key: [u8; 32] \|\| to_key: [u8; 32] \|\| payload: [u8; 0..=65_536]` |
| `0x07` | `Ping` | empty |
| `0x08` | `Pong` | empty |
| `0x09` | `PairPub` | `lookup_pub: [u8; 32] \|\| host_pub: [u8; 32] \|\| seq: u64_be \|\| status: u8 (1..=3) \|\| ttl_secs: u16_be (>= 1) \|\| sig: [u8; 64]` (139 B) |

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
- **Buffers & keepalives:** 256 KiB RX cap and 10 MiB TX cap per link (data frames capped at 2 MiB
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