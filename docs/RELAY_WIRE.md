# `p2p-relay` Wire Formats

## 1. WebSocket client protocol (`/` or `/ws`, RFC 6455)

- **Text frames (`WS_OP_TEXT = 0x1`):** JSON signaling envelopes (`challenge`, `auth`, `authed`,
  `offer`, `answer`, `ice_restart`, `candidate`, `ping`, `pong`, `error`), capped at 192 KiB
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

- On `Auth`, each node sends a `Snapshot` of its authenticated local peers (chunked at 1024 entries).
- Local auth/disconnect events broadcast `Presence` deltas carrying a Lamport `epoch` (floored to
  Unix ms on startup). Ties break on `(epoch, node_id)`. A newer remote `Presence` kicks a stale
  local session (`duplicate_login`) without emitting a `Gone`. A `Gone` removes a remote route only
  if it comes from the owning `node_id` with `epoch >= cur.epoch`.
- **Strict 1-hop:** `FwdJson` and `FwdBin` received from a cluster link are delivered to a locally
  connected peer only and are never re-forwarded to another cluster link. `FwdJson` re-validates
  `type` (`offer`, `answer`, `ice_restart`, `candidate`) and re-stamps `from`/`to` from the envelope.
- **Buffers & keepalives:** 256 KiB RX cap and 2 MiB TX cap per link (top 256 KiB reserved for
  control frames; data frames drop on overflow, control overflow closes the link). `Ping` every
  15 s of TX idleness; 45 s RX idle timeout.

### Environment & Inferno discovery

- `CLUSTER_BIND_ADDR`: `ip:port` to bind. Defaults to `${INFERNO_MESH_IP}:7946` when
  `INFERNO_MESH_IP` is set; clustering is disabled when both are unset.
- `CLUSTER_SECRET`: required 64-char hex (32 bytes) whenever clustering is enabled (fails closed).
- `CLUSTER_PEERS`: optional comma-separated `ip:port` static peers (non-zero port).
- `CLUSTER_PEERS_FILE`: optional `addn-hosts` file path. Defaults to `/run/inferno/peers.hosts`
  when `INFERNO_MESH_IP` is set, refreshed every 10 s for `global.${INFERNO_APP:-p2p-relay}.app.internal`
  (excluding self). Reconnects use exponential backoff from 250 ms to 30 s.