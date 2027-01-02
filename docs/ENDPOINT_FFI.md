# `bp_ep_*` — Sans-I/O Endpoint C / WASM FFI (ABI `3.1.0`, `0x00030100`)

`pkg/p2p_ffi_core/ep_*.blood` implements a shared, pure sans-I/O P2P client endpoint
(`EndpointCore`) exported as 26 `bp_ep_*` functions by both `pkg/p2p_ffi` (native AWS-LC)
and `pkg/p2p_ffi_wasm` (freestanding `wasm32-unknown-unknown`, 0 imports, `crypto.Unaudited`).
There are no sockets, threads, clocks, DNS lookups, or ambient RNG inside the FFI.

## Runtime symbol prefix (`--rt-prefix`)

- **Dynamic libraries (`cdylib`: `.so`, `.dylib`, `.dll`):** built **without** `--rt-prefix`,
  exporting `blood_thread_enter` / `blood_thread_leave` as expected by `sdk/ts/src/ffi.ts`
  and dynamic-loader callers (e.g. Desktop Rust).
- **Apple static archives (`BloodP2P.xcframework`):** built with `--staticlib --rt-prefix blood_p2p`
  (exporting `blood_p2p_thread_enter`) so multiple Blood static libraries can be linked into
  a single iOS/macOS app binary without duplicate runtime symbols.

## Exported symbols (26)

| Group | Symbols |
|---|---|
| Lifecycle & identity | `bp_ep_new`, `bp_ep_free`, `bp_ep_identity`, `bp_ep_reseed` |
| Config & network | `bp_ep_set_relays`, `bp_ep_set_local_addrs`, `bp_ep_refresh_network` |
| Host I/O ingress | `bp_ep_on_udp`, `bp_ep_on_ws_open`, `bp_ep_on_ws_text`, `bp_ep_on_ws_bin`, `bp_ep_on_ws_closed` |
| Connections | `bp_ep_connect`, `bp_ep_disconnect`, `bp_ep_conn_describe` |
| Streams | `bp_ep_stream_open`, `bp_ep_stream_send`, `bp_ep_stream_close`, `bp_ep_stream_reset`, `bp_ep_stream_credit` |
| Pairing | `bp_ep_pair_lookup`, `bp_ep_pair_start`, `bp_ep_pair_cancel` |
| Reactor | `bp_ep_tick`, `bp_ep_poll`, `bp_ep_next_deadline_ns` |

Every `[u8]` crosses C11 as `(const uint8_t *ptr, size_t len)` and `mut [u8]` as
`(uint8_t *ptr, size_t len)`. `relay_idx` is a generation-stamped `u32` (`(gen << 8) | url_idx`);
hosts key their active WebSocket map by `relay_idx`, and stale callbacks are ignored.

## Key invariants

- **Single WS per `(identity, relay_url)`:** `bp_ep_set_relays` strictly accepts `ws://` and
  `wss://` (no userinfo, fragment, whitespace/control bytes, or port 0), deduplicates by canonical
  URL, and keeps the active WS open when its canonical URL remains in the new list.
- **Strict v2 auth:** `challenge` is signed (`sig_alg: 1`) **only** in `AwaitingChallenge`;
  `authed` is accepted **only** in `AwaitingAuthed` with constant-time `peer_id_hex` and
  `RelayLimits` validation. `duplicate_login` and `auth_failed` transition to `Fatal` without
  auto-reconnect.
- **One active connection per `peer_id` (generation-stamped `conn_id`):** because `relay_data`,
  `answer`, and `ice_restart` carry only `peer_id` on the wire, at most one non-closed connection
  may exist per `peer_id`. A second dial with the same `(peer_id, protocol, raw_dc)` validates
  `expected_peer_id` and reuses the slot (`1` = `BP_EP_ALREADY_CONNECTED`, `0` = in-flight). A
  concurrent outbound dial with a different protocol/mode (or while pairing/draining) fails with
  `BP_ERR_BUSY` (`-3`) without disturbing the live connection; `bp_ep_pair_start` against an
  already-connected host emits `PAIR_FAILED` (`Conn`, `Busy`). Simultaneous same-protocol dials
  resolve glare lexicographically on `peer_id`, yielding in-place under the caller's existing
  `conn_id`. A fresh inbound same-protocol `offer` from a restarted peer (new SDP `o=` session ID
  or DTLS fingerprint) retires the stale connection locally (`DISCONNECTED`, `RemoteClose`) and
  admits the new session under a fresh `conn_id` (when `ALLOW_INBOUND` is enabled).
- **Streams & EOF ordering:** `remote_eof` is checked before `StreamReset` so a late reset never
  masks a clean EOF. Closed/reset stream entries are evicted immediately.
- **Bounded queues:** data actions (`UdpSend`, `WsSendBin`, `StreamData`) are capped by
  `BP_EP_CFG_MAX_OUT_QUEUE_BYTES` (default 8 MiB) and `BP_EP_CFG_MAX_OUT_QUEUE_ITEMS` (default
  4096); `bp_ep_stream_send` returns `BP_ERR_WOULD_BLOCK` (`-5`) when full. Control/lifecycle
  records have 1 MiB / 1024-item headroom and shed discardable data first.

## `bp_ep_poll` record format

Concatenated `[kind: u8][len: u32_le][payload: len bytes]*`. `sockaddr` is
`[4][ip:4][port:u16_be]` or `[6][ip:16][port:u16_be]`; `opt_sockaddr` is `[0]` or `sockaddr`.

| `kind` | Name | Payload |
|---|---|---|
| `1` | `WS_CONNECT` | `[relay_idx: u32_le][url: utf8]` |
| `2` | `WS_SEND_TEXT` | `[relay_idx: u32_le][json: utf8]` |
| `3` | `WS_SEND_BIN` | `[relay_idx: u32_le][bytes]` |
| `4` | `WS_CLOSE` | `[relay_idx: u32_le][code: u16_le]` |
| `5` | `UDP_SEND` | `[to: sockaddr][from: opt_sockaddr][bytes]` |
| `6` | `NEXT_WAKE` | `[deadline_ns: u64_le]` (`UINT64_MAX` = none; appended when changed) |
| `7` | `CONNECTED` | `[conn_id: u64_le][peer_id: 32][mode: u8][is_initiator: u8][proto_len: u16_le][proto: utf8]` |
| `8` | `DISCONNECTED` | `[conn_id: u64_le][peer_id: 32][reason: u8][retryable: u8][timed_out: u8]` |
| `9` | `PATH_CHANGED` | `[conn_id: u64_le][mode: u8][rtt_ms: u64_le]` |
| `10` | `STREAM_OPENED` | `[conn_id: u64_le][stream_id: u16_le]` |
| `11` | `STREAM_DATA` | `[conn_id: u64_le][stream_id: u16_le][bytes]` |
| `12` | `STREAM_EOF` | `[conn_id: u64_le][stream_id: u16_le]` |
| `13` | `STREAM_RESET` | `[conn_id: u64_le][stream_id: u16_le][code: u16_le]` |
| `14` | `PAIR_FOUND` | `[op_id: u64_le][lookup_id: 32][host_peer_id: 32][seq: u64_le][status: u8]` |
| `15` | `PAIR_DONE` | `[op_id: u64_le][host_peer_id: 32][enroll_resp_body: bytes]` |
| `16` | `PAIR_FAILED` | `[op_id: u64_le][err_code: u8][close_reason: u8]` |
| `17` | `RELAY_STATUS` | `[relay_idx: u32_le][state: u8][err_code: u8][url: utf8]` |
| `18` | `SRFLX_CHANGED` | `[addr: sockaddr]` |

`DISCONNECTED.reason` preserves exact `p2p_conn.CloseReason` codes (`0..=14`, including
`7=IdentityMismatch`, `9=Revoked`, `10=PolicyDenied`, `11=Transient`, `13=Busy`).
`RELAY_STATUS.state`: `0=Offline, 1=Connecting, 2=Authed, 3=Backoff, 4=Fatal`.
`RELAY_STATUS.err_code`: `0=None, 1=Disconnected, 2=Timeout, 3=InvalidAuthed, 4=AuthFailed, 5=DuplicateLogin, 6=Protocol`.
`PAIR_FAILED.err_code`: `1=NotFound, 2=Used, 3=Closed, 4=Auth, 5=Identity, 6=Timeout, 7=Cancelled, 8=Conn, 9=Protocol, 10=Relay`.

## `bp_ep_new` `cfg_tlv` tags

Tags `1..=18` (`BP_CFG_*`) set default per-connection config. Endpoint tags:
`100=MAX_CONNS (u32)`, `101=CONNECT_TIMEOUT_MS (u64)`, `102=STUN_TIMEOUT_MS (u64)`,
`103=STUN_REFRESH_MS (u64)`, `104=KEEPALIVE_MS (u64)`, `105=MIN_BACKOFF_MS (u64)`,
`106=MAX_BACKOFF_MS (u64)`, `107=ALLOW_INBOUND (u8)`, `109=MAX_OUT_QUEUE_BYTES (u64)`,
`110=MAX_OUT_QUEUE_ITEMS (u32)`, `111=PAIR_LOOKUP_TIMEOUT_MS (u64)`,
`112=PAIR_STEP_TIMEOUT_MS (u64)`, `113=RAW_DC (u8)`, `114=ACCEPT_CFG (same as bp_accept_new)`,
`115=RECONNECT (u8)`.
