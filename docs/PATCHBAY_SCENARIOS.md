# iroh Patchbay Scenarios & Reliability Matrix

Ported from `n0-computer/iroh/tests/patchbay/` to run `blood-p2p` (and `iroh` 1.7 head-to-head)
in both our pure `caps: []` deterministic NAT/WAN simulator (`pkg/p2p_verify`) and real
Linux kernel network namespaces (`interop/patchbay-runner`, built on `n0-computer/patchbay` 0.8 +
`nftables` + `tc netem`).

## 1. 4×4 NAT Matrix (`nat.rs`) + Extensions
| Server \ Client | None | Open (EIM/EIF) | Moderate (EIM/APDF) | Strict (EDM/APDF) |
|---|---|---|---|---|
| **None** | Direct | Direct | Direct | Direct |
| **Open** | Direct | Direct | Direct | Direct |
| **Moderate** | Direct | Direct | Direct | Relay/TURN (`#[ignore]` in iroh) |
| **Strict** | Direct | Direct | Relay/TURN (`#[ignore]` in iroh) | Relay/TURN (`#[ignore]` in iroh) |

Additional adversarial cells tested in `pkg/p2p_verify` and `interop/patchbay-runner`:
- `Hairpin` (both peers behind same hairpinning NAT; host candidates stripped in `patchbay-runner`)
- `DoubleNAT / CGNAT` (two-hop NAT translation)
- `SymmetricDelta1` (EDM with sequential +1 port allocation, `pkg/p2p_verify`)
- `FirewallUdpBlocked` (UDP dropped except DNS 53 -> TCP/443 relay fallback)
- `IPv6Only` (direct IPv6, zero IPv4; `pkg/p2p_verify`, and `--ipv6` scaffold in `patchbay-runner`)
- `DualStack` (IPv4 + IPv6 Happy Eyeballs, no v4↔v6 cross-pairing, `pkg/p2p_verify`)

## 2. 9-Rung Degradation Ladder (`degrade.rs`, Moderate × Moderate, Gilbert-Elliott bursty loss)
| Rung | Profile | Rate | RTT | Jitter | Loss % | Mean Burst (pkts) |
|---|---|---:|---:|---:|---:|---:|
| 0 | Clean broadband | 100 Mbit | 16 ms | 0 ms | 0.1% | 1 |
| 1 | Wi-Fi / 4G | 25 Mbit | 40 ms | 12 ms | 1.0% | 6 |
| 2 | Congested 4G | 8 Mbit | 90 ms | 15 ms | 2.0% | 8 |
| 3 | Weak 3G | 3 Mbit | 200 ms | 30 ms | 3.0% | 10 |
| 4 | Poor cellular | 1.5 Mbit | 300 ms | 40 ms | 5.0% | 12 |
| 5 | Edge / crowded | 800 kbit | 450 ms | 60 ms | 8.0% | 20 |
| 6 | Satellite (GEO) | 25 Mbit | 600 ms | 40 ms | 1.5% | 6 |
| 7 | Severe fade / bloat | 500 kbit | 450 ms | 80 ms | 12.0% | 25 |
| 8 | Extreme collapse | 256 kbit | 800 ms | 150 ms | 25.0% | 40 |

`interop/patchbay-runner` runs rungs 0–6 (requiring direct on rungs 0–3 and allowing relay fallback
on rungs 4–6) with `--idle-timeout-ms 75000` so the 30 s default idle timeout does not close peers
mid-wait during a 20-packet Gilbert-Elliott loss burst (`wait_direct` 20 s + `recv_wait` 35 s).

## 3. Relay & Reconnect (`relay.rs`)
- Pin connection to relay (`Strict × Strict`), break one peer's access link, restore -> reconnects cleanly.
- Kill/restart relay server -> reconnects cleanly with zero duplicate/lost frames once healed.
- Runtime relay swap (`r1 -> r2`) -> fresh ephemeral handshake and lossless delivery.
- Single-family IPv4-only and IPv6-only relay access.

## 4. Uplink Switch (`switch-uplink.rs`)
- Replug client or server from router A to router B (v4, v6, dual-stack) -> ICE restart establishes new direct path, zero lost/dup/reordered frames across switch.

## 5. Network Switch Without WAN (`network-switch-no-wan.rs`, iroh #4588)
- Switch local networks **twice** with no relay/WAN -> advertises new address, stops advertising stale old address, keeps working after second switch.

## 6. Direct-Only Stream Affinity (`stream-affinity.rs`)
- Two links: relay-only (UDP blocked) + LAN direct-only. Connect over relay, upgrade to direct, drop LAN link -> stream pauses/falls back cleanly, resumes/upgrades again on LAN restore without corruption.

## 7. Extended Scenarios (`--suite extended`, included in `--suite all`)
- `ext_cgnat_short_udp_timeout`: two-hop CGNAT with `udp_timeout = 8s` and `udp_stream_timeout = 8s` on both ISP and home routers. Connects direct, stays idle for 11 s (relying on `p2p_conn`'s 5 s keepalive probes), and verifies bidirectional traffic still flows direct with zero failovers.
- `ext_firewall_443_only`: both peers behind `Moderate` NAT with unsolicited inbound blocked, **all** outbound UDP blocked (including 53), and outbound TCP restricted strictly to port 443 (verified by probing a blocked listener on 4430). Peers still have STUN configured and fall back to the TCP/443 relay.
- `ext_mtu_1280_cellular`: both routers and devices clamped to MTU 1280 with ICMP fragmentation-needed blocked (PMTU blackhole). Exchanges 16 KiB and 32 KiB payloads bidirectionally over the direct path (exercising DTLS 1200 B MTU and SCTP fragmentation).

## 8. IPv6 / NAT64 Scaffold (`--ipv6`, opt-in)
Gated behind `--ipv6` (or `--suite ipv6`) until IPv6 UDP lands in `p2p_io`:
- `ipv6_direct_v6only`: both peers and STUN on `IpSupport::V6Only` routers with `Firewall::BlockInbound`.
- `ipv6_nat64_v6_to_v4`: IPv6-only client behind `NatV6Mode::Nat64` (`64:ff9b::/96`) reaching an IPv4-only server and DC.

## 9. Head-to-Head `blood-p2p` vs `iroh` 1.7 (`--compare-iroh`)
`iroh` 1.7 and `iroh-relay` 1.7 sit behind the optional `iroh-compare` Cargo feature so the default
`patchbay-runner` build stays fast. `iroh` endpoints use `presets::Minimal` and a local
in-namespace `iroh-relay` (HTTPS + QUIC address discovery, self-signed cert) — no traffic ever
leaves the lab or hits public n0 relays/DNS.

```sh
cargo build --manifest-path interop/patchbay-runner/Cargo.toml --release --features iroh-compare
./interop/patchbay-runner/target/release/patchbay-runner \
  --bin .build/p2p-peer \
  --suite nat,relay,switch,degrade,extended,bench \
  --compare-iroh \
  --gate-parity \
  --json .build/iroh-parity.json
```

Flags:
- `--compare-iroh`: run `iroh` 1.7 on the same `nat`, `relay` (UDP-blocked), `switch`, `degrade`, `extended`, and `bench` topologies and print a side-by-side table.
- `--gate-parity`: exit non-zero if `blood-p2p` fails any scenario that `iroh` passes.
- `--json PATH`: write structured results and comparison rows to `PATH` (or `-` for stdout).
- `--filter SUBSTR`: run only scenarios whose name contains `SUBSTR`.

Automated in `.github/workflows/iroh-parity.yml` (`workflow_dispatch`, weekly schedule, and PRs
touching `interop/patchbay-runner/**` or `pkg/p2p_{conn,ice,dtls,sctp,stun,io}/**`).
