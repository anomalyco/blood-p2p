# iroh Patchbay Scenarios & Reliability Matrix

Ported from `n0-computer/iroh/tests/patchbay/` to run `blood-mesh` (and `iroh` head-to-head)
in both our pure `caps: []` deterministic NAT/WAN simulator (`pkg/mesh_verify`) and real
Linux kernel network namespaces (`ip netns` + `tc netem` + `iptables` / `n0-computer/patchbay`).

## 1. 4×4 NAT Matrix (`nat.rs`) + Extensions
| Server \ Client | None | Open (EIM/EIF) | Moderate (EIM/APDF) | Strict (EDM/APDF) |
|---|---|---|---|---|
| **None** | Direct | Direct | Direct | Direct |
| **Open** | Direct | Direct | Direct | Direct |
| **Moderate** | Direct | Direct | Direct | Relay/TURN (`#[ignore]` in iroh) |
| **Strict** | Direct | Direct | Relay/TURN (`#[ignore]` in iroh) | Relay/TURN (`#[ignore]` in iroh) |

Additional adversarial cells tested in `pkg/mesh_verify`:
- `Hairpin` (both peers behind same hairpinning NAT)
- `DoubleNAT / CGNAT` (two-hop NAT translation)
- `SymmetricDelta1` (EDM with sequential +1 port allocation)
- `FirewallUdpBlocked` (UDP 100% dropped -> WS relay fallback)
- `IPv6Only` (direct IPv6, zero IPv4)
- `DualStack` (IPv4 + IPv6 Happy Eyeballs, no v4↔v6 cross-pairing)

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

## 3. Relay & Reconnect (`relay.rs`)
- Pin connection to relay (`Strict × Strict`), break one peer's access link, restore -> reconnects cleanly.
- Kill/restart relay server -> reconnects cleanly with zero duplicate/lost frames once healed.
- Single-family IPv4-only and IPv6-only relay access.

## 4. Uplink Switch (`switch-uplink.rs`)
- Replug client or server from router A to router B (v4, v6, dual-stack) -> ICE restart establishes new direct path, zero lost/dup/reordered frames across switch.

## 5. Network Switch Without WAN (`network-switch-no-wan.rs`, iroh #4588)
- Switch local networks **twice** with no relay/WAN -> advertises new address, stops advertising stale old address, keeps working after second switch.

## 6. Direct-Only Stream Affinity (`stream-affinity.rs`)
- Two links: relay-only (UDP blocked) + LAN direct-only. Connect over relay, upgrade to direct, drop LAN link -> stream pauses/falls back cleanly, resumes/upgrades again on LAN restore without corruption.