#!/usr/bin/env bash
# Real Linux kernel network-namespace + nftables NAT matrix
# (ported from n0-computer/iroh/tests/patchbay/nat.rs using patchbay's @fullcone EIM ruleset).
# Usage: sudo bash interop/netns-matrix.sh <offer_bin> <answer_bin>
set -uo pipefail
OFFER_BIN="${1:?offer binary required}"
ANSWER_BIN="${2:?answer binary required}"
TIMEOUT_SECS="${NETNS_TIMEOUT:-10}"
ORCH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run-interop.py"

cleanup() {
  for ns in bm_wan bm_ia bm_ib bm_ra bm_rb bm_a bm_b; do
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap cleanup EXIT

apply_nft() {
  local ns="$1" mode="$2" wan_if="$3" wan_ip="$4"
  if [[ "$mode" == "open" ]]; then
    ip netns exec "$ns" nft -f - <<EOF
table ip nat {
    map fullcone { type inet_service : ipv4_addr . inet_service; flags dynamic,timeout; timeout 300s; size 65536; }
    chain prerouting { type nat hook prerouting priority dstnat; policy accept; iif "$wan_if" meta l4proto udp dnat to udp dport map @fullcone; }
    chain postrouting { type nat hook postrouting priority srcnat; policy accept; oif "$wan_if" meta l4proto udp update @fullcone { udp sport timeout 300s : ip saddr . udp sport }; oif "$wan_if" snat to $wan_ip; }
}
EOF
  elif [[ "$mode" == "moderate" ]]; then
    ip netns exec "$ns" nft -f - <<EOF
table ip nat {
    map fullcone { type inet_service : ipv4_addr . inet_service; flags dynamic,timeout; timeout 300s; size 65536; }
    chain prerouting { type nat hook prerouting priority dstnat; policy accept; iif "$wan_if" meta l4proto udp dnat to udp dport map @fullcone; }
    chain postrouting { type nat hook postrouting priority srcnat; policy accept; oif "$wan_if" meta l4proto udp update @fullcone { udp sport timeout 300s : ip saddr . udp sport }; oif "$wan_if" snat to $wan_ip; }
}
table ip filter {
    chain forward { type filter hook forward priority 0; policy accept; iif "$wan_if" ct state established,related accept; iif "$wan_if" drop; }
}
EOF
  elif [[ "$mode" == "strict" ]]; then
    ip netns exec "$ns" nft -f - <<EOF
table ip nat {
    chain prerouting { type nat hook prerouting priority dstnat; policy accept; }
    chain postrouting { type nat hook postrouting priority 100; policy accept; oif "$wan_if" masquerade random; }
}
table ip filter {
    chain forward { type filter hook forward priority 0; policy accept; iif "$wan_if" ct state established,related accept; iif "$wan_if" drop; }
}
EOF
  fi
}

PASSED=0
FAILED=0
FAIL_LIST=()

run_cell() {
  local na="$1" nb="$2" expect="${3:-pass}"
  local t="$TIMEOUT_SECS"
  if [[ "$expect" == "fail" ]]; then t=3; fi
  cleanup
  ip netns add bm_wan
  ip netns add bm_ra
  ip netns add bm_rb
  ip netns add bm_a
  ip netns add bm_b

  ip netns exec bm_wan ip link add br0 type bridge
  ip netns exec bm_wan ip link set br0 up
  ip netns exec bm_wan ip addr add 198.51.100.254/24 dev br0
  ip link add v_wa type veth peer name v_raw
  ip link add v_wb type veth peer name v_rbw
  ip link set v_wa netns bm_wan; ip link set v_wb netns bm_wan
  ip link set v_raw netns bm_ra; ip link set v_rbw netns bm_rb
  ip netns exec bm_wan ip link set v_wa master br0; ip netns exec bm_wan ip link set v_wa up
  ip netns exec bm_wan ip link set v_wb master br0; ip netns exec bm_wan ip link set v_wb up
  ip netns exec bm_ra ip addr add 198.51.100.1/24 dev v_raw; ip netns exec bm_ra ip link set v_raw up
  ip netns exec bm_rb ip addr add 198.51.100.2/24 dev v_rbw; ip netns exec bm_rb ip link set v_rbw up
  ip netns exec bm_ra ip route add default via 198.51.100.254
  ip netns exec bm_rb ip route add default via 198.51.100.254

  ip link add v_ral type veth peer name v_a
  ip link add v_rbl type veth peer name v_b
  ip link set v_ral netns bm_ra; ip link set v_a netns bm_a
  ip link set v_rbl netns bm_rb; ip link set v_b netns bm_b
  ip netns exec bm_ra ip addr add 10.10.0.1/24 dev v_ral; ip netns exec bm_ra ip link set v_ral up
  ip netns exec bm_rb ip addr add 10.20.0.1/24 dev v_rbl; ip netns exec bm_rb ip link set v_rbl up
  ip netns exec bm_a ip addr add 10.10.0.2/24 dev v_a; ip netns exec bm_a ip link set v_a up; ip netns exec bm_a ip link set lo up
  ip netns exec bm_b ip addr add 10.20.0.2/24 dev v_b; ip netns exec bm_b ip link set v_b up; ip netns exec bm_b ip link set lo up
  ip netns exec bm_a ip route add default via 10.10.0.1
  ip netns exec bm_b ip route add default via 10.20.0.1
  ip netns exec bm_ra sysctl -qw net.ipv4.ip_forward=1
  ip netns exec bm_rb sysctl -qw net.ipv4.ip_forward=1

  local ea="" eb=""
  if [[ "$na" == "none" ]]; then
    ip netns exec bm_rb ip route add 10.10.0.0/24 via 198.51.100.1
  else
    apply_nft bm_ra "$na" v_raw 198.51.100.1
  fi
  if [[ "$nb" == "none" ]]; then
    ip netns exec bm_ra ip route add 10.20.0.0/24 via 198.51.100.2
  else
    apply_nft bm_rb "$nb" v_rbw 198.51.100.2
  fi
  if [[ "$na" == "open" || "$na" == "moderate" ]]; then
    ea="--srflx 198.51.100.1:40001"
    ip netns exec bm_a python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.10.0.2",40001)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  fi
  if [[ "$nb" == "open" || "$nb" == "moderate" ]]; then
    eb="--srflx 198.51.100.2:40002"
    ip netns exec bm_b python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.20.0.2",40002)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  fi

  local out
  out=$(python3 "$ORCH" \
    --offer-cmd "ip netns exec bm_a $OFFER_BIN --role offer --bind 10.10.0.2:40001 $ea" \
    --answer-cmd "ip netns exec bm_b $ANSWER_BIN --role answer --bind 10.20.0.2:40002 $eb" \
    --timeout "$t" 2>&1)
  local got="fail"
  if echo "$out" | grep -q "PAIR_INTEROP_PASS"; then got="pass"; fi
  if [[ "$got" == "$expect" ]]; then
    echo "  PASS ${na}_x_${nb} (expected=$expect, got=$got)"
    PASSED=$((PASSED + 1))
  else
    echo "  FAIL ${na}_x_${nb} (expected=$expect, got=$got)"
    FAILED=$((FAILED + 1))
    FAIL_LIST+=("${na}_x_${nb}")
  fi
}

# All 13 direct-punchable cells of iroh's 4x4 NAT matrix
for pair in \
  "none none" "none open" "none moderate" "none strict" \
  "open none" "open open" "open moderate" "open strict" \
  "moderate none" "moderate open" "moderate moderate" \
  "strict none" "strict open"; do
  read -r a b <<< "$pair"
  run_cell "$a" "$b" pass
done

# Sanity check: strict x moderate, moderate x strict, strict x strict must NOT bypass NAT without relay
for pair in "moderate strict" "strict moderate" "strict strict"; do
  read -r a b <<< "$pair"
  run_cell "$a" "$b" fail
done

run_cgnat_cell() {
  cleanup
  for ns in bm_wan bm_ia bm_ib bm_ra bm_rb bm_a bm_b; do ip netns add "$ns"; done
  ip netns exec bm_wan ip link add br0 type bridge; ip netns exec bm_wan ip link set br0 up
  ip netns exec bm_wan ip addr add 198.51.100.254/24 dev br0
  ip link add v_wa type veth peer name v_iaw; ip link add v_wb type veth peer name v_ibw
  ip link set v_wa netns bm_wan; ip link set v_wb netns bm_wan; ip link set v_iaw netns bm_ia; ip link set v_ibw netns bm_ib
  ip netns exec bm_wan ip link set v_wa master br0; ip netns exec bm_wan ip link set v_wa up
  ip netns exec bm_wan ip link set v_wb master br0; ip netns exec bm_wan ip link set v_wb up
  ip netns exec bm_ia ip addr add 198.51.100.1/24 dev v_iaw; ip netns exec bm_ia ip link set v_iaw up
  ip netns exec bm_ib ip addr add 198.51.100.2/24 dev v_ibw; ip netns exec bm_ib ip link set v_ibw up
  ip netns exec bm_ia ip route add default via 198.51.100.254
  ip netns exec bm_ib ip route add default via 198.51.100.254
  # CGNAT ISP (100.64.x.0/24) -> Home router (moderate) -> LAN (10.x.0.0/24)
  ip link add v_ial type veth peer name v_raw; ip link add v_ibl type veth peer name v_rbw
  ip link set v_ial netns bm_ia; ip link set v_raw netns bm_ra; ip link set v_ibl netns bm_ib; ip link set v_rbw netns bm_rb
  ip netns exec bm_ia ip addr add 100.64.1.1/24 dev v_ial; ip netns exec bm_ia ip link set v_ial up
  ip netns exec bm_ib ip addr add 100.64.2.1/24 dev v_ibl; ip netns exec bm_ib ip link set v_ibl up
  ip netns exec bm_ra ip addr add 100.64.1.2/24 dev v_raw; ip netns exec bm_ra ip link set v_raw up
  ip netns exec bm_rb ip addr add 100.64.2.2/24 dev v_rbw; ip netns exec bm_rb ip link set v_rbw up
  ip netns exec bm_ra ip route add default via 100.64.1.1
  ip netns exec bm_rb ip route add default via 100.64.2.1
  ip link add v_ral type veth peer name v_a; ip link add v_rbl type veth peer name v_b
  ip link set v_ral netns bm_ra; ip link set v_a netns bm_a; ip link set v_rbl netns bm_rb; ip link set v_b netns bm_b
  ip netns exec bm_ra ip addr add 10.10.0.1/24 dev v_ral; ip netns exec bm_ra ip link set v_ral up
  ip netns exec bm_rb ip addr add 10.20.0.1/24 dev v_rbl; ip netns exec bm_rb ip link set v_rbl up
  ip netns exec bm_a ip addr add 10.10.0.2/24 dev v_a; ip netns exec bm_a ip link set v_a up; ip netns exec bm_a ip link set lo up
  ip netns exec bm_b ip addr add 10.20.0.2/24 dev v_b; ip netns exec bm_b ip link set v_b up; ip netns exec bm_b ip link set lo up
  ip netns exec bm_a ip route add default via 10.10.0.1
  ip netns exec bm_b ip route add default via 10.20.0.1
  for ns in bm_ia bm_ib bm_ra bm_rb; do ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1; done
  apply_nft bm_ia open v_iaw 198.51.100.1
  apply_nft bm_ib open v_ibw 198.51.100.2
  apply_nft bm_ra moderate v_raw 100.64.1.2
  apply_nft bm_rb moderate v_rbw 100.64.2.2
  ip netns exec bm_a python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.10.0.2",40001)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  ip netns exec bm_b python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.20.0.2",40002)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  local out
  out=$(python3 "$ORCH"     --offer-cmd "ip netns exec bm_a $OFFER_BIN --role offer --bind 10.10.0.2:40001 --srflx 198.51.100.1:40001"     --answer-cmd "ip netns exec bm_b $ANSWER_BIN --role answer --bind 10.20.0.2:40002 --srflx 198.51.100.2:40002"     --timeout "$TIMEOUT_SECS" 2>&1)
  if echo "$out" | grep -q "PAIR_INTEROP_PASS"; then
    echo "  PASS cgnat_x_cgnat (expected=pass, got=pass)"; PASSED=$((PASSED + 1))
  else
    echo "  FAIL cgnat_x_cgnat (expected=pass, got=fail)"; FAILED=$((FAILED + 1)); FAIL_LIST+=("cgnat_x_cgnat")
  fi
}

run_hairpin_cell() {
  cleanup
  for ns in bm_wan bm_ra bm_a bm_b; do ip netns add "$ns"; done
  ip link add v_wa type veth peer name v_raw
  ip link set v_wa netns bm_wan; ip link set v_raw netns bm_ra
  ip netns exec bm_wan ip addr add 198.51.100.254/24 dev v_wa; ip netns exec bm_wan ip link set v_wa up
  ip netns exec bm_ra ip addr add 198.51.100.1/24 dev v_raw; ip netns exec bm_ra ip link set v_raw up
  ip netns exec bm_ra ip route add default via 198.51.100.254
  # Isolate two peer subnets behind one hairpinning NAT so direct LAN-to-LAN host routing is blocked
  ip link add v_la type veth peer name v_a; ip link add v_lb type veth peer name v_b
  ip link set v_la netns bm_ra; ip link set v_a netns bm_a; ip link set v_lb netns bm_ra; ip link set v_b netns bm_b
  ip netns exec bm_ra ip addr add 10.10.1.1/24 dev v_la; ip netns exec bm_ra ip link set v_la up
  ip netns exec bm_ra ip addr add 10.10.2.1/24 dev v_lb; ip netns exec bm_ra ip link set v_lb up
  ip netns exec bm_a ip addr add 10.10.1.2/24 dev v_a; ip netns exec bm_a ip link set v_a up; ip netns exec bm_a ip link set lo up
  ip netns exec bm_b ip addr add 10.10.2.2/24 dev v_b; ip netns exec bm_b ip link set v_b up; ip netns exec bm_b ip link set lo up
  ip netns exec bm_a ip route add default via 10.10.1.1
  ip netns exec bm_b ip route add default via 10.10.2.1
  ip netns exec bm_ra sysctl -qw net.ipv4.ip_forward=1
  ip netns exec bm_ra nft -f - <<'EOF'
table ip nat {
    map fullcone { type inet_service : ipv4_addr . inet_service; flags dynamic,timeout; timeout 300s; size 65536; }
    chain prerouting { type nat hook prerouting priority dstnat; policy accept; ip daddr 198.51.100.1 meta l4proto udp dnat to udp dport map @fullcone; }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ct status dnat masquerade
        oif "v_raw" meta l4proto udp update @fullcone { udp sport timeout 300s : ip saddr . udp sport }
        oif "v_raw" snat to 198.51.100.1
    }
}
table ip filter {
    chain forward {
        type filter hook forward priority 0; policy accept;
        ct status dnat accept
        ct state established,related accept
        iif "v_la" oif "v_lb" drop
        iif "v_lb" oif "v_la" drop
    }
}
EOF
  ip netns exec bm_a python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.10.1.2",40001)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  ip netns exec bm_b python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.10.2.2",40002)); s.sendto(b"x",("198.51.100.254",3478)); s.close()'
  local out
  out=$(python3 "$ORCH"     --offer-cmd "ip netns exec bm_a $OFFER_BIN --role offer --bind 10.10.1.2:40001 --srflx 198.51.100.1:40001"     --answer-cmd "ip netns exec bm_b $ANSWER_BIN --role answer --bind 10.10.2.2:40002 --srflx 198.51.100.1:40002"     --timeout "$TIMEOUT_SECS" 2>&1)
  if echo "$out" | grep -q "PAIR_INTEROP_PASS"; then
    echo "  PASS hairpin_same_nat (expected=pass, got=pass)"; PASSED=$((PASSED + 1))
  else
    echo "  FAIL hairpin_same_nat (expected=pass, got=fail)"; FAILED=$((FAILED + 1)); FAIL_LIST+=("hairpin_same_nat")
  fi
}

run_cgnat_cell
run_hairpin_cell

echo "SUMMARY passed=$PASSED failed=$FAILED${FAIL_LIST[*]:+ failures=${FAIL_LIST[*]}}"
[[ "$FAILED" -eq 0 ]]