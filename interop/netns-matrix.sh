#!/usr/bin/env bash
# Real Linux kernel network-namespace NAT matrix (ported from n0-computer/iroh/tests/patchbay/nat.rs).
# Usage: sudo bash interop/netns-matrix.sh <offer_bin> <answer_bin>
set -euo pipefail
OFFER_BIN="${1:?offer binary required}"
ANSWER_BIN="${2:?answer binary required}"
ORCH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run-interop.py"

cleanup() {
  for ns in bm_wan bm_ra bm_rb bm_a bm_b; do
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap cleanup EXIT

run_cell() {
  local name="$1" nat_a="$2" nat_b="$3"
  cleanup
  echo "=== NETNS CELL: $name (offer=$nat_a, answer=$nat_b) ==="
  ip netns add bm_wan
  ip netns add bm_ra
  ip netns add bm_rb
  ip netns add bm_a
  ip netns add bm_b

  # WAN bridge connecting ra (198.51.100.1) and rb (198.51.100.2)
  ip netns exec bm_wan ip link add br0 type bridge
  ip netns exec bm_wan ip link set br0 up
  ip link add v_wa type veth peer name v_raw
  ip link add v_wb type veth peer name v_rbw
  ip link set v_wa netns bm_wan; ip link set v_wb netns bm_wan
  ip link set v_raw netns bm_ra; ip link set v_rbw netns bm_rb
  ip netns exec bm_wan ip link set v_wa master br0; ip netns exec bm_wan ip link set v_wa up
  ip netns exec bm_wan ip link set v_wb master br0; ip netns exec bm_wan ip link set v_wb up
  ip netns exec bm_ra ip addr add 198.51.100.1/24 dev v_raw; ip netns exec bm_ra ip link set v_raw up
  ip netns exec bm_rb ip addr add 198.51.100.2/24 dev v_rbw; ip netns exec bm_rb ip link set v_rbw up

  # LAN A (10.10.0.0/24) and LAN B (10.20.0.0/24)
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

  # Configure NAT / direct routing
  local bind_a="10.10.0.2:40001"
  local bind_b="10.20.0.2:40002"
  local extra_a="" extra_b=""
  if [[ "$nat_a" == "none" ]]; then
    ip netns exec bm_rb ip route add 10.10.0.0/24 via 198.51.100.1
  elif [[ "$nat_a" == "open" ]]; then
    ip netns exec bm_ra iptables -t nat -A POSTROUTING -o v_raw -j MASQUERADE
    extra_a="--srflx 198.51.100.1:40001"
  elif [[ "$nat_a" == "moderate" ]]; then
    ip netns exec bm_ra iptables -t nat -A POSTROUTING -o v_raw -j MASQUERADE
    ip netns exec bm_ra iptables -A FORWARD -i v_raw -o v_ral -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ip netns exec bm_ra iptables -A FORWARD -i v_raw -o v_ral -j DROP
    extra_a="--srflx 198.51.100.1:40001"
  elif [[ "$nat_a" == "strict" ]]; then
    ip netns exec bm_ra iptables -t nat -A POSTROUTING -o v_raw -p udp -j MASQUERADE --random-fully
    ip netns exec bm_ra iptables -A FORWARD -i v_raw -o v_ral -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ip netns exec bm_ra iptables -A FORWARD -i v_raw -o v_ral -j DROP
  fi
  if [[ "$nat_b" == "none" ]]; then
    ip netns exec bm_ra ip route add 10.20.0.0/24 via 198.51.100.2
  elif [[ "$nat_b" == "open" ]]; then
    ip netns exec bm_rb iptables -t nat -A POSTROUTING -o v_rbw -j MASQUERADE
    extra_b="--srflx 198.51.100.2:40002"
  elif [[ "$nat_b" == "moderate" ]]; then
    ip netns exec bm_rb iptables -t nat -A POSTROUTING -o v_rbw -j MASQUERADE
    ip netns exec bm_rb iptables -A FORWARD -i v_rbw -o v_rbl -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ip netns exec bm_rb iptables -A FORWARD -i v_rbw -o v_rbl -j DROP
    extra_b="--srflx 198.51.100.2:40002"
  elif [[ "$nat_b" == "strict" ]]; then
    ip netns exec bm_rb iptables -t nat -A POSTROUTING -o v_rbw -p udp -j MASQUERADE --random-fully
    ip netns exec bm_rb iptables -A FORWARD -i v_rbw -o v_rbl -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ip netns exec bm_rb iptables -A FORWARD -i v_rbw -o v_rbl -j DROP
  fi

  python3 "$ORCH" \
    --offer-cmd "ip netns exec bm_a $OFFER_BIN --role offer --bind $bind_a $extra_a" \
    --answer-cmd "ip netns exec bm_b $ANSWER_BIN --role answer --bind $bind_b $extra_b" \
    --timeout 15
}

run_cell "none_x_none" none none
run_cell "none_x_moderate" none moderate
run_cell "moderate_x_none" moderate none
run_cell "open_x_moderate" open moderate
run_cell "moderate_x_moderate" moderate moderate
run_cell "none_x_strict" none strict
run_cell "strict_x_none" strict none
echo "ALL_NETNS_CELLS_PASSED"