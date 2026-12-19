#!/usr/bin/env python3
"""Deterministic Gilbert-Elliott bursty-loss + RTT + jitter + MTU UDP impairment proxy."""
import argparse, heapq, random, select, socket, sys, time

RUNGS = [
    ("broadband",   16,  0,  0.1,  1),
    ("wifi_4g",     40, 12,  1.0,  6),
    ("cong_4g",     90, 15,  2.0,  8),
    ("weak_3g",    200, 30,  3.0, 10),
    ("poor_cell",  300, 40,  5.0, 12),
    ("edge",       450, 60,  8.0, 20),
    ("satellite",  600, 40,  1.5,  6),
    ("severe",     450, 80, 12.0, 25),
    ("collapse",   800,150, 25.0, 40),
]

class GeLink:
    def __init__(self, rtt_ms, jitter_ms, loss_pct, burst, mtu, seed):
        self.rng = random.Random(seed)
        self.one_way = rtt_ms / 2000.0
        self.jitter = jitter_ms / 2000.0
        self.mtu = mtu
        self.bad = False
        if loss_pct <= 0:
            self.p_gb, self.p_bg = 0.0, 1.0
        else:
            p = loss_pct / 100.0
            self.p_bg = min(1.0, 1.0 / max(1.0, burst))
            self.p_gb = min(1.0, self.p_bg * p / max(1e-6, 1.0 - p))
        self.sent = 0
        self.dropped = 0

    def maybe_delay(self, size):
        self.sent += 1
        if self.mtu > 0 and size > self.mtu:
            self.dropped += 1
            return None
        if self.bad:
            if self.rng.random() < self.p_bg:
                self.bad = False
        else:
            if self.rng.random() < self.p_gb:
                self.bad = True
        if self.bad:
            self.dropped += 1
            return None
        d = max(0.0, self.one_way + self.rng.uniform(-self.jitter, self.jitter))
        return d

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen-a", default="127.0.0.1:41001")
    ap.add_argument("--target-b", default="127.0.0.1:40002")
    ap.add_argument("--rung", type=int, default=1)
    ap.add_argument("--mtu", type=int, default=1200)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    name, rtt, jit, loss, burst = RUNGS[args.rung]
    lh, lp = args.listen_a.rsplit(":", 1)
    th, tp = args.target_b.rsplit(":", 1)
    target_b = (th, int(tp))
    sa = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sa.bind((lh, int(lp))); sa.setblocking(False)
    sb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sb.bind(("127.0.0.1", 0)); sb.setblocking(False)
    peer_a = None
    fwd = GeLink(rtt, jit, loss, burst, args.mtu, args.seed)
    rev = GeLink(rtt, jit, loss, burst, args.mtu, args.seed ^ 0x9e3779b9)
    q = []
    seq = 0
    print(f"PROXY_READY rung={args.rung}({name}) listen={sa.getsockname()} -> {target_b}", flush=True)
    while True:
        now = time.monotonic()
        while q and q[0][0] <= now:
            _, _, sock, dst, data = heapq.heappop(q)
            try: sock.sendto(data, dst)
            except OSError: pass
        timeout = min(0.01, max(0.0, q[0][0] - now)) if q else 0.05
        rd, _, _ = select.select([sa, sb], [], [], timeout)
        now = time.monotonic()
        for s in rd:
            try: data, src = s.recvfrom(65535)
            except OSError: continue
            if s is sa:
                peer_a = src
                d = fwd.maybe_delay(len(data))
                if d is not None:
                    seq += 1; heapq.heappush(q, (now + d, seq, sb, target_b, data))
            elif peer_a is not None:
                d = rev.maybe_delay(len(data))
                if d is not None:
                    seq += 1; heapq.heappush(q, (now + d, seq, sa, peer_a, data))

if __name__ == "__main__":
    main()