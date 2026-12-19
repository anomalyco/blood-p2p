#!/usr/bin/env python3
"""Wire two SDP stdin/stdout WebRTC peers (blood-mesh or str0m-peer) together over live UDP."""
import argparse, subprocess, sys, threading, time

def read_sdp(proc, label, timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"{label} exited before emitting SDP")
        line = line.strip()
        if line.startswith("SDP:"):
            return line
        print(f"[{label}:out] {line}", flush=True)
    raise TimeoutError(f"{label} timed out waiting for SDP")

def pump_stderr(proc, label):
    for line in proc.stderr:
        print(f"[{label}:err] {line.rstrip()}", flush=True)

def pump_stdout(proc, label, ok_flag):
    for line in proc.stdout:
        s = line.strip()
        print(f"[{label}:out] {s}", flush=True)
        if "INTEROP_OK" in s:
            ok_flag.append(s)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offer-cmd", required=True)
    ap.add_argument("--answer-cmd", required=True)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    po = subprocess.Popen(args.offer_cmd, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    pa = subprocess.Popen(args.answer_cmd, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    to_e = threading.Thread(target=pump_stderr, args=(po, "offer"), daemon=True); to_e.start()
    ta_e = threading.Thread(target=pump_stderr, args=(pa, "answer"), daemon=True); ta_e.start()

    try:
        offer_sdp = read_sdp(po, "offer", timeout=args.timeout)
        print(f"[orch] forwarded offer ({len(offer_sdp)} chars)", flush=True)
        pa.stdin.write(offer_sdp + "\n"); pa.stdin.flush()

        answer_sdp = read_sdp(pa, "answer", timeout=args.timeout)
        print(f"[orch] forwarded answer ({len(answer_sdp)} chars)", flush=True)
        po.stdin.write(answer_sdp + "\n"); po.stdin.flush()

        ok_o, ok_a = [], []
        to_o = threading.Thread(target=pump_stdout, args=(po, "offer", ok_o), daemon=True); to_o.start()
        ta_o = threading.Thread(target=pump_stdout, args=(pa, "answer", ok_a), daemon=True); ta_o.start()

        rc_o = po.wait(timeout=args.timeout)
        rc_a = pa.wait(timeout=args.timeout)
        to_o.join(1); ta_o.join(1); to_e.join(0.5); ta_e.join(0.5)
        if rc_o == 0 and rc_a == 0 and ok_o and ok_a:
            print("PAIR_INTEROP_PASS", flush=True)
            return 0
        print(f"PAIR_INTEROP_FAIL rc_o={rc_o} rc_a={rc_a} ok_o={ok_o} ok_a={ok_a}", flush=True)
        return 1
    finally:
        for p in (po, pa):
            if p.poll() is None:
                p.kill()

if __name__ == "__main__":
    sys.exit(main())