#!/usr/bin/env python3
"""Minimal local HTTP signaling bridge to test a real browser (Brave/Chrome/Safari) RTCPeerConnection against blood-mesh."""
import argparse, base64, http.server, json, subprocess, sys, threading, time

HTML = r"""<!doctype html>
<html><body style="background:#0b0b0b;color:#f2f2f2;font-family:monospace">
<pre id="log">starting...</pre>
<script>
const log = (m) => { document.getElementById('log').textContent += '\n' + m; console.log(m); };
async function run() {
  const pc = new RTCPeerConnection({ iceServers: [] });
  const dc = pc.createDataChannel('mesh', { ordered: true });
  dc.binaryType = 'arraybuffer';
  const received = [];
  dc.onopen = () => {
    log('DC_OPEN');
    dc.send(new TextEncoder().encode('hello-from-browser'));
    dc.send(new TextEncoder().encode('second-browser-frame'));
    const big = new Uint8Array(16384);
    for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
    dc.send(big);
  };
  dc.onmessage = async (ev) => {
    const buf = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new TextEncoder().encode(ev.data);
    received.push(buf.length);
    log('DC_RX len=' + buf.length);
    if (received.length >= 3) {
      await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: true, received }) });
    }
  };
  pc.oniceconnectionstatechange = () => log('ICE=' + pc.iceConnectionState);
  pc.onconnectionstatechange = () => log('PC=' + pc.connectionState);
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await new Promise((res) => {
    if (pc.iceGatheringState === 'complete') return res();
    pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') res(); };
    setTimeout(res, 1500);
  });
  const resp = await fetch('/offer', { method: 'POST', body: JSON.stringify({ sdp: pc.localDescription.sdp }) });
  const ans = await resp.json();
  log('GOT_ANSWER');
  await pc.setRemoteDescription({ type: 'answer', sdp: ans.sdp });
}
run().catch(async (e) => {
  log('ERR: ' + e);
  await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: false, err: String(e) }) });
});
</script></body></html>
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--answer-bin", required=True)
    ap.add_argument("--port", type=int, default=18765)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()
    state = {"done": threading.Event(), "result": None}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            self.wfile.write(HTML.encode())
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode())
            if self.path == "/offer":
                b64 = base64.b64encode(body["sdp"].encode()).decode()
                pa = subprocess.Popen(f"{args.answer_bin} --role answer --bind 127.0.0.1:0 --expect 3", shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
                state["proc"] = pa
                threading.Thread(target=lambda: [print("[mesh:err]", l.rstrip(), flush=True) for l in pa.stderr], daemon=True).start()
                pa.stdin.write("SDP:" + b64 + "\n"); pa.stdin.flush()
                line = pa.stdout.readline().strip()
                ans_sdp = base64.b64decode(line.removeprefix("SDP:")).decode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(json.dumps({"sdp": ans_sdp}).encode())
            elif self.path == "/done":
                state["result"] = body
                state["done"].set()
                self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"READY http://127.0.0.1:{args.port}/", flush=True)
    ok = state["done"].wait(args.timeout)
    srv.shutdown()
    if "proc" in state and state["proc"].poll() is None:
        state["proc"].wait(timeout=3)
    print("RESULT:", json.dumps(state["result"]), flush=True)
    sys.exit(0 if ok and state["result"] and state["result"].get("ok") else 1)

if __name__ == "__main__":
    main()