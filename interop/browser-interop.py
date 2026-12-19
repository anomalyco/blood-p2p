#!/usr/bin/env python3
"""Minimal local HTTP signaling bridge to test a real browser RTCPeerConnection against blood-mesh."""
import argparse, base64, http.server, json, subprocess, sys, threading

def make_html(mode):
    if mode == "browser-offer":
        return r"""<!doctype html>
<html><body style="background:#0b0b0b;color:#f2f2f2;font-family:monospace">
<pre id="log">starting browser-offer...</pre>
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
      await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: true, mode: 'browser-offer', received }) });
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
  await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: false, mode: 'browser-offer', err: String(e) }) });
});
</script></body></html>
"""
    else:
        return r"""<!doctype html>
<html><body style="background:#0b0b0b;color:#f2f2f2;font-family:monospace">
<pre id="log">starting mesh-offer...</pre>
<script>
const log = (m) => { document.getElementById('log').textContent += '\n' + m; console.log(m); };
async function run() {
  const pc = new RTCPeerConnection({ iceServers: [] });
  const received = [];
  pc.ondatachannel = (ev) => {
    const dc = ev.channel;
    dc.binaryType = 'arraybuffer';
    log('ON_DC label=' + dc.label);
    dc.onmessage = async (m) => {
      const buf = m.data instanceof ArrayBuffer ? new Uint8Array(m.data) : new TextEncoder().encode(m.data);
      received.push(buf.length);
      log('DC_RX len=' + buf.length);
      dc.send(buf);
      if (received.length >= 3) {
        setTimeout(async () => {
          await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: true, mode: 'mesh-offer', label: dc.label, received }) });
        }, 300);
      }
    };
  };
  pc.oniceconnectionstatechange = () => log('ICE=' + pc.iceConnectionState);
  pc.onconnectionstatechange = () => log('PC=' + pc.connectionState);
  const resp = await fetch('/get-offer');
  const off = await resp.json();
  log('GOT_OFFER');
  await pc.setRemoteDescription({ type: 'offer', sdp: off.sdp });
  const ans = await pc.createAnswer();
  await pc.setLocalDescription(ans);
  await new Promise((res) => {
    if (pc.iceGatheringState === 'complete') return res();
    pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') res(); };
    setTimeout(res, 1500);
  });
  const cands = pc.localDescription.sdp.split('\n').filter(l => l.startsWith('a=candidate:'));
  log('LOCAL_CANDS=' + cands.length + ' mdns=' + cands.filter(c => c.includes('.local')).length);
  await fetch('/answer', { method: 'POST', body: JSON.stringify({ sdp: pc.localDescription.sdp, cands: cands.length, mdns: cands.filter(c => c.includes('.local')).length }) });
}
run().catch(async (e) => {
  log('ERR: ' + e);
  await fetch('/done', { method: 'POST', body: JSON.stringify({ ok: false, mode: 'mesh-offer', err: String(e) }) });
});
</script></body></html>
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mesh-bin", "--answer-bin", dest="mesh_bin", required=True)
    ap.add_argument("--mode", choices=["browser-offer", "mesh-offer"], default="browser-offer")
    ap.add_argument("--bind", default="127.0.0.1:0")
    ap.add_argument("--cookie", action="store_true")
    ap.add_argument("--port", type=int, default=18765)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()
    state = {"done": threading.Event(), "result": None, "mesh_ok": False, "cands_info": None}
    html = make_html(args.mode).encode()
    cookie_flag = " --cookie" if args.cookie else ""

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path == "/get-offer":
                po = subprocess.Popen(
                    f"{args.mesh_bin} --role offer --bind {args.bind} --expect 3{cookie_flag}",
                    shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
                )
                state["proc"] = po
                threading.Thread(target=lambda: [print("[mesh:err]", l.rstrip(), flush=True) for l in po.stderr], daemon=True).start()
                line = po.stdout.readline().strip()
                off_sdp = base64.b64decode(line.removeprefix("SDP:")).decode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(json.dumps({"sdp": off_sdp}).encode())
                def watch_out():
                    for l in po.stdout:
                        print("[mesh:out]", l.strip(), flush=True)
                        if "INTEROP_OK" in l:
                            state["mesh_ok"] = True
                threading.Thread(target=watch_out, daemon=True).start()
                return
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode())
            if self.path == "/offer":
                cands = [l for l in body["sdp"].splitlines() if l.startswith("a=candidate:")]
                state["cands_info"] = {"cands": len(cands), "mdns": sum(".local" in c for c in cands)}
                print("[bridge] browser offer cands:", state["cands_info"], flush=True)
                b64 = base64.b64encode(body["sdp"].encode()).decode()
                pa = subprocess.Popen(
                    f"{args.mesh_bin} --role answer --bind {args.bind} --expect 3{cookie_flag}",
                    shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
                )
                state["proc"] = pa
                threading.Thread(target=lambda: [print("[mesh:err]", l.rstrip(), flush=True) for l in pa.stderr], daemon=True).start()
                pa.stdin.write("SDP:" + b64 + "\n"); pa.stdin.flush()
                line = pa.stdout.readline().strip()
                ans_sdp = base64.b64decode(line.removeprefix("SDP:")).decode()
                def watch_out():
                    for l in pa.stdout:
                        print("[mesh:out]", l.strip(), flush=True)
                        if "INTEROP_OK" in l:
                            state["mesh_ok"] = True
                threading.Thread(target=watch_out, daemon=True).start()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(json.dumps({"sdp": ans_sdp}).encode())
            elif self.path == "/answer":
                state["cands_info"] = {"cands": body.get("cands"), "mdns": body.get("mdns")}
                print("[bridge] browser answer cands:", state["cands_info"], flush=True)
                b64 = base64.b64encode(body["sdp"].encode()).decode()
                po = state["proc"]
                po.stdin.write("SDP:" + b64 + "\n"); po.stdin.flush()
                self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
            elif self.path == "/done":
                state["result"] = body
                state["done"].set()
                self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"READY mode={args.mode} http://127.0.0.1:{args.port}/", flush=True)
    ok = state["done"].wait(args.timeout)
    srv.shutdown()
    if "proc" in state and state["proc"].poll() is None:
        try: state["proc"].wait(timeout=4)
        except subprocess.TimeoutExpired: state["proc"].kill()
    print("RESULT:", json.dumps(state["result"]), "mesh_ok=", state["mesh_ok"], "cands=", state["cands_info"], flush=True)
    sys.exit(0 if ok and state["result"] and state["result"].get("ok") and state["mesh_ok"] else 1)

if __name__ == "__main__":
    main()