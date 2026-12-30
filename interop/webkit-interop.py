#!/usr/bin/env python3
"""Live macOS Safari/WebKit (WKWebView) RTCPeerConnection interop harness for blood-p2p.

Compiles a tiny headless WKWebView driver with `swiftc` (no GUI, no `safaridriver --enable`,
no Playwright download) so tests run against the host's real WebKit.framework + libwebrtc.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time

SWIFT_SRC = r'''
import AppKit
import Foundation
import WebKit

final class Handler: NSObject, WKScriptMessageHandler, WKNavigationDelegate {
    func userContentController(_ ucc: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "log" {
            print("[wk] \(message.body)")
            fflush(stdout)
        } else if message.name == "exit" {
            let code: Int32
            if let n = message.body as? NSNumber {
                code = n.int32Value
            } else {
                code = 0
            }
            fflush(stdout)
            exit(code)
        }
    }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        fputs("[wk:err] didFail: \(error)\n", stderr)
        exit(2)
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        fputs("[wk:err] didFailProvisional: \(error)\n", stderr)
        exit(2)
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        fputs("[wk:err] WebContent process terminated\n", stderr)
        exit(3)
    }
}

let args = CommandLine.arguments
guard args.count >= 2, let url = URL(string: args[1]) else {
    fputs("usage: wk-runner <url> [timeout-secs]\n", stderr)
    exit(64)
}
let timeout = args.count >= 3 ? (Double(args[2]) ?? 25.0) : 25.0

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

let cfg = WKWebViewConfiguration()
cfg.websiteDataStore = .nonPersistent()
let handler = Handler()
let ucc = cfg.userContentController
ucc.add(handler, name: "log")
ucc.add(handler, name: "exit")
let hook = """
(function() {
  const origLog = console.log, origErr = console.error, origWarn = console.warn;
  const send = (p, a) => {
    try { window.webkit.messageHandlers.log.postMessage(p + Array.from(a).map(String).join(' ')); } catch (_) {}
  };
  console.log = function() { send('', arguments); origLog.apply(console, arguments); };
  console.warn = function() { send('WARN: ', arguments); origWarn.apply(console, arguments); };
  console.error = function() { send('ERR: ', arguments); origErr.apply(console, arguments); };
  window.addEventListener('error', (e) => send('UNCAUGHT: ', [e.message]));
  window.addEventListener('unhandledrejection', (e) => send('UNHANDLED: ', [e.reason]));
})();
"""
ucc.addUserScript(WKUserScript(source: hook, injectionTime: .atDocumentStart, forMainFrameOnly: true))

let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: 640, height: 480), configuration: cfg)
wv.navigationDelegate = handler
wv.load(URLRequest(url: url))

DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
    fputs("[wk:err] timeout after \(timeout)s\n", stderr)
    exit(124)
}

app.run()
'''


class LocalHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer that skips socket.getfqdn() (which can stall on macOS reverse DNS)."""
    allow_reuse_address = True
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


def make_html(mode: str, sizes: list[int], text_first: bool, extra_channels: int) -> str:
    cfg_json = json.dumps({
        "mode": mode,
        "sizes": sizes,
        "textFirst": text_first,
        "extraChannels": extra_channels,
    })
    return f"""<!doctype html>
<html><body><script>
const CFG = {cfg_json};
const log = (m) => console.log(m);
const finish = async (payload) => {{
  try {{
    await fetch('/done', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: JSON.stringify(payload) }});
  }} catch (e) {{
    log('DONE_POST_ERR: ' + e);
  }}
  try {{ window.webkit.messageHandlers.exit.postMessage(payload.ok ? 0 : 1); }} catch (_) {{}}
}};

function makePattern(len, seed) {{
  const buf = new Uint8Array(len);
  let x = (seed * 2654435761 + 0x9e3779b9) >>> 0;
  for (let i = 0; i < len; i++) {{
    x = (x * 1664525 + 1013904223) >>> 0;
    buf[i] = (x >>> 24) & 0xff;
  }}
  return buf;
}}

function eqBytes(a, b) {{
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}}

async function waitGather(pc) {{
  if (pc.iceGatheringState === 'complete') return;
  await new Promise((res) => {{
    const t = setTimeout(res, 2000);
    pc.onicegatheringstatechange = () => {{
      if (pc.iceGatheringState === 'complete') {{ clearTimeout(t); res(); }}
    }};
  }});
}}

async function collectStats(pc) {{
  const out = {{}};
  try {{
    const st = await pc.getStats();
    st.forEach((r) => {{
      if (r.type === 'transport') {{
        out.dtlsState = r.dtlsState;
        out.dtlsCipher = r.dtlsCipher;
        out.tlsVersion = r.tlsVersion;
        out.dtlsRole = r.dtlsRole;
        out.srtpCipher = r.srtpCipher;
        out.selectedCandidatePairId = r.selectedCandidatePairId;
      }}
      if (r.type === 'candidate-pair' && (r.nominated || r.state === 'succeeded')) {{
        out.pair = {{ state: r.state, nominated: r.nominated, localId: r.localCandidateId, remoteId: r.remoteCandidateId, rtt: r.currentRoundTripTime }};
      }}
    }});
    if (out.pair) {{
      const lc = st.get(out.pair.localId);
      const rc = st.get(out.pair.remoteId);
      if (lc) out.localCand = {{ type: lc.candidateType, protocol: lc.protocol, address: lc.address, port: lc.port }};
      if (rc) out.remoteCand = {{ type: rc.candidateType, protocol: rc.protocol, address: rc.address, port: rc.port }};
    }}
  }} catch (e) {{
    out.statsErr = String(e);
  }}
  if (pc.sctp) {{
    out.sctp = {{ state: pc.sctp.state, maxMessageSize: pc.sctp.maxMessageSize, maxChannels: pc.sctp.maxChannels }};
  }}
  return out;
}}

async function run() {{
  log('UA=' + navigator.userAgent);
  const pc = new RTCPeerConnection({{ iceServers: [] }});
  pc.oniceconnectionstatechange = () => log('ICE=' + pc.iceConnectionState);
  pc.onconnectionstatechange = () => log('PC=' + pc.connectionState);
  pc.onicegatheringstatechange = () => log('GATHER=' + pc.iceGatheringState);
  pc.onicecandidateerror = (e) => log('CAND_ERR=' + e.errorCode + ' ' + e.errorText);

  if (CFG.mode === 'browser-offer') {{
    const dc = pc.createDataChannel('p2p', {{ ordered: true }});
    dc.binaryType = 'arraybuffer';
    const extras = [];
    const extraOpened = [];
    for (let i = 0; i < CFG.extraChannels; i++) {{
      const label = 'extra-' + (i + 1);
      const edc = pc.createDataChannel(label, {{ ordered: true }});
      edc.binaryType = 'arraybuffer';
      edc.onopen = () => {{ log('EXTRA_OPEN label=' + label + ' id=' + edc.id); extraOpened.push(label); try {{ edc.send(new TextEncoder().encode('ping-' + label)); }} catch (e) {{ log('EXTRA_SEND_ERR ' + e); }} }};
      edc.onerror = (e) => log('EXTRA_ERR label=' + label + ' ' + (e.error || e));
      edc.onclose = () => log('EXTRA_CLOSE label=' + label);
      extras.push(edc);
    }}
    const expected = [];
    const received = [];
    const sendErrors = [];
    let done = false;
    let dcErr = null;
    dc.onerror = (e) => {{ dcErr = e.error ? (e.error.errorDetail || e.error.message || String(e.error)) : String(e); log('DC_ERR=' + dcErr); }};
    dc.onclose = async () => {{
      log('DC_CLOSE');
      if (!done) {{
        done = true;
        await finish({{ ok: false, mode: CFG.mode, err: 'dc closed early' + (dcErr ? ': ' + dcErr : ''), received, sendErrors, stats: await collectStats(pc) }});
      }}
    }};
    dc.onopen = async () => {{
      const maxMsg = pc.sctp ? pc.sctp.maxMessageSize : null;
      log('DC_OPEN id=' + dc.id + ' label=' + dc.label + ' maxMessageSize=' + maxMsg);
      for (let i = 0; i < CFG.sizes.length; i++) {{
        const sz = CFG.sizes[i];
        try {{
          if (i === 0 && CFG.textFirst) {{
            const s = 'hello-from-webkit!'.padEnd(sz, 'x').slice(0, sz);
            expected.push(new TextEncoder().encode(s));
            dc.send(s);
            log('DC_TX_TEXT len=' + s.length);
          }} else {{
            const buf = makePattern(sz, i + 1);
            expected.push(buf);
            dc.send(buf);
            log('DC_TX_BIN len=' + buf.length + ' buffered=' + dc.bufferedAmount);
          }}
        }} catch (e) {{
          log('DC_SEND_ERR idx=' + i + ' sz=' + sz + ' err=' + e.name + ': ' + e.message);
          sendErrors.push({{ idx: i, sz, err: e.name + ': ' + e.message }});
          expected.pop();
        }}
      }}
      if (sendErrors.length > 0 && expected.length === 0) {{
        done = true;
        await finish({{ ok: false, mode: CFG.mode, sendErrors, stats: await collectStats(pc) }});
      }}
    }};
    dc.onmessage = async (ev) => {{
      const isStr = typeof ev.data === 'string';
      const buf = isStr ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data);
      const idx = received.length;
      const match = idx < expected.length && eqBytes(buf, expected[idx]);
      received.push({{ len: buf.length, match, isStr }});
      log('DC_RX #' + (idx + 1) + ' len=' + buf.length + ' match=' + match + ' isStr=' + isStr);
      if (!done && received.length >= expected.length && expected.length > 0) {{
        if (CFG.extraChannels > 0) await new Promise((r) => setTimeout(r, 300));
        done = true;
        const allMatch = received.every((r) => r.match) && sendErrors.length === 0 && received.length === CFG.sizes.length;
        await finish({{
          ok: allMatch,
          mode: CFG.mode,
          received,
          sendErrors,
          extraOpened,
          stats: await collectStats(pc),
        }});
      }}
    }};
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitGather(pc);
    const resp = await fetch('/offer', {{ method: 'POST', body: JSON.stringify({{ sdp: pc.localDescription.sdp }}) }});
    const ans = await resp.json();
    if (ans.error) throw new Error('p2p answer error: ' + ans.error);
    log('GOT_ANSWER');
    await pc.setRemoteDescription({{ type: 'answer', sdp: ans.sdp }});
  }} else {{
    const received = [];
    const sendErrors = [];
    let done = false;
    pc.ondatachannel = (ev) => {{
      const dc = ev.channel;
      dc.binaryType = 'arraybuffer';
      const maxMsg = pc.sctp ? pc.sctp.maxMessageSize : null;
      log('ON_DC label=' + dc.label + ' id=' + dc.id + ' maxMessageSize=' + maxMsg);
      dc.onerror = (e) => log('DC_ERR=' + (e.error ? e.error.message : e));
      dc.onclose = () => log('DC_CLOSE');
      dc.onmessage = async (m) => {{
        const isStr = typeof m.data === 'string';
        const buf = isStr ? new TextEncoder().encode(m.data) : new Uint8Array(m.data);
        received.push({{ len: buf.length, isStr }});
        log('DC_RX #' + received.length + ' len=' + buf.length);
        try {{
          dc.send(buf);
        }} catch (e) {{
          sendErrors.push({{ len: buf.length, err: e.name + ': ' + e.message }});
        }}
        if (!done && received.length >= 3) {{
          done = true;
          // Give SCTP time to flush echoes and any extra browser->p2p frames.
          for (let i = 0; i < CFG.sizes.length; i++) {{
            const sz = CFG.sizes[i];
            try {{
              dc.send(makePattern(sz, 100 + i));
              log('DC_EXTRA_TX len=' + sz);
            }} catch (e) {{
              sendErrors.push({{ sz, err: e.name + ': ' + e.message }});
            }}
          }}
          setTimeout(async () => {{
            await finish({{
              ok: sendErrors.length === 0,
              mode: CFG.mode,
              label: dc.label,
              received,
              sendErrors,
              stats: await collectStats(pc),
            }});
          }}, 600);
        }}
      }};
    }};
    const resp = await fetch('/get-offer');
    const off = await resp.json();
    if (off.error) throw new Error('p2p offer error: ' + off.error);
    log('GOT_OFFER');
    await pc.setRemoteDescription({{ type: 'offer', sdp: off.sdp }});
    const ans = await pc.createAnswer();
    await pc.setLocalDescription(ans);
    await waitGather(pc);
    await fetch('/answer', {{ method: 'POST', body: JSON.stringify({{ sdp: pc.localDescription.sdp }}) }});
  }}
}}

run().catch(async (e) => {{
  log('ERR: ' + (e && e.stack ? e.stack : e));
  await finish({{ ok: false, mode: CFG.mode, err: String(e) }});
}});
</script></body></html>
"""


def ensure_wk_runner(cache_dir: str) -> str:
    os.makedirs(cache_dir, exist_ok=True)
    digest = hashlib.sha256(SWIFT_SRC.encode()).hexdigest()[:12]
    bin_path = os.path.join(cache_dir, f"wk-runner-{digest}")
    if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
        return bin_path
    src_path = os.path.join(cache_dir, f"wk-runner-{digest}.swift")
    with open(src_path, "w") as f:
        f.write(SWIFT_SRC)
    subprocess.run(
        ["swiftc", "-O", src_path, "-framework", "AppKit", "-framework", "WebKit", "-o", bin_path],
        check=True,
    )
    return bin_path


def run_case(
    p2p_bin: str,
    wk_bin: str,
    mode: str,
    bind: str,
    cookie: bool,
    sizes: list[int],
    text_first: bool = False,
    extra_channels: int = 0,
    flush_ms: int = 1500,
    timeout: float = 20.0,
    verbose: bool = False,
) -> dict:
    expect = len(sizes) if mode == "browser-offer" else 3 + len(sizes)
    html = make_html(mode, sizes, text_first, extra_channels).encode()
    state = {
        "done": threading.Event(),
        "result": None,
        "p2p_ok": False,
        "p2p_done": threading.Event(),
        "p2p_rx": [],
        "p2p_err": [],
        "wk_log": [],
        "cands_info": None,
        "browser_sdp": None,
        "p2p_sdp": None,
        "proc": None,
    }

    def spawn_p2p(role: str):
        cmd = [
            p2p_bin,
            "--role", role,
            "--bind", bind,
            "--expect", str(expect),
            "--timeout", str(max(5, int(timeout))),
            "--flush-ms", str(flush_ms),
        ]
        if cookie:
            cmd.append("--cookie")
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
        )
        state["proc"] = proc

        def watch_err():
            for line in proc.stderr:
                s = line.rstrip()
                state["p2p_err"].append(s)
                if " rx #" in s and "len=" in s:
                    state["p2p_rx"].append(int(s.rsplit("len=", 1)[1]))
                if verbose:
                    print(f"  [p2p:err] {s}", flush=True)

        threading.Thread(target=watch_err, daemon=True).start()
        return proc

    def watch_out(proc):
        def _run():
            for line in proc.stdout:
                s = line.strip()
                if verbose:
                    print(f"  [p2p:out] {s}", flush=True)
                if "INTEROP_OK" in s:
                    state["p2p_ok"] = True
                    state["p2p_done"].set()
        threading.Thread(target=_run, daemon=True).start()

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, ctype: str, data: bytes):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/get-offer":
                po = spawn_p2p("offer")
                line = po.stdout.readline().strip()
                if not line.startswith("SDP:"):
                    self._send(500, "application/json", json.dumps({"error": f"bad offer line: {line!r}"}).encode())
                    return
                off_sdp = base64.b64decode(line.removeprefix("SDP:")).decode()
                state["p2p_sdp"] = off_sdp
                watch_out(po)
                self._send(200, "application/json", json.dumps({"sdp": off_sdp}).encode())
                return
            self._send(200, "text/html; charset=utf-8", html)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode())
            if self.path == "/offer":
                sdp = body["sdp"]
                state["browser_sdp"] = sdp
                cands = [l for l in sdp.splitlines() if l.startswith("a=candidate:")]
                state["cands_info"] = {"cands": len(cands), "mdns": sum(".local" in c for c in cands)}
                pa = spawn_p2p("answer")
                pa.stdin.write("SDP:" + base64.b64encode(sdp.encode()).decode() + "\n")
                pa.stdin.flush()
                line = pa.stdout.readline().strip()
                if not line.startswith("SDP:"):
                    self._send(500, "application/json", json.dumps({"error": f"bad answer line: {line!r}"}).encode())
                    return
                ans_sdp = base64.b64decode(line.removeprefix("SDP:")).decode()
                state["p2p_sdp"] = ans_sdp
                watch_out(pa)
                self._send(200, "application/json", json.dumps({"sdp": ans_sdp}).encode())
            elif self.path == "/answer":
                sdp = body["sdp"]
                state["browser_sdp"] = sdp
                cands = [l for l in sdp.splitlines() if l.startswith("a=candidate:")]
                state["cands_info"] = {"cands": len(cands), "mdns": sum(".local" in c for c in cands)}
                po = state["proc"]
                po.stdin.write("SDP:" + base64.b64encode(sdp.encode()).decode() + "\n")
                po.stdin.flush()
                self._send(200, "text/plain", b"ok")
            elif self.path == "/done":
                state["result"] = body
                state["done"].set()
                self._send(200, "text/plain", b"ok")

    t0 = time.monotonic()
    srv = LocalHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_port
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    wk = subprocess.Popen(
        [wk_bin, f"http://127.0.0.1:{port}/", str(timeout)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )

    def watch_wk():
        for line in wk.stdout:
            s = line.rstrip()
            state["wk_log"].append(s)
            if verbose:
                print(f"  {s}", flush=True)

    threading.Thread(target=watch_wk, daemon=True).start()

    got_done = state["done"].wait(timeout)
    if got_done and not state["p2p_ok"]:
        state["p2p_done"].wait(3.0)
    elapsed = time.monotonic() - t0

    srv.shutdown()
    srv.server_close()
    for p in (wk, state["proc"]):
        if p is not None and p.poll() is None:
            try:
                p.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2.0)

    expected_rx = list(sizes) if mode == "browser-offer" else [14, 18, 16384] + list(sizes)
    ok = bool(got_done and state["result"] and state["result"].get("ok") and state["p2p_ok"] and state["p2p_rx"] == expected_rx)
    return {
        "ok": ok,
        "elapsed_s": round(elapsed, 2),
        "p2p_ok": state["p2p_ok"],
        "p2p_rx": state["p2p_rx"],
        "cands": state["cands_info"],
        "result": state["result"],
        "p2p_err": state["p2p_err"],
        "wk_log": state["wk_log"],
        "browser_sdp": state["browser_sdp"],
        "p2p_sdp": state["p2p_sdp"],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--p2p-bin", default=".build/p2p-peer")
    ap.add_argument("--cache-dir", default=".build")
    ap.add_argument("--bind", default="127.0.0.1:0")
    ap.add_argument("--mode", choices=["browser-offer", "p2p-offer", "matrix"], default="matrix")
    ap.add_argument("--cookie", action="store_true")
    ap.add_argument("--sizes", default="18,20,16384", help="comma-separated byte sizes")
    ap.add_argument("--text-first", action="store_true")
    ap.add_argument("--extra-channels", type=int, default=0)
    ap.add_argument("--flush-ms", type=int, default=2000)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--dump-sdp", action="store_true")
    args = ap.parse_args()

    wk_bin = ensure_wk_runner(args.cache_dir)
    if args.mode != "matrix":
        sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
        r = run_case(
            args.p2p_bin, wk_bin, args.mode, args.bind, args.cookie, sizes,
            text_first=args.text_first, extra_channels=args.extra_channels,
            flush_ms=args.flush_ms, timeout=args.timeout, verbose=args.verbose,
        )
        print(json.dumps({k: v for k, v in r.items() if k not in ("browser_sdp", "p2p_sdp")}, indent=2))
        if args.dump_sdp:
            print("=== BROWSER SDP ===\n" + (r["browser_sdp"] or ""))
            print("=== P2P SDP ===\n" + (r["p2p_sdp"] or ""))
        sys.exit(0 if r["ok"] else 1)

    def _cmd_out(cmd: list[str]) -> str:
        try:
            return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True).strip()
        except Exception:
            return "unknown"

    macos_ver = _cmd_out(["sw_vers", "-productVersion"])
    macos_build = _cmd_out(["sw_vers", "-buildVersion"])
    safari_ver = _cmd_out(["defaults", "read", "/Applications/Safari.app/Contents/Info", "CFBundleShortVersionString"])
    wk_ver = _cmd_out(["defaults", "read", "/System/Library/Frameworks/WebKit.framework/Versions/A/Resources/Info", "CFBundleVersion"])
    print(f"Host: macOS {macos_ver} ({macos_build}), Safari {safari_ver}, WebKit {wk_ver}", flush=True)

    cases = [
        ("webkit-offer default", "browser-offer", False, [18, 20, 16384], True, 0),
        ("p2p-offer default", "p2p-offer", False, [], False, 0),
        ("webkit-offer --cookie", "browser-offer", True, [18, 20, 16384], False, 0),
        ("p2p-offer --cookie", "p2p-offer", True, [], False, 0),
        ("webkit-offer empty+60KiB", "browser-offer", False, [0, 18, 61440], False, 0),
        ("webkit-offer 64KiB+200KiB", "browser-offer", False, [65536, 204800], False, 0),
        ("webkit-offer 256KiB max", "browser-offer", False, [262144], False, 0),
        ("p2p-offer +60KiB", "p2p-offer", False, [61440], False, 0),
        ("p2p-offer +200KiB", "p2p-offer", False, [204800], False, 0),
        ("webkit-offer +2 extra DCs", "browser-offer", False, [18, 20, 16384], False, 2),
    ]
    failed = 0
    for name, mode, cookie, sizes, text_first, extra_ch in cases:
        print(f"==> {name}", flush=True)
        r = run_case(
            args.p2p_bin, wk_bin, mode, args.bind, cookie, sizes,
            text_first=text_first, extra_channels=extra_ch,
            flush_ms=args.flush_ms, timeout=args.timeout, verbose=args.verbose,
        )
        status = "PASS" if r["ok"] else "FAIL"
        if not r["ok"]:
            failed += 1
        stats = (r["result"] or {}).get("stats", {})
        print(
            f"    {status} ({r['elapsed_s']}s) p2p_ok={r['p2p_ok']} p2p_rx={r['p2p_rx']} "
            f"cands={r['cands']} sctp={stats.get('sctp')} "
            f"dtls={stats.get('tlsVersion')}/{stats.get('dtlsCipher')}/{stats.get('dtlsRole')} "
            f"extra={((r['result'] or {}).get('extraOpened'))}",
            flush=True,
        )
        if not r["ok"]:
            print("    result:", json.dumps(r["result"]), flush=True)
            print("    p2p_err:", r["p2p_err"][-10:], flush=True)
            print("    wk_log:", r["wk_log"][-15:], flush=True)
        if args.dump_sdp and name == cases[0][0]:
            print("=== BROWSER SDP ===\n" + (r["browser_sdp"] or ""))
            print("=== P2P SDP ===\n" + (r["p2p_sdp"] or ""))
    print(f"\nSUMMARY: {len(cases) - failed}/{len(cases)} passed", flush=True)
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()