#!/usr/bin/env node
// Self-contained benchmark for p2p-relay over Unix domain sockets (avoids the
// 65k loopback TCP ephemeral port limit). Uses only Node built-ins.
//
// Usage:
//   node interop/relay-bench.mjs --bin .build/p2p-relay --tiers 0,1000,10000,50000
//   node interop/relay-bench.mjs --bin .build/p2p-relay-baseline --tiers 0,1000 --max-conns 1024

import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { performance } from "node:perf_hooks";

const AUTH_PREFIX = Buffer.concat([Buffer.from("blood-p2p.v2.sig-auth\0", "ascii"), Buffer.from([1])]);
const PEER_ID_PREFIX = Buffer.concat([Buffer.from("blood-p2p.v2.peer-id\0", "ascii"), Buffer.from([1])]);
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const HEX_SECRET_A = "11".repeat(32);
const HEX_SECRET_B = "22".repeat(32);
const HEX_CLUSTER = "33".repeat(32);
const ZERO_MASK = Buffer.from([0x12, 0x34, 0x56, 0x78]);
const WS_REQ = Buffer.from(
  "GET /ws HTTP/1.1\r\n" +
    "Host: localhost\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    "Sec-WebSocket-Version: 13\r\n" +
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
  "ascii",
);

function parseArgs(argv) {
  const opts = {
    bin: ".build/p2p-relay",
    tiers: [0, 1000, 10000],
    maxConns: 131072,
    concurrency: 128,
    idleOnly: false,
    throughputOnly: false,
    skip64kTouch: false,
    touchMax: 50000,
    json: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--bin") opts.bin = argv[++i];
    else if (a === "--tiers") opts.tiers = argv[++i].split(",").map((x) => Number(x.trim()));
    else if (a === "--max-conns") opts.maxConns = Number(argv[++i]);
    else if (a === "--concurrency") opts.concurrency = Number(argv[++i]);
    else if (a === "--idle-only") opts.idleOnly = true;
    else if (a === "--throughput-only") opts.throughputOnly = true;
    else if (a === "--skip-64k-touch") opts.skip64kTouch = true;
    else if (a === "--touch-max") opts.touchMax = Number(argv[++i]);
    else if (a === "--json") opts.json = true;
    else throw new Error(`unknown arg: ${a}`);
  }
  return opts;
}

function makeKey(index) {
  const seed = Buffer.allocUnsafe(32);
  seed.fill(0);
  seed.writeUInt32BE(index + 1, 0);
  seed.writeUInt32BE((0x9e3779b9 ^ index) >>> 0, 4);
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pubDer = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
  const pub = pubDer.subarray(pubDer.length - 32);
  const peerId = crypto.createHash("sha256").update(PEER_ID_PREFIX).update(pub).digest();
  return { priv, pub, pubHex: pub.toString("hex"), peerId, peerIdHex: peerId.toString("hex") };
}

function encodeMaskedFrame(opcode, payload, mask = ZERO_MASK) {
  const len = payload.length;
  const hlen = len < 126 ? 2 : len <= 65535 ? 4 : 10;
  const out = Buffer.allocUnsafe(hlen + 4 + len);
  out[0] = 0x80 | (opcode & 0x0f);
  if (len < 126) {
    out[1] = 0x80 | len;
  } else if (len <= 65535) {
    out[1] = 0x80 | 126;
    out.writeUInt16BE(len, 2);
  } else {
    out[1] = 0x80 | 127;
    out.writeBigUInt64BE(BigInt(len), 2);
  }
  mask.copy(out, hlen);
  const p = hlen + 4;
  const m0 = mask[0], m1 = mask[1], m2 = mask[2], m3 = mask[3];
  let i = 0;
  for (; i + 4 <= len; i += 4) {
    out[p + i] = payload[i] ^ m0;
    out[p + i + 1] = payload[i + 1] ^ m1;
    out[p + i + 2] = payload[i + 2] ^ m2;
    out[p + i + 3] = payload[i + 3] ^ m3;
  }
  for (; i < len; i++) out[p + i] = payload[i] ^ mask[i & 3];
  return out;
}

function makeRelayBinFrame(dstPub, payloadLen) {
  const raw = Buffer.allocUnsafe(33 + payloadLen);
  raw[0] = 0x01;
  dstPub.copy(raw, 1);
  raw.fill(0x5a, 33);
  return encodeMaskedFrame(0x02, raw);
}

function readRssBytes(pid) {
  const text = fs.readFileSync(`/proc/${pid}/status`, "utf8");
  const m = /^VmRSS:\s+(\d+)\s+kB$/m.exec(text);
  return m ? Number(m[1]) * 1024 : 0;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function fmtBytes(b) {
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MiB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KiB`;
  return `${b} B`;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

// Lightweight raw RFC 6455 client keeping minimal per-socket JS memory.
class WsClient {
  constructor(sockPath, key) {
    this.key = key;
    this.sock = net.createConnection(sockPath);
    this.buf = null;
    this.upgraded = false;
    this.onFrame = null;
    this.onClose = null;
    this.sock.on("data", (chunk) => this._onData(chunk));
    this.sock.on("error", (err) => {
      if (this.onClose) this.onClose(err);
    });
    this.sock.on("close", () => {
      if (this.onClose) this.onClose(new Error("closed"));
    });
  }

  _onData(chunk) {
    let buf = this.buf ? Buffer.concat([this.buf, chunk]) : chunk;
    let off = 0;
    if (!this.upgraded) {
      const idx = buf.indexOf("\r\n\r\n");
      if (idx < 0) {
        this.buf = buf;
        return;
      }
      if (!buf.subarray(0, 12).equals(Buffer.from("HTTP/1.1 101"))) {
        const line = buf.subarray(0, idx).toString("utf8").split("\r\n")[0];
        this.sock.destroy();
        if (this.onClose) this.onClose(new Error(`upgrade failed: ${line}`));
        return;
      }
      this.upgraded = true;
      off = idx + 4;
    }
    while (off + 2 <= buf.length) {
      const b0 = buf[off];
      const b1 = buf[off + 1];
      const op = b0 & 0x0f;
      const len7 = b1 & 0x7f;
      let hlen = 2;
      let plen = len7;
      if (len7 === 126) {
        if (off + 4 > buf.length) break;
        plen = buf.readUInt16BE(off + 2);
        hlen = 4;
      } else if (len7 === 127) {
        if (off + 10 > buf.length) break;
        plen = Number(buf.readBigUInt64BE(off + 2));
        hlen = 10;
      }
      if (off + hlen + plen > buf.length) break;
      const payload = buf.subarray(off + hlen, off + hlen + plen);
      off += hlen + plen;
      if (this.onFrame) this.onFrame(op, payload);
    }
    this.buf = off < buf.length ? Buffer.from(buf.subarray(off)) : null;
  }

  sendRaw(frame) {
    return this.sock.write(frame);
  }

  sendJson(obj) {
    return this.sock.write(encodeMaskedFrame(0x01, Buffer.from(JSON.stringify(obj), "utf8")));
  }

  close() {
    this.onClose = null;
    this.onFrame = null;
    this.sock.destroy();
  }
}

function connectAndAuth(sockPath, key) {
  return new Promise((resolve, reject) => {
    const c = new WsClient(sockPath, key);
    let done = false;
    const fail = (err) => {
      if (done) return;
      done = true;
      c.close();
      reject(err);
    };
    c.onClose = fail;
    c.onFrame = (op, payload) => {
      if (op !== 0x01) return;
      const msg = JSON.parse(payload.toString("utf8"));
      if (msg.type === "challenge") {
        const nonce = Buffer.from(msg.nonce_hex, "hex");
        const sig = crypto.sign(null, Buffer.concat([AUTH_PREFIX, nonce]), key.priv);
        c.sendJson({ type: "auth", sig_alg: 1, pub_key_hex: key.pubHex, sig_hex: sig.toString("hex") });
      } else if (msg.type === "authed") {
        done = true;
        c.onFrame = null;
        c.onClose = null;
        resolve(c);
      } else if (msg.type === "error") {
        fail(new Error(`auth error: ${msg.code} ${msg.message}`));
      }
    };
    c.sock.once("connect", () => c.sock.write(WS_REQ));
  });
}

async function startRelay(bin, envExtra, sockPath) {
  try { fs.unlinkSync(sockPath); } catch {}
  const env = {
    ...process.env,
    INFERNO_PUBLIC_IP: "127.0.0.1",
    TURN_BIND_IP: "127.0.0.1",
    TURN_AUTH_SECRET: HEX_SECRET_A,
    TURN_NONCE_SECRET: HEX_SECRET_B,
    INFERNO_SOCKET: sockPath,
    ...envExtra,
  };
  const proc = spawn(bin, [], { env, stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
  await new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error(`relay startup timeout: ${stderr}`)), 10000);
    proc.once("exit", (code) => {
      clearTimeout(deadline);
      reject(new Error(`relay exited ${code}: ${stderr}`));
    });
    const check = () => {
      if (stderr.includes("p2p-relay listening") && fs.existsSync(sockPath)) {
        clearTimeout(deadline);
        resolve();
      } else {
        setTimeout(check, 10);
      }
    };
    check();
  });
  return proc;
}

async function stopRelay(proc, sockPath) {
  if (!proc) return;
  if (proc.exitCode === null) {
    proc.kill("SIGTERM");
    await Promise.race([
      new Promise((r) => proc.once("exit", r)),
      sleep(2000).then(() => { try { proc.kill("SIGKILL"); } catch {} }),
    ]);
  }
  try { fs.unlinkSync(sockPath); } catch {}
}

async function runPool(count, concurrency, fn) {
  let next = 0;
  const workers = Array.from({ length: Math.min(count, concurrency) }, async () => {
    while (true) {
      const i = next++;
      if (i >= count) return;
      await fn(i);
    }
  });
  await Promise.all(workers);
}

async function measureSigLatency(clients, samples = 100) {
  if (clients.length < 2) return null;
  // Spread across up to 10 pairs so we never hit per-peer rate limits.
  const totalPairs = Math.floor(clients.length / 2);
  const pairCount = Math.min(10, totalPairs);
  const rtts = [];
  for (let s = 0; s < samples; s++) {
    const p = totalPairs - 1 - (s % pairCount);
    const a = clients[p * 2];
    const b = clients[p * 2 + 1];
    const t0 = performance.now();
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("latency probe timeout")), 5000);
      b.onFrame = (op) => {
        if (op === 0x01) {
          clearTimeout(timer);
          b.onFrame = null;
          resolve();
        }
      };
      a.sendJson({ type: "offer", to: b.key.peerIdHex, sdp: "v=0\r\n" });
    });
    rtts.push(performance.now() - t0);
  }
  rtts.sort((x, y) => x - y);
  return {
    p50_ms: Number(percentile(rtts, 50).toFixed(3)),
    p99_ms: Number(percentile(rtts, 99).toFixed(3)),
    max_ms: Number(rtts[rtts.length - 1].toFixed(3)),
  };
}

async function touchAllWith64k(clients, concurrency = 64) {
  const pairs = Math.floor(clients.length / 2);
  await runPool(pairs, concurrency, async (p) => {
    const a = clients[p * 2];
    const b = clients[p * 2 + 1];
    const fa = makeRelayBinFrame(b.key.peerId, 65536);
    const fb = makeRelayBinFrame(a.key.peerId, 65536);
    await Promise.all([
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`64k touch timeout b=${p}`)), 10000);
        b.onFrame = (op) => { if (op === 0x02) { clearTimeout(t); b.onFrame = null; resolve(); } };
        a.sendRaw(fa);
      }),
      new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`64k touch timeout a=${p}`)), 10000);
        a.onFrame = (op) => { if (op === 0x02) { clearTimeout(t); a.onFrame = null; resolve(); } };
        b.sendRaw(fb);
      }),
    ]);
  });
}

async function benchIdle(opts, tmpDir) {
  const sock = path.join(tmpDir, "idle.sock");
  const proc = await startRelay(opts.bin, {
    TURN_PORT: "33478",
    TURN_PORT_MIN: "50000",
    TURN_PORT_MAX: "50100",
    MAX_CONNS: String(opts.maxConns),
  }, sock);
  const clients = [];
  const rows = [];
  let keyIdx = 0;
  try {
    await sleep(100);
    const baseRss = readRssBytes(proc.pid);
    for (const tier of opts.tiers) {
      let authRate = null;
      if (tier > clients.length) {
        const add = tier - clients.length;
        const keys = Array.from({ length: add }, () => makeKey(keyIdx++));
        const added = new Array(add);
        const t0 = performance.now();
        await runPool(add, opts.concurrency, async (i) => {
          added[i] = await connectAndAuth(sock, keys[i]);
        });
        const dt = (performance.now() - t0) / 1000;
        for (const c of added) clients.push(c);
        authRate = Math.round(add / dt);
      }
      await sleep(150);
      const rssFresh = readRssBytes(proc.pid);
      let rssAfter64k = null;
      if (tier >= 2 && !opts.skip64kTouch && tier <= opts.touchMax) {
        await touchAllWith64k(clients, 64);
        await sleep(200);
        rssAfter64k = readRssBytes(proc.pid);
      }
      const latency = tier >= 2 ? await measureSigLatency(clients, 100) : null;
      rows.push({
        conns: tier,
        auth_per_s: authRate,
        rss_fresh_bytes: rssFresh,
        fresh_bytes_per_conn: tier > 0 ? Math.round((rssFresh - baseRss) / tier) : 0,
        rss_after_64k_bytes: rssAfter64k,
        after_64k_bytes_per_conn: tier > 0 && rssAfter64k !== null ? Math.round((rssAfter64k - baseRss) / tier) : null,
        latency,
      });
      // Release keepalive: we're well inside 120s idle timeout.
    }
  } finally {
    for (const c of clients) c.close();
    await stopRelay(proc, sock);
  }
  return rows;
}

async function runRelayThroughput(sockA, sockB, { pairs, msgsPerPair, payloadLen, window, keyBase }) {
  const senders = [];
  const recvs = [];
  for (let i = 0; i < pairs; i++) {
    senders.push(await connectAndAuth(sockA, makeKey(keyBase + i * 2)));
    recvs.push(await connectAndAuth(sockB, makeKey(keyBase + i * 2 + 1)));
  }
  if (sockA !== sockB) await sleep(150); // allow cluster presence gossip to settle
  const frames = recvs.map((r) => makeRelayBinFrame(r.key.peerId, payloadLen));
  let errors = 0;
  let totalRecv = 0;
  const totalWant = pairs * msgsPerPair;
  const t0 = performance.now();
  await Promise.all(
    senders.map((s, i) => new Promise((resolve, reject) => {
      const r = recvs[i];
      const frame = frames[i];
      let sent = 0;
      let got = 0;
      const timer = setTimeout(() => reject(new Error(`throughput timeout pair=${i} sent=${sent} got=${got}`)), 15000);
      const pump = () => {
        while (sent < msgsPerPair && sent - got < window) {
          s.sendRaw(frame);
          sent++;
        }
      };
      s.onFrame = (op, payload) => {
        if (op === 0x01) {
          errors++;
          const msg = JSON.parse(payload.toString("utf8"));
          clearTimeout(timer);
          reject(new Error(`sender error: ${msg.code} ${msg.message}`));
        }
      };
      r.onFrame = (op) => {
        if (op === 0x02) {
          got++;
          totalRecv++;
          if (got === msgsPerPair) {
            clearTimeout(timer);
            resolve();
          } else {
            pump();
          }
        }
      };
      pump();
    })),
  );
  const dt = (performance.now() - t0) / 1000;
  for (const c of senders) c.close();
  for (const c of recvs) c.close();
  const totalBytes = totalRecv * payloadLen;
  return {
    pairs,
    msgs: totalRecv,
    payload_bytes: payloadLen,
    seconds: Number(dt.toFixed(3)),
    msg_per_s: Math.round(totalRecv / dt),
    mb_per_s: Number((totalBytes / (1024 * 1024) / dt).toFixed(1)),
    errors,
  };
}

async function benchThroughput(opts, tmpDir) {
  const sockA = path.join(tmpDir, "tp-a.sock");
  const sockB = path.join(tmpDir, "tp-b.sock");
  const procA = await startRelay(opts.bin, {
    TURN_PORT: "33479",
    TURN_PORT_MIN: "50200",
    TURN_PORT_MAX: "50300",
    MAX_CONNS: String(opts.maxConns),
    CLUSTER_BIND_ADDR: "127.0.0.1:37946",
    CLUSTER_SECRET: HEX_CLUSTER,
  }, sockA);
  const procB = await startRelay(opts.bin, {
    TURN_PORT: "33480",
    TURN_PORT_MIN: "50400",
    TURN_PORT_MAX: "50500",
    MAX_CONNS: String(opts.maxConns),
    CLUSTER_BIND_ADDR: "127.0.0.1:37947",
    CLUSTER_PEERS: "127.0.0.1:37946",
    CLUSTER_SECRET: HEX_CLUSTER,
  }, sockB);
  try {
    await sleep(400); // allow cluster link handshake
    // Stay strictly under per-peer rate_burst=120 (100 msgs/pair + 1 auth = 101).
    const one64k = await runRelayThroughput(sockA, sockA, { pairs: 32, msgsPerPair: 100, payloadLen: 65536, window: 2, keyBase: 1_000_000 });
    const one128 = await runRelayThroughput(sockA, sockA, { pairs: 100, msgsPerPair: 100, payloadLen: 128, window: 32, keyBase: 1_100_000 });
    const two64k = await runRelayThroughput(sockA, sockB, { pairs: 16, msgsPerPair: 100, payloadLen: 65536, window: 1, keyBase: 1_200_000 });
    const two128 = await runRelayThroughput(sockA, sockB, { pairs: 100, msgsPerPair: 100, payloadLen: 128, window: 16, keyBase: 1_300_000 });
    return { one_node_64k: one64k, one_node_128b: one128, two_node_64k: two64k, two_node_128b: two128 };
  } finally {
    await stopRelay(procB, sockB);
    await stopRelay(procA, sockA);
  }
}

async function main() {
  const opts = parseArgs(process.argv);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "relay-bench-"));
  try {
    const result = { bin: opts.bin };
    if (!opts.throughputOnly) result.idle = await benchIdle(opts, tmpDir);
    if (!opts.idleOnly) result.throughput = await benchThroughput(opts, tmpDir);
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(`bin: ${opts.bin}`);
    if (result.idle) {
      console.log("\nIdle RSS / Auth rate / Signaling latency:");
      console.log("conns\tauth/s\tRSS fresh\tB/conn\tRSS after 64K\tB/conn\tp50 ms\tp99 ms");
      for (const r of result.idle) {
        const after = r.rss_after_64k_bytes !== null ? fmtBytes(r.rss_after_64k_bytes) : "-";
        const afterPc = r.after_64k_bytes_per_conn !== null ? `${r.after_64k_bytes_per_conn}` : "-";
        const p50 = r.latency ? r.latency.p50_ms : "-";
        const p99 = r.latency ? r.latency.p99_ms : "-";
        console.log(`${r.conns}\t${r.auth_per_s ?? "-"}\t${fmtBytes(r.rss_fresh_bytes)}\t${r.fresh_bytes_per_conn}\t${after}\t${afterPc}\t${p50}\t${p99}`);
      }
    }
    if (result.throughput) {
      console.log("\nBinary relay_data throughput (within default rate_burst=120/peer):");
      for (const [k, v] of Object.entries(result.throughput)) {
        console.log(`${k}\t${v.msg_per_s} msg/s\t${v.mb_per_s} MiB/s\t(${v.msgs} msgs in ${v.seconds}s, ${v.pairs} pairs)`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});