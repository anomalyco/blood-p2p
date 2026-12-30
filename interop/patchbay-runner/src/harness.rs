use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use patchbay::Device;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, Command},
    sync::mpsc,
};

pub const SEED_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const SEED_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
pub const PUB_A: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
pub const PUB_B: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

#[allow(dead_code)]
#[derive(Default, Debug, Clone)]
pub struct PeerStats {
    pub phase: String,
    pub mode: String,
    pub upgrades: u64,
    pub failovers: u64,
    pub restarts: u64,
    pub tx_dir: u64,
    pub tx_rel: u64,
    pub rx_dir: u64,
    pub rx_rel: u64,
    pub dups: u64,
    pub unacked: u64,
    pub rx_frames: u64,
    pub rx_bytes: u64,
}

impl PeerStats {
    pub fn is_direct(&self) -> bool {
        self.mode.contains("Direct")
    }
    pub fn is_relay(&self) -> bool {
        self.mode.contains("Relay")
    }
}

pub fn parse_stats(line: &str) -> PeerStats {
    let mut kv = HashMap::new();
    for tok in line.split_whitespace().skip(1) {
        if let Some((k, v)) = tok.split_once('=') {
            kv.insert(k, v);
        }
    }
    let u = |k: &str| kv.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let s = |k: &str| kv.get(k).copied().unwrap_or("").to_string();
    PeerStats {
        phase: s("phase"),
        mode: s("mode"),
        upgrades: u("upgrades"),
        failovers: u("failovers"),
        restarts: u("restarts"),
        tx_dir: u("tx_dir"),
        tx_rel: u("tx_rel"),
        rx_dir: u("rx_dir"),
        rx_rel: u("rx_rel"),
        dups: u("dups"),
        unacked: u("unacked"),
        rx_frames: u("rx_frames"),
        rx_bytes: u("rx_bytes"),
    }
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    crc ^ 0xffff_ffff
}

pub fn make_payload(seq: u64, size: usize) -> Vec<u8> {
    let n = size.max(8);
    let mut buf = Vec::with_capacity(n);
    buf.extend_from_slice(&seq.to_be_bytes());
    for i in 8..n {
        buf.push((seq.wrapping_add(i as u64) & 0xff) as u8);
    }
    buf
}

pub fn expected_crc(seq: u64, size: usize) -> u32 {
    crc32_ieee(&make_payload(seq, size))
}

#[derive(Default, Clone)]
pub struct SpawnOpts {
    pub is_offer: bool,
    pub bind: Option<SocketAddr>,
    pub stun: Option<SocketAddr>,
    pub relay: Option<SocketAddr>,
    pub seed: String,
    pub remote_pub: String,
    pub timeout_secs: u64,
    pub idle_timeout_ms: Option<u64>,
    pub relay_only: bool,
    pub quiet_rx: bool,
}

const MAX_STDOUT_CHAN: usize = 1024;
const MAX_BUFFERED_LINES: usize = 2048;
const MAX_STDERR_LINES: usize = 64;

pub struct P2pPeer {
    pub name: String,
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<String>,
    buffered: Vec<String>,
    stderr_lines: Arc<Mutex<VecDeque<String>>>,
}

impl P2pPeer {
    pub async fn spawn(dev: &Device, bin: &Path, name: &str, opts: SpawnOpts) -> Result<Self> {
        let mut cmd = Command::new(bin);
        cmd.arg("control")
            .arg("--role")
            .arg(if opts.is_offer { "offer" } else { "answer" })
            .arg("--seed")
            .arg(&opts.seed)
            .arg("--remote-pub")
            .arg(&opts.remote_pub)
            .arg("--timeout")
            .arg(opts.timeout_secs.max(10).to_string());
        if let Some(idle_ms) = opts.idle_timeout_ms {
            cmd.arg("--idle-timeout-ms").arg(idle_ms.to_string());
        }
        if opts.relay_only {
            cmd.arg("--relay-only");
        } else if let Some(b) = opts.bind {
            cmd.arg("--bind").arg(b.to_string());
        } else if let Some(ip) = dev.ip() {
            cmd.arg("--bind")
                .arg(SocketAddr::new(IpAddr::V4(ip), 0).to_string());
        } else if let Some(ip6) = dev.ip6() {
            cmd.arg("--bind")
                .arg(SocketAddr::new(IpAddr::V6(ip6), 0).to_string());
        } else {
            cmd.arg("--bind").arg("0.0.0.0:0");
        }
        if let Some(s) = opts.stun {
            cmd.arg("--stun").arg(s.to_string());
        }
        if let Some(r) = opts.relay {
            cmd.arg("--relay").arg(r.to_string());
        }
        if opts.quiet_rx {
            cmd.arg("--quiet-rx");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = dev
            .spawn_command(cmd)
            .with_context(|| format!("spawn p2p-peer {name}"))?;
        let stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;

        let (tx, rx) = mpsc::channel(MAX_STDOUT_CHAN);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                match tx.try_send(line) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        });

        let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_LINES)));
        let err_buf = stderr_lines.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut g = err_buf.lock().unwrap();
                if g.len() >= MAX_STDERR_LINES {
                    g.pop_front();
                }
                g.push_back(line);
            }
        });

        Ok(Self {
            name: name.to_string(),
            child,
            stdin,
            rx,
            buffered: Vec::new(),
            stderr_lines,
        })
    }

    pub async fn send(&mut self, line: &str) -> Result<()> {
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(())
    }

    fn push_buffered(&mut self, line: String) {
        if self.buffered.len() >= MAX_BUFFERED_LINES {
            self.buffered.remove(0);
        }
        self.buffered.push(line);
    }

    fn drain_ready(&mut self) {
        while let Ok(l) = self.rx.try_recv() {
            self.push_buffered(l);
        }
    }

    fn recent_stdout(&self, n: usize) -> Vec<String> {
        let start = self.buffered.len().saturating_sub(n);
        self.buffered[start..].to_vec()
    }

    fn recent_stderr(&self, n: usize) -> Vec<String> {
        let g = self.stderr_lines.lock().unwrap();
        let skip = g.len().saturating_sub(n);
        g.iter().skip(skip).cloned().collect()
    }

    fn exit_status_now(&mut self) -> String {
        match self.child.try_wait() {
            Ok(Some(st)) => st.to_string(),
            Ok(None) => "running".to_string(),
            Err(e) => format!("err({e})"),
        }
    }

    async fn exit_status_wait(&mut self) -> String {
        match tokio::time::timeout(Duration::from_millis(200), self.child.wait()).await {
            Ok(Ok(st)) => st.to_string(),
            Ok(Err(e)) => format!("err({e})"),
            Err(_) => "still-running".to_string(),
        }
    }

    /// Snapshot of exit status, recent buffered stdout, and recent stderr for failure reports.
    pub fn diagnostics(&mut self) -> String {
        self.drain_ready();
        let exit = self.exit_status_now();
        let out = self.recent_stdout(12);
        let err = self.recent_stderr(20);
        format!("exit={exit} recent_stdout={out:?} stderr={err:?}")
    }

    pub async fn wait_prefix(&mut self, prefix: &str, timeout: Duration) -> Result<String> {
        if let Some(pos) = self.buffered.iter().position(|l| l.starts_with(prefix)) {
            return Ok(self.buffered.remove(pos));
        }
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let diag = self.diagnostics();
                return Err(anyhow!(
                    "{}: timeout waiting for {:?}; {diag}",
                    self.name,
                    prefix,
                ));
            }
            match tokio::time::timeout(rem, self.rx.recv()).await {
                Ok(Some(line)) => {
                    if line.starts_with(prefix) {
                        return Ok(line);
                    }
                    self.push_buffered(line);
                }
                Ok(None) => {
                    let exit = self.exit_status_wait().await;
                    // Give the stderr reader task a brief tick to finish flushing.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let out = self.recent_stdout(12);
                    let err = self.recent_stderr(20);
                    return Err(anyhow!(
                        "{}: stdout EOF waiting for {:?}; exit={exit} recent_stdout={out:?} stderr={err:?}",
                        self.name,
                        prefix,
                    ));
                }
                Err(_) => continue,
            }
        }
    }

    pub fn take_prefix(&mut self, prefix: &str) -> Vec<String> {
        self.drain_ready();
        let mut matched = Vec::new();
        let mut keep = Vec::new();
        for l in self.buffered.drain(..) {
            if l.starts_with(prefix) {
                matched.push(l);
            } else {
                keep.push(l);
            }
        }
        self.buffered = keep;
        matched
    }

    pub async fn stats(&mut self) -> Result<PeerStats> {
        self.send("STATS").await?;
        let line = self.wait_prefix("STATS ", Duration::from_secs(3)).await?;
        Ok(parse_stats(&line))
    }

    pub async fn wait_direct(&mut self, timeout: Duration) -> Result<PeerStats> {
        let end = Instant::now() + timeout;
        loop {
            let st = self.stats().await?;
            if st.is_direct() {
                return Ok(st);
            }
            if Instant::now() >= end {
                return Err(anyhow!(
                    "{}: not direct after {:?}; last={:?}",
                    self.name,
                    timeout,
                    st
                ));
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    pub async fn wait_relay_mode(&mut self, timeout: Duration) -> Result<PeerStats> {
        let end = Instant::now() + timeout;
        loop {
            let st = self.stats().await?;
            if st.is_relay() {
                return Ok(st);
            }
            if Instant::now() >= end {
                return Err(anyhow!(
                    "{}: not relay after {:?}; last={:?}",
                    self.name,
                    timeout,
                    st
                ));
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    pub async fn wait_recv_verified(
        &mut self,
        seq: u64,
        size: usize,
        timeout: Duration,
    ) -> Result<()> {
        let prefix = format!("RECV {seq} {size} ");
        let line = self.wait_prefix(&prefix, timeout).await?;
        let got: u32 = line
            .split_whitespace()
            .nth(3)
            .ok_or_else(|| anyhow!("malformed RECV: {line}"))?
            .parse()?;
        let want = expected_crc(seq, size);
        if got != want {
            return Err(anyhow!(
                "seq {seq}: crc mismatch got={got:#x} want={want:#x}"
            ));
        }
        Ok(())
    }

    pub async fn kill(mut self) {
        let _ = self.child.kill().await;
    }
}

pub fn strip_host_cands(sdp_line: &str) -> Result<String> {
    let b64 = sdp_line
        .strip_prefix("SDP ")
        .ok_or_else(|| anyhow!("bad SDP line"))?;
    let raw = String::from_utf8(B64.decode(b64)?)?;
    let filtered: String = raw
        .split_inclusive('\n')
        .filter(|l| !(l.starts_with("a=candidate:") && l.contains(" typ host")))
        .collect();
    Ok(format!("SDP {}", B64.encode(filtered.as_bytes())))
}

pub fn decode_sdp(sdp_line: &str) -> Result<String> {
    let b64 = sdp_line
        .strip_prefix("SDP ")
        .ok_or_else(|| anyhow!("bad SDP line"))?;
    Ok(String::from_utf8(B64.decode(b64)?)?)
}

pub async fn exchange_sdp(
    offerer: &mut P2pPeer,
    answerer: &mut P2pPeer,
    strip_host: bool,
) -> Result<()> {
    let mut off = offerer.wait_prefix("SDP ", Duration::from_secs(6)).await?;
    if strip_host {
        off = strip_host_cands(&off)?;
    }
    answerer.send(&off).await?;
    let mut ans = answerer.wait_prefix("SDP ", Duration::from_secs(6)).await?;
    if strip_host {
        ans = strip_host_cands(&ans)?;
    }
    offerer.send(&ans).await?;
    offerer.send("CAND a=end-of-candidates").await?;
    answerer.send("CAND a=end-of-candidates").await?;
    Ok(())
}

/// Triggers `RESTART` on `switcher`, forwards the offer SDP -> answer SDP, then trickles `CAND`s.
pub async fn restart_and_signal(
    switcher: &mut P2pPeer,
    other: &mut P2pPeer,
    new_bind: Ipv4Addr,
    stun_arg: &str,
) -> Result<(String, Vec<String>)> {
    // Drain any stale SDP/CAND lines before restarting
    let _ = switcher.take_prefix("CAND ");
    let _ = switcher.take_prefix("SDP ");
    let _ = other.take_prefix("SDP ");
    switcher
        .send(&format!("RESTART {new_bind}:0 {stun_arg}"))
        .await?;
    let off = switcher.wait_prefix("SDP ", Duration::from_secs(8)).await?;
    let off_text = decode_sdp(&off)?;
    other.send(&off).await?;
    let ans = other.wait_prefix("SDP ", Duration::from_secs(8)).await?;
    switcher.send(&ans).await?;
    // Wait briefly for end-of-candidates line from switcher
    let _ = switcher
        .wait_prefix("CAND a=end-of-candidates", Duration::from_secs(2))
        .await;
    let cands = switcher.take_prefix("CAND ");
    for c in &cands {
        other.send(c).await?;
    }
    other.send("CAND a=end-of-candidates").await?;
    Ok((off_text, cands))
}

pub fn default_opts(is_offer: bool) -> SpawnOpts {
    SpawnOpts {
        is_offer,
        seed: if is_offer { SEED_A } else { SEED_B }.to_string(),
        remote_pub: if is_offer { PUB_B } else { PUB_A }.to_string(),
        timeout_secs: 45,
        ..Default::default()
    }
}
