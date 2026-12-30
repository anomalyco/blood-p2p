mod harness;
#[cfg(feature = "iroh-compare")]
mod iroh_cmp;
mod servers;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use patchbay::{
    Firewall, IfaceConfig, IpSupport, Lab, LinkCondition, LinkDirection, Nat, NatConfig,
    NatFiltering, NatMapping, NatV6Mode, RouterPreset,
};
use serde::Serialize;
use tokio::process::Command;

use harness::{default_opts, exchange_sdp, restart_and_signal, P2pPeer};
use servers::{spawn_relay, spawn_stun, RelayGuard, StunGuard};

#[derive(Clone, Debug)]
pub struct CaseOutcome {
    pub detail: String,
    pub mode: Option<String>,
    pub latency_ms: Option<u64>,
    pub throughput_mbs: Option<f64>,
}

impl CaseOutcome {
    fn info(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            mode: None,
            latency_ms: None,
            throughput_mbs: None,
        }
    }

    fn with_mode(mode: &str, latency_ms: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            mode: Some(short_mode(mode)),
            latency_ms,
            throughput_mbs: None,
        }
    }
}

fn short_mode(mode: &str) -> String {
    mode.strip_prefix("PathMode.").unwrap_or(mode).to_string()
}

#[derive(Clone, Debug, Serialize)]
pub struct CaseMetric {
    pub name: String,
    pub ok: bool,
    pub mode: Option<String>,
    pub latency_ms: Option<u64>,
    pub throughput_mbs: Option<f64>,
    pub elapsed_ms: u64,
    pub detail: String,
}

impl CaseMetric {
    fn cell_text(&self) -> String {
        if !self.ok {
            let short: String = self.detail.chars().take(24).collect();
            return format!("FAIL {short}");
        }
        if let Some(mbs) = self.throughput_mbs {
            if let Some(ms) = self.latency_ms {
                return format!("PASS {mbs:.2} MB/s ({ms}ms)");
            }
            return format!("PASS {mbs:.2} MB/s");
        }
        match (&self.mode, self.latency_ms) {
            (Some(m), Some(ms)) => format!("PASS {m} {ms}ms"),
            (Some(m), None) => format!("PASS {m}"),
            (None, Some(ms)) => format!("PASS {ms}ms"),
            (None, None) => "PASS".to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct ComparisonRow {
    scenario: String,
    blood: CaseMetric,
    iroh: CaseMetric,
    parity: String,
}

#[derive(Clone, Debug, Serialize)]
struct JsonReport {
    blood_passed: usize,
    blood_failed: usize,
    iroh_passed: Option<usize>,
    iroh_failed: Option<usize>,
    regressions: Vec<String>,
    blood: Vec<CaseMetric>,
    iroh: Vec<CaseMetric>,
    comparisons: Vec<ComparisonRow>,
}

struct Dc {
    _router: patchbay::Router,
    dev: patchbay::Device,
    stun1: StunGuard,
    stun2: StunGuard,
}

async fn setup_dc(lab: &Lab) -> Result<Dc> {
    let router = lab
        .add_router("dc")
        .preset(RouterPreset::Public)
        .build()
        .await?;
    let dev = lab
        .add_device("dc-srv")
        .iface("eth0", router.id())
        .build()
        .await?;
    let ip = IpAddr::V4(dev.ip().ok_or_else(|| anyhow!("dc-srv has no v4"))?);
    let stun1 = spawn_stun(&dev, SocketAddr::new(ip, 3478)).await?;
    let stun2 = spawn_stun(&dev, SocketAddr::new(ip, 3479)).await?;
    Ok(Dc {
        _router: router,
        dev,
        stun1,
        stun2,
    })
}

fn degrade_levels() -> Vec<LinkCondition> {
    vec![
        LinkCondition::new()
            .rate_mbit(100)
            .rtt_ms(16)
            .bursty_loss(0.1)
            .label("0:good-wifi"),
        LinkCondition::new()
            .rate_mbit(25)
            .rtt_ms(40)
            .jitter_ms(12)
            .loss_pct(1.0)
            .loss_burst_pkts(6)
            .label("1:congested-wifi"),
        LinkCondition::new()
            .rate_mbit(8)
            .rtt_ms(90)
            .jitter_ms(15)
            .loss_pct(2.0)
            .loss_burst_pkts(8)
            .label("2:weak-4g"),
        LinkCondition::new()
            .rate_mbit(3)
            .rtt_ms(200)
            .jitter_ms(30)
            .loss_pct(3.0)
            .loss_burst_pkts(10)
            .label("3:slow-3g"),
        LinkCondition::new()
            .rate_kbit(1500)
            .rtt_ms(300)
            .jitter_ms(40)
            .loss_pct(5.0)
            .loss_burst_pkts(12)
            .label("4:poor-cell"),
        LinkCondition::new()
            .rate_kbit(800)
            .rtt_ms(450)
            .jitter_ms(60)
            .loss_pct(8.0)
            .loss_burst_pkts(20)
            .label("5:edge"),
        LinkCondition::new()
            .rate_mbit(25)
            .rtt_ms(600)
            .jitter_ms(40)
            .loss_pct(1.5)
            .loss_burst_pkts(6)
            .label("6:satellite"),
    ]
}

async fn run_nat_cell(bin: &Path, na: Nat, nb: Nat) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let ra = lab.add_router("ra").nat(na).build().await?;
    let rb = lab.add_router("rb").nat(nb).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());

    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;

    let expect_direct = !matches!(
        (na, nb),
        (Nat::Moderate, Nat::Strict) | (Nat::Strict, Nat::Moderate) | (Nat::Strict, Nat::Strict)
    );
    let t0 = Instant::now();
    let st = if expect_direct {
        pa.wait_direct(Duration::from_secs(12)).await?
    } else {
        pa.wait_relay_mode(Duration::from_secs(10)).await?
    };
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 2048").await?;
    pb.wait_recv_verified(1, 2048, Duration::from_secs(6)).await?;
    pb.send("SEND 2 2048").await?;
    pa.wait_recv_verified(2, 2048, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

async fn run_cgnat(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let isp_a = lab.add_router("isp-a").nat(Nat::Open).build().await?;
    let isp_b = lab.add_router("isp-b").nat(Nat::Open).build().await?;
    let home_a = lab
        .add_router("home-a")
        .upstream(isp_a.id())
        .nat(Nat::Moderate)
        .build()
        .await?;
    let home_b = lab
        .add_router("home-b")
        .upstream(isp_b.id())
        .nat(Nat::Moderate)
        .build()
        .await?;
    let da = lab.add_device("a").iface("eth0", home_a.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", home_b.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let t0 = Instant::now();
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 4096").await?;
    pb.wait_recv_verified(1, 4096, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

async fn run_hairpin(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let hp_cfg = NatConfig::builder()
        .mapping(NatMapping::EndpointIndependent)
        .filtering(NatFiltering::EndpointIndependent)
        .hairpin(true)
        .build()?;
    let r = lab.add_router("hp").nat(hp_cfg).build().await?;
    let da = lab.add_device("a").iface("eth0", r.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", r.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    // Strip host candidates so traffic MUST hairpin through the router's WAN IP
    exchange_sdp(&mut pa, &mut pb, true).await?;
    let t0 = Instant::now();
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 1024").await?;
    pb.wait_recv_verified(1, 1024, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

async fn run_degrade_rung(
    bin: &Path,
    cond: LinkCondition,
    require_direct: bool,
) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let ra = lab.add_router("ra").nat(Nat::Moderate).build().await?;
    let rb = lab.add_router("rb").nat(Nat::Moderate).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;
    da.iface("eth0")
        .unwrap()
        .set_condition(cond, LinkDirection::Both)
        .await?;

    // Keep the peer's idle timeout above wait_direct (20s) + recv_wait (35s) so a
    // Gilbert-Elliott loss burst during initial connect doesn't close both peers at 30s.
    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    ob.timeout_secs = 90;
    ob.idle_timeout_ms = Some(75_000);
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    oa.timeout_secs = 90;
    oa.idle_timeout_ms = Some(75_000);
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;

    let t0 = Instant::now();
    let dir_res = pa.wait_direct(Duration::from_secs(20)).await;
    let dt = t0.elapsed().as_millis() as u64;
    let mode = match &dir_res {
        Ok(s) => s.mode.clone(),
        Err(e) => {
            if require_direct {
                let ad = pa.diagnostics();
                let bd = pb.diagnostics();
                pa.kill().await;
                pb.kill().await;
                return Err(anyhow!("did not reach direct within 20s ({e}); a=[{ad}] b=[{bd}]"));
            }
            let s = pa.stats().await?;
            s.mode
        }
    };
    for seq in 1..=8u64 {
        pa.send(&format!("SEND {seq} 2048")).await?;
    }
    // Severe lossy rungs (require_direct = false) allow room for a 3-miss (15-20s) failover to relay.
    let recv_wait = Duration::from_secs(if require_direct { 25 } else { 35 });
    for seq in 1..=8u64 {
        if let Err(e) = pb.wait_recv_verified(seq, 2048, recv_wait).await {
            let a_info = match pa.stats().await {
                Ok(s) => format!("{s:?} [{}]", pa.diagnostics()),
                Err(_) => pa.diagnostics(),
            };
            let b_info = match pb.stats().await {
                Ok(s) => format!("{s:?} [{}]", pb.diagnostics()),
                Err(_) => pb.diagnostics(),
            };
            pa.kill().await;
            pb.kill().await;
            return Err(anyhow!("{e}; a={a_info}; b={b_info}"));
        }
    }
    let final_mode = if mode.contains("None") {
        pa.stats().await.map(|s| s.mode).unwrap_or(mode)
    } else {
        mode
    };
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &final_mode,
        Some(dt),
        format!("mode={final_mode} direct_ms={dt} 8/8"),
    ))
}

async fn run_relay_udp_blocked(bin: &Path, block_a: bool, block_b: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 443)).await?;
    let mut rba = lab.add_router("ra").nat(Nat::Moderate);
    let mut rbb = lab.add_router("rb").nat(Nat::Moderate);
    if block_a {
        rba = rba.firewall_custom(|f| f.block_udp().allow_udp(&[53]));
    }
    if block_b {
        rbb = rbb.firewall_custom(|f| f.block_udp().allow_udp(&[53]));
    }
    let ra = rba.build().await?;
    let rb = rbb.build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    let mut ob = default_opts(false);
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.relay = Some(relay.addr());
    let t0 = Instant::now();
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    let st = pa.wait_relay_mode(Duration::from_secs(10)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 4096").await?;
    pb.wait_recv_verified(1, 4096, Duration::from_secs(6)).await?;
    pb.send("SEND 2 4096").await?;
    pa.wait_recv_verified(2, 4096, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

async fn run_relay_outage(bin: &Path, drop_client: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let ra = lab.add_router("ra").nat(Nat::Strict).build().await?;
    let rb = lab.add_router("rb").nat(Nat::Strict).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    let mut ob = default_opts(false);
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.relay = Some(relay.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    pa.wait_relay_mode(Duration::from_secs(10)).await?;
    pa.send("SEND 1 1024").await?;
    pb.wait_recv_verified(1, 1024, Duration::from_secs(6)).await?;

    let target_dev = if drop_client { &da } else { &db };
    target_dev.iface("eth0").unwrap().link_down().await?;
    // Queue frames while link is down
    pa.send("SEND 2 1024").await?;
    pa.send("SEND 3 1024").await?;
    tokio::time::sleep(Duration::from_millis(800)).await;
    target_dev.iface("eth0").unwrap().link_up().await?;

    // Wait for lossless recovery
    pb.wait_recv_verified(2, 1024, Duration::from_secs(15)).await?;
    pb.wait_recv_verified(3, 1024, Duration::from_secs(15)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::info("recovered 3/3"))
}

async fn run_relay_restart(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let raddr = SocketAddr::new(dc.stun1.addr().ip(), 4430);
    let relay: RelayGuard = spawn_relay(&dc.dev, raddr).await?;
    let ra = lab.add_router("ra").nat(Nat::Strict).build().await?;
    let rb = lab.add_router("rb").nat(Nat::Strict).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    let mut ob = default_opts(false);
    ob.relay = Some(raddr);
    let mut oa = default_opts(true);
    oa.relay = Some(raddr);
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    pa.wait_relay_mode(Duration::from_secs(10)).await?;
    pa.send("SEND 1 512").await?;
    pb.wait_recv_verified(1, 512, Duration::from_secs(5)).await?;

    relay.stop();
    pa.wait_prefix("RELAY_DOWN", Duration::from_secs(5)).await?;
    pa.send("SEND 2 2048").await?;
    tokio::time::sleep(Duration::from_millis(350)).await;
    let _relay2 = spawn_relay(&dc.dev, raddr).await?;
    pa.wait_prefix("RELAY_UP", Duration::from_secs(10)).await?;
    pb.wait_prefix("RELAY_UP", Duration::from_secs(10)).await?;
    pb.wait_recv_verified(2, 2048, Duration::from_secs(10)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::info("restarted+recovered"))
}

async fn run_relay_swap(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let r1 = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4431)).await?;
    let r2 = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4432)).await?;
    let ra = lab.add_router("ra").nat(Nat::Strict).build().await?;
    let rb = lab.add_router("rb").nat(Nat::Strict).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    let mut ob = default_opts(false);
    ob.relay = Some(r1.addr());
    let mut oa = default_opts(true);
    oa.relay = Some(r1.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    pa.wait_relay_mode(Duration::from_secs(10)).await?;
    pa.send("SEND 1 512").await?;
    pb.wait_recv_verified(1, 512, Duration::from_secs(5)).await?;

    let _ = pa.take_prefix("RELAY_UP");
    let _ = pb.take_prefix("RELAY_UP");
    pa.send(&format!("RELAY {}", r2.addr())).await?;
    pb.send(&format!("RELAY {}", r2.addr())).await?;
    pa.wait_prefix("RELAY_UP", Duration::from_secs(5)).await?;
    pb.wait_prefix("RELAY_UP", Duration::from_secs(5)).await?;
    pa.send("SEND 2 4096").await?;
    pb.wait_recv_verified(2, 4096, Duration::from_secs(10)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::info("swapped r1->r2"))
}

async fn run_switch_uplink(bin: &Path, switch_client: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let obs_r = lab.add_router("obs").nat(Nat::Moderate).build().await?;
    let from_r = lab.add_router("from").nat(Nat::Moderate).build().await?;
    let to_r = lab.add_router("to").nat(Nat::Moderate).build().await?;
    let da = lab.add_device("a").iface("eth0", from_r.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", obs_r.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    pa.wait_direct(Duration::from_secs(12)).await?;
    pa.send("SEND 1 1024").await?;
    pb.wait_recv_verified(1, 1024, Duration::from_secs(5)).await?;

    // Replug switching device to new router
    let old_ip = if switch_client { da.ip() } else { db.ip() }.unwrap();
    if switch_client {
        da.iface("eth0").unwrap().replug(to_r.id()).await?;
    } else {
        db.iface("eth0").unwrap().replug(to_r.id()).await?;
    }
    let new_ip = if switch_client { da.ip() } else { db.ip() }.unwrap();
    if new_ip == old_ip {
        return Err(anyhow!("replug did not change IP: {old_ip}"));
    }

    let t0 = Instant::now();
    if switch_client {
        let _ = restart_and_signal(&mut pa, &mut pb, new_ip, "stun").await?;
    } else {
        let _ = restart_and_signal(&mut pb, &mut pa, new_ip, "stun").await?;
    }
    let st = pa.wait_direct(Duration::from_secs(10)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 2 2048").await?;
    pb.wait_recv_verified(2, 2048, Duration::from_secs(5)).await?;
    pb.send("SEND 3 2048").await?;
    pa.wait_recv_verified(3, 2048, Duration::from_secs(5)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("{old_ip}->{new_ip} mode={} {dt}ms", st.mode),
    ))
}

async fn run_nowan_double_switch(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let lan_a = lab.add_router("lan-a").preset(RouterPreset::Home).build().await?;
    let lan_b = lab.add_router("lan-b").preset(RouterPreset::Home).build().await?;
    let lan_c = lab.add_router("lan-c").preset(RouterPreset::Home).build().await?;
    let da = lab.add_device("a").iface("eth0", lan_a.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", lan_a.id()).build().await?;

    let mut pb = P2pPeer::spawn(&db, bin, "b", default_opts(false)).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", default_opts(true)).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    pa.wait_direct(Duration::from_secs(8)).await?;
    pa.send("SEND 1 512").await?;
    pb.wait_recv_verified(1, 512, Duration::from_secs(5)).await?;

    let mut prev_ip = da.ip().unwrap();
    for (idx, target) in [(2u64, &lan_b), (3u64, &lan_c)] {
        da.iface("eth0").unwrap().replug(target.id()).await?;
        db.iface("eth0").unwrap().replug(target.id()).await?;
        let na = da.ip().unwrap();
        let nb = db.ip().unwrap();
        let t0 = Instant::now();
        pb.send(&format!("REFRESH_CANDS {nb}:0")).await?;
        let (off_sdp, _cands) = restart_and_signal(&mut pa, &mut pb, na, "none").await?;
        if off_sdp.contains(&prev_ip.to_string()) {
            pa.kill().await;
            pb.kill().await;
            return Err(anyhow!("stale old IP {prev_ip} leaked in restart SDP #{idx}"));
        }
        let _ = pb
            .wait_prefix("CAND a=end-of-candidates", Duration::from_secs(2))
            .await;
        for c in pb.take_prefix("CAND ") {
            pa.send(&c).await?;
        }
        pa.send("CAND a=end-of-candidates").await?;
        pa.wait_direct(Duration::from_secs(8)).await?;
        let dt = t0.elapsed();
        if dt >= Duration::from_secs(8) {
            return Err(anyhow!("switch #{idx} exceeded 8s: {dt:?}"));
        }
        pa.send(&format!("SEND {idx} 1024")).await?;
        pb.wait_recv_verified(idx, 1024, Duration::from_secs(5)).await?;
        prev_ip = na;
    }
    let st = pa.stats().await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::info(format!(
        "2 switches restarts={}",
        st.restarts
    )))
}

async fn run_stream_affinity(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 443)).await?;
    let wan_a = lab
        .add_router("wan-a")
        .firewall(Firewall::Corporate)
        .build()
        .await?;
    let wan_b = lab
        .add_router("wan-b")
        .firewall(Firewall::Corporate)
        .build()
        .await?;
    let lan = lab.add_router("lan").build().await?;

    let da = lab
        .add_device("a")
        .iface("eth0", IfaceConfig::routed(wan_a.id()))
        .iface("eth1", IfaceConfig::routed(lan.id()))
        .default_via("eth0")
        .build()
        .await?;
    let db = lab
        .add_device("b")
        .iface("eth0", IfaceConfig::routed(wan_b.id()))
        .iface("eth1", IfaceConfig::routed(lan.id()))
        .default_via("eth0")
        .build()
        .await?;
    let lan_a = da.iface("eth1").unwrap().ip().unwrap();
    let lan_b = db.iface("eth1").unwrap().ip().unwrap();

    let mut ob = default_opts(false);
    ob.bind = Some(SocketAddr::new(IpAddr::V4(lan_b), 0));
    ob.relay = Some(relay.addr());
    ob.timeout_secs = 90;
    let mut oa = default_opts(true);
    oa.bind = Some(SocketAddr::new(IpAddr::V4(lan_a), 0));
    oa.relay = Some(relay.addr());
    oa.timeout_secs = 90;
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    pa.wait_direct(Duration::from_secs(10)).await?;
    pa.send("SEND 1 1024").await?;
    pb.wait_recv_verified(1, 1024, Duration::from_secs(5)).await?;

    // Drop direct LAN -> must fail over to TCP relay on eth0 (default 3 misses x 5s probe + initial interval = ~20s)
    da.iface("eth1").unwrap().link_down().await?;
    pa.wait_relay_mode(Duration::from_secs(28)).await?;
    pa.send("SEND 2 1024").await?;
    pb.wait_recv_verified(2, 1024, Duration::from_secs(8)).await?;

    // Restore LAN -> re-upgrade to direct
    da.iface("eth1").unwrap().link_up().await?;
    let _ = restart_and_signal(&mut pa, &mut pb, lan_a, "none").await?;
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    pa.send("SEND 3 1024").await?;
    pb.wait_recv_verified(3, 1024, Duration::from_secs(5)).await?;
    pa.kill().await;
    pb.kill().await;
    if st.failovers == 0 {
        return Err(anyhow!("expected relay failovers >= 1, got {st:?}"));
    }
    Ok(CaseOutcome::info(format!(
        "upgrades={} failovers={}",
        st.upgrades, st.failovers
    )))
}

async fn run_bench_case(
    bin: &Path,
    label: &str,
    frames: u64,
    frame_size: u64,
    rtt_ms: Option<u32>,
) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let lan = lab.add_router("lan").build().await?;
    let da = lab.add_device("a").iface("eth0", lan.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", lan.id()).build().await?;
    if let Some(rtt) = rtt_ms {
        da.iface("eth0")
            .unwrap()
            .set_condition(LinkCondition::new().rtt_ms(rtt), LinkDirection::Both)
            .await?;
    }

    let mut ob = default_opts(false);
    ob.quiet_rx = true;
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.quiet_rx = true;
    oa.relay = Some(relay.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let st = pa.wait_direct(Duration::from_secs(10)).await?;
    pa.send(&format!("BENCH {frames} {frame_size}")).await?;
    let done = pa.wait_prefix("BENCH_DONE ", Duration::from_secs(45)).await?;
    let parts: Vec<&str> = done.split_whitespace().collect();
    let ms_str = parts.get(2).copied().unwrap_or("?");
    let ms_num: Option<u64> = ms_str.parse().ok();
    let mbps_x100: f64 = parts.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let mbs = mbps_x100 / 100.0;
    let sb = pb.stats().await?;
    pa.kill().await;
    pb.kill().await;
    if sb.rx_frames != frames || sb.rx_bytes != frames * frame_size {
        return Err(anyhow!("bench rx mismatch: {sb:?}"));
    }
    Ok(CaseOutcome {
        detail: format!("{label} in {ms_str}ms ({mbs:.2} MB/s)"),
        mode: Some(short_mode(&st.mode)),
        latency_ms: ms_num,
        throughput_mbs: Some(mbs),
    })
}

async fn run_ext_cgnat_short_udp_timeout(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    // 8s conntrack UDP timeout (default is 30s/300s); p2p_conn probes every 5s.
    let short_isp = || {
        NatConfig::builder()
            .mapping(NatMapping::EndpointIndependent)
            .filtering(NatFiltering::EndpointIndependent)
            .udp_timeout(8)
            .udp_stream_timeout(8)
            .build()
    };
    let short_home = || {
        NatConfig::builder()
            .mapping(NatMapping::EndpointIndependent)
            .filtering(NatFiltering::AddressAndPortDependent)
            .udp_timeout(8)
            .udp_stream_timeout(8)
            .build()
    };
    let isp_a = lab.add_router("isp-a").nat(short_isp()?).build().await?;
    let isp_b = lab.add_router("isp-b").nat(short_isp()?).build().await?;
    let home_a = lab
        .add_router("home-a")
        .upstream(isp_a.id())
        .nat(short_home()?)
        .build()
        .await?;
    let home_b = lab
        .add_router("home-b")
        .upstream(isp_b.id())
        .nat(short_home()?)
        .build()
        .await?;
    let da = lab.add_device("a").iface("eth0", home_a.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", home_b.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    ob.timeout_secs = 60;
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    oa.timeout_secs = 60;
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let t0 = Instant::now();
    pa.wait_direct(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 2048").await?;
    pb.wait_recv_verified(1, 2048, Duration::from_secs(6)).await?;

    // Idle longer than the 8s UDP conntrack timeout; keepalives must hold the pinhole.
    tokio::time::sleep(Duration::from_secs(11)).await;
    let st_before = pa.stats().await?;
    pa.send("SEND 2 2048").await?;
    pb.wait_recv_verified(2, 2048, Duration::from_secs(8)).await?;
    pb.send("SEND 3 2048").await?;
    pa.wait_recv_verified(3, 2048, Duration::from_secs(8)).await?;
    let st = pa.stats().await?;
    pa.kill().await;
    pb.kill().await;
    if !st.is_direct() || st.failovers > 0 || st.tx_dir <= st_before.tx_dir {
        return Err(anyhow!(
            "direct pinhole did not survive 11s idle (udp_timeout=8s): before={st_before:?} after={st:?}"
        ));
    }
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms survived_11s_idle(udp_timeout=8s)", st.mode),
    ))
}

async fn run_ext_firewall_443_only(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 443)).await?;
    let blocked_relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let ra = lab
        .add_router("ra")
        .nat(Nat::Moderate)
        .firewall_custom(|f| f.block_inbound().block_udp().allow_tcp(&[443]))
        .build()
        .await?;
    let rb = lab
        .add_router("rb")
        .nat(Nat::Moderate)
        .firewall_custom(|f| f.block_inbound().block_udp().allow_tcp(&[443]))
        .build()
        .await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;

    // Sanity-check that non-443 TCP is genuinely dropped by the firewall.
    let blocked_addr = blocked_relay.addr();
    let probe_ok = da
        .spawn(move |_| async move {
            tokio::time::timeout(
                Duration::from_millis(300),
                tokio::net::TcpStream::connect(blocked_addr),
            )
            .await
            .is_ok_and(|r| r.is_ok())
        })?
        .await?;
    if probe_ok {
        return Err(anyhow!("firewall allowed non-443 TCP to {blocked_addr}"));
    }

    // Configure STUN too so peers exercise silent-UDP-drop + TCP/443 relay fallback.
    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    let t0 = Instant::now();
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    let st = pa.wait_relay_mode(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 4096").await?;
    pb.wait_recv_verified(1, 4096, Duration::from_secs(6)).await?;
    pb.send("SEND 2 4096").await?;
    pa.wait_recv_verified(2, 4096, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms tcp443-only", st.mode),
    ))
}

async fn run_ext_mtu_1280(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let ra = lab
        .add_router("ra")
        .nat(Nat::Moderate)
        .mtu(1280)
        .block_icmp_frag_needed()
        .build()
        .await?;
    let rb = lab
        .add_router("rb")
        .nat(Nat::Moderate)
        .mtu(1280)
        .block_icmp_frag_needed()
        .build()
        .await?;
    let da = lab
        .add_device("a")
        .mtu(1280)
        .iface("eth0", ra.id())
        .build()
        .await?;
    let db = lab
        .add_device("b")
        .mtu(1280)
        .iface("eth0", rb.id())
        .build()
        .await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let t0 = Instant::now();
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    for (seq, sz) in [(1u64, 16384usize), (3u64, 32768usize)] {
        pa.send(&format!("SEND {seq} {sz}")).await?;
        pb.wait_recv_verified(seq, sz, Duration::from_secs(10)).await?;
        pb.send(&format!("SEND {} {sz}", seq + 1)).await?;
        pa.wait_recv_verified(seq + 1, sz, Duration::from_secs(10)).await?;
    }
    let after = pa.stats().await?;
    pa.kill().await;
    pb.kill().await;
    if !after.is_direct() {
        return Err(anyhow!("expected direct path under MTU 1280, got {after:?}"));
    }
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms mtu=1280 16k+32k", st.mode),
    ))
}

fn nat64_embed(v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

/// IPv6-only direct scenario (gated behind `--ipv6` until IPv6 UDP lands in `p2p_io`).
async fn run_ipv6_direct_v6only(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc_r = lab
        .add_router("dc")
        .preset(RouterPreset::Public)
        .ip_support(IpSupport::V6Only)
        .build()
        .await?;
    let dc_d = lab.add_device("dc-srv").iface("eth0", dc_r.id()).build().await?;
    let dc_ip6 = dc_d.ip6().ok_or_else(|| anyhow!("dc-srv has no v6"))?;
    let stun = spawn_stun(&dc_d, SocketAddr::new(IpAddr::V6(dc_ip6), 3478)).await?;

    let ra = lab
        .add_router("ra")
        .nat(Nat::None)
        .ip_support(IpSupport::V6Only)
        .firewall(Firewall::BlockInbound)
        .build()
        .await?;
    let rb = lab
        .add_router("rb")
        .nat(Nat::None)
        .ip_support(IpSupport::V6Only)
        .firewall(Firewall::BlockInbound)
        .build()
        .await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;
    let ip_a = da.ip6().ok_or_else(|| anyhow!("a has no v6"))?;
    let ip_b = db.ip6().ok_or_else(|| anyhow!("b has no v6"))?;

    let mut ob = default_opts(false);
    ob.bind = Some(SocketAddr::new(IpAddr::V6(ip_b), 0));
    ob.stun = Some(stun.addr());
    let mut oa = default_opts(true);
    oa.bind = Some(SocketAddr::new(IpAddr::V6(ip_a), 0));
    oa.stun = Some(stun.addr());
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let t0 = Instant::now();
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 2048").await?;
    pb.wait_recv_verified(1, 2048, Duration::from_secs(6)).await?;
    pb.send("SEND 2 2048").await?;
    pa.wait_recv_verified(2, 2048, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

/// NAT64 (IPv6-only client via `64:ff9b::/96` -> IPv4-only server) scaffold, gated behind `--ipv6`.
async fn run_ipv6_nat64(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let dc_v4 = match dc.stun1.addr().ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => unreachable!(),
    };
    let relay = spawn_relay(&dc.dev, SocketAddr::new(IpAddr::V4(dc_v4), 4430)).await?;
    let ra = lab
        .add_router("ra")
        .ip_support(IpSupport::DualStack)
        .nat_v6(NatV6Mode::Nat64)
        .build()
        .await?;
    let rb = lab
        .add_router("rb")
        .ip_support(IpSupport::V4Only)
        .nat(Nat::None)
        .build()
        .await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;
    let ip_a6 = da.ip6().ok_or_else(|| anyhow!("a has no v6"))?;
    let dc_nat64 = IpAddr::V6(nat64_embed(dc_v4));

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.bind = Some(SocketAddr::new(IpAddr::V6(ip_a6), 0));
    oa.stun = Some(SocketAddr::new(dc_nat64, 3478));
    oa.relay = Some(SocketAddr::new(dc_nat64, 4430));
    let mut pb = P2pPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = P2pPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let t0 = Instant::now();
    let st = match pa.wait_direct(Duration::from_secs(10)).await {
        Ok(s) => s,
        Err(_) => pa.wait_relay_mode(Duration::from_secs(10)).await?,
    };
    let dt = t0.elapsed().as_millis() as u64;
    pa.send("SEND 1 2048").await?;
    pb.wait_recv_verified(1, 2048, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(CaseOutcome::with_mode(
        &st.mode,
        Some(dt),
        format!("mode={} {dt}ms", st.mode),
    ))
}

async fn run_doctor(bin: &Path) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let mut summary = Vec::new();
    for (name, nat, want) in [
        ("public", Nat::None, "NAT DIRECT"),
        ("moderate", Nat::Moderate, "NAT EIM"),
        ("strict", Nat::Strict, "NAT EDM"),
    ] {
        let r = lab.add_router(name).nat(nat).build().await?;
        let d = lab
            .add_device(&format!("d-{name}"))
            .iface("eth0", r.id())
            .build()
            .await?;
        let mut cmd = Command::new(bin);
        cmd.arg("doctor")
            .arg("--stun")
            .arg(dc.stun1.addr().to_string())
            .arg("--stun2")
            .arg(dc.stun2.addr().to_string())
            .arg("--relay")
            .arg(relay.addr().to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = d.spawn_command(cmd)?;
        let out = tokio::time::timeout(Duration::from_secs(6), child.wait_with_output()).await??;
        let text = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() || !text.contains(want) || !text.contains("RELAY ok") {
            return Err(anyhow!(
                "doctor {name} wanted {want:?}, status={}, stdout:\n{text}\nstderr:\n{err}",
                out.status
            ));
        }
        summary.push(format!("{name}={want}"));
    }
    Ok(CaseOutcome::info(summary.join(" ")))
}

async fn run_case<F, Fut>(
    tag: &str,
    name: &str,
    filter: Option<&str>,
    f: F,
    results: &mut Vec<CaseMetric>,
) where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<CaseOutcome>>,
{
    if let Some(flt) = filter {
        if !name.contains(flt) {
            return;
        }
    }
    let t0 = Instant::now();
    let res = f().await;
    let elapsed = t0.elapsed();
    let elapsed_ms = elapsed.as_millis() as u64;
    let prefix = if tag.is_empty() {
        String::new()
    } else {
        format!("[{tag}] ")
    };
    match res {
        Ok(out) => {
            println!(
                "  {prefix}PASS {name:<28} ({:.2}s) {}",
                elapsed.as_secs_f64(),
                out.detail
            );
            results.push(CaseMetric {
                name: name.to_string(),
                ok: true,
                mode: out.mode,
                latency_ms: out.latency_ms,
                throughput_mbs: out.throughput_mbs,
                elapsed_ms,
                detail: out.detail,
            });
        }
        Err(e) => {
            let detail = format!("{e:#}");
            println!(
                "  {prefix}FAIL {name:<28} ({:.2}s) {detail}",
                elapsed.as_secs_f64()
            );
            results.push(CaseMetric {
                name: name.to_string(),
                ok: false,
                mode: None,
                latency_ms: None,
                throughput_mbs: None,
                elapsed_ms,
                detail,
            });
        }
    }
}

fn print_comparison_table(
    blood: &[CaseMetric],
    iroh: &[CaseMetric],
) -> (Vec<ComparisonRow>, Vec<String>) {
    let iroh_by_name: HashMap<&str, &CaseMetric> =
        iroh.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut rows = Vec::new();
    let mut regressions = Vec::new();

    println!();
    println!("=== head-to-head: blood-p2p vs iroh 1.7 ===");
    println!(
        "{:<30} | {:<30} | {:<30} | {}",
        "scenario", "blood-p2p", "iroh 1.7", "parity"
    );
    println!(
        "{:-<30}-+-{:-<30}-+-{:-<30}-+-{:-<10}",
        "", "", "", ""
    );
    for b in blood {
        let Some(&ir) = iroh_by_name.get(b.name.as_str()) else {
            continue;
        };
        let parity = match (b.ok, ir.ok) {
            (true, true) => "ok",
            (true, false) => "blood-only",
            (false, false) => "both-fail",
            (false, true) => {
                regressions.push(b.name.clone());
                "REGRESSION"
            }
        };
        println!(
            "{:<30} | {:<30} | {:<30} | {}",
            b.name,
            b.cell_text(),
            ir.cell_text(),
            parity
        );
        rows.push(ComparisonRow {
            scenario: b.name.clone(),
            blood: b.clone(),
            iroh: ir.clone(),
            parity: parity.to_string(),
        });
    }
    let b_pass = rows.iter().filter(|r| r.blood.ok).count();
    let i_pass = rows.iter().filter(|r| r.iroh.ok).count();
    println!(
        "PARITY_SUMMARY compared={} blood_pass={b_pass} iroh_pass={i_pass} regressions={}",
        rows.len(),
        regressions.len()
    );
    (rows, regressions)
}

#[cfg(feature = "iroh-compare")]
async fn run_iroh_suite(
    suite: &str,
    no_netem: bool,
    filter: Option<&str>,
) -> Vec<CaseMetric> {
    let want = |s: &str| suite == "all" || suite.split(',').any(|x| x == s);
    let mut out = Vec::new();
    if want("nat") {
        println!("=== iroh: nat (4x4 + cgnat + hairpin) ===");
        let nats = [
            ("none", Nat::None),
            ("open", Nat::Open),
            ("moderate", Nat::Moderate),
            ("strict", Nat::Strict),
        ];
        for (na_s, na) in nats {
            for (nb_s, nb) in nats {
                let label = format!("nat_{na_s}_x_{nb_s}");
                run_case("iroh", &label, filter, || iroh_cmp::run_nat_cell(na, nb), &mut out).await;
            }
        }
        run_case("iroh", "nat_cgnat_x_cgnat", filter, iroh_cmp::run_cgnat, &mut out).await;
        run_case("iroh", "nat_hairpin_same_nat", filter, iroh_cmp::run_hairpin, &mut out).await;
    }
    if want("relay") {
        println!("=== iroh: relay (udp blocked) ===");
        run_case(
            "iroh",
            "relay_udp_blocked_both",
            filter,
            || iroh_cmp::run_relay_udp_blocked(true, true),
            &mut out,
        )
        .await;
        run_case(
            "iroh",
            "relay_udp_blocked_client",
            filter,
            || iroh_cmp::run_relay_udp_blocked(true, false),
            &mut out,
        )
        .await;
        run_case(
            "iroh",
            "relay_udp_blocked_server",
            filter,
            || iroh_cmp::run_relay_udp_blocked(false, true),
            &mut out,
        )
        .await;
    }
    if want("switch") {
        println!("=== iroh: switch-uplink ===");
        run_case(
            "iroh",
            "switch_uplink_client",
            filter,
            || iroh_cmp::run_switch_uplink(true),
            &mut out,
        )
        .await;
        run_case(
            "iroh",
            "switch_uplink_server",
            filter,
            || iroh_cmp::run_switch_uplink(false),
            &mut out,
        )
        .await;
    }
    if want("degrade") && !no_netem {
        println!("=== iroh: degrade (tc netem, Moderate x Moderate) ===");
        for (idx, cond) in degrade_levels().into_iter().enumerate() {
            let label = format!("degrade_{}", cond.label.unwrap_or("rung"));
            let require_direct = idx <= 3;
            run_case(
                "iroh",
                &label,
                filter,
                || iroh_cmp::run_degrade_rung(cond, require_direct),
                &mut out,
            )
            .await;
        }
    }
    if want("extended") {
        println!("=== iroh: extended ===");
        run_case(
            "iroh",
            "ext_cgnat_short_udp_timeout",
            filter,
            iroh_cmp::run_ext_cgnat_short_udp_timeout,
            &mut out,
        )
        .await;
        run_case(
            "iroh",
            "ext_firewall_443_only",
            filter,
            iroh_cmp::run_ext_firewall_443_only,
            &mut out,
        )
        .await;
        run_case(
            "iroh",
            "ext_mtu_1280_cellular",
            filter,
            iroh_cmp::run_ext_mtu_1280,
            &mut out,
        )
        .await;
    }
    if want("bench") {
        println!("=== iroh: bench ===");
        run_case("iroh", "bench_direct_2mib", filter, iroh_cmp::run_bench, &mut out).await;
    }
    out
}

fn main() -> Result<()> {
    // Enter userns before spawning the tokio runtime (patchbay 0.8 requires a userns).
    if let Err(e) = patchbay::init_userns() {
        if patchbay::check_caps().is_err() {
            return Err(e).context("init_userns (run with unprivileged userns enabled)");
        }
    }

    let args: Vec<String> = std::env::args().collect();
    let mut bin: Option<PathBuf> = None;
    let mut suite = "all".to_string();
    let mut no_netem = false;
    let mut ipv6 = false;
    let mut compare_iroh = false;
    let mut gate_parity = false;
    let mut json_out: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bin" => {
                i += 1;
                bin = args.get(i).map(PathBuf::from);
            }
            "--suite" => {
                i += 1;
                suite = args.get(i).cloned().unwrap_or_else(|| "all".into());
            }
            "--filter" => {
                i += 1;
                filter = args.get(i).cloned();
            }
            "--json" => {
                i += 1;
                json_out = args.get(i).map(PathBuf::from);
            }
            "--no-netem" => no_netem = true,
            "--ipv6" => ipv6 = true,
            "--compare-iroh" => compare_iroh = true,
            "--gate-parity" => gate_parity = true,
            other => return Err(anyhow!("unknown flag: {other}")),
        }
        i += 1;
    }

    #[cfg(not(feature = "iroh-compare"))]
    if compare_iroh {
        return Err(anyhow!(
            "--compare-iroh requires building patchbay-runner with --features iroh-compare"
        ));
    }

    let bin = bin.ok_or_else(|| {
        anyhow!(
            "usage: patchbay-runner --bin PATH [--suite all|nat|degrade|relay|switch|nowan|affinity|extended|bench|doctor] [--filter SUBSTR] [--no-netem] [--ipv6] [--compare-iroh] [--gate-parity] [--json PATH]"
        )
    })?;
    let bin =
        std::fs::canonicalize(&bin).with_context(|| format!("canonicalize {}", bin.display()))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let mut blood = Vec::<CaseMetric>::new();
        let flt = filter.as_deref();
        let tag = if compare_iroh { "blood" } else { "" };
        let want = |s: &str| suite == "all" || suite.split(',').any(|x| x == s);

        if want("doctor") {
            println!("=== doctor ===");
            run_case(tag, "doctor_nat_matrix", flt, || run_doctor(&bin), &mut blood).await;
        }
        if want("nat") {
            println!("=== nat (4x4 + cgnat + hairpin) ===");
            let nats = [
                ("none", Nat::None),
                ("open", Nat::Open),
                ("moderate", Nat::Moderate),
                ("strict", Nat::Strict),
            ];
            for (na_s, na) in nats {
                for (nb_s, nb) in nats {
                    let label = format!("nat_{na_s}_x_{nb_s}");
                    run_case(tag, &label, flt, || run_nat_cell(&bin, na, nb), &mut blood).await;
                }
            }
            run_case(tag, "nat_cgnat_x_cgnat", flt, || run_cgnat(&bin), &mut blood).await;
            run_case(tag, "nat_hairpin_same_nat", flt, || run_hairpin(&bin), &mut blood).await;
        }
        if want("relay") {
            println!("=== relay ===");
            run_case(
                tag,
                "relay_udp_blocked_both",
                flt,
                || run_relay_udp_blocked(&bin, true, true),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "relay_udp_blocked_client",
                flt,
                || run_relay_udp_blocked(&bin, true, false),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "relay_udp_blocked_server",
                flt,
                || run_relay_udp_blocked(&bin, false, true),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "relay_link_outage_client",
                flt,
                || run_relay_outage(&bin, true),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "relay_link_outage_server",
                flt,
                || run_relay_outage(&bin, false),
                &mut blood,
            )
            .await;
            run_case(tag, "relay_server_restart", flt, || run_relay_restart(&bin), &mut blood).await;
            run_case(tag, "relay_runtime_swap", flt, || run_relay_swap(&bin), &mut blood).await;
        }
        if want("switch") {
            println!("=== switch-uplink ===");
            run_case(
                tag,
                "switch_uplink_client",
                flt,
                || run_switch_uplink(&bin, true),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "switch_uplink_server",
                flt,
                || run_switch_uplink(&bin, false),
                &mut blood,
            )
            .await;
        }
        if want("nowan") {
            println!("=== network-switch-no-wan ===");
            run_case(
                tag,
                "nowan_double_switch",
                flt,
                || run_nowan_double_switch(&bin),
                &mut blood,
            )
            .await;
        }
        if want("affinity") {
            println!("=== stream-affinity ===");
            run_case(
                tag,
                "affinity_failover_reupgrade",
                flt,
                || run_stream_affinity(&bin),
                &mut blood,
            )
            .await;
        }
        if want("degrade") && !no_netem {
            println!("=== degrade (tc netem, Moderate x Moderate) ===");
            for (idx, cond) in degrade_levels().into_iter().enumerate() {
                let label = format!("degrade_{}", cond.label.unwrap_or("rung"));
                let require_direct = idx <= 3;
                run_case(
                    tag,
                    &label,
                    flt,
                    || run_degrade_rung(&bin, cond, require_direct),
                    &mut blood,
                )
                .await;
            }
        }
        if want("extended") {
            println!("=== extended (short-timeout cgnat, 443-only, mtu-1280) ===");
            run_case(
                tag,
                "ext_cgnat_short_udp_timeout",
                flt,
                || run_ext_cgnat_short_udp_timeout(&bin),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "ext_firewall_443_only",
                flt,
                || run_ext_firewall_443_only(&bin),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "ext_mtu_1280_cellular",
                flt,
                || run_ext_mtu_1280(&bin),
                &mut blood,
            )
            .await;
        }
        if ipv6 || suite.split(',').any(|x| x == "ipv6") {
            println!("=== ipv6 (scaffold, requires IPv6 UDP in p2p_io) ===");
            run_case(
                tag,
                "ipv6_direct_v6only",
                flt,
                || run_ipv6_direct_v6only(&bin),
                &mut blood,
            )
            .await;
            run_case(
                tag,
                "ipv6_nat64_v6_to_v4",
                flt,
                || run_ipv6_nat64(&bin),
                &mut blood,
            )
            .await;
        }
        if want("bench") {
            println!("=== bench ===");
            run_case(tag, "bench_direct_2mib", flt, || run_bench_case(&bin, "2MiB", 128, 16384, None), &mut blood).await;
            run_case(tag, "bench_direct_32mib", flt, || run_bench_case(&bin, "32MiB", 1024, 32768, None), &mut blood).await;
            if !no_netem {
                run_case(tag, "bench_wan_50ms_16mib", flt, || run_bench_case(&bin, "16MiB@50ms", 512, 32768, Some(50)), &mut blood).await;
            }
        }

        let blood_passed = blood.iter().filter(|m| m.ok).count();
        let blood_failed_names: Vec<String> = blood
            .iter()
            .filter(|m| !m.ok)
            .map(|m| m.name.clone())
            .collect();
        println!(
            "PATCHBAY_SUMMARY passed={blood_passed} failed={}",
            blood_failed_names.len()
        );
        if !blood_failed_names.is_empty() {
            println!("FAILED: {}", blood_failed_names.join(", "));
        }

        #[cfg(feature = "iroh-compare")]
        let iroh_results = if compare_iroh {
            run_iroh_suite(&suite, no_netem, flt).await
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "iroh-compare"))]
        let iroh_results: Vec<CaseMetric> = Vec::new();

        let (comparisons, regressions) = if compare_iroh {
            print_comparison_table(&blood, &iroh_results)
        } else {
            (Vec::new(), Vec::new())
        };

        if let Some(path) = json_out {
            let report = JsonReport {
                blood_passed,
                blood_failed: blood_failed_names.len(),
                iroh_passed: compare_iroh.then(|| iroh_results.iter().filter(|m| m.ok).count()),
                iroh_failed: compare_iroh.then(|| iroh_results.iter().filter(|m| !m.ok).count()),
                regressions: regressions.clone(),
                blood,
                iroh: iroh_results,
                comparisons,
            };
            let text = serde_json::to_string_pretty(&report)?;
            if path.as_os_str() == "-" {
                println!("{text}");
            } else {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&path, text)
                    .with_context(|| format!("write json report {}", path.display()))?;
            }
        }

        if compare_iroh {
            if gate_parity && !regressions.is_empty() {
                return Err(anyhow!(
                    "parity gate failed: blood-p2p failed {} scenario(s) that iroh passed: {}",
                    regressions.len(),
                    regressions.join(", ")
                ));
            }
            return Ok(());
        }

        if !blood_failed_names.is_empty() {
            return Err(anyhow!(
                "{} patchbay scenario(s) failed",
                blood_failed_names.len()
            ));
        }
        Ok(())
    })
}
