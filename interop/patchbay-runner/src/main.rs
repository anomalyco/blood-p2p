mod harness;
mod servers;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use patchbay::{
    Firewall, IfaceConfig, Lab, LinkCondition, LinkDirection, Nat, NatConfig, NatFiltering,
    NatMapping, RouterPreset,
};
use tokio::process::Command;

use harness::{
    default_opts, exchange_sdp, restart_and_signal, MeshPeer, PUB_A, PUB_B, SEED_A, SEED_B,
};
use servers::{spawn_relay, spawn_stun, RelayGuard, StunGuard};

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
    let dev = lab.add_device("dc-srv").iface("eth0", router.id()).build().await?;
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
        LinkCondition::new().rate_mbit(100).rtt_ms(16).bursty_loss(0.1).label("0:good-wifi"),
        LinkCondition::new().rate_mbit(25).rtt_ms(40).jitter_ms(12).loss_pct(1.0).loss_burst_pkts(6).label("1:congested-wifi"),
        LinkCondition::new().rate_mbit(8).rtt_ms(90).jitter_ms(15).loss_pct(2.0).loss_burst_pkts(8).label("2:weak-4g"),
        LinkCondition::new().rate_mbit(3).rtt_ms(200).jitter_ms(30).loss_pct(3.0).loss_burst_pkts(10).label("3:slow-3g"),
        LinkCondition::new().rate_kbit(1500).rtt_ms(300).jitter_ms(40).loss_pct(5.0).loss_burst_pkts(12).label("4:poor-cell"),
        LinkCondition::new().rate_kbit(800).rtt_ms(450).jitter_ms(60).loss_pct(8.0).loss_burst_pkts(20).label("5:edge"),
        LinkCondition::new().rate_mbit(25).rtt_ms(600).jitter_ms(40).loss_pct(1.5).loss_burst_pkts(6).label("6:satellite"),
    ]
}

async fn run_nat_cell(bin: &Path, na: Nat, nb: Nat) -> Result<String> {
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

    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    let dt = t0.elapsed().as_millis();
    pa.send("SEND 1 2048").await?;
    pb.wait_recv_verified(1, 2048, Duration::from_secs(6)).await?;
    pb.send("SEND 2 2048").await?;
    pa.wait_recv_verified(2, 2048, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(format!("mode={} {}ms", st.mode, dt))
}

async fn run_cgnat(bin: &Path) -> Result<String> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let isp_a = lab.add_router("isp-a").nat(Nat::Open).build().await?;
    let isp_b = lab.add_router("isp-b").nat(Nat::Open).build().await?;
    let home_a = lab.add_router("home-a").upstream(isp_a.id()).nat(Nat::Moderate).build().await?;
    let home_b = lab.add_router("home-b").upstream(isp_b.id()).nat(Nat::Moderate).build().await?;
    let da = lab.add_device("a").iface("eth0", home_a.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", home_b.id()).build().await?;

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    pa.send("SEND 1 4096").await?;
    pb.wait_recv_verified(1, 4096, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(format!("mode={}", st.mode))
}

async fn run_hairpin(bin: &Path) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
    // Strip host candidates so traffic MUST hairpin through the router's WAN IP
    exchange_sdp(&mut pa, &mut pb, true).await?;
    let st = pa.wait_direct(Duration::from_secs(12)).await?;
    pa.send("SEND 1 1024").await?;
    pb.wait_recv_verified(1, 1024, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(format!("mode={}", st.mode))
}

async fn run_degrade_rung(bin: &Path, cond: LinkCondition, require_direct: bool) -> Result<String> {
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

    let mut ob = default_opts(false);
    ob.stun = Some(dc.stun1.addr());
    ob.relay = Some(relay.addr());
    ob.timeout_secs = 90;
    let mut oa = default_opts(true);
    oa.stun = Some(dc.stun1.addr());
    oa.relay = Some(relay.addr());
    oa.timeout_secs = 90;
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;

    let t0 = Instant::now();
    let dir_res = pa.wait_direct(Duration::from_secs(20)).await;
    let dt = t0.elapsed().as_millis();
    let mode = match &dir_res {
        Ok(s) => s.mode.clone(),
        Err(_) => {
            if require_direct {
                pa.kill().await;
                pb.kill().await;
                return Err(anyhow!("did not reach direct within 20s"));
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
            let a_stats = pa.stats().await.ok();
            let b_stats = pb.stats().await.ok();
            pa.kill().await;
            pb.kill().await;
            return Err(anyhow!("{e}; a_stats={a_stats:?} b_stats={b_stats:?}"));
        }
    }
    pa.kill().await;
    pb.kill().await;
    Ok(format!("mode={mode} direct_ms={dt} 8/8"))
}

async fn run_relay_udp_blocked(bin: &Path, block_a: bool, block_b: bool) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
    let st = pa.wait_relay_mode(Duration::from_secs(10)).await?;
    pa.send("SEND 1 4096").await?;
    pb.wait_recv_verified(1, 4096, Duration::from_secs(6)).await?;
    pb.send("SEND 2 4096").await?;
    pa.wait_recv_verified(2, 4096, Duration::from_secs(6)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(format!("mode={}", st.mode))
}

async fn run_relay_outage(bin: &Path, drop_client: bool) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    Ok("recovered 3/3".to_string())
}

async fn run_relay_restart(bin: &Path) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    Ok("restarted+recovered".to_string())
}

async fn run_relay_swap(bin: &Path) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    Ok("swapped r1->r2".to_string())
}

async fn run_switch_uplink(bin: &Path, switch_client: bool) -> Result<String> {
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    let dt = t0.elapsed().as_millis();
    pa.send("SEND 2 2048").await?;
    pb.wait_recv_verified(2, 2048, Duration::from_secs(5)).await?;
    pb.send("SEND 3 2048").await?;
    pa.wait_recv_verified(3, 2048, Duration::from_secs(5)).await?;
    pa.kill().await;
    pb.kill().await;
    Ok(format!("{old_ip}->{new_ip} mode={} {}ms", st.mode, dt))
}

async fn run_nowan_double_switch(bin: &Path) -> Result<String> {
    let lab = Lab::new().await?;
    let lan_a = lab.add_router("lan-a").preset(RouterPreset::Home).build().await?;
    let lan_b = lab.add_router("lan-b").preset(RouterPreset::Home).build().await?;
    let lan_c = lab.add_router("lan-c").preset(RouterPreset::Home).build().await?;
    let da = lab.add_device("a").iface("eth0", lan_a.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", lan_a.id()).build().await?;

    let mut pb = MeshPeer::spawn(&db, bin, "b", default_opts(false)).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", default_opts(true)).await?;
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
        let _ = pb.wait_prefix("CAND a=end-of-candidates", Duration::from_secs(2)).await;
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
    Ok(format!("2 switches restarts={}", st.restarts))
}

async fn run_stream_affinity(bin: &Path) -> Result<String> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 443)).await?;
    let wan_a = lab.add_router("wan-a").firewall(Firewall::Corporate).build().await?;
    let wan_b = lab.add_router("wan-b").firewall(Firewall::Corporate).build().await?;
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
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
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
    Ok(format!("upgrades={} failovers={}", st.upgrades, st.failovers))
}

async fn run_bench(bin: &Path) -> Result<String> {
    let lab = Lab::new().await?;
    let dc = setup_dc(&lab).await?;
    let relay = spawn_relay(&dc.dev, SocketAddr::new(dc.stun1.addr().ip(), 4430)).await?;
    let lan = lab.add_router("lan").build().await?;
    let da = lab.add_device("a").iface("eth0", lan.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", lan.id()).build().await?;

    let mut ob = default_opts(false);
    ob.quiet_rx = true;
    ob.relay = Some(relay.addr());
    let mut oa = default_opts(true);
    oa.quiet_rx = true;
    oa.relay = Some(relay.addr());
    let mut pb = MeshPeer::spawn(&db, bin, "b", ob).await?;
    let mut pa = MeshPeer::spawn(&da, bin, "a", oa).await?;
    exchange_sdp(&mut pa, &mut pb, false).await?;
    pa.wait_direct(Duration::from_secs(10)).await?;
    pa.send("BENCH 128 16384").await?;
    let done = pa.wait_prefix("BENCH_DONE ", Duration::from_secs(30)).await?;
    let parts: Vec<&str> = done.split_whitespace().collect();
    let ms = parts.get(2).copied().unwrap_or("?");
    let mbps_x100: f64 = parts.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let sb = pb.stats().await?;
    pa.kill().await;
    pb.kill().await;
    if sb.rx_frames != 128 || sb.rx_bytes != 128 * 16384 {
        return Err(anyhow!("bench rx mismatch: {sb:?}"));
    }
    Ok(format!("2MiB in {ms}ms ({:.2} MB/s)", mbps_x100 / 100.0))
}

async fn run_doctor(bin: &Path) -> Result<String> {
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
        let d = lab.add_device(&format!("d-{name}")).iface("eth0", r.id()).build().await?;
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
        if !out.status.success() || !text.contains(want) || !text.contains("RELAY ok") {
            return Err(anyhow!("doctor {name} wanted {want:?}, got:\n{text}"));
        }
        summary.push(format!("{name}={want}"));
    }
    Ok(summary.join(" "))
}

async fn run_case<F, Fut>(name: &str, f: F, passed: &mut usize, failed: &mut Vec<String>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let t0 = Instant::now();
    match f().await {
        Ok(info) => {
            *passed += 1;
            println!("  PASS {name:<28} ({:.2}s) {info}", t0.elapsed().as_secs_f64());
        }
        Err(e) => {
            println!("  FAIL {name:<28} ({:.2}s) {e:#}", t0.elapsed().as_secs_f64());
            failed.push(name.to_string());
        }
    }
}

fn main() -> Result<()> {
    // Enter userns before spawning the tokio runtime (patchbay 0.8 requires a userns).
    if let Err(e) = patchbay::init_userns() {
        if patchbay::check_caps().is_err() {
            return Err(e).context("init_userns (run with unprivileged userns enabled)");
        }
    }
    let _ = (SEED_A, SEED_B, PUB_A, PUB_B, Ipv4Addr::UNSPECIFIED);

    let args: Vec<String> = std::env::args().collect();
    let mut bin: Option<PathBuf> = None;
    let mut suite = "all".to_string();
    let mut no_netem = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bin" => { i += 1; bin = args.get(i).map(PathBuf::from); }
            "--suite" => { i += 1; suite = args.get(i).cloned().unwrap_or_else(|| "all".into()); }
            "--no-netem" => { no_netem = true; }
            _ => {}
        }
        i += 1;
    }
    let bin = bin.ok_or_else(|| anyhow!("usage: patchbay-runner --bin PATH [--suite all|nat|degrade|relay|switch|nowan|affinity|bench|doctor] [--no-netem]"))?;
    let bin = std::fs::canonicalize(&bin).with_context(|| format!("canonicalize {}", bin.display()))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let mut passed = 0usize;
        let mut failed = Vec::<String>::new();
        let want = |s: &str| suite == "all" || suite.split(',').any(|x| x == s);

        if want("doctor") {
            println!("=== doctor ===");
            run_case("doctor_nat_matrix", || run_doctor(&bin), &mut passed, &mut failed).await;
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
                    run_case(&label, || run_nat_cell(&bin, na, nb), &mut passed, &mut failed).await;
                }
            }
            run_case("nat_cgnat_x_cgnat", || run_cgnat(&bin), &mut passed, &mut failed).await;
            run_case("nat_hairpin_same_nat", || run_hairpin(&bin), &mut passed, &mut failed).await;
        }
        if want("relay") {
            println!("=== relay ===");
            run_case("relay_udp_blocked_both", || run_relay_udp_blocked(&bin, true, true), &mut passed, &mut failed).await;
            run_case("relay_udp_blocked_client", || run_relay_udp_blocked(&bin, true, false), &mut passed, &mut failed).await;
            run_case("relay_udp_blocked_server", || run_relay_udp_blocked(&bin, false, true), &mut passed, &mut failed).await;
            run_case("relay_link_outage_client", || run_relay_outage(&bin, true), &mut passed, &mut failed).await;
            run_case("relay_link_outage_server", || run_relay_outage(&bin, false), &mut passed, &mut failed).await;
            run_case("relay_server_restart", || run_relay_restart(&bin), &mut passed, &mut failed).await;
            run_case("relay_runtime_swap", || run_relay_swap(&bin), &mut passed, &mut failed).await;
        }
        if want("switch") {
            println!("=== switch-uplink ===");
            run_case("switch_uplink_client", || run_switch_uplink(&bin, true), &mut passed, &mut failed).await;
            run_case("switch_uplink_server", || run_switch_uplink(&bin, false), &mut passed, &mut failed).await;
        }
        if want("nowan") {
            println!("=== network-switch-no-wan ===");
            run_case("nowan_double_switch", || run_nowan_double_switch(&bin), &mut passed, &mut failed).await;
        }
        if want("affinity") {
            println!("=== stream-affinity ===");
            run_case("affinity_failover_reupgrade", || run_stream_affinity(&bin), &mut passed, &mut failed).await;
        }
        if want("degrade") && !no_netem {
            println!("=== degrade (tc netem, Moderate x Moderate) ===");
            for (idx, cond) in degrade_levels().into_iter().enumerate() {
                let label = format!("degrade_{}", cond.label.unwrap_or("rung"));
                let require_direct = idx <= 3;
                run_case(&label, || run_degrade_rung(&bin, cond, require_direct), &mut passed, &mut failed).await;
            }
        }
        if want("bench") {
            println!("=== bench ===");
            run_case("bench_direct_2mib", || run_bench(&bin), &mut passed, &mut failed).await;
        }

        println!("PATCHBAY_SUMMARY passed={passed} failed={}", failed.len());
        if !failed.is_empty() {
            println!("FAILED: {}", failed.join(", "));
            return Err(anyhow!("{} patchbay scenario(s) failed", failed.len()));
        }
        Ok(())
    })
}