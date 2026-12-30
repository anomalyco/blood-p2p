//! Head-to-head `iroh` 1.7 runner executing inside `patchbay` Linux network namespaces
//! against a local in-namespace `iroh-relay` (never touching public n0 relays or DNS).

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use iroh::{
    endpoint::{presets, Connection, RecvStream, SendStream},
    tls::CaTlsConfig,
    Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey,
};
use iroh_relay::{
    server::{
        testing::self_signed_tls_certs_and_config, AllowAll, CertConfig, QuicConfig,
        RelayConfig as RelayServerConfig, RelayUrls, Server, ServerConfig, TlsConfig,
    },
    RelayConfig, RelayMap, RelayQuicConfig,
};
use patchbay::{
    Device, Lab, LinkCondition, LinkDirection, Nat, NatConfig, NatFiltering, NatMapping,
    RouterPreset,
};
use tokio::sync::oneshot;

use crate::{
    harness::{crc32_ieee, expected_crc, make_payload},
    CaseOutcome,
};

const ALPN: &[u8] = b"blood-p2p-parity/1";
const SEED_BYTE_A: u8 = 0x11;
const SEED_BYTE_B: u8 = 0x22;

struct IrohRelayGuard {
    map: RelayMap,
    url: RelayUrl,
    stop: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for IrohRelayGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.handle.abort();
    }
}

async fn setup_iroh_dc(lab: &Lab, https_port: u16) -> Result<(patchbay::Router, Device, IrohRelayGuard)> {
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
    let relay = spawn_iroh_relay(&dev, ip, https_port).await?;
    Ok((router, dev, relay))
}

async fn spawn_iroh_relay(dev: &Device, ip: IpAddr, https_port: u16) -> Result<IrohRelayGuard> {
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(RelayMap, RelayUrl)>>();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handle = dev.spawn(move |_| async move {
        let res: Result<(RelayMap, RelayUrl, Server)> = async {
            let (_certs, server_config) = self_signed_tls_certs_and_config();
            let https_listener = std::net::TcpListener::bind(SocketAddr::new(ip, https_port))
                .context("bind iroh-relay https")?;
            let tls =
                TlsConfig::from_https_listener(https_listener, CertConfig::Manual { server_config })
                    .context("iroh-relay tls config")?;
            let url_str = format!("https://{}", tls.https_bind_addr);
            let relay_url: RelayUrl = url_str.parse().context("parse relay url")?;

            let mut relay = RelayServerConfig::new(SocketAddr::new(ip, 0));
            relay.tls = Some(tls);
            relay.key_cache_capacity = Some(1024);
            relay.access = Arc::new(AllowAll);
            relay.relay_urls = Some(RelayUrls::new([relay_url.clone()])?);

            let mut cfg = ServerConfig::default();
            cfg.relay = Some(relay);
            cfg.quic = Some(QuicConfig::new(SocketAddr::new(ip, 7842)));

            let server = Server::spawn(cfg).await.context("spawn iroh-relay")?;
            let quic = server
                .quic_addr()
                .map(|addr| RelayQuicConfig::new(addr.port()));
            let map: RelayMap = RelayConfig::new(relay_url.clone(), quic).into();
            Ok((map, relay_url, server))
        }
        .await;
        match res {
            Ok((map, url, server)) => {
                let _ = ready_tx.send(Ok((map, url)));
                let _ = stop_rx.await;
                let _ = server.shutdown().await;
            }
            Err(e) => {
                let _ = ready_tx.send(Err(e));
            }
        }
    })?;
    let (map, url) = ready_rx.await??;
    Ok(IrohRelayGuard {
        map,
        url,
        stop: Some(stop_tx),
        handle,
    })
}

async fn bind_endpoint(relay_map: RelayMap, seed_byte: u8) -> Result<Endpoint> {
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[seed_byte; 32]))
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(relay_map))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .context("iroh Endpoint::bind")?;
    Ok(ep)
}

fn selected_path_info(conn: &Connection) -> (bool, bool, Option<String>) {
    let paths = conn.paths();
    for p in paths.iter() {
        if p.is_selected() {
            return (p.is_ip(), p.is_relay(), Some(format!("{:?}", p.remote_addr())));
        }
    }
    let has_ip = paths.iter().any(|p| p.is_ip());
    let has_relay = paths.iter().any(|p| p.is_relay());
    (has_ip, has_relay, None)
}

fn mode_label(conn: &Connection) -> String {
    let (is_ip, is_relay, _) = selected_path_info(conn);
    if is_ip {
        "Direct".to_string()
    } else if is_relay {
        "Relay".to_string()
    } else {
        "None".to_string()
    }
}

async fn wait_direct(conn: &Connection, timeout: Duration) -> Result<String> {
    let end = Instant::now() + timeout;
    loop {
        let (is_ip, _, _) = selected_path_info(conn);
        if is_ip {
            return Ok("Direct".to_string());
        }
        if Instant::now() >= end {
            return Err(anyhow!(
                "iroh: not direct after {timeout:?}; last={}",
                mode_label(conn)
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_relay(conn: &Connection, timeout: Duration) -> Result<String> {
    let end = Instant::now() + timeout;
    loop {
        let (_, is_relay, _) = selected_path_info(conn);
        if is_relay {
            return Ok("Relay".to_string());
        }
        if Instant::now() >= end {
            return Err(anyhow!(
                "iroh: not relay after {timeout:?}; last={}",
                mode_label(conn)
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn send_frame(send: &mut SendStream, seq: u64, size: usize) -> Result<()> {
    let payload = make_payload(seq, size);
    let len = (payload.len() as u32).to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(&payload).await?;
    Ok(())
}

async fn recv_frame_verified(
    recv: &mut RecvStream,
    seq: u64,
    size: usize,
    timeout: Duration,
) -> Result<()> {
    let fut = async {
        let mut lbuf = [0u8; 4];
        recv.read_exact(&mut lbuf).await?;
        let len = u32::from_be_bytes(lbuf) as usize;
        if len != size.max(8) {
            return Err(anyhow!("seq {seq}: len mismatch got={len} want={size}"));
        }
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body).await?;
        let got = crc32_ieee(&body);
        let want = expected_crc(seq, size);
        if got != want {
            return Err(anyhow!("seq {seq}: crc mismatch got={got:#x} want={want:#x}"));
        }
        Ok(())
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("iroh: timeout waiting for seq {seq} ({size}B)"))?
}

async fn run_pair_bidi(
    da: &Device,
    db: &Device,
    relay_map: RelayMap,
    relay_url: RelayUrl,
    expect_direct: bool,
    payload_sizes: Vec<usize>,
    idle_pause: Option<Duration>,
    strip_private_addrs: bool,
) -> Result<CaseOutcome> {
    let (addr_tx, addr_rx) = oneshot::channel::<EndpointAddr>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let map_b = relay_map.clone();
    let url_b = relay_url.clone();
    let sizes_b = payload_sizes.clone();
    let has_pause = idle_pause.is_some();

    let server_task = db.spawn(move |_| async move {
        let ep = bind_endpoint(map_b, SEED_BYTE_B).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let mut addr = ep.addr();
        if strip_private_addrs {
            let mut filtered = EndpointAddr::new(addr.id).with_relay_url(url_b);
            for sa in addr.ip_addrs() {
                if let IpAddr::V4(v4) = sa.ip() {
                    if !v4.is_private() && !v4.is_loopback() {
                        filtered = filtered.with_ip_addr(*sa);
                    }
                }
            }
            addr = filtered;
        }
        let _ = addr_tx.send(addr);
        let incoming = tokio::time::timeout(Duration::from_secs(15), ep.accept())
            .await
            .context("iroh accept timeout")?
            .ok_or_else(|| anyhow!("iroh endpoint closed"))?;
        let conn = incoming.await.context("iroh accept handshake")?;
        let (mut send, mut recv) = conn.accept_bi().await.context("iroh accept_bi")?;
        let mut seq = 1u64;
        for &sz in &sizes_b {
            recv_frame_verified(&mut recv, seq, sz, Duration::from_secs(10)).await?;
            send_frame(&mut send, seq + 1, sz).await?;
            seq += 2;
        }
        if has_pause {
            recv_frame_verified(&mut recv, seq, 2048, Duration::from_secs(25)).await?;
            send_frame(&mut send, seq + 1, 2048).await?;
        }
        let _ = done_rx.await;
        ep.close().await;
        Ok::<(), anyhow::Error>(())
    })?;

    let b_addr = addr_rx.await.context("iroh server addr")?;
    let client_task = da.spawn(move |_| async move {
        let ep = bind_endpoint(relay_map, SEED_BYTE_A).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let t0 = Instant::now();
        let conn = tokio::time::timeout(Duration::from_secs(15), ep.connect(b_addr, ALPN))
            .await
            .context("iroh connect timeout")?
            .context("iroh connect")?;
        let mode = if expect_direct {
            wait_direct(&conn, Duration::from_secs(12)).await?
        } else {
            wait_relay(&conn, Duration::from_secs(10)).await?
        };
        let dt = t0.elapsed().as_millis() as u64;
        let (mut send, mut recv) = conn.open_bi().await.context("iroh open_bi")?;
        let mut seq = 1u64;
        for &sz in &payload_sizes {
            send_frame(&mut send, seq, sz).await?;
            recv_frame_verified(&mut recv, seq + 1, sz, Duration::from_secs(10)).await?;
            seq += 2;
        }
        let final_mode = if let Some(pause) = idle_pause {
            tokio::time::sleep(pause).await;
            send_frame(&mut send, seq, 2048).await?;
            recv_frame_verified(&mut recv, seq + 1, 2048, Duration::from_secs(8)).await?;
            if expect_direct {
                wait_direct(&conn, Duration::from_secs(2)).await?
            } else {
                mode_label(&conn)
            }
        } else {
            mode
        };
        let _ = done_tx.send(());
        ep.close().await;
        Ok::<(String, u64), anyhow::Error>((final_mode, dt))
    })?;

    let (mode, dt) = client_task.await??;
    server_task.await??;
    Ok(CaseOutcome {
        detail: format!("mode={mode} {dt}ms"),
        mode: Some(mode),
        latency_ms: Some(dt),
        throughput_mbs: None,
    })
}

pub async fn run_nat_cell(na: Nat, nb: Nat) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
    let ra = lab.add_router("ra").nat(na).build().await?;
    let rb = lab.add_router("rb").nat(nb).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;
    let expect_direct = !matches!(
        (na, nb),
        (Nat::Moderate, Nat::Strict) | (Nat::Strict, Nat::Moderate) | (Nat::Strict, Nat::Strict)
    );
    run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        expect_direct,
        vec![2048],
        None,
        false,
    )
    .await
}

pub async fn run_cgnat() -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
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
    run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        true,
        vec![4096],
        None,
        false,
    )
    .await
}

pub async fn run_hairpin() -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
    let hp_cfg = NatConfig::builder()
        .mapping(NatMapping::EndpointIndependent)
        .filtering(NatFiltering::EndpointIndependent)
        .hairpin(true)
        .build()?;
    let r = lab.add_router("hp").nat(hp_cfg).build().await?;
    let da = lab.add_device("a").iface("eth0", r.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", r.id()).build().await?;
    run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        true,
        vec![1024],
        None,
        true,
    )
    .await
}

pub async fn run_relay_udp_blocked(block_a: bool, block_b: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 443).await?;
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
    run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        false,
        vec![4096],
        None,
        false,
    )
    .await
}

pub async fn run_degrade_rung(cond: LinkCondition, require_direct: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
    let ra = lab.add_router("ra").nat(Nat::Moderate).build().await?;
    let rb = lab.add_router("rb").nat(Nat::Moderate).build().await?;
    let da = lab.add_device("a").iface("eth0", ra.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", rb.id()).build().await?;
    da.iface("eth0")
        .unwrap()
        .set_condition(cond, LinkDirection::Both)
        .await?;

    let (addr_tx, addr_rx) = oneshot::channel::<EndpointAddr>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let map_b = relay.map.clone();
    let recv_wait = Duration::from_secs(if require_direct { 25 } else { 35 });

    let server_task = db.spawn(move |_| async move {
        let ep = bind_endpoint(map_b, SEED_BYTE_B).await?;
        let _ = tokio::time::timeout(Duration::from_secs(10), ep.online()).await;
        let _ = addr_tx.send(ep.addr());
        let incoming = tokio::time::timeout(Duration::from_secs(30), ep.accept())
            .await
            .context("iroh accept timeout")?
            .ok_or_else(|| anyhow!("iroh endpoint closed"))?;
        let conn = incoming.await.context("iroh accept handshake")?;
        let (_send, mut recv) = tokio::time::timeout(recv_wait, conn.accept_bi())
            .await
            .context("iroh accept_bi timeout")??;
        for seq in 1..=8u64 {
            recv_frame_verified(&mut recv, seq, 2048, recv_wait).await?;
        }
        let _ = done_tx.send(());
        ep.close().await;
        Ok::<(), anyhow::Error>(())
    })?;

    let b_addr = addr_rx.await?;
    let map_a = relay.map.clone();
    let client_task = da.spawn(move |_| async move {
        let ep = bind_endpoint(map_a, SEED_BYTE_A).await?;
        let _ = tokio::time::timeout(Duration::from_secs(10), ep.online()).await;
        let t0 = Instant::now();
        let conn = tokio::time::timeout(Duration::from_secs(25), ep.connect(b_addr, ALPN))
            .await
            .context("iroh connect timeout")?
            .context("iroh connect")?;
        let rem = Duration::from_secs(20).saturating_sub(t0.elapsed());
        let dir_res = wait_direct(&conn, rem).await;
        let dt = t0.elapsed().as_millis() as u64;
        let mode = match dir_res {
            Ok(m) => m,
            Err(_) => {
                if require_direct {
                    ep.close().await;
                    return Err(anyhow!("did not reach direct within 20s"));
                }
                mode_label(&conn)
            }
        };
        let (mut send, _recv) = conn.open_bi().await?;
        for seq in 1..=8u64 {
            send_frame(&mut send, seq, 2048).await?;
        }
        let _ = send.finish();
        tokio::time::timeout(recv_wait + Duration::from_secs(5), done_rx)
            .await
            .context("iroh server did not confirm 8/8")?
            .context("iroh server dropped before 8/8")?;
        ep.close().await;
        Ok::<(String, u64), anyhow::Error>((mode, dt))
    })?;

    let (mode, dt) = client_task.await??;
    server_task.await??;
    Ok(CaseOutcome {
        detail: format!("mode={mode} direct_ms={dt} 8/8"),
        mode: Some(mode),
        latency_ms: Some(dt),
        throughput_mbs: None,
    })
}

pub async fn run_switch_uplink(switch_client: bool) -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
    let obs_r = lab.add_router("obs").nat(Nat::Moderate).build().await?;
    let from_r = lab.add_router("from").nat(Nat::Moderate).build().await?;
    let to_r = lab.add_router("to").nat(Nat::Moderate).build().await?;
    let da = lab.add_device("a").iface("eth0", from_r.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", obs_r.id()).build().await?;

    let (addr_tx, addr_rx) = oneshot::channel::<EndpointAddr>();
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let (switched_a_tx, switched_a_rx) = oneshot::channel::<()>();
    let (switched_b_tx, switched_b_rx) = oneshot::channel::<()>();
    let (b_new_direct_tx, b_new_direct_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let map_b = relay.map.clone();
    let server_task = db.spawn(move |_| async move {
        let ep = bind_endpoint(map_b, SEED_BYTE_B).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let _ = addr_tx.send(ep.addr());
        let incoming = tokio::time::timeout(Duration::from_secs(15), ep.accept())
            .await?
            .ok_or_else(|| anyhow!("iroh endpoint closed"))?;
        let conn = incoming.await?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        recv_frame_verified(&mut recv, 1, 1024, Duration::from_secs(5)).await?;
        let old_remote = selected_path_info(&conn).2;

        let _ = switched_b_rx.await;
        if !switch_client {
            ep.network_change().await;
        } else {
            // Wait for server to observe a new direct remote address from the replugged client.
            let end = Instant::now() + Duration::from_secs(12);
            loop {
                let (is_ip, _, rem) = selected_path_info(&conn);
                if is_ip && rem.is_some() && rem != old_remote {
                    break;
                }
                if Instant::now() >= end {
                    return Err(anyhow!("iroh server: no new direct path after client replug"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let _ = b_new_direct_tx.send(());
        recv_frame_verified(&mut recv, 2, 2048, Duration::from_secs(8)).await?;
        send_frame(&mut send, 3, 2048).await?;
        let _ = done_rx.await;
        ep.close().await;
        Ok::<(), anyhow::Error>(())
    })?;

    let b_addr = addr_rx.await?;
    let map_a = relay.map.clone();
    let client_task = da.spawn(move |_| async move {
        let ep = bind_endpoint(map_a, SEED_BYTE_A).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let conn = tokio::time::timeout(Duration::from_secs(15), ep.connect(b_addr, ALPN))
            .await??;
        wait_direct(&conn, Duration::from_secs(12)).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send_frame(&mut send, 1, 1024).await?;
        let old_remote = selected_path_info(&conn).2;
        let _ = ready_tx.send(());

        let _ = switched_a_rx.await;
        let t0 = Instant::now();
        if switch_client {
            ep.network_change().await;
            b_new_direct_rx
                .await
                .context("iroh server failed to observe new direct path")?;
        } else {
            let end = Instant::now() + Duration::from_secs(12);
            loop {
                let (is_ip, _, rem) = selected_path_info(&conn);
                if is_ip && rem.is_some() && rem != old_remote {
                    break;
                }
                if Instant::now() >= end {
                    return Err(anyhow!("iroh client: no new direct path after server replug"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let dt = t0.elapsed().as_millis() as u64;
        send_frame(&mut send, 2, 2048).await?;
        recv_frame_verified(&mut recv, 3, 2048, Duration::from_secs(8)).await?;
        let mode = mode_label(&conn);
        let _ = done_tx.send(());
        ep.close().await;
        Ok::<(String, u64), anyhow::Error>((mode, dt))
    })?;

    ready_rx.await?;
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
    let _ = switched_a_tx.send(());
    let _ = switched_b_tx.send(());

    let (mode, dt) = client_task.await??;
    server_task.await??;
    Ok(CaseOutcome {
        detail: format!("{old_ip}->{new_ip} mode={mode} {dt}ms"),
        mode: Some(mode),
        latency_ms: Some(dt),
        throughput_mbs: None,
    })
}

pub async fn run_bench() -> Result<CaseOutcome> {
    const FRAMES: usize = 128;
    const FRAME_SIZE: usize = 16384;
    const TOTAL: usize = FRAMES * FRAME_SIZE;

    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
    let lan = lab.add_router("lan").build().await?;
    let da = lab.add_device("a").iface("eth0", lan.id()).build().await?;
    let db = lab.add_device("b").iface("eth0", lan.id()).build().await?;

    let (addr_tx, addr_rx) = oneshot::channel::<EndpointAddr>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let map_b = relay.map.clone();
    let server_task = db.spawn(move |_| async move {
        let ep = bind_endpoint(map_b, SEED_BYTE_B).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let _ = addr_tx.send(ep.addr());
        let incoming = tokio::time::timeout(Duration::from_secs(10), ep.accept())
            .await?
            .ok_or_else(|| anyhow!("iroh endpoint closed"))?;
        let conn = incoming.await?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let mut buf = vec![0u8; FRAME_SIZE];
        let mut got = 0usize;
        while got < TOTAL {
            let Some(n) = recv.read(&mut buf).await? else {
                break;
            };
            got += n;
        }
        if got != TOTAL {
            return Err(anyhow!("iroh bench rx mismatch: got={got} want={TOTAL}"));
        }
        send.write_all(&[1u8]).await?;
        let _ = send.finish();
        let _ = done_rx.await;
        ep.close().await;
        Ok::<(), anyhow::Error>(())
    })?;

    let b_addr = addr_rx.await?;
    let map_a = relay.map.clone();
    let client_task = da.spawn(move |_| async move {
        let ep = bind_endpoint(map_a, SEED_BYTE_A).await?;
        let _ = tokio::time::timeout(Duration::from_secs(6), ep.online()).await;
        let conn = tokio::time::timeout(Duration::from_secs(10), ep.connect(b_addr, ALPN))
            .await??;
        wait_direct(&conn, Duration::from_secs(10)).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let payload = make_payload(1, FRAME_SIZE);
        let t0 = Instant::now();
        for _ in 0..FRAMES {
            send.write_all(&payload).await?;
        }
        let _ = send.finish();
        let mut ack = [0u8; 1];
        recv.read_exact(&mut ack).await?;
        let el = t0.elapsed();
        let ms = el.as_millis() as u64;
        let mbs = (TOTAL as f64) / el.as_secs_f64().max(1e-6) / 1_000_000.0;
        let _ = done_tx.send(());
        ep.close().await;
        Ok::<(u64, f64), anyhow::Error>((ms, mbs))
    })?;

    let (ms, mbs) = client_task.await??;
    server_task.await??;
    Ok(CaseOutcome {
        detail: format!("2MiB in {ms}ms ({mbs:.2} MB/s)"),
        mode: Some("Direct".to_string()),
        latency_ms: Some(ms),
        throughput_mbs: Some((mbs * 100.0).round() / 100.0),
    })
}

pub async fn run_ext_cgnat_short_udp_timeout() -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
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
    let mut out = run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        true,
        vec![2048],
        Some(Duration::from_secs(11)),
        false,
    )
    .await?;
    out.detail = format!("{} survived_11s_idle(udp_timeout=8s)", out.detail);
    Ok(out)
}

pub async fn run_ext_firewall_443_only() -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 443).await?;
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
    run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        false,
        vec![4096],
        None,
        false,
    )
    .await
}

pub async fn run_ext_mtu_1280() -> Result<CaseOutcome> {
    let lab = Lab::new().await?;
    let (_dc_r, _dc_d, relay) = setup_iroh_dc(&lab, 4430).await?;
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
    let mut out = run_pair_bidi(
        &da,
        &db,
        relay.map.clone(),
        relay.url.clone(),
        true,
        vec![16384, 32768],
        None,
        false,
    )
    .await?;
    out.detail = format!("{} mtu=1280 16k+32k", out.detail);
    Ok(out)
}
