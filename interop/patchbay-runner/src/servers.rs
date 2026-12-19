use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::Result;
use patchbay::Device;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinHandle,
};

const STUN_MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// Minimal RFC 5389 STUN Binding responder returning `XOR-MAPPED-ADDRESS`.
pub struct StunGuard {
    addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl StunGuard {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for StunGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_stun(dev: &Device, bind: SocketAddr) -> Result<StunGuard> {
    let (tx, rx) = oneshot::channel();
    let handle = dev.spawn(move |_| async move {
        let sock = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        };
        let local = sock.local_addr().unwrap_or(bind);
        let _ = tx.send(Ok(local));
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            if n < 20 || buf[4..8] != STUN_MAGIC {
                continue;
            }
            let SocketAddr::V4(v4) = src else { continue };
            let xport = v4.port() ^ 0x2112;
            let ip = v4.ip().octets();
            let mut resp = [0u8; 32];
            resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
            resp[2..4].copy_from_slice(&12u16.to_be_bytes());
            resp[4..8].copy_from_slice(&STUN_MAGIC);
            resp[8..20].copy_from_slice(&buf[8..20]);
            resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
            resp[22..24].copy_from_slice(&8u16.to_be_bytes());
            resp[24] = 0;
            resp[25] = 1;
            resp[26..28].copy_from_slice(&xport.to_be_bytes());
            for i in 0..4 {
                resp[28 + i] = ip[i] ^ STUN_MAGIC[i];
            }
            let _ = sock.send_to(&resp, src).await;
        }
    })?;
    let local = rx.await??;
    Ok(StunGuard { addr: local, handle })
}

type PeerMap = Arc<Mutex<HashMap<[u8; 32], tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>;

/// Blind TCP relay reading `[local_pub:32][remote_pub:32]` and forwarding `[u32_be len][payload]`.
/// Calling `stop()` aborts the listener and every active peer task, closing all TCP sockets.
pub struct RelayGuard {
    addr: SocketAddr,
    accept_task: JoinHandle<()>,
    conn_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl RelayGuard {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for RelayGuard {
    fn drop(&mut self) {
        self.accept_task.abort();
        if let Ok(mut tasks) = self.conn_tasks.lock() {
            for t in tasks.drain(..) {
                t.abort();
            }
        }
    }
}

pub async fn spawn_relay(dev: &Device, bind: SocketAddr) -> Result<RelayGuard> {
    let (tx, rx) = oneshot::channel();
    let conn_tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let tasks_ref = conn_tasks.clone();
    let accept_task = dev.spawn(move |_| async move {
        let listener = match TcpListener::bind(bind).await {
            Ok(l) => l,
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        };
        let local = listener.local_addr().unwrap_or(bind);
        let _ = tx.send(Ok(local));
        let peers: PeerMap = Arc::new(Mutex::new(HashMap::new()));
        while let Ok((stream, _)) = listener.accept().await {
            let pmap = peers.clone();
            let jh = tokio::spawn(handle_relay_conn(stream, pmap));
            if let Ok(mut list) = tasks_ref.lock() {
                list.retain(|h| !h.is_finished());
                list.push(jh);
            }
        }
    })?;
    let local = rx.await??;
    Ok(RelayGuard {
        addr: local,
        accept_task,
        conn_tasks,
    })
}

async fn handle_relay_conn(stream: TcpStream, peers: PeerMap) {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    let mut hdr = [0u8; 64];
    if rd.read_exact(&mut hdr).await.is_err() {
        return;
    }
    let mut me = [0u8; 32];
    let mut remote = [0u8; 32];
    me.copy_from_slice(&hdr[0..32]);
    remote.copy_from_slice(&hdr[32..64]);

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut map = peers.lock().unwrap();
        map.insert(me, tx.clone());
    }

    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let len = (frame.len() as u32).to_be_bytes();
            if wr.write_all(&len).await.is_err() || wr.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let mut lbuf = [0u8; 4];
    while rd.read_exact(&mut lbuf).await.is_ok() {
        let flen = u32::from_be_bytes(lbuf) as usize;
        if flen > 131_072 {
            break;
        }
        let mut body = vec![0u8; flen];
        if rd.read_exact(&mut body).await.is_err() {
            break;
        }
        let dst = peers.lock().unwrap().get(&remote).cloned();
        if let Some(d) = dst {
            let _ = d.send(body);
        }
    }

    writer.abort();
    let mut map = peers.lock().unwrap();
    if let Some(cur) = map.get(&me) {
        if cur.same_channel(&tx) {
            map.remove(&me);
        }
    }
}