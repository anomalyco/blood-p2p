use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::{ChannelData, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        if b == b'=' || b.is_ascii_whitespace() { continue; }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut role = "answer".to_string();
    let mut bind = "127.0.0.1:0".to_string();
    let mut srflx: Option<String> = None;
    let mut expect_msgs: usize = 3;
    let mut flush_ms: u64 = 400;
    let mut timeout_secs: u64 = 15;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--role" => { i += 1; role = args[i].clone(); }
            "--bind" => { i += 1; bind = args[i].clone(); }
            "--srflx" => { i += 1; srflx = Some(args[i].clone()); }
            "--expect" => { i += 1; expect_msgs = args[i].parse().unwrap(); }
            "--flush-ms" => { i += 1; flush_ms = args[i].parse().unwrap(); }
            "--timeout" => { i += 1; timeout_secs = args[i].parse().unwrap(); }
            _ => {}
        }
        i += 1;
    }

    let sock = UdpSocket::bind(&bind).expect("bind udp");
    let local: SocketAddr = sock.local_addr().expect("local addr");
    eprintln!("[str0m-peer] role={role} local={local}");

    let mut rtc = Rtc::builder().build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, Protocol::Udp).unwrap()).unwrap();
    if let Some(s) = srflx {
        let sa: SocketAddr = s.parse().expect("parse srflx");
        rtc.add_local_candidate(Candidate::server_reflexive(sa, local, Protocol::Udp).unwrap()).unwrap();
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut lines = stdin.lock().lines();
    let mut cid: Option<ChannelId> = None;

    if role == "offer" {
        let mut api = rtc.sdp_api();
        cid = Some(api.add_channel("mesh".into()));
        let (offer, pending) = api.apply().expect("apply offer");
        let sdp = offer.to_sdp_string();
        writeln!(stdout, "SDP:{}", b64_encode(sdp.as_bytes())).unwrap();
        stdout.flush().unwrap();
        let line = lines.next().expect("answer line").unwrap();
        let ans_str = String::from_utf8(b64_decode(line.trim().strip_prefix("SDP:").unwrap_or(&line))).unwrap();
        let ans = SdpAnswer::from_sdp_string(&ans_str).expect("parse answer");
        rtc.sdp_api().accept_answer(pending, ans).expect("accept answer");
    } else {
        let line = lines.next().expect("offer line").unwrap();
        let off_str = String::from_utf8(b64_decode(line.trim().strip_prefix("SDP:").unwrap_or(&line))).unwrap();
        let off = SdpOffer::from_sdp_string(&off_str).expect("parse offer");
        let ans = rtc.sdp_api().accept_offer(off).expect("accept offer");
        let sdp = ans.to_sdp_string();
        writeln!(stdout, "SDP:{}", b64_encode(sdp.as_bytes())).unwrap();
        stdout.flush().unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut buf = vec![0u8; 65535];
    let mut received: usize = 0;
    let mut sent_burst = false;

    while Instant::now() < deadline {
        let timeout = match rtc.poll_output().expect("poll") {
            Output::Timeout(v) => v,
            Output::Transmit(t) => {
                let _ = sock.send_to(&t.contents, t.destination);
                continue;
            }
            Output::Event(ev) => {
                match ev {
                    Event::IceConnectionStateChange(s) => eprintln!("[str0m-peer] ice={s:?}"),
                    Event::Connected => eprintln!("[str0m-peer] CONNECTED"),
                    Event::ChannelOpen(id, label) => {
                        eprintln!("[str0m-peer] channel_open id={id:?} label={label}");
                        cid = Some(id);
                        if role == "offer" && !sent_burst {
                            sent_burst = true;
                            if let Some(mut ch) = rtc.channel(id) {
                                ch.write(true, b"hello-from-str0m").unwrap();
                                ch.write(true, b"second-frame-12345").unwrap();
                                let big: Vec<u8> = (0..16384u32).map(|x| (x & 0xff) as u8).collect();
                                ch.write(true, &big).unwrap();
                            }
                        }
                    }
                    Event::ChannelData(ChannelData { id, binary, data }) => {
                        received += 1;
                        eprintln!("[str0m-peer] rx #{received} binary={binary} len={}", data.len());
                        if role == "answer" {
                            if let Some(mut ch) = rtc.channel(id) {
                                ch.write(binary, &data).unwrap();
                            }
                        }
                        if received >= expect_msgs {
                            writeln!(stdout, "INTEROP_OK received={received}").unwrap();
                            stdout.flush().unwrap();
                            if role == "offer" { return; }
                            // answerer loops briefly to flush echoes & SACKs
                            let flush_end = Instant::now() + Duration::from_millis(flush_ms);
                            while Instant::now() < flush_end {
                                match rtc.poll_output().unwrap() {
                                    Output::Timeout(_) => {
                                        sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
                                        if let Ok((n, src)) = sock.recv_from(&mut buf) {
                                            let r = Receive::new(Protocol::Udp, src, local, &buf[..n]).unwrap();
                                            let _ = rtc.handle_input(Input::Receive(Instant::now(), r));
                                        } else {
                                            let _ = rtc.handle_input(Input::Timeout(Instant::now()));
                                        }
                                    }
                                    Output::Transmit(t) => { let _ = sock.send_to(&t.contents, t.destination); }
                                    Output::Event(_) => {}
                                }
                            }
                            return;
                        }
                    }
                    _ => {}
                }
                continue;
            }
        };
        let dur = timeout.saturating_duration_since(Instant::now()).min(Duration::from_millis(50));
        if dur.is_zero() {
            rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
            continue;
        }
        sock.set_read_timeout(Some(dur)).unwrap();
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Ok(r) = Receive::new(Protocol::Udp, src, local, &buf[..n]) {
                    rtc.handle_input(Input::Receive(Instant::now(), r)).unwrap();
                }
            }
            Err(_) => {
                rtc.handle_input(Input::Timeout(Instant::now())).unwrap();
            }
        }
    }
    eprintln!("[str0m-peer] TIMEOUT received={received}/{expect_msgs} cid={cid:?}");
    std::process::exit(1);
}