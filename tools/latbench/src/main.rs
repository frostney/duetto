// Concurrent WebSocket echo latency harness (ws:// and wss://).
//
// Opens --conns concurrent TCP_NODELAY connections on a single-threaded
// tokio reactor, warms up for --warmup seconds, measures for --duration
// seconds, checks every echoed payload byte-for-byte against the sent
// pattern, and prints one JSON record with exact RTT percentiles.
//
// Two load modes:
//   --rate=0 (default): closed-loop concurrent ping-pong (1 in-flight
//     message per connection, matching uWebSockets load_test concurrency).
//   --rate=N (> 0): paced concurrent load (N aggregate messages/s split
//     evenly across connections, staggered evenly across the interval).
//     Client timer-wheel overshoot when idle is excluded; if a response
//     overruns the next scheduled send time, the overdue send time is
//     kept as the origin so server queuing is not hidden by coordinated
//     omission.
//
// Setup, measurement, and shutdown are bounded by --io-timeout (default 2s)
// so unresponsive peers fail cleanly with non-zero exit and no JSON output
// without adding per-message timer overhead on the hot path.
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rustls::RootCertStore;
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio_websockets::{ClientBuilder, Config, Connector, Limits, Message};

const MAX_TIME_SECS: f64 = 86_400.0;
const DEFAULT_IO_TIMEOUT_S: f64 = 2.0;

#[derive(Debug)]
struct Args {
    url: String,
    conns: usize,
    size: usize,
    warmup_s: f64,
    duration_s: f64,
    rate: f64,
    io_timeout_s: f64,
    ca_cert: Option<String>,
    text: bool,
}

fn validate_duration_arg(name: &str, value: f64, allow_zero: bool) -> Result<Duration, String> {
    if !value.is_finite() {
        return Err(format!("{name} must be finite, got {value}"));
    }
    if allow_zero {
        if value < 0.0 {
            return Err(format!("{name} must be non-negative, got {value}"));
        }
    } else if value <= 0.0 {
        return Err(format!("{name} must be positive, got {value}"));
    }
    if value > MAX_TIME_SECS {
        return Err(format!("{name} exceeds maximum {MAX_TIME_SECS}s, got {value}"));
    }
    Duration::try_from_secs_f64(value)
        .map_err(|_| format!("{name} is not representable as a duration: {value}"))
}

fn compute_per_conn_interval(conns: usize, rate: f64) -> Result<Option<Duration>, String> {
    if !rate.is_finite() {
        return Err(format!("--rate must be finite, got {rate}"));
    }
    if rate < 0.0 {
        return Err(format!("--rate must be non-negative, got {rate}"));
    }
    if rate == 0.0 {
        return Ok(None);
    }
    let interval_s = (conns as f64) / rate;
    if !interval_s.is_finite() || interval_s <= 0.0 || interval_s > MAX_TIME_SECS {
        return Err(format!(
            "--rate={rate} produces an out-of-range per-connection interval ({interval_s}s)"
        ));
    }
    let iv = Duration::try_from_secs_f64(interval_s)
        .map_err(|_| format!("--rate={rate} interval is not representable"))?;
    if iv.is_zero() {
        return Err(format!(
            "--rate={rate} underflows below 1ns per connection (conns={conns})"
        ));
    }
    Ok(Some(iv))
}

fn parse_args_from<I>(iter: I) -> Result<Option<Args>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut url = String::new();
    let mut conns: usize = 100;
    let mut size: usize = 20;
    let mut warmup_s: f64 = 2.0;
    let mut duration_s: f64 = 10.0;
    let mut rate: f64 = 0.0;
    let mut io_timeout_s: f64 = DEFAULT_IO_TIMEOUT_S;
    let mut ca_cert: Option<String> = None;
    let mut text = false;

    for arg in iter {
        if let Some(v) = arg.strip_prefix("--url=") {
            url = v.to_string();
        } else if let Some(v) = arg.strip_prefix("--conns=") {
            conns = v.parse().map_err(|_| format!("invalid --conns: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--size=") {
            size = v.parse().map_err(|_| format!("invalid --size: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--warmup=") {
            warmup_s = v.parse().map_err(|_| format!("invalid --warmup: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--duration=") {
            duration_s = v.parse().map_err(|_| format!("invalid --duration: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--rate=") {
            rate = v.parse().map_err(|_| format!("invalid --rate: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--io-timeout=") {
            io_timeout_s = v.parse().map_err(|_| format!("invalid --io-timeout: {v}"))?;
        } else if let Some(v) = arg.strip_prefix("--ca-cert=") {
            ca_cert = Some(v.to_string());
        } else if arg == "--text" {
            text = true;
        } else if arg == "--help" || arg == "-h" {
            eprintln!(
                "usage: latbench --url=ws[s]://host:port/ [--conns=100] [--size=20] \
                 [--warmup=2] [--duration=10] [--rate=0] [--io-timeout=2] \
                 [--ca-cert=PEM] [--text]"
            );
            return Ok(None);
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
    }

    if url.is_empty() {
        return Err("--url is required".to_string());
    }
    if conns == 0 {
        return Err("--conns must be positive".to_string());
    }
    let _ = parse_target(&url)?;
    let _ = validate_duration_arg("--warmup", warmup_s, true)?;
    let _ = validate_duration_arg("--duration", duration_s, false)?;
    let _ = validate_duration_arg("--io-timeout", io_timeout_s, false)?;
    let _ = compute_per_conn_interval(conns, rate)?;

    Ok(Some(Args {
        url,
        conns,
        size,
        warmup_s,
        duration_s,
        rate,
        io_timeout_s,
        ca_cert,
        text,
    }))
}

fn parse_target(url: &str) -> Result<(bool, String, u16), String> {
    let (is_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme (expected ws:// or wss://): {url}"));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let default_port = if is_tls { 443 } else { 80 };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority in {url}"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| format!("invalid port in {url}"))?
        } else {
            default_port
        };
        Ok((is_tls, host.to_string(), port))
    } else if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("invalid port in {url}"))?;
        Ok((is_tls, host.to_string(), port))
    } else {
        Ok((is_tls, authority.to_string(), default_port))
    }
}

fn build_payload(size: usize, text: bool) -> Bytes {
    let mut buf = Vec::with_capacity(size);
    if text {
        // Printable ASCII pattern with non-trivial period (94) so shifts or
        // truncations fail byte comparison.
        for i in 0..size {
            buf.push(b'!' + ((i * 31 + 7) % 94) as u8);
        }
    } else {
        for i in 0..size {
            buf.push(((i.wrapping_mul(131).wrapping_add(17)) ^ (i >> 3)) as u8);
        }
    }
    Bytes::from(buf)
}

fn build_connector(is_tls: bool, ca_cert: Option<&str>) -> Result<Connector, String> {
    if !is_tls {
        return Ok(Connector::Plain);
    }
    let Some(path) = ca_cert else {
        return Err("wss:// requires --ca-cert=PEM".to_string());
    };
    let file = File::open(path).map_err(|e| format!("open --ca-cert {path}: {e}"))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse --ca-cert {path}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in {path}"));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("add root cert from {path}: {e}"))?;
    }
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Connector::Rustls(Arc::new(tls_cfg).into()))
}

fn percentile_ns(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * num).saturating_sub(1) / den;
    sorted[idx.min(sorted.len() - 1)]
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

async fn run(args: Args) -> Result<String, String> {
    let (is_tls, host, port) = parse_target(&args.url)?;
    let warmup_dur = validate_duration_arg("--warmup", args.warmup_s, true)?;
    let measure_dur = validate_duration_arg("--duration", args.duration_s, false)?;
    let io_timeout = validate_duration_arg("--io-timeout", args.io_timeout_s, false)?;
    let per_conn_interval = compute_per_conn_interval(args.conns, args.rate)?;
    let connector = build_connector(is_tls, args.ca_cert.as_deref())?;
    let payload = build_payload(args.size, args.text);
    let text_mode = args.text;

    let mut clients = Vec::with_capacity(args.conns);
    for idx in 0..args.conns {
        let connect_fut = async {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| format!("tcp connect #{idx} to {host}:{port} failed: {e}"))?;
            tcp.set_nodelay(true)
                .map_err(|e| format!("set_nodelay #{idx} failed: {e}"))?;
            let wrapped = connector
                .wrap(&host, tcp)
                .await
                .map_err(|e| format!("tls wrap #{idx} to {host}:{port} failed: {e}"))?;
            let (ws, _resp) = ClientBuilder::new()
                .uri(&args.url)
                .map_err(|e| format!("invalid --url {}: {e}", args.url))?
                .config(Config::default().frame_size(usize::MAX))
                .limits(Limits::unlimited())
                .connect_on(wrapped)
                .await
                .map_err(|e| format!("ws upgrade #{idx} to {} failed: {e}", args.url))?;
            Ok::<_, String>(ws)
        };
        let ws = tokio::time::timeout(io_timeout, connect_fut)
            .await
            .map_err(|_| {
                format!(
                    "setup timed out after {:.3}s on conn #{idx} to {}",
                    args.io_timeout_s, args.url
                )
            })??;
        clients.push(ws);
    }

    let barrier = Arc::new(Barrier::new(args.conns));
    let close_timeout = io_timeout.min(Duration::from_millis(500));

    let mut handles = Vec::with_capacity(args.conns);
    for (idx, mut ws) in clients.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let payload = payload.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let t0 = Instant::now();
            let warmup_end = t0 + warmup_dur;
            let measure_end = warmup_end + measure_dur;

            let mut samples: Vec<u64> = Vec::with_capacity(4096);
            let mut verified_messages: u64 = 0;

            let mut next_due = per_conn_interval.map(|iv| {
                let stagger = iv.mul_f64((idx as f64) / (args.conns as f64));
                t0 + stagger
            });
            let mut prev_done = t0;

            loop {
                let now = Instant::now();
                if now >= measure_end {
                    break;
                }

                let send_origin = if let Some(iv) = per_conn_interval {
                    let due = next_due.unwrap();
                    if due >= measure_end {
                        break;
                    }
                    let overdue = prev_done > due;
                    if !overdue && due > now {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
                    }
                    next_due = Some(due + iv);
                    if overdue {
                        due
                    } else {
                        Instant::now()
                    }
                } else {
                    now
                };

                let msg = if text_mode {
                    Message::text(
                        String::from_utf8(payload.to_vec())
                            .expect("build_payload(text=true) is ASCII"),
                    )
                } else {
                    Message::binary(payload.clone())
                };

                ws.send(msg)
                    .await
                    .map_err(|e| format!("conn #{idx} send failed: {e}"))?;

                let reply = loop {
                    match ws.next().await {
                        Some(Ok(m)) if m.is_text() || m.is_binary() => break m,
                        Some(Ok(m)) if m.is_ping() || m.is_pong() => continue,
                        Some(Ok(m)) => {
                            return Err(format!("conn #{idx} unexpected control frame: {m:?}"));
                        }
                        Some(Err(e)) => {
                            return Err(format!("conn #{idx} recv failed: {e}"));
                        }
                        None => {
                            return Err(format!("conn #{idx} closed early"));
                        }
                    }
                };

                let done = Instant::now();
                prev_done = done;

                if text_mode && !reply.is_text() {
                    return Err(format!("conn #{idx} expected text frame, got binary"));
                }
                if !text_mode && !reply.is_binary() {
                    return Err(format!("conn #{idx} expected binary frame, got text"));
                }
                if reply.as_payload().as_ref() != payload.as_ref() {
                    return Err(format!(
                        "conn #{idx} echo byte mismatch (expected {} bytes, got {})",
                        payload.len(),
                        reply.as_payload().len()
                    ));
                }

                verified_messages += 1;
                if done >= warmup_end && done <= measure_end {
                    let rtt_ns = done.saturating_duration_since(send_origin).as_nanos() as u64;
                    samples.push(rtt_ns);
                }
            }

            let _ = tokio::time::timeout(close_timeout, ws.close()).await;
            Ok::<(Vec<u64>, u64), String>((samples, verified_messages))
        }));
    }

    // One top-level watchdog bounds the entire measurement + close phase with
    // zero per-message timer overhead on the hot path.
    let watchdog = warmup_dur
        .saturating_add(measure_dur)
        .saturating_add(io_timeout);
    let join_all = async {
        let mut all_samples: Vec<u64> = Vec::new();
        let mut total_verified: u64 = 0;
        for handle in handles {
            let (mut s, verified) = handle
                .await
                .map_err(|e| format!("worker task panicked: {e}"))??;
            total_verified += verified;
            all_samples.append(&mut s);
        }
        Ok::<(Vec<u64>, u64), String>((all_samples, total_verified))
    };

    let (mut all_samples, total_verified) = tokio::time::timeout(watchdog, join_all)
        .await
        .map_err(|_| {
            format!(
                "measurement timed out after {:.3}s watchdog (unresponsive peer)",
                watchdog.as_secs_f64()
            )
        })??;

    if all_samples.is_empty() || total_verified == 0 {
        return Err("no samples recorded in measurement window".to_string());
    }

    all_samples.sort_unstable();
    let count = all_samples.len();
    let sum_ns: u128 = all_samples.iter().map(|&v| v as u128).sum();
    let mean_us = (sum_ns as f64) / (count as f64) / 1000.0;
    let throughput = (count as f64) / args.duration_s;

    let min_us = (all_samples[0] as f64) / 1000.0;
    let p50_us = (percentile_ns(&all_samples, 50, 100) as f64) / 1000.0;
    let p90_us = (percentile_ns(&all_samples, 90, 100) as f64) / 1000.0;
    let p95_us = (percentile_ns(&all_samples, 95, 100) as f64) / 1000.0;
    let p99_us = (percentile_ns(&all_samples, 99, 100) as f64) / 1000.0;
    let p999_us = (percentile_ns(&all_samples, 999, 1000) as f64) / 1000.0;
    let max_us = (all_samples[count - 1] as f64) / 1000.0;

    for (name, v) in [
        ("warmup_s", args.warmup_s),
        ("duration_s", args.duration_s),
        ("rate", args.rate),
        ("throughput_msg_s", throughput),
        ("mean_us", mean_us),
    ] {
        if !v.is_finite() {
            return Err(format!("non-finite output field {name}: {v}"));
        }
    }

    Ok(format!(
        "{{\"url\":\"{}\",\"conns\":{},\"size\":{},\"text\":{},\"warmup_s\":{:.3},\
         \"duration_s\":{:.3},\"rate\":{:.3},\"messages\":{},\"verified_total\":{},\
         \"verified_bytes\":{},\"throughput_msg_s\":{:.2},\"min_us\":{:.2},\
         \"mean_us\":{:.2},\"p50_us\":{:.2},\"p90_us\":{:.2},\"p95_us\":{:.2},\
         \"p99_us\":{:.2},\"p999_us\":{:.2},\"max_us\":{:.2}}}",
        json_escape(&args.url),
        args.conns,
        args.size,
        args.text,
        args.warmup_s,
        args.duration_s,
        args.rate,
        count,
        total_verified,
        total_verified * (args.size as u64),
        throughput,
        min_us,
        mean_us,
        p50_us,
        p90_us,
        p95_us,
        p99_us,
        p999_us,
        max_us
    ))
}

fn main() {
    let args = match parse_args_from(std::env::args().skip(1)) {
        Ok(Some(a)) => a,
        Ok(None) => std::process::exit(0),
        Err(e) => {
            eprintln!("latbench: {e}");
            std::process::exit(2);
        }
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("failed to build tokio current_thread runtime");

    match rt.block_on(run(args)) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("latbench: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn parse(flags: &[&str]) -> Result<Option<Args>, String> {
        parse_args_from(flags.iter().map(|s| s.to_string()))
    }

    // Minimal test-only RFC 3174 SHA-1 + base64 for Sec-WebSocket-Accept so
    // loopback tests need zero extra crates or Cargo.lock changes.
    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.chunks_exact(64) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    chunk[4 * i],
                    chunk[4 * i + 1],
                    chunk[4 * i + 2],
                    chunk[4 * i + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, v) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    async fn accept_ws_raw(sock: &mut TcpStream) {
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&req);
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("sec-websocket-key") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap();
        let mut input = key.into_bytes();
        input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = base64_encode(&sha1(&input));
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    }

    async fn read_masked_frame(sock: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 2];
        if sock.read_exact(&mut hdr).await.is_err() {
            return None;
        }
        let opcode = hdr[0] & 0x0F;
        let len = (hdr[1] & 0x7F) as usize;
        assert!(len < 126);
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.ok()?;
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.ok()?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        Some((opcode, payload))
    }

    async fn write_server_frame(sock: &mut TcpStream, opcode: u8, payload: &[u8]) -> bool {
        assert!(payload.len() < 126);
        let mut out = Vec::with_capacity(2 + payload.len());
        out.push(0x80 | opcode);
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
        sock.write_all(&out).await.is_ok()
    }

    #[test]
    fn rejects_non_finite_and_unrepresentable_cli_values() {
        for bad in [
            vec!["--url=ws://127.0.0.1:9001/", "--rate=NaN"],
            vec!["--url=ws://127.0.0.1:9001/", "--rate=inf"],
            vec!["--url=ws://127.0.0.1:9001/", "--rate=-1"],
            vec!["--url=ws://127.0.0.1:9001/", "--rate=1e55"],
            vec!["--url=ws://127.0.0.1:9001/", "--duration=NaN"],
            vec!["--url=ws://127.0.0.1:9001/", "--duration=inf"],
            vec!["--url=ws://127.0.0.1:9001/", "--duration=0"],
            vec!["--url=ws://127.0.0.1:9001/", "--warmup=NaN"],
            vec!["--url=ws://127.0.0.1:9001/", "--warmup=inf"],
            vec!["--url=ws://127.0.0.1:9001/", "--warmup=-0.1"],
            vec!["--url=ws://127.0.0.1:9001/", "--io-timeout=NaN"],
            vec!["--url=ws://127.0.0.1:9001/", "--io-timeout=0"],
            vec!["--url=ws://127.0.0.1:9001/", "--io-timeout=inf"],
        ] {
            assert!(parse(&bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn silent_upgrade_peer_times_out_with_no_json() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let _srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            let args = parse(&[
                &format!("--url=ws://127.0.0.1:{port}/"),
                "--conns=1",
                "--warmup=0",
                "--duration=0.05",
                "--io-timeout=0.15",
            ])
            .unwrap()
            .unwrap();
            let res = run(args).await;
            assert!(res.is_err(), "silent-upgrade peer must fail");
            assert!(res.unwrap_err().contains("setup timed out"));
        });
    }

    #[test]
    fn silent_echo_peer_times_out_with_no_json() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let _srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                accept_ws_raw(&mut sock).await;
                let _ = read_masked_frame(&mut sock).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            let args = parse(&[
                &format!("--url=ws://127.0.0.1:{port}/"),
                "--conns=1",
                "--warmup=0",
                "--duration=0.05",
                "--io-timeout=0.15",
            ])
            .unwrap()
            .unwrap();
            let res = run(args).await;
            assert!(res.is_err(), "silent-echo peer must fail");
            assert!(res.unwrap_err().contains("measurement timed out"));
        });
    }

    #[test]
    fn valid_echo_returns_json_and_wrong_bytes_fail() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            // Good echo server.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                accept_ws_raw(&mut sock).await;
                while let Some((op, payload)) = read_masked_frame(&mut sock).await {
                    if op == 0x8 {
                        break;
                    }
                    if !write_server_frame(&mut sock, op, &payload).await {
                        break;
                    }
                }
            });
            let args = parse(&[
                &format!("--url=ws://127.0.0.1:{port}/"),
                "--conns=1",
                "--size=20",
                "--warmup=0",
                "--duration=0.05",
                "--io-timeout=1",
            ])
            .unwrap()
            .unwrap();
            let json = run(args).await.expect("valid echo must succeed");
            assert!(json.starts_with('{') && json.ends_with('}'));
            assert!(json.contains("\"messages\":"));
            assert!(!json.contains("NaN"));
            srv.abort();

            // Corrupting echo server.
            let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port2 = listener2.local_addr().unwrap().port();
            let srv2 = tokio::spawn(async move {
                let (mut sock, _) = listener2.accept().await.unwrap();
                accept_ws_raw(&mut sock).await;
                if let Some((op, mut payload)) = read_masked_frame(&mut sock).await {
                    if let Some(first) = payload.first_mut() {
                        *first ^= 0xFF;
                    }
                    let _ = write_server_frame(&mut sock, op, &payload).await;
                }
            });
            let args2 = parse(&[
                &format!("--url=ws://127.0.0.1:{port2}/"),
                "--conns=1",
                "--size=20",
                "--warmup=0",
                "--duration=0.05",
                "--io-timeout=1",
            ])
            .unwrap()
            .unwrap();
            let res2 = run(args2).await;
            assert!(res2.is_err());
            assert!(res2.unwrap_err().contains("echo byte mismatch"));
            srv2.abort();
        });
    }
}
