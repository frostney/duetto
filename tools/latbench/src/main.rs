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

struct Args {
    url: String,
    conns: usize,
    size: usize,
    warmup_s: f64,
    duration_s: f64,
    rate: f64,
    ca_cert: Option<String>,
    text: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut url = String::new();
    let mut conns: usize = 100;
    let mut size: usize = 20;
    let mut warmup_s: f64 = 2.0;
    let mut duration_s: f64 = 10.0;
    let mut rate: f64 = 0.0;
    let mut ca_cert: Option<String> = None;
    let mut text = false;

    for arg in std::env::args().skip(1) {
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
        } else if let Some(v) = arg.strip_prefix("--ca-cert=") {
            ca_cert = Some(v.to_string());
        } else if arg == "--text" {
            text = true;
        } else if arg == "--help" || arg == "-h" {
            eprintln!(
                "usage: latbench --url=ws[s]://host:port/ [--conns=100] [--size=20] \
                 [--warmup=2] [--duration=10] [--rate=0] [--ca-cert=PEM] [--text]"
            );
            std::process::exit(0);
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
    if duration_s <= 0.0 {
        return Err("--duration must be positive".to_string());
    }
    if warmup_s < 0.0 {
        return Err("--warmup must be non-negative".to_string());
    }
    if rate < 0.0 {
        return Err("--rate must be non-negative".to_string());
    }

    Ok(Args {
        url,
        conns,
        size,
        warmup_s,
        duration_s,
        rate,
        ca_cert,
        text,
    })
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

async fn run(args: Args) -> Result<(), String> {
    let (is_tls, host, port) = parse_target(&args.url)?;
    let connector = build_connector(is_tls, args.ca_cert.as_deref())?;
    let payload = build_payload(args.size, args.text);
    let text_mode = args.text;

    let mut clients = Vec::with_capacity(args.conns);
    for idx in 0..args.conns {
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
        clients.push(ws);
    }

    let barrier = Arc::new(Barrier::new(args.conns));
    let warmup_dur = Duration::from_secs_f64(args.warmup_s);
    let measure_dur = Duration::from_secs_f64(args.duration_s);
    let per_conn_interval = if args.rate > 0.0 {
        Some(Duration::from_secs_f64((args.conns as f64) / args.rate))
    } else {
        None
    };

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

            let _ = ws.close().await;
            Ok::<(Vec<u64>, u64), String>((samples, verified_messages))
        }));
    }

    let mut all_samples: Vec<u64> = Vec::new();
    let mut total_verified: u64 = 0;
    for handle in handles {
        let (mut s, verified) = handle
            .await
            .map_err(|e| format!("worker task panicked: {e}"))??;
        total_verified += verified;
        all_samples.append(&mut s);
    }

    if all_samples.is_empty() {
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

    println!(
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
    );
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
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

    if let Err(e) = rt.block_on(run(args)) {
        eprintln!("latbench: {e}");
        std::process::exit(1);
    }
}
