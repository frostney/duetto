// Single-threaded reactor echo server on tokio-websockets — the
// reactor-shaped Rust peer for docs/comparison.md (issue #4).
// Mirrors tokio-websockets' own examples/echo_server.rs, plus
// TCP_NODELAY and the "listening on <port>" readiness line expected by
// tools/benchmatrix.sh and tools/seambench.py.
use std::io::{self, Write};
use std::net::SocketAddr;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_websockets::{Config, Limits, ServerBuilder};

async fn run(port: u16) -> io::Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await?;
    let bound_port = listener.local_addr()?.port();
    println!("listening on {bound_port}");
    io::stdout().flush()?;

    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);

        tokio::spawn(tokio::task::unconstrained(async move {
            let Ok((_request, mut ws)) = ServerBuilder::new()
                .config(Config::default().frame_size(usize::MAX))
                .limits(Limits::unlimited())
                .accept(stream)
                .await
            else {
                return;
            };

            while let Some(Ok(item)) = ws.next().await {
                if (item.is_text() || item.is_binary()) && ws.send(item).await.is_err() {
                    break;
                }
            }
        }));
    }
}

fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(9003);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("failed to build tokio current_thread runtime");

    rt.block_on(run(port)).expect("server failed");
}
