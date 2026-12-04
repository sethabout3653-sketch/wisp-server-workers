use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use regex::Regex;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use wisp_mux::{
    packet::{CloseReason, ConnectPacket, StreamType},
    stream::MuxStream,
    ws::TransportWrite,
    ServerMux, WispError,
};
use worker::{
    console_log, console_warn, event, wasm_bindgen_futures::spawn_local,
    worker_sys::web_sys::WebSocket, Context, Env, Error, Headers, Request, Response, ResponseBody,
    Result, Socket, WebSocketPair,
};
use ws_wrapper::WebSocketWrapper;

mod ws_wrapper;

// Cloudflare Workers hard limit is 6 concurrent outbound TCP sockets per isolate
const MAX_CONCURRENT_SOCKETS: usize = 6;
// Keep copy buffers small (4KB) to prevent OOM when streaming large WASM payloads like oxc
const COPY_BUFFER_SIZE: usize = 4096;

struct StreamGuard(Arc<AtomicUsize>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn to_worker(val: WispError) -> Error {
    Error::RustError(val.to_string())
}

fn is_blocked_telemetry(host: &str) -> bool {
    host.ends_with("doubleclick.net")
        || host.ends_with("googlesyndication.com")
        || host.ends_with("google-analytics.com")
        || host.ends_with("googletagmanager.com")
}

async fn stream_handler(
    packet: ConnectPacket,
    stream: MuxStream<impl TransportWrite>,
) -> Result<()> {
    match packet.stream_type {
        StreamType::Tcp => {
            let mut socket = match Socket::builder().connect(&packet.host, packet.port) {
                Ok(s) => s,
                Err(e) => {
                    let _ = stream.close(CloseReason::ServerStreamUnreachable).await;
                    return Err(e);
                }
            };
            let mut wisp_socket = stream.into_async_rw().compat();
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut socket,
                &mut wisp_socket,
                COPY_BUFFER_SIZE,
                COPY_BUFFER_SIZE,
            )
            .await;
        }
        StreamType::Udp | StreamType::Other(_) => stream
            .close(CloseReason::ServerStreamInvalidInfo)
            .await
            .map_err(to_worker)?,
    }
    Ok(())
}

async fn ws_handler(ws: WebSocket, env: Env) -> Result<()> {
    let (tx, rx) = WebSocketWrapper::connect(ws);
    console_log!("Accepted websocket");

    // Buffer size 8 keeps backpressure tight so large WASM downloads don't exhaust 128MB RAM
    let (server, fut) = ServerMux::new(rx.into_read(), tx.into_write(), 8, None)
        .await
        .map_err(to_worker)?
        .with_no_required_extensions();
    console_log!("Created mux");

    spawn_local(async move {
        console_warn!("Mux future result: {:?}", fut.await);
    });

    let active_streams = Arc::new(AtomicUsize::new(0));
    let allowed_host_regex = env.var("allowed_host_regex").ok().and_then(|x| {
        let regex = Regex::try_from(x.to_string()).ok();
        if regex.is_none() {
            console_warn!("allowed_host_regex was invalid. continuing without allowed_host_regex");
        }
        regex
    });

    while let Some((packet, stream)) = server.wait_for_stream().await {
        if is_blocked_telemetry(&packet.host) {
            stream
                .close(CloseReason::ServerStreamBlockedAddress)
                .await
                .map_err(to_worker)?;
            continue;
        }

        if let Some(ref regex) = allowed_host_regex {
            if !regex.is_match(&packet.host) {
                stream
                    .close(CloseReason::ServerStreamBlockedAddress)
                    .await
                    .map_err(to_worker)?;
                continue;
            }
        }

        let current = active_streams.load(Ordering::SeqCst);
        if current >= MAX_CONCURRENT_SOCKETS {
            stream
                .close(CloseReason::ServerStreamThrottled)
                .await
                .map_err(to_worker)?;
            continue;
        }

        active_streams.fetch_add(1, Ordering::SeqCst);
        let guard = StreamGuard(active_streams.clone());

        spawn_local(async move {
            let _guard = guard;
            let _ = stream_handler(packet, stream).await;
        });
    }

    Ok(())
}

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let is_ws = req
        .headers()
        .get("Upgrade")?
        .unwrap_or_default()
        .eq_ignore_ascii_case("websocket");

    if !is_ws {
        return Ok(
            Response::from_body(ResponseBody::Body(include_bytes!("426.jpg").to_vec()))?
                .with_status(426)
                .with_headers(Headers::from_iter(
                    [("Content-Type", "image/jpeg")].into_iter(),
                )),
        );
    }

    let pair = WebSocketPair::new()?;
    pair.server.accept()?;
    let server = pair.server;
    spawn_local(async move {
        let _ = ws_handler(server.as_ref().clone(), env).await;
    });

    Response::from_websocket(pair.client)
}
