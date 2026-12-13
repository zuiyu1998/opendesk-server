//! 中继服务：QUIC 与 TCP/TLS 两条入口、会话配对、字节转发与指标。
//!
//! 规范见 `docs/opendesk-server-docs/relay-service.md` 与 `api.md` 第 5 节。
//! 中继只转发字节，不解析嵌套 TLS 或媒体消息。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

use crate::addr;
use crate::protocol::{self, COPY_BUFFER, RELAY_WAIT, RelayReply, RelayRequest};
use crate::ticket::{self, Ticket};
use crate::tls::{self, CertKey};

/// 中继 ALPN（QUIC 与 TCP/TLS 共用）。
pub const ALPN: &[u8] = protocol::RELAY_ALPN;
/// 默认 QUIC 端口。
pub const DEFAULT_PORT: u16 = protocol::RELAY_DEFAULT_PORT;
/// 默认 TCP/TLS 回退端口。
pub const DEFAULT_TCP_PORT: u16 = protocol::RELAY_TCP_DEFAULT_PORT;

/// 中继配置。
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// QUIC 监听地址。
    pub bind: SocketAddr,
    /// TCP/TLS 监听地址；`None` 关闭回退。
    pub tcp_bind: Option<SocketAddr>,
    /// 与 ID 服务共享的 `relay.secret`。
    pub secret: String,
    /// 最大并发会话。
    pub max_sessions: usize,
    /// 每会话带宽上限（Mbps，0 = 不限）。
    pub max_bandwidth_mbps: u32,
    /// 等待客户端时长（默认 120 s）。
    pub wait: Duration,
}

impl RelayConfig {
    /// 默认 1024 会话、不限速、等待 120 s。
    pub fn new(bind: SocketAddr, tcp_bind: Option<SocketAddr>, secret: String) -> Self {
        RelayConfig {
            bind,
            tcp_bind,
            secret,
            max_sessions: 1024,
            max_bandwidth_mbps: 0,
            wait: RELAY_WAIT,
        }
    }
}

/// 中继指标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayMetrics {
    /// 当前活跃会话。
    pub active_sessions: u32,
    /// 累计配对会话。
    pub total_sessions: u64,
    /// 累计转发字节。
    pub bytes_forwarded: u64,
}

#[derive(Debug, Default)]
struct Metrics {
    active: AtomicU32,
    total: AtomicU64,
    bytes: AtomicU64,
}

impl Metrics {
    fn snapshot(&self) -> RelayMetrics {
        RelayMetrics {
            active_sessions: self.active.load(Ordering::Relaxed),
            total_sessions: self.total.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes.load(Ordering::Relaxed),
        }
    }
}

/// 双向流抽象：QUIC 双工流或 TCP/TLS 流。
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// 装箱的双工流。
pub type Duplex = Box<dyn AsyncReadWrite>;

/// QUIC 双工流包装：读 RecvStream、写 SendStream。
pub struct QuicDuplex {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuicDuplex {
    /// 用一条 QUIC 双向流的读写端构造。
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        QuicDuplex { send, recv }
    }
}

impl AsyncRead for QuicDuplex {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Err(e) = self.send.finish() {
            tracing::debug!(error = %e, "QUIC 写端已关闭");
        }
        Poll::Ready(Ok(()))
    }
}

/// 等待客户端的主机会话。
struct Pending {
    id: String,
    created: Instant,
    stream: Duplex,
}

/// 会话表：等待配对的会话 + 已预留但尚未登记流的 session_id。
#[derive(Default)]
struct Sessions {
    pending: HashMap<u64, Pending>,
    reserved: std::collections::HashSet<u64>,
}

/// 中继共享状态：会话表 + 指标。
pub struct RelayState {
    sessions: Mutex<Sessions>,
    metrics: Arc<Metrics>,
    secret: String,
    max_sessions: usize,
    max_bps: u64,
    wait: Duration,
}

impl RelayState {
    fn new(config: &RelayConfig, metrics: Arc<Metrics>) -> Self {
        RelayState {
            sessions: Mutex::new(Sessions::default()),
            metrics,
            secret: config.secret.clone(),
            max_sessions: config.max_sessions,
            max_bps: u64::from(config.max_bandwidth_mbps) * 1_000_000 / 8,
            wait: config.wait,
        }
    }

    /// 当前等待表中的会话数（测试用）。
    pub fn pending_len(&self) -> usize {
        self.sessions.lock().expect("会话表锁").pending.len()
    }

    /// 预留一个唯一 `session_id`：容量检查与 ID 生成在同一临界区。
    fn reserve(&self) -> std::result::Result<u64, &'static str> {
        let mut sessions = self.sessions.lock().expect("会话表锁");
        if sessions.pending.len() + sessions.reserved.len() >= self.max_sessions {
            return Err("relay full");
        }
        let mut rng = rand::rngs::OsRng;
        let mut session_id = rng.next_u64();
        while session_id == 0
            || sessions.pending.contains_key(&session_id)
            || sessions.reserved.contains(&session_id)
        {
            session_id = rng.next_u64();
        }
        sessions.reserved.insert(session_id);
        Ok(session_id)
    }

    /// 把已预留的会话与等待流绑定。
    fn attach(&self, session_id: u64, id: &str, stream: Duplex) {
        let mut sessions = self.sessions.lock().expect("会话表锁");
        sessions.reserved.remove(&session_id);
        sessions.pending.insert(
            session_id,
            Pending {
                id: id.to_owned(),
                created: Instant::now(),
                stream,
            },
        );
    }

    /// 释放未使用的预留（`Allocated` 写入失败时）。
    fn release(&self, session_id: u64) {
        self.sessions
            .lock()
            .expect("会话表锁")
            .reserved
            .remove(&session_id);
    }

    /// 原子取走等待会话（并发 `ConnectClient` 只有一个成功）。
    fn take(&self, session_id: u64) -> Option<Pending> {
        self.sessions
            .lock()
            .expect("会话表锁")
            .pending
            .remove(&session_id)
    }

    /// 等待超时回收。
    fn expire(&self, session_id: u64) {
        if let Some(pending) = self.take(session_id) {
            tracing::info!(
                session_id,
                id = %pending.id,
                "中继会话等待超时"
            );
        }
    }

    /// 校验 host 票据（角色 + id 绑定）。
    fn verify_host(&self, id: &str, ticket: &str) -> std::result::Result<Ticket, &'static str> {
        let parsed =
            Ticket::verify(ticket, &self.secret, ticket::ROLE_HOST, None).map_err(|e| {
                tracing::warn!(id = %id, error = %e, "中继拒绝 host 票据");
                "invalid ticket"
            })?;
        if parsed.id != id {
            tracing::warn!(id = %id, ticket_id = %parsed.id, "host 票据 ID 不匹配");
            return Err("invalid ticket id");
        }
        Ok(parsed)
    }

    /// 校验 client 票据（角色 + session 绑定）。
    fn verify_client(
        &self,
        session_id: u64,
        ticket: &str,
    ) -> std::result::Result<Ticket, &'static str> {
        Ticket::verify(ticket, &self.secret, ticket::ROLE_CLIENT, Some(session_id)).map_err(|e| {
            tracing::warn!(session_id, error = %e, "中继拒绝 client 票据");
            "invalid ticket"
        })
    }
}

/// 运行中的中继服务。
pub struct RelayHandle {
    local_addr: SocketAddr,
    tcp_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
    metrics: Arc<Metrics>,
    join: Option<thread::JoinHandle<Result<()>>>,
}

impl RelayHandle {
    /// QUIC 监听地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// TCP/TLS 监听地址。
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// 当前指标。
    pub fn metrics(&self) -> RelayMetrics {
        self.metrics.snapshot()
    }

    /// 请求停止。
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// 等待服务线程退出。
    pub fn join(mut self) -> Result<()> {
        self.stop();
        match self.join.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| anyhow::anyhow!("中继线程 panic"))?,
            None => Ok(()),
        }
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 启动中继服务（独立线程 + current-thread 运行时）。
pub fn start(config: RelayConfig, cert_key: CertKey) -> Result<RelayHandle> {
    let stop = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let metrics = Arc::new(Metrics::default());
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(SocketAddr, SocketAddr)>>();

    let stop_thread = stop.clone();
    let notify_thread = notify.clone();
    let metrics_thread = metrics.clone();
    let join = thread::Builder::new()
        .name("opendesk-relay".to_owned())
        .spawn(move || -> Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("创建中继运行时")?;
            runtime.block_on(run(
                config,
                cert_key,
                stop_thread,
                notify_thread,
                metrics_thread,
                ready_tx,
            ))
        })
        .context("启动中继线程")?;

    let (local_addr, tcp_addr) = match ready_rx.recv() {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            let _ = join.join();
            return Err(e);
        }
        Err(_) => return Err(anyhow::anyhow!("中继线程提前退出")),
    };
    Ok(RelayHandle {
        local_addr,
        tcp_addr,
        stop,
        notify,
        metrics,
        join: Some(join),
    })
}

async fn run(
    config: RelayConfig,
    cert_key: CertKey,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
    metrics: Arc<Metrics>,
    ready: std::sync::mpsc::Sender<Result<(SocketAddr, SocketAddr)>>,
) -> Result<()> {
    let state = Arc::new(RelayState::new(&config, metrics.clone()));

    let quic_config = tls::quic_server_config(&cert_key, ALPN)?;
    let endpoint = match quinn::Endpoint::server(quic_config, config.bind) {
        Ok(endpoint) => endpoint,
        Err(e) => {
            let _ = ready.send(Err(anyhow::anyhow!("绑定中继 QUIC 端点失败: {e}")));
            return Err(e).context("绑定中继 QUIC 端点失败");
        }
    };
    let local_addr = endpoint.local_addr().context("读取中继 QUIC 监听地址")?;

    let (tcp_listener, tcp_addr) = match config.tcp_bind {
        Some(bind) => {
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .with_context(|| format!("绑定中继 TCP 监听 {bind}"))?;
            let addr = listener.local_addr().context("读取中继 TCP 地址")?;
            (Some(listener), addr)
        }
        None => (None, SocketAddr::from(([0, 0, 0, 0], 0))),
    };

    let tcp_display = if tcp_addr.port() == 0 {
        "关闭".to_owned()
    } else {
        tcp_addr.to_string()
    };
    tracing::info!(
        quic = %local_addr,
        tcp = %tcp_display,
        max_sessions = config.max_sessions,
        max_bandwidth_mbps = config.max_bandwidth_mbps,
        "中继服务已启动"
    );
    let _ = ready.send(Ok((local_addr, tcp_addr)));

    let mut tasks = tokio::task::JoinSet::new();
    let mut tcp_task = None;
    if let Some(listener) = tcp_listener {
        let state = state.clone();
        let notify = notify.clone();
        let certificate = cert_key.clone();
        let tcp_stop = stop.clone();
        tcp_task = Some(tokio::spawn(async move {
            let acceptor = match tls::tls_server_config(&certificate, ALPN) {
                Ok(config) => TlsAcceptor::from(config),
                Err(e) => {
                    tracing::error!(error = %e, "构造中继 TLS 配置失败");
                    return;
                }
            };
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = notify.notified() => break,
                    // 定时兜底：即使 notify 在无人等待时到达，也能在 100 ms 内退出。
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {
                        if tcp_stop.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let acceptor = acceptor.clone();
                                let state = state.clone();
                                connections.spawn(async move {
                                    serve_tcp(acceptor, stream, peer, state).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "中继 TCP 接受失败");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }));
    }

    loop {
        tokio::select! {
            _ = notify.notified() => break,
            // 定时兜底：即使 notify 在无人等待时到达，也能在 100 ms 内退出。
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            }
            incoming = endpoint.accept() => {
                match incoming {
                    Some(incoming) => {
                        let state = state.clone();
                        tasks.spawn(async move {
                            serve_quic(incoming, state).await;
                        });
                    }
                    None => break,
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }

    notify.notify_waiters();
    endpoint.close(0u32.into(), b"shutdown");
    if let Some(task) = tcp_task {
        let _ = task.await;
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    tracing::info!("中继服务已停止");
    Ok(())
}

async fn serve_quic(incoming: quinn::Incoming, state: Arc<RelayState>) {
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::debug!(error = %e, "中继 QUIC 握手失败");
            return;
        }
    };
    let peer = conn.remote_address();
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    let duplex: Duplex = Box::new(QuicDuplex::new(send, recv));
                    serve_control(duplex, peer, state).await;
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "中继 QUIC 连接结束");
                break;
            }
        }
    }
}

async fn serve_tcp(
    acceptor: TlsAcceptor,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    state: Arc<RelayState>,
) {
    let stream = match acceptor.accept(stream).await {
        Ok(stream) => stream,
        Err(e) => {
            tracing::debug!(peer = %peer, error = %e, "中继 TLS 握手失败");
            return;
        }
    };
    let duplex: Duplex = Box::new(stream);
    serve_control(duplex, peer, state).await;
}

/// 控制阶段：读一条 `AllocateHost`/`ConnectClient`，之后该流只承载字节。
async fn serve_control(mut stream: Duplex, peer: SocketAddr, state: Arc<RelayState>) {
    let frame =
        match tokio::time::timeout(Duration::from_secs(30), protocol::read_frame(&mut *stream))
            .await
        {
            Ok(Ok(frame)) => frame,
            Ok(Err(e)) => {
                tracing::debug!(peer = %peer, error = %e, "中继控制帧非法");
                return;
            }
            Err(_) => {
                tracing::debug!(peer = %peer, "中继控制帧读取超时");
                return;
            }
        };
    let request = match RelayRequest::decode(frame.kind, &frame.payload) {
        Ok(request) => request,
        Err(e) => {
            tracing::warn!(peer = %peer, error = %e, "中继控制消息非法");
            let _ = send_error(&mut stream, "protocol error").await;
            return;
        }
    };

    match request {
        RelayRequest::AllocateHost { id, ticket } => {
            if let Err(message) = state.verify_host(&id, &ticket) {
                let _ = send_error(&mut stream, message).await;
                return;
            }
            let session_id = match state.reserve() {
                Ok(session_id) => session_id,
                Err(message) => {
                    let _ = send_error(&mut stream, message).await;
                    return;
                }
            };
            if let Err(e) = reply(&mut stream, RelayReply::Allocated { session_id }).await {
                tracing::warn!(id = %id, error = %e, "发送 Allocated 失败");
                state.release(session_id);
                return;
            }
            state.attach(session_id, &id, stream);
            tracing::info!(id = %id, session_id, "中继会话已分配");

            let state = state.clone();
            let wait = state.wait;
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                state.expire(session_id);
            });
        }
        RelayRequest::ConnectClient { session_id, ticket } => {
            if let Err(message) = state.verify_client(session_id, &ticket) {
                let _ = send_error(&mut stream, message).await;
                return;
            }
            let Some(pending) = state.take(session_id) else {
                let _ = send_error(&mut stream, "unknown or expired session").await;
                return;
            };
            if pending.created.elapsed() > state.wait {
                let _ = send_error(&mut stream, "session expired").await;
                return;
            }

            if let Err(e) = reply(&mut stream, RelayReply::Paired).await {
                tracing::warn!(session_id, error = %e, "向客户端发送 Paired 失败");
                return;
            }
            let mut host = pending.stream;
            if let Err(e) = reply(&mut host, RelayReply::Paired).await {
                tracing::warn!(session_id, error = %e, "向主机发送 Paired 失败");
                return;
            }

            state.metrics.active.fetch_add(1, Ordering::Relaxed);
            state.metrics.total.fetch_add(1, Ordering::Relaxed);
            tracing::info!(session_id, id = %pending.id, "中继会话已配对");

            forward(state.clone(), host, stream).await;

            decrement_saturating(&state.metrics.active);
        }
    }
}

/// 配对后的双向字节转发；单方向 EOF 后半关闭，另一方向继续。
async fn forward(state: Arc<RelayState>, host: Duplex, client: Duplex) {
    let max_bps = state.max_bps;
    let metrics = state.metrics.clone();
    let (mut host_read, mut host_write) = tokio::io::split(host);
    let (mut client_read, mut client_write) = tokio::io::split(client);

    let host_to_client =
        copy_direction(&mut host_read, &mut client_write, max_bps, metrics.clone());
    let client_to_host =
        copy_direction(&mut client_read, &mut host_write, max_bps, metrics.clone());
    let (first, second) = tokio::join!(host_to_client, client_to_host);
    let mut total = 0u64;
    if let Ok(bytes) = first {
        total = total.saturating_add(bytes);
    }
    if let Ok(bytes) = second {
        total = total.saturating_add(bytes);
    }
    metrics.bytes.fetch_add(total, Ordering::Relaxed);
    tracing::info!(bytes = total, "中继会话结束");
}

/// 单方向拷贝：有界缓冲 + 每方向带宽上限；EOF 后关闭写端。
async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    max_bps: u64,
    metrics: Arc<Metrics>,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUFFER];
    let mut total: u64 = 0;
    let started = Instant::now();
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        writer.write_all(&buf[..n]).await?;
        total = total.saturating_add(n as u64);
        if max_bps > 0 {
            let expected = Duration::from_secs_f64(total as f64 / max_bps as f64);
            let elapsed = started.elapsed();
            if expected > elapsed {
                tokio::time::sleep(expected - elapsed).await;
            }
        }
    }
    let _ = writer.shutdown().await;
    let _ = metrics;
    Ok(total)
}

/// 原子自减且不回绕（兼容低于 1.95 的工具链）。
fn decrement_saturating(counter: &AtomicU32) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_sub(1);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

async fn reply(stream: &mut Duplex, reply: RelayReply) -> Result<()> {
    let (kind, payload) = reply.encode()?;
    protocol::write_frame(&mut **stream, kind, &payload)
        .await
        .context("写入中继响应")
}

async fn send_error(stream: &mut Duplex, message: &str) -> Result<()> {
    reply(
        stream,
        RelayReply::Error {
            message: message.to_owned(),
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// 客户端辅助
// ---------------------------------------------------------------------------

/// 由中继 `server` 推导 TCP 回退地址。
pub fn tcp_addr_for(server: &str, tcp_port: u16) -> String {
    let host = addr::split_host_port(server)
        .map(|(host, _)| host)
        .unwrap_or_else(|_| server.to_owned());
    addr::format_host_port(&host, tcp_port)
}

/// 编码 `AllocateHost` 请求帧。
pub fn encode_allocate_host(id: &str, ticket: &str) -> Vec<u8> {
    encode_request(&RelayRequest::AllocateHost {
        id: id.to_owned(),
        ticket: ticket.to_owned(),
    })
}

/// 编码 `ConnectClient` 请求帧。
pub fn encode_connect_client(session_id: u64, ticket: &str) -> Vec<u8> {
    encode_request(&RelayRequest::ConnectClient {
        session_id,
        ticket: ticket.to_owned(),
    })
}

fn encode_request(request: &RelayRequest) -> Vec<u8> {
    match request.encode() {
        Ok((kind, payload)) => {
            let total = 1 + payload.len();
            let mut out = Vec::with_capacity(4 + total);
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.push(kind);
            out.extend_from_slice(&payload);
            out
        }
        Err(e) => {
            tracing::error!(error = %e, "编码中继请求失败");
            Vec::new()
        }
    }
}

/// 解析 `Allocated` 响应负载（不含帧头）。
pub fn decode_allocated(data: &[u8]) -> Result<u64> {
    match RelayReply::decode(RelayReply::ALLOCATED, data)? {
        RelayReply::Allocated { session_id } => Ok(session_id),
        other => Err(anyhow::anyhow!("期望 Allocated，实际 {other:?}")),
    }
}

/// 校验 `Paired` 响应负载。
pub fn decode_paired(data: &[u8]) -> Result<()> {
    match RelayReply::decode(RelayReply::PAIRED, data)? {
        RelayReply::Paired => Ok(()),
        other => Err(anyhow::anyhow!("期望 Paired，实际 {other:?}")),
    }
}

/// 已配对的中继流；嵌套 TLS 由调用方在此流上完成。
pub struct RelayStream {
    /// 配对后的双工流。
    pub stream: Duplex,
    /// 中继会话 ID。
    pub session_id: u64,
}

/// 客户端通过 QUIC 连接中继并配对。
pub async fn connect_client_quic(
    endpoint: &quinn::Endpoint,
    relay_addr: &str,
    session_id: u64,
    ticket: &str,
) -> Result<RelayStream> {
    let remote = addr::resolve_host_port(relay_addr).await?;
    let config = tls::quic_client_config(ALPN)?;
    let conn = endpoint
        .connect_with(config, remote, tls::SERVER_NAME)
        .with_context(|| format!("连接中继 {relay_addr}"))?
        .await
        .context("中继 QUIC 握手失败")?;
    let (send, recv) = conn.open_bi().await.context("打开中继双向流")?;
    let mut duplex: Duplex = Box::new(QuicDuplex::new(send, recv));
    send_connect_client(&mut duplex, session_id, ticket).await?;
    match read_reply(&mut duplex).await? {
        RelayReply::Paired => Ok(RelayStream {
            stream: duplex,
            session_id,
        }),
        RelayReply::Error { message } => Err(anyhow::anyhow!("中继拒绝连接: {message}")),
        other => Err(anyhow::anyhow!("中继返回意外响应: {other:?}")),
    }
}

/// 客户端通过 TCP/TLS 连接中继并配对（QUIC 不可用时的回退）。
pub async fn connect_client_tcp(
    relay_tcp_addr: &str,
    session_id: u64,
    ticket: &str,
) -> Result<RelayStream> {
    let tcp = connect_tcp_tls(relay_tcp_addr).await?;
    let mut duplex: Duplex = Box::new(tcp);
    send_connect_client(&mut duplex, session_id, ticket).await?;
    match read_reply(&mut duplex).await? {
        RelayReply::Paired => Ok(RelayStream {
            stream: duplex,
            session_id,
        }),
        RelayReply::Error { message } => Err(anyhow::anyhow!("中继拒绝连接: {message}")),
        other => Err(anyhow::anyhow!("中继返回意外响应: {other:?}")),
    }
}

/// 主机通过 QUIC 申请反向隧道，返回 `(session_id, 等待中的流)`。
pub async fn allocate_host_quic(
    endpoint: &quinn::Endpoint,
    relay_addr: &str,
    id: &str,
    ticket: &str,
) -> Result<(u64, Duplex)> {
    let remote = addr::resolve_host_port(relay_addr).await?;
    let config = tls::quic_client_config(ALPN)?;
    let conn = endpoint
        .connect_with(config, remote, tls::SERVER_NAME)
        .with_context(|| format!("连接中继 {relay_addr}"))?
        .await
        .context("中继 QUIC 握手失败")?;
    let (send, recv) = conn.open_bi().await.context("打开中继双向流")?;
    let mut duplex: Duplex = Box::new(QuicDuplex::new(send, recv));
    send_allocate_host(&mut duplex, id, ticket).await?;
    let session_id = match read_reply(&mut duplex).await? {
        RelayReply::Allocated { session_id } => session_id,
        RelayReply::Error { message } => return Err(anyhow::anyhow!("中继拒绝分配: {message}")),
        other => return Err(anyhow::anyhow!("中继返回意外响应: {other:?}")),
    };
    Ok((session_id, duplex))
}

/// 主机通过 TCP/TLS 申请反向隧道。
pub async fn allocate_host_tcp(
    relay_tcp_addr: &str,
    id: &str,
    ticket: &str,
) -> Result<(u64, Duplex)> {
    let tcp = connect_tcp_tls(relay_tcp_addr).await?;
    let mut duplex: Duplex = Box::new(tcp);
    send_allocate_host(&mut duplex, id, ticket).await?;
    let session_id = match read_reply(&mut duplex).await? {
        RelayReply::Allocated { session_id } => session_id,
        RelayReply::Error { message } => return Err(anyhow::anyhow!("中继拒绝分配: {message}")),
        other => return Err(anyhow::anyhow!("中继返回意外响应: {other:?}")),
    };
    Ok((session_id, duplex))
}

async fn connect_tcp_tls(
    addr: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let remote = crate::addr::resolve_host_port(addr).await?;
    let tcp = tokio::net::TcpStream::connect(remote)
        .await
        .with_context(|| format!("连接中继 TCP {addr}"))?;
    let connector = tokio_rustls::TlsConnector::from(tls::tls_client_config(ALPN)?);
    let server_name =
        rustls::pki_types::ServerName::try_from(tls::SERVER_NAME.to_owned()).context("构造 SNI")?;
    connector
        .connect(server_name, tcp)
        .await
        .context("中继 TCP TLS 握手失败")
}

async fn send_allocate_host(stream: &mut Duplex, id: &str, ticket: &str) -> Result<()> {
    let (kind, payload) = RelayRequest::AllocateHost {
        id: id.to_owned(),
        ticket: ticket.to_owned(),
    }
    .encode()?;
    protocol::write_frame(&mut **stream, kind, &payload)
        .await
        .context("写入 AllocateHost")
}

async fn send_connect_client(stream: &mut Duplex, session_id: u64, ticket: &str) -> Result<()> {
    let (kind, payload) = RelayRequest::ConnectClient {
        session_id,
        ticket: ticket.to_owned(),
    }
    .encode()?;
    protocol::write_frame(&mut **stream, kind, &payload)
        .await
        .context("写入 ConnectClient")
}

async fn read_reply(stream: &mut Duplex) -> Result<RelayReply> {
    let frame = protocol::read_frame(&mut **stream)
        .await
        .context("读取中继响应")?;
    Ok(RelayReply::decode(frame.kind, &frame.payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn state(config: RelayConfig) -> Arc<RelayState> {
        Arc::new(RelayState::new(&config, Arc::new(Metrics::default())))
    }

    fn config() -> RelayConfig {
        RelayConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            tcp_bind: None,
            secret: SECRET.to_owned(),
            max_sessions: 2,
            max_bandwidth_mbps: 0,
            wait: Duration::from_secs(120),
        }
    }

    fn dummy_stream() -> Duplex {
        Box::new(tokio::io::duplex(64).0)
    }

    #[test]
    fn allocate_requires_matching_id() {
        let state = state(config());
        let ticket = Ticket::host("123456789").sign(SECRET).unwrap();
        let other = Ticket::host("987654321").sign(SECRET).unwrap();
        assert!(state.verify_host("123456789", &ticket).is_ok());
        assert_eq!(
            state.verify_host("987654321", &ticket).unwrap_err(),
            "invalid ticket id"
        );
        assert_eq!(
            state.verify_host("123456789", &other).unwrap_err(),
            "invalid ticket id"
        );
    }

    #[test]
    fn client_ticket_must_bind_session() {
        let state = state(config());
        let ticket = Ticket::client("123456789", 42).sign(SECRET).unwrap();
        assert!(state.verify_client(42, &ticket).is_ok());
        assert_eq!(
            state.verify_client(43, &ticket).unwrap_err(),
            "invalid ticket"
        );
    }

    #[test]
    fn wrong_secret_rejected() {
        let state = state(config());
        let foreign = "ff".repeat(32);
        let ticket = Ticket::host("123456789").sign(&foreign).unwrap();
        assert_eq!(
            state.verify_host("123456789", &ticket).unwrap_err(),
            "invalid ticket"
        );
    }

    #[test]
    fn session_ids_are_unique_and_nonzero() {
        let state = state(RelayConfig {
            max_sessions: 16,
            ..config()
        });
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let session_id = state.reserve().expect("预留成功");
            state.attach(session_id, "123456789", dummy_stream());
            assert_ne!(session_id, 0);
            assert!(seen.insert(session_id));
        }
        assert_eq!(state.pending_len(), 16);
    }

    #[test]
    fn capacity_is_enforced() {
        let state = state(config());
        let first = state.reserve().unwrap();
        state.attach(first, "123456789", dummy_stream());
        let second = state.reserve().unwrap();
        state.attach(second, "123456789", dummy_stream());
        assert_eq!(state.reserve().expect_err("应达到上限"), "relay full");
        assert_eq!(state.pending_len(), 2);
    }

    #[test]
    fn take_is_atomic_remove() {
        let state = state(config());
        let session_id = state.reserve().unwrap();
        state.attach(session_id, "123456789", dummy_stream());
        assert!(state.take(session_id).is_some());
        assert!(state.take(session_id).is_none());
        assert_eq!(state.pending_len(), 0);
    }

    #[test]
    fn expire_cleans_pending() {
        let state = state(config());
        let session_id = state.reserve().unwrap();
        state.attach(session_id, "123456789", dummy_stream());
        state.expire(session_id);
        assert_eq!(state.pending_len(), 0);
    }

    #[test]
    fn released_reservation_frees_capacity() {
        let state = state(config());
        let first = state.reserve().unwrap();
        let second = state.reserve().unwrap();
        assert_eq!(state.reserve().expect_err("应达到上限"), "relay full");
        state.release(first);
        let third = state.reserve().expect("释放后可再预留");
        assert_ne!(third, second);
        state.release(second);
        state.release(third);
    }

    #[test]
    fn tcp_addr_derivation() {
        assert_eq!(
            tcp_addr_for("relay.example.com:47822", 443),
            "relay.example.com:443"
        );
        assert_eq!(
            tcp_addr_for("203.0.113.1:47822", 47823),
            "203.0.113.1:47823"
        );
        assert_eq!(
            tcp_addr_for("[2001:db8::1]:47822", 443),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn request_encoders_match_wire_format() {
        assert_eq!(
            hex::encode(encode_connect_client(42, "aa.bb")),
            "10000000022a00000000000000050061612e6262"
        );
        assert_eq!(
            hex::encode(encode_allocate_host("123456789", "aa.bb")),
            "13000000010900313233343536373839050061612e6262"
        );
        assert_eq!(decode_allocated(&[42, 0, 0, 0, 0, 0, 0, 0]).unwrap(), 42);
        assert!(decode_paired(&[]).is_ok());
    }
}
