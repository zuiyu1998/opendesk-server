//! ID 服务：注册/查询/租约、中继票据、Control 与打洞信令。
//!
//! 规范见 `docs/opendesk-server-docs/id-service.md` 与 `api.md` 第 4 节。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::RngCore;
use tokio::sync::{Notify, mpsc};

use crate::addr;
use crate::protocol::{self, ID_LEASE, IdRequest, IdResponse, PUNCH_MAX_PER_WINDOW, PUNCH_WINDOW};
use crate::ticket::{self, Ticket};
use crate::tls::{self, CertKey};

/// ID 服务 ALPN。
pub const ALPN: &[u8] = protocol::ID_ALPN;
/// 默认端口。
pub const DEFAULT_PORT: u16 = protocol::ID_DEFAULT_PORT;

/// ID 服务视角下的中继信息（票据签发用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdRelay {
    /// 中继 QUIC 地址（`host:port`）。
    pub addr: String,
    /// 中继 TCP/TLS 地址（`host:port`）。
    pub tcp_addr: String,
    /// 与中继共享的 `relay.secret`。
    pub secret: String,
}

/// ID 服务配置。
#[derive(Debug, Clone)]
pub struct IdServerConfig {
    /// 监听地址。
    pub bind: SocketAddr,
    /// 中继信息；`None` 表示不签发中继票据。
    pub relay: Option<IdRelay>,
    /// 租约时长（默认 45 s）。
    pub lease: Duration,
    /// 打洞限速窗口（默认 60 s）。
    pub punch_window: Duration,
    /// 限速窗口内最大打洞次数（默认 6）。
    pub punch_max: usize,
}

impl Default for IdServerConfig {
    fn default() -> Self {
        IdServerConfig {
            bind: SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)),
            relay: None,
            lease: ID_LEASE,
            punch_window: PUNCH_WINDOW,
            punch_max: PUNCH_MAX_PER_WINDOW,
        }
    }
}

/// ID 表条目。
#[derive(Debug, Clone)]
struct Entry {
    ip: std::net::IpAddr,
    port: u16,
    secret: String,
    seen: Instant,
    relay_session: Option<u64>,
    public_addr: Option<SocketAddr>,
}

impl Entry {
    fn valid(&self, now: Instant, lease: Duration) -> bool {
        now.saturating_duration_since(self.seen) < lease
    }
}

/// 控制通道槽位。
struct ControlSlot {
    epoch: u64,
    tx: mpsc::Sender<IdResponse>,
}

/// `begin_control` 结果。
pub enum ControlStart {
    /// 建立成功。
    Ok {
        public_addr: SocketAddr,
        epoch: u64,
        rx: mpsc::Receiver<IdResponse>,
    },
    /// ID 未注册或租约过期。
    NotFound,
    /// secret 不匹配。
    Conflict,
}

/// ID 服务状态（可单独测试，不含网络）。
pub struct IdState {
    entries: Mutex<HashMap<String, Entry>>,
    controls: Mutex<HashMap<String, ControlSlot>>,
    punches: Mutex<HashMap<String, VecDeque<Instant>>>,
    relay: Option<IdRelay>,
    lease: Duration,
    punch_window: Duration,
    punch_max: usize,
}

impl IdState {
    pub fn new(config: IdServerConfig) -> Self {
        IdState {
            entries: Mutex::new(HashMap::new()),
            controls: Mutex::new(HashMap::new()),
            punches: Mutex::new(HashMap::new()),
            relay: config.relay,
            lease: config.lease,
            punch_window: config.punch_window,
            punch_max: config.punch_max,
        }
    }

    /// 处理普通请求（`Control` 走 [`IdState::begin_control`]）。
    pub fn handle(&self, peer: SocketAddr, request: IdRequest) -> IdResponse {
        self.handle_at(peer, request, Instant::now())
    }

    /// 以指定时间处理请求（测试用）。
    pub fn handle_at(&self, peer: SocketAddr, request: IdRequest, now: Instant) -> IdResponse {
        match request {
            IdRequest::Register { id, port, secret } => {
                self.register_at(peer, &id, port, &secret, now)
            }
            IdRequest::Lookup { id } => self.lookup_at(&id, now),
            IdRequest::SetRelaySession {
                id,
                secret,
                session_id,
            } => self.set_relay_session_at(&id, &secret, session_id, now),
            IdRequest::HostTicket { id, secret } => self.host_ticket_at(&id, &secret, now),
            IdRequest::LookupRelay { id } => self.lookup_relay_at(&id, now),
            IdRequest::LookupPunch { id } => self.lookup_punch_at(&id, now),
            IdRequest::Punch { id } => self.punch_at(peer, &id, now),
            // Control 必须走专用路径。
            IdRequest::Control { .. } => IdResponse::Conflict,
        }
    }

    fn register_at(
        &self,
        peer: SocketAddr,
        id: &str,
        port: u16,
        secret: &str,
        now: Instant,
    ) -> IdResponse {
        if !valid_id(id) || port == 0 {
            return IdResponse::Conflict;
        }
        let mut entries = self.entries.lock().expect("ID 表锁");
        let carried = match entries.get(id) {
            Some(entry) if entry.valid(now, self.lease) => {
                if entry.secret != secret {
                    return IdResponse::Conflict;
                }
                Some((entry.relay_session, entry.public_addr))
            }
            _ => None,
        };
        let (relay_session, public_addr) = carried.unwrap_or((None, None));
        entries.insert(
            id.to_owned(),
            Entry {
                ip: peer.ip(),
                port,
                secret: secret.to_owned(),
                seen: now,
                relay_session,
                public_addr,
            },
        );
        IdResponse::Ok
    }

    fn lookup_at(&self, id: &str, now: Instant) -> IdResponse {
        let entries = self.entries.lock().expect("ID 表锁");
        match entries.get(id) {
            Some(entry) if entry.valid(now, self.lease) => IdResponse::Found {
                addr: addr::format_ip_port(entry.ip, entry.port),
            },
            _ => IdResponse::NotFound,
        }
    }

    /// 校验 id/secret 是否在租约内。
    fn authorized(&self, id: &str, secret: &str, now: Instant) -> Result<(), IdResponse> {
        let entries = self.entries.lock().expect("ID 表锁");
        match entries.get(id) {
            Some(entry) if entry.valid(now, self.lease) => {
                if entry.secret == secret {
                    Ok(())
                } else {
                    Err(IdResponse::Conflict)
                }
            }
            _ => Err(IdResponse::NotFound),
        }
    }

    fn set_relay_session_at(
        &self,
        id: &str,
        secret: &str,
        session_id: u64,
        now: Instant,
    ) -> IdResponse {
        if let Err(response) = self.authorized(id, secret, now) {
            return response;
        }
        let mut entries = self.entries.lock().expect("ID 表锁");
        if let Some(entry) = entries.get_mut(id) {
            entry.relay_session = Some(session_id);
        }
        IdResponse::Ok
    }

    fn host_ticket_at(&self, id: &str, secret: &str, now: Instant) -> IdResponse {
        if let Err(response) = self.authorized(id, secret, now) {
            return response;
        }
        let Some(relay) = self.relay.as_ref() else {
            return IdResponse::Conflict;
        };
        match sign_ticket(&relay.secret, |s| Ticket::host(id).sign(s)) {
            Ok(ticket) => IdResponse::HostTicket { ticket },
            Err(response) => response,
        }
    }

    fn lookup_relay_at(&self, id: &str, now: Instant) -> IdResponse {
        let Some(relay) = self.relay.as_ref() else {
            return IdResponse::Conflict;
        };
        let entries = self.entries.lock().expect("ID 表锁");
        let Some(entry) = entries.get(id) else {
            return IdResponse::NotFound;
        };
        if !entry.valid(now, self.lease) {
            return IdResponse::NotFound;
        }
        let Some(session_id) = entry.relay_session else {
            return IdResponse::NotFound;
        };
        match client_ticket(id, session_id, relay) {
            Some(ticket) => IdResponse::FoundRelay {
                addr: addr::format_ip_port(entry.ip, entry.port),
                relay_addr: relay.addr.clone(),
                relay_tcp_addr: relay.tcp_addr.clone(),
                session_id,
                ticket,
            },
            None => IdResponse::Conflict,
        }
    }

    fn lookup_punch_at(&self, id: &str, now: Instant) -> IdResponse {
        let entries = self.entries.lock().expect("ID 表锁");
        let Some(entry) = entries.get(id) else {
            return IdResponse::NotFound;
        };
        if !entry.valid(now, self.lease) {
            return IdResponse::NotFound;
        }
        let mut candidates: Vec<String> = Vec::new();
        if let Some(public) = entry.public_addr {
            push_unique(&mut candidates, addr::format_socket(public));
        }
        push_unique(&mut candidates, addr::format_ip_port(entry.ip, entry.port));

        let (relay_addr, relay_tcp_addr, session_id, ticket) =
            match (self.relay.as_ref(), entry.relay_session) {
                (Some(relay), Some(session_id)) => match client_ticket(id, session_id, relay) {
                    Some(ticket) => (
                        relay.addr.clone(),
                        relay.tcp_addr.clone(),
                        session_id,
                        ticket,
                    ),
                    None => (String::new(), String::new(), 0, String::new()),
                },
                _ => (String::new(), String::new(), 0, String::new()),
            };
        IdResponse::FoundPunch {
            candidates,
            relay_addr,
            relay_tcp_addr,
            session_id,
            ticket,
        }
    }

    fn punch_at(&self, peer: SocketAddr, id: &str, now: Instant) -> IdResponse {
        if !self.allow_punch(id, now) {
            return IdResponse::PunchUnavailable;
        }
        let controls = self.controls.lock().expect("控制表锁");
        let Some(slot) = controls.get(id) else {
            return IdResponse::PunchUnavailable;
        };
        let notify = IdResponse::PunchNotify {
            client_addr: addr::format_socket(peer),
        };
        match slot.tx.try_send(notify) {
            Ok(()) => IdResponse::PunchAccepted,
            Err(_) => IdResponse::PunchUnavailable,
        }
    }

    /// 打洞限速：同一 ID 在窗口内最多 `punch_max` 次。
    fn allow_punch(&self, id: &str, now: Instant) -> bool {
        let mut punches = self.punches.lock().expect("限速表锁");
        let queue = punches.entry(id.to_owned()).or_default();
        while let Some(front) = queue.front() {
            if now.saturating_duration_since(*front) >= self.punch_window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.punch_max {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// 建立或替换控制通道（新 epoch 顶掉旧连接）。
    pub fn begin_control(
        &self,
        peer: SocketAddr,
        id: &str,
        secret: &str,
        port: u16,
    ) -> ControlStart {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("ID 表锁");
        let Some(entry) = entries.get_mut(id) else {
            return ControlStart::NotFound;
        };
        if !entry.valid(now, self.lease) {
            return ControlStart::NotFound;
        }
        if entry.secret != secret {
            return ControlStart::Conflict;
        }
        // public_addr 取连接的对端地址，不信任请求体。
        entry.public_addr = Some(peer);
        if port != 0 {
            entry.port = port;
        }
        entry.seen = now;

        let epoch = random_epoch();
        let (tx, rx) = mpsc::channel(8);
        self.controls
            .lock()
            .expect("控制表锁")
            .insert(id.to_owned(), ControlSlot { epoch, tx });
        ControlStart::Ok {
            public_addr: peer,
            epoch,
            rx,
        }
    }

    /// 续约控制连接；epoch 必须仍是当前代际。
    pub fn renew_control(
        &self,
        peer: SocketAddr,
        id: &str,
        secret: &str,
        port: u16,
        epoch: u64,
    ) -> bool {
        let now = Instant::now();
        let controls = self.controls.lock().expect("控制表锁");
        match controls.get(id) {
            Some(slot) if slot.epoch == epoch => {}
            _ => return false,
        }
        drop(controls);

        let mut entries = self.entries.lock().expect("ID 表锁");
        let Some(entry) = entries.get_mut(id) else {
            return false;
        };
        if entry.secret != secret {
            return false;
        }
        entry.seen = now;
        entry.public_addr = Some(peer);
        if port != 0 {
            entry.port = port;
        }
        true
    }

    /// 控制连接退出：只有 epoch 仍匹配才允许删除。
    pub fn end_control(&self, id: &str, epoch: u64) {
        let mut controls = self.controls.lock().expect("控制表锁");
        if controls.get(id).map(|slot| slot.epoch) == Some(epoch) {
            controls.remove(id);
        }
    }

    /// 定期清理过期条目与限速记录。
    pub fn sweep(&self, now: Instant) {
        let mut entries = self.entries.lock().expect("ID 表锁");
        entries.retain(|_, entry| entry.valid(now, self.lease));
        drop(entries);

        let mut punches = self.punches.lock().expect("限速表锁");
        punches.retain(|_, queue| {
            while let Some(front) = queue.front() {
                if now.saturating_duration_since(*front) >= self.punch_window {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
    }

    /// 当前在线条目数（测试用）。
    pub fn len(&self) -> usize {
        self.entries.lock().expect("ID 表锁").len()
    }

    /// 是否没有在线条目。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// ID 是否合法：1–64 位 ASCII 数字。
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= protocol::MAX_ID_LEN && id.bytes().all(|b| b.is_ascii_digit())
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|item| item == &value) {
        list.push(value);
    }
}

fn random_epoch() -> u64 {
    let mut epoch = rand::rngs::OsRng.next_u64();
    if epoch == 0 {
        epoch = 1;
    }
    epoch
}

fn sign_ticket<F>(secret: &str, sign: F) -> Result<String, IdResponse>
where
    F: FnOnce(&str) -> Result<String, ticket::TicketError>,
{
    sign(secret).map_err(|e| {
        tracing::error!(error = %e, "签发中继票据失败");
        IdResponse::Conflict
    })
}

fn client_ticket(id: &str, session_id: u64, relay: &IdRelay) -> Option<String> {
    Ticket::client(id, session_id)
        .sign(&relay.secret)
        .map_err(|e| {
            tracing::error!(error = %e, "签发客户端票据失败");
        })
        .ok()
}

/// 运行中的 ID 服务。
pub struct IdServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
    join: Option<thread::JoinHandle<Result<()>>>,
}

impl IdServer {
    /// 监听地址（绑定 `:0` 时为系统分配端口）。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
                .map_err(|_| anyhow::anyhow!("ID 服务线程 panic"))?,
            None => Ok(()),
        }
    }
}

impl Drop for IdServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 启动 ID 服务（独立线程 + current-thread 运行时）。
pub fn start(config: IdServerConfig, cert_key: CertKey) -> Result<IdServer> {
    let stop = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<SocketAddr>>();

    let stop_thread = stop.clone();
    let notify_thread = notify.clone();
    let join = thread::Builder::new()
        .name("opendesk-id".to_owned())
        .spawn(move || -> Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("创建 ID 服务运行时")?;
            runtime.block_on(run(config, cert_key, stop_thread, notify_thread, ready_tx))
        })
        .context("启动 ID 服务线程")?;

    let local_addr = match ready_rx.recv() {
        Ok(Ok(addr)) => addr,
        Ok(Err(e)) => {
            let _ = join.join();
            return Err(e);
        }
        Err(_) => return Err(anyhow::anyhow!("ID 服务线程提前退出")),
    };
    Ok(IdServer {
        local_addr,
        stop,
        notify,
        join: Some(join),
    })
}

async fn run(
    config: IdServerConfig,
    cert_key: CertKey,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
    ready: std::sync::mpsc::Sender<Result<SocketAddr>>,
) -> Result<()> {
    let server_config = tls::quic_server_config(&cert_key, ALPN)?;
    let endpoint = match quinn::Endpoint::server(server_config, config.bind) {
        Ok(endpoint) => endpoint,
        Err(e) => {
            let _ = ready.send(Err(anyhow::anyhow!("绑定 ID 服务端点失败: {e}")));
            return Err(e).context("绑定 ID 服务端点失败");
        }
    };
    let local_addr = endpoint.local_addr().context("读取 ID 服务监听地址")?;
    tracing::info!(addr = %local_addr, "ID 服务已启动");
    let _ = ready.send(Ok(local_addr));

    let lease = config.lease;
    let state = Arc::new(IdState::new(config));
    let mut tasks = tokio::task::JoinSet::new();

    let sweep_state = state.clone();
    let sweep_stop = stop.clone();
    let sweeper = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        loop {
            ticker.tick().await;
            if sweep_stop.load(Ordering::Relaxed) {
                break;
            }
            sweep_state.sweep(Instant::now());
        }
    });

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
                        tasks.spawn(serve_connection(incoming, state));
                    }
                    None => break,
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }

    endpoint.close(0u32.into(), b"shutdown");
    sweeper.abort();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    tracing::info!(lease_ms = lease.as_millis() as u64, "ID 服务已停止");
    Ok(())
}

async fn serve_connection(incoming: quinn::Incoming, state: Arc<IdState>) {
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::debug!(error = %e, "ID 服务握手失败");
            return;
        }
    };
    let peer = conn.remote_address();
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let conn = conn.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    serve_stream(conn, peer, send, recv, state).await;
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "ID 服务连接结束");
                break;
            }
        }
    }
}

async fn serve_stream(
    conn: quinn::Connection,
    peer: SocketAddr,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: Arc<IdState>,
) {
    let frame = match protocol::read_frame(&mut recv).await {
        Ok(frame) => frame,
        Err(e) => {
            tracing::warn!(peer = %peer, error = %e, "ID 服务收到非法帧，关闭连接");
            conn.close(1u32.into(), b"protocol error");
            return;
        }
    };
    let request = match IdRequest::decode(frame.kind, &frame.payload) {
        Ok(request) => request,
        Err(e) => {
            tracing::warn!(peer = %peer, error = %e, "ID 服务收到非法请求，关闭连接");
            conn.close(1u32.into(), b"protocol error");
            return;
        }
    };

    if let IdRequest::Control { id, secret, port } = request {
        serve_control(conn, peer, send, recv, id, secret, port, state).await;
        return;
    }

    let response = state.handle(peer, request);
    if let Ok((kind, payload)) = response.encode() {
        if let Err(e) = protocol::write_frame(&mut send, kind, &payload).await {
            tracing::debug!(peer = %peer, error = %e, "ID 服务响应写入失败");
        }
    }
    let _ = send.finish();
}

#[allow(clippy::too_many_arguments)]
async fn serve_control(
    conn: quinn::Connection,
    peer: SocketAddr,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    id: String,
    secret: String,
    port: u16,
    state: Arc<IdState>,
) {
    let (public_addr, epoch, mut notifications) =
        match state.begin_control(peer, &id, &secret, port) {
            ControlStart::Ok {
                public_addr,
                epoch,
                rx,
            } => (public_addr, epoch, rx),
            ControlStart::NotFound => {
                reply_and_finish(&mut send, IdResponse::NotFound).await;
                return;
            }
            ControlStart::Conflict => {
                reply_and_finish(&mut send, IdResponse::Conflict).await;
                return;
            }
        };
    tracing::info!(id = %id, peer = %peer, public_addr = %public_addr, "控制连接已建立");

    if reply(
        &mut send,
        IdResponse::ControlOk {
            public_addr: addr::format_socket(public_addr),
        },
    )
    .await
    .is_err()
    {
        state.end_control(&id, epoch);
        return;
    }

    // 专用读任务：避免在 select 中取消半帧读取。
    let (renew_tx, mut renew_rx) = mpsc::channel::<Result<IdRequest, protocol::ProtocolError>>(4);
    let reader = tokio::spawn(async move {
        loop {
            match protocol::read_frame(&mut recv).await {
                Ok(frame) => {
                    let request = IdRequest::decode(frame.kind, &frame.payload);
                    if renew_tx.send(request).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = renew_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let mut alive = true;
    while alive {
        tokio::select! {
            message = notifications.recv() => {
                match message {
                    Some(message) => {
                        if reply(&mut send, message).await.is_err() {
                            alive = false;
                        }
                    }
                    None => alive = false,
                }
            }
            renew = renew_rx.recv() => {
                match renew {
                    Some(Ok(IdRequest::Control { id: rid, secret: rsecret, port: rport })) => {
                        if rid != id || !state.renew_control(peer, &id, &rsecret, rport, epoch) {
                            tracing::warn!(id = %id, peer = %peer, "控制续约失败，关闭连接");
                            alive = false;
                        }
                    }
                    Some(Ok(_)) => {
                        tracing::warn!(id = %id, "控制连接收到非 Control 请求，关闭连接");
                        alive = false;
                    }
                    Some(Err(e)) => {
                        tracing::debug!(id = %id, error = %e, "控制连接读取结束");
                        alive = false;
                    }
                    None => alive = false,
                }
            }
            else => alive = false,
        }
    }

    reader.abort();
    state.end_control(&id, epoch);
    let _ = send.finish();
    let _ = conn;
    tracing::info!(id = %id, "控制连接已关闭");
}

async fn reply(
    send: &mut quinn::SendStream,
    response: IdResponse,
) -> Result<(), protocol::ProtocolError> {
    let (kind, payload) = response.encode()?;
    protocol::write_frame(send, kind, &payload)
        .await
        .map_err(protocol::ProtocolError::Io)
}

async fn reply_and_finish(send: &mut quinn::SendStream, response: IdResponse) {
    let _ = reply(send, response).await;
    let _ = send.finish();
}

// ---------------------------------------------------------------------------
// 客户端辅助（主机/客户端侧使用，也被集成测试复用）
// ---------------------------------------------------------------------------

/// 中继端点信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub addr: String,
    pub relay_addr: String,
    pub relay_tcp_addr: String,
    pub session_id: u64,
    pub ticket: String,
}

/// 打洞信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchInfo {
    pub candidates: Vec<String>,
    pub relay: Option<RelayEndpoint>,
}

/// 持久控制连接。
pub struct ControlLink {
    pub public_addr: SocketAddr,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub conn: quinn::Connection,
}

impl ControlLink {
    /// 关闭底层连接。
    pub fn close(&self) {
        self.conn.close(0u32.into(), b"bye");
    }
}

fn client_endpoint_for(addr: SocketAddr) -> Result<quinn::Endpoint> {
    quinn::Endpoint::client(addr).context("创建 QUIC 客户端端点")
}

fn ephemeral_client_endpoint() -> Result<quinn::Endpoint> {
    client_endpoint_for(SocketAddr::from(([0, 0, 0, 0], 0)))
}

/// 按远端地址族选择绑定地址（IPv6 服务需要 IPv6 客户端端点）。
fn client_endpoint_for_remote(remote: SocketAddr) -> Result<quinn::Endpoint> {
    if remote.is_ipv6() {
        client_endpoint_for(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            0,
        ))
    } else {
        ephemeral_client_endpoint()
    }
}

async fn connect_to(endpoint: &quinn::Endpoint, addr: SocketAddr) -> Result<quinn::Connection> {
    let config = tls::quic_client_config(ALPN)?;
    let conn = endpoint
        .connect_with(config, addr, tls::SERVER_NAME)
        .with_context(|| format!("连接 ID 服务 {addr}"))?
        .await
        .with_context(|| format!("ID 服务握手失败 {addr}"))?;
    Ok(conn)
}

async fn connect(endpoint: &quinn::Endpoint, server: &str) -> Result<quinn::Connection> {
    let addr = addr::resolve_host_port(server).await?;
    connect_to(endpoint, addr).await
}

/// 在已建立连接上发一条请求并读取一条响应。
pub async fn request_on(conn: &quinn::Connection, request: IdRequest) -> Result<IdResponse> {
    let (mut send, mut recv) = conn.open_bi().await.context("打开双向流")?;
    let (kind, payload) = request.encode()?;
    protocol::write_frame(&mut send, kind, &payload)
        .await
        .context("写入 ID 请求")?;
    send.finish().ok();
    let frame = protocol::read_frame(&mut recv)
        .await
        .context("读取 ID 响应")?;
    Ok(IdResponse::decode(frame.kind, &frame.payload)?)
}

/// 使用给定端点发送一条请求。
pub async fn request_at(
    endpoint: &quinn::Endpoint,
    server: &str,
    request: IdRequest,
) -> Result<IdResponse> {
    let addr = addr::resolve_host_port(server).await?;
    request_to(endpoint, addr, request).await
}

/// 使用给定端点向已解析地址发送一条请求。
async fn request_to(
    endpoint: &quinn::Endpoint,
    remote: SocketAddr,
    request: IdRequest,
) -> Result<IdResponse> {
    let conn = connect_to(endpoint, remote).await?;
    let response = request_on(&conn, request).await;
    conn.close(0u32.into(), b"done");
    response
}

/// 使用临时端点发送一条请求（端点地址族跟随服务端）。
pub async fn request(server: &str, request: IdRequest) -> Result<IdResponse> {
    let remote = addr::resolve_host_port(server).await?;
    let endpoint = client_endpoint_for_remote(remote)?;
    let response = request_to(&endpoint, remote, request).await;
    endpoint.close(0u32.into(), b"done");
    response
}

/// `Register`：注册/续约。
pub async fn register(server: &str, id: &str, port: u16, secret: &str) -> Result<()> {
    let response = request(
        server,
        IdRequest::Register {
            id: id.to_owned(),
            port,
            secret: secret.to_owned(),
        },
    )
    .await?;
    expect(
        response,
        |response| matches!(response, IdResponse::Ok),
        "Register",
    )
}

/// `Lookup`：解析地址。
pub async fn lookup(server: &str, id: &str) -> Result<Option<String>> {
    let response = request(server, IdRequest::Lookup { id: id.to_owned() }).await?;
    match response {
        IdResponse::Found { addr } => Ok(Some(addr)),
        IdResponse::NotFound => Ok(None),
        other => Err(unexpected("Lookup", &format!("{other:?}"))),
    }
}

/// `LookupRelay`：查询中继端点与客户端票据。
pub async fn lookup_relay(server: &str, id: &str) -> Result<Option<RelayEndpoint>> {
    let response = request(server, IdRequest::LookupRelay { id: id.to_owned() }).await?;
    match response {
        IdResponse::FoundRelay {
            addr,
            relay_addr,
            relay_tcp_addr,
            session_id,
            ticket,
        } => Ok(Some(RelayEndpoint {
            addr,
            relay_addr,
            relay_tcp_addr,
            session_id,
            ticket,
        })),
        IdResponse::NotFound => Ok(None),
        IdResponse::Conflict => Ok(None),
        other => Err(unexpected("LookupRelay", &format!("{other:?}"))),
    }
}

/// `HostTicket`：申请 host 票据。
pub async fn host_ticket(server: &str, id: &str, secret: &str) -> Result<String> {
    let response = request(
        server,
        IdRequest::HostTicket {
            id: id.to_owned(),
            secret: secret.to_owned(),
        },
    )
    .await?;
    match response {
        IdResponse::HostTicket { ticket } => Ok(ticket),
        other => Err(unexpected("HostTicket", &format!("{other:?}"))),
    }
}

/// `SetRelaySession`：上报中继会话 ID。
pub async fn set_relay_session(
    server: &str,
    id: &str,
    secret: &str,
    session_id: u64,
) -> Result<()> {
    let response = request(
        server,
        IdRequest::SetRelaySession {
            id: id.to_owned(),
            secret: secret.to_owned(),
            session_id,
        },
    )
    .await?;
    expect(
        response,
        |response| matches!(response, IdResponse::Ok),
        "SetRelaySession",
    )
}

/// `LookupPunch`：取打洞候选与中继票据。
pub async fn lookup_punch(
    endpoint: &quinn::Endpoint,
    server: &str,
    id: &str,
) -> Result<Option<PunchInfo>> {
    let response = request_at(
        endpoint,
        server,
        IdRequest::LookupPunch { id: id.to_owned() },
    )
    .await?;
    match response {
        IdResponse::NotFound => Ok(None),
        IdResponse::FoundPunch {
            candidates,
            relay_addr,
            relay_tcp_addr,
            session_id,
            ticket,
        } => {
            let relay = if relay_addr.is_empty() || ticket.is_empty() {
                None
            } else {
                Some(RelayEndpoint {
                    addr: String::new(),
                    relay_addr,
                    relay_tcp_addr,
                    session_id,
                    ticket,
                })
            };
            Ok(Some(PunchInfo { candidates, relay }))
        }
        other => Err(unexpected("LookupPunch", &format!("{other:?}"))),
    }
}

/// `Punch`：请求主机向本端打洞。
pub async fn request_punch(endpoint: &quinn::Endpoint, server: &str, id: &str) -> Result<bool> {
    let response = request_at(endpoint, server, IdRequest::Punch { id: id.to_owned() }).await?;
    match response {
        IdResponse::PunchAccepted => Ok(true),
        IdResponse::PunchUnavailable => Ok(false),
        other => Err(unexpected("Punch", &format!("{other:?}"))),
    }
}

/// `Control`：打开持久控制连接。
pub async fn open_control(
    endpoint: &quinn::Endpoint,
    server: &str,
    id: &str,
    secret: &str,
    port: u16,
) -> Result<ControlLink> {
    let conn = connect(endpoint, server).await?;
    let (mut send, mut recv) = conn.open_bi().await.context("打开控制流")?;
    let (kind, payload) = IdRequest::Control {
        id: id.to_owned(),
        secret: secret.to_owned(),
        port,
    }
    .encode()?;
    protocol::write_frame(&mut send, kind, &payload)
        .await
        .context("写入 Control 请求")?;

    let frame = protocol::read_frame(&mut recv)
        .await
        .context("读取 ControlOk")?;
    match IdResponse::decode(frame.kind, &frame.payload)? {
        IdResponse::ControlOk { public_addr } => Ok(ControlLink {
            public_addr: addr::parse_socket(&public_addr)
                .map_err(|e| anyhow::anyhow!("public_addr 非法: {e}"))?,
            send,
            recv,
            conn,
        }),
        IdResponse::NotFound => Err(anyhow::anyhow!("ID 未注册或租约过期")),
        IdResponse::Conflict => Err(anyhow::anyhow!("secret 不匹配")),
        other => Err(unexpected("ControlOk", &format!("{other:?}"))),
    }
}

/// 在同一条控制流上续约。
pub async fn renew_control(
    link: &mut ControlLink,
    id: &str,
    secret: &str,
    port: u16,
) -> Result<()> {
    let (kind, payload) = IdRequest::Control {
        id: id.to_owned(),
        secret: secret.to_owned(),
        port,
    }
    .encode()?;
    protocol::write_frame(&mut link.send, kind, &payload)
        .await
        .context("写入 Control 续约")
}

/// 读取一条打洞通知。
pub async fn read_punch(link: &mut ControlLink) -> Result<SocketAddr> {
    let frame = protocol::read_frame(&mut link.recv)
        .await
        .context("读取 PunchNotify")?;
    match IdResponse::decode(frame.kind, &frame.payload)? {
        IdResponse::PunchNotify { client_addr } => {
            addr::parse_socket(&client_addr).map_err(|e| anyhow::anyhow!("client_addr 非法: {e}"))
        }
        other => Err(unexpected("PunchNotify", &format!("{other:?}"))),
    }
}

fn expect(
    response: IdResponse,
    predicate: impl FnOnce(&IdResponse) -> bool,
    what: &str,
) -> Result<()> {
    if predicate(&response) {
        Ok(())
    } else {
        Err(unexpected(what, &format!("{response:?}")))
    }
}

fn unexpected(what: &str, got: &str) -> anyhow::Error {
    anyhow::anyhow!("{what} 收到意外响应: {got}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn state() -> IdState {
        IdState::new(IdServerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            relay: Some(IdRelay {
                addr: "203.0.113.1:47822".into(),
                tcp_addr: "203.0.113.1:443".into(),
                secret: SECRET.into(),
            }),
            lease: Duration::from_secs(45),
            punch_window: Duration::from_secs(60),
            punch_max: 6,
        })
    }

    fn peer() -> SocketAddr {
        "198.51.100.7:50000".parse().unwrap()
    }

    fn register(state: &IdState, id: &str, now: Instant) -> IdResponse {
        state.handle_at(
            peer(),
            IdRequest::Register {
                id: id.into(),
                port: 47820,
                secret: SECRET.into(),
            },
            now,
        )
    }

    #[test]
    fn register_lookup_roundtrip() {
        let state = state();
        let now = Instant::now();
        assert_eq!(register(&state, "123456789", now), IdResponse::Ok);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Lookup {
                    id: "123456789".into()
                },
                now
            ),
            IdResponse::Found {
                addr: "198.51.100.7:47820".into()
            }
        );
    }

    #[test]
    fn invalid_id_and_port_conflict() {
        let state = state();
        let now = Instant::now();
        assert_eq!(register(&state, "abc", now), IdResponse::Conflict);
        assert_eq!(register(&state, "", now), IdResponse::Conflict);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Register {
                    id: "123456789".into(),
                    port: 0,
                    secret: SECRET.into()
                },
                now
            ),
            IdResponse::Conflict
        );
    }

    #[test]
    fn secret_conflict_and_lease_expiry() {
        let state = state();
        let now = Instant::now();
        assert_eq!(register(&state, "123456789", now), IdResponse::Ok);
        let conflict = state.handle_at(
            peer(),
            IdRequest::Register {
                id: "123456789".into(),
                port: 1,
                secret: "ff".repeat(32),
            },
            now,
        );
        assert_eq!(conflict, IdResponse::Conflict);

        let later = now + Duration::from_secs(46);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Lookup {
                    id: "123456789".into()
                },
                later
            ),
            IdResponse::NotFound
        );
        // 过期后允许新 secret 接管。
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Register {
                    id: "123456789".into(),
                    port: 47820,
                    secret: "ff".repeat(32),
                },
                later
            ),
            IdResponse::Ok
        );
    }

    #[test]
    fn renewal_carries_relay_session() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::SetRelaySession {
                    id: "123456789".into(),
                    secret: SECRET.into(),
                    session_id: 42
                },
                now
            ),
            IdResponse::Ok
        );
        // 续约保留 relay_session。
        register(&state, "123456789", now);
        let response = state.handle_at(
            peer(),
            IdRequest::LookupRelay {
                id: "123456789".into(),
            },
            now,
        );
        assert!(matches!(
            response,
            IdResponse::FoundRelay { session_id: 42, .. }
        ));
        // 过期后重新注册不继承。
        let later = now + Duration::from_secs(46);
        register(&state, "123456789", later);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::LookupRelay {
                    id: "123456789".into()
                },
                later
            ),
            IdResponse::NotFound
        );
    }

    #[test]
    fn tickets_are_signed_with_relay_secret() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        let IdResponse::HostTicket { ticket } = state.handle_at(
            peer(),
            IdRequest::HostTicket {
                id: "123456789".into(),
                secret: SECRET.into(),
            },
            now,
        ) else {
            panic!("应返回 HostTicket");
        };
        let parsed =
            Ticket::verify(&ticket, SECRET, ticket::ROLE_HOST, None).expect("host 票据有效");
        assert_eq!(parsed.id, "123456789");
        assert_eq!(parsed.role, ticket::ROLE_HOST);
    }

    #[test]
    fn control_epoch_replaces_old_connection() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        let first = state.begin_control(peer(), "123456789", SECRET, 47820);
        let (epoch1, mut rx1) = match first {
            ControlStart::Ok { epoch, rx, .. } => (epoch, rx),
            _ => panic!("应建立控制连接"),
        };
        let second = state.begin_control(peer(), "123456789", SECRET, 47820);
        let (epoch2, mut rx2) = match second {
            ControlStart::Ok { epoch, rx, .. } => (epoch, rx),
            _ => panic!("应替换控制连接"),
        };
        assert_ne!(epoch1, epoch2);
        // 旧连接退出不得删除新通道。
        state.end_control("123456789", epoch1);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Punch {
                    id: "123456789".into()
                },
                now
            ),
            IdResponse::PunchAccepted
        );
        // 通知只发到最新连接；旧通道已因槽位替换而被丢弃。
        assert!(rx1.try_recv().is_err());
        match rx2.try_recv() {
            Ok(IdResponse::PunchNotify { client_addr }) => {
                assert_eq!(client_addr, "198.51.100.7:50000");
            }
            other => panic!("新连接应收到 PunchNotify，实际 {other:?}"),
        }
    }

    #[test]
    fn punch_requires_control_and_is_rate_limited() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Punch {
                    id: "123456789".into()
                },
                now
            ),
            IdResponse::PunchUnavailable
        );

        let _control = match state.begin_control(peer(), "123456789", SECRET, 47820) {
            ControlStart::Ok { epoch, rx, .. } => (epoch, rx),
            _ => panic!("应建立控制连接"),
        };
        // 限速计数在检查控制通道之前扣除（规范 4.3 伪代码顺序），
        // 因此上面那次 PunchUnavailable 已占用 1 次配额。
        for _ in 0..5 {
            assert_eq!(
                state.handle_at(
                    peer(),
                    IdRequest::Punch {
                        id: "123456789".into()
                    },
                    now
                ),
                IdResponse::PunchAccepted
            );
        }
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Punch {
                    id: "123456789".into()
                },
                now
            ),
            IdResponse::PunchUnavailable
        );
        // 窗口滑过后恢复。
        let later = now + Duration::from_secs(61);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Punch {
                    id: "123456789".into()
                },
                later
            ),
            IdResponse::PunchAccepted
        );
    }

    #[test]
    fn lookup_punch_dedups_candidates() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        let _control = state.begin_control(peer(), "123456789", SECRET, 47820);
        let response = state.handle_at(
            peer(),
            IdRequest::LookupPunch {
                id: "123456789".into(),
            },
            now,
        );
        let IdResponse::FoundPunch { candidates, .. } = response else {
            panic!("应返回 FoundPunch");
        };
        assert_eq!(
            candidates,
            vec![
                "198.51.100.7:50000".to_owned(),
                "198.51.100.7:47820".to_owned()
            ]
        );
    }

    #[test]
    fn sweep_drops_expired_entries() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        assert_eq!(state.len(), 1);
        state.sweep(now + Duration::from_secs(46));
        assert!(state.is_empty());
    }

    #[test]
    fn control_requests_are_rejected_on_normal_path() {
        let state = state();
        let now = Instant::now();
        register(&state, "123456789", now);
        assert_eq!(
            state.handle_at(
                peer(),
                IdRequest::Control {
                    id: "123456789".into(),
                    secret: SECRET.into(),
                    port: 47820
                },
                now
            ),
            IdResponse::Conflict
        );
    }
}
