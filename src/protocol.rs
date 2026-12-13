//! 线格式与消息编解码。
//!
//! 规范见 `docs/opendesk-server-docs/api.md` 第 2、4、5 节：
//! 帧为 `u32 小端长度 | u8 类型 | 负载`，所有整数小端，无填充。

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ALPN：ID 服务。
pub const ID_ALPN: &[u8] = b"opendesk-id/1";
/// ALPN：中继（QUIC 与 TCP/TLS 共用）。
pub const RELAY_ALPN: &[u8] = b"opendesk-relay/1";
/// ALPN：主机侧一次性打洞探测。
pub const PUNCH_ALPN: &[u8] = b"opendesk-punch/1";
/// ALPN：媒体直连（仅用于文档对照）。
pub const MEDIA_ALPN: &[u8] = b"opendesk/1";

/// 默认端口：ID 服务（UDP/QUIC）。
pub const ID_DEFAULT_PORT: u16 = 47821;
/// 默认端口：中继（UDP/QUIC）。
pub const RELAY_DEFAULT_PORT: u16 = 47822;
/// 默认端口：中继 TCP/TLS 回退。
pub const RELAY_TCP_DEFAULT_PORT: u16 = 47823;

/// 单帧上限（含类型字节）。
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// 字段长度上限。
pub const MAX_ID_LEN: usize = 64;
pub const MAX_ADDR_LEN: usize = 128;
pub const MAX_SECRET_LEN: usize = 256;
pub const MAX_TICKET_LEN: usize = 4096;
/// 中继 `Error.message` 上限。
pub const MAX_ERROR_MESSAGE_LEN: usize = 512;
/// 字符串列表元素数量上限。
pub const MAX_LIST_COUNT: usize = 64;

/// ID 租约时长。
pub const ID_LEASE: std::time::Duration = std::time::Duration::from_secs(45);
/// 主机续约间隔。
pub const ID_RENEW_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// 打洞限速窗口。
pub const PUNCH_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// 打洞限速窗口内最大次数。
pub const PUNCH_MAX_PER_WINDOW: usize = 6;
/// 中继等待客户端时长。
pub const RELAY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);
/// 中继转发缓冲（每方向参考值）。
pub const COPY_BUFFER: usize = 32 * 1024;
/// host 票据有效期。
pub const HOST_TICKET_TTL_SECS: u64 = 300;
/// client 票据有效期。
pub const CLIENT_TICKET_TTL_SECS: u64 = 60;

/// 协议错误：出现即视为不可恢复，调用方应关闭连接。
#[derive(Debug)]
pub enum ProtocolError {
    /// 底层 I/O 错误。
    Io(io::Error),
    /// `length == 0`。
    ZeroLength,
    /// 帧超过 4 MiB。
    FrameTooLarge(usize),
    /// 帧未读完即遇到 EOF。
    Truncated(&'static str),
    /// 字段之后仍有多余字节。
    TrailingBytes(usize),
    /// 未知消息类型。
    UnknownType(u8),
    /// 字符串超长。
    StringTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    /// UTF-8 非法。
    InvalidUtf8(&'static str),
    /// `bool` 不是 0/1。
    InvalidBool(u8),
    /// 列表数量越界。
    TooManyItems {
        field: &'static str,
        count: usize,
        max: usize,
    },
}

impl PartialEq for ProtocolError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (ProtocolError::Io(a), ProtocolError::Io(b)) => {
                a.kind() == b.kind() && a.to_string() == b.to_string()
            }
            (ProtocolError::ZeroLength, ProtocolError::ZeroLength) => true,
            (ProtocolError::FrameTooLarge(a), ProtocolError::FrameTooLarge(b)) => a == b,
            (ProtocolError::Truncated(a), ProtocolError::Truncated(b)) => a == b,
            (ProtocolError::TrailingBytes(a), ProtocolError::TrailingBytes(b)) => a == b,
            (ProtocolError::UnknownType(a), ProtocolError::UnknownType(b)) => a == b,
            (
                ProtocolError::StringTooLong {
                    field: f1,
                    len: l1,
                    max: m1,
                },
                ProtocolError::StringTooLong {
                    field: f2,
                    len: l2,
                    max: m2,
                },
            ) => f1 == f2 && l1 == l2 && m1 == m2,
            (ProtocolError::InvalidUtf8(a), ProtocolError::InvalidUtf8(b)) => a == b,
            (ProtocolError::InvalidBool(a), ProtocolError::InvalidBool(b)) => a == b,
            (
                ProtocolError::TooManyItems {
                    field: f1,
                    count: c1,
                    max: m1,
                },
                ProtocolError::TooManyItems {
                    field: f2,
                    count: c2,
                    max: m2,
                },
            ) => f1 == f2 && c1 == c2 && m1 == m2,
            _ => false,
        }
    }
}

impl Eq for ProtocolError {}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Io(e) => write!(f, "I/O 错误: {e}"),
            ProtocolError::ZeroLength => write!(f, "协议错误: length == 0"),
            ProtocolError::FrameTooLarge(n) => {
                write!(f, "协议错误: 帧长 {n} 超过 {MAX_FRAME_LEN} 上限")
            }
            ProtocolError::Truncated(what) => write!(f, "协议错误: {what} 未读完即遇到 EOF"),
            ProtocolError::TrailingBytes(n) => write!(f, "协议错误: 负载末尾多余 {n} 字节"),
            ProtocolError::UnknownType(t) => write!(f, "协议错误: 未知消息类型 {t}"),
            ProtocolError::StringTooLong { field, len, max } => {
                write!(f, "协议错误: 字段 {field} 长度 {len} 超过 {max}")
            }
            ProtocolError::InvalidUtf8(field) => write!(f, "协议错误: 字段 {field} 不是合法 UTF-8"),
            ProtocolError::InvalidBool(v) => write!(f, "协议错误: bool 取值 {v} 不是 0/1"),
            ProtocolError::TooManyItems { field, count, max } => {
                write!(f, "协议错误: 字段 {field} 元素数量 {count} 超过 {max}")
            }
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProtocolError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(value: io::Error) -> Self {
        if value.kind() == io::ErrorKind::UnexpectedEof {
            ProtocolError::Truncated("帧")
        } else {
            ProtocolError::Io(value)
        }
    }
}

impl From<ProtocolError> for io::Error {
    fn from(value: ProtocolError) -> Self {
        match value {
            ProtocolError::Io(e) => e,
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}

/// 一帧：类型字节 + 负载。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    /// 编码成完整帧字节（含长度前缀），用于测试与调试。
    pub fn to_bytes(&self) -> Vec<u8> {
        let total = 1 + self.payload.len();
        let mut out = Vec::with_capacity(4 + total);
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.push(self.kind);
        out.extend_from_slice(&self.payload);
        out
    }
}

/// 读取一帧。长度/类型校验失败立即返回错误，不做重新同步。
pub async fn read_frame<R>(reader: &mut R) -> Result<Frame, ProtocolError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let len = reader.read_u32_le().await? as usize;
    if len == 0 {
        return Err(ProtocolError::ZeroLength);
    }
    if len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let kind = buf[0];
    let payload = buf[1..].to_vec();
    Ok(Frame { kind, payload })
}

/// 写入一帧并 flush。
pub async fn write_frame<W>(writer: &mut W, kind: u8, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let total = 1 + payload.len();
    if total > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "帧超过 4 MiB 上限",
        ));
    }
    writer.write_all(&(total as u32).to_le_bytes()).await?;
    writer.write_all(&[kind]).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// 负载写入器。
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new(kind: u8) -> Self {
        Writer { buf: vec![kind] }
    }

    pub fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    pub fn string(
        &mut self,
        field: &'static str,
        value: &str,
        max: usize,
    ) -> Result<(), ProtocolError> {
        let len = value.len();
        if len > max || len > u16::MAX as usize {
            return Err(ProtocolError::StringTooLong { field, len, max });
        }
        self.u16(len as u16);
        self.buf.extend_from_slice(value.as_bytes());
        Ok(())
    }

    pub fn opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                self.u8(1);
                self.u64(v);
            }
            None => self.u8(0),
        }
    }

    pub fn string_list(
        &mut self,
        field: &'static str,
        values: &[String],
        max_len: usize,
    ) -> Result<(), ProtocolError> {
        if values.len() > MAX_LIST_COUNT || values.len() > u16::MAX as usize {
            return Err(ProtocolError::TooManyItems {
                field,
                count: values.len(),
                max: MAX_LIST_COUNT,
            });
        }
        self.u16(values.len() as u16);
        for value in values {
            self.string(field, value, max_len)?;
        }
        Ok(())
    }

    /// 取出 `(类型, 负载)`。
    pub fn finish(self) -> (u8, Vec<u8>) {
        let kind = self.buf[0];
        (kind, self.buf[1..].to_vec())
    }

    /// 取出全部已写字节（用于票据等「无类型字节」的负载）。
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// 负载读取器。
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(payload: &'a [u8]) -> Self {
        Reader {
            buf: payload,
            pos: 0,
        }
    }

    fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::Truncated(what))?;
        if end > self.buf.len() {
            return Err(ProtocolError::Truncated(what));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1, "u8")?[0])
    }

    pub fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.take(2, "u16")?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.take(8, "u64")?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(raw))
    }

    pub fn bool(&mut self) -> Result<bool, ProtocolError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ProtocolError::InvalidBool(other)),
        }
    }

    pub fn string(&mut self, field: &'static str, max: usize) -> Result<String, ProtocolError> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(ProtocolError::StringTooLong { field, len, max });
        }
        let bytes = self.take(len, field)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ProtocolError::InvalidUtf8(field))
    }

    pub fn opt_u64(&mut self) -> Result<Option<u64>, ProtocolError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            other => Err(ProtocolError::InvalidBool(other)),
        }
    }

    pub fn string_list(
        &mut self,
        field: &'static str,
        max_len: usize,
    ) -> Result<Vec<String>, ProtocolError> {
        let count = self.u16()? as usize;
        if count > MAX_LIST_COUNT {
            return Err(ProtocolError::TooManyItems {
                field,
                count,
                max: MAX_LIST_COUNT,
            });
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.string(field, max_len)?);
        }
        Ok(out)
    }

    /// 要求负载已全部消费。
    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(ProtocolError::TrailingBytes(self.buf.len() - self.pos))
        }
    }
}

/// ID 服务请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdRequest {
    Register {
        id: String,
        port: u16,
        secret: String,
    },
    Lookup {
        id: String,
    },
    SetRelaySession {
        id: String,
        secret: String,
        session_id: u64,
    },
    HostTicket {
        id: String,
        secret: String,
    },
    LookupRelay {
        id: String,
    },
    Control {
        id: String,
        secret: String,
        port: u16,
    },
    LookupPunch {
        id: String,
    },
    Punch {
        id: String,
    },
}

impl IdRequest {
    pub const REGISTER: u8 = 1;
    pub const LOOKUP: u8 = 2;
    pub const SET_RELAY_SESSION: u8 = 3;
    pub const HOST_TICKET: u8 = 4;
    pub const LOOKUP_RELAY: u8 = 5;
    pub const CONTROL: u8 = 6;
    pub const LOOKUP_PUNCH: u8 = 7;
    pub const PUNCH: u8 = 8;

    pub fn encode(&self) -> Result<(u8, Vec<u8>), ProtocolError> {
        let mut w;
        match self {
            IdRequest::Register { id, port, secret } => {
                w = Writer::new(Self::REGISTER);
                w.string("id", id, MAX_ID_LEN)?;
                w.u16(*port);
                w.string("secret", secret, MAX_SECRET_LEN)?;
            }
            IdRequest::Lookup { id } => {
                w = Writer::new(Self::LOOKUP);
                w.string("id", id, MAX_ID_LEN)?;
            }
            IdRequest::SetRelaySession {
                id,
                secret,
                session_id,
            } => {
                w = Writer::new(Self::SET_RELAY_SESSION);
                w.string("id", id, MAX_ID_LEN)?;
                w.string("secret", secret, MAX_SECRET_LEN)?;
                w.u64(*session_id);
            }
            IdRequest::HostTicket { id, secret } => {
                w = Writer::new(Self::HOST_TICKET);
                w.string("id", id, MAX_ID_LEN)?;
                w.string("secret", secret, MAX_SECRET_LEN)?;
            }
            IdRequest::LookupRelay { id } => {
                w = Writer::new(Self::LOOKUP_RELAY);
                w.string("id", id, MAX_ID_LEN)?;
            }
            IdRequest::Control { id, secret, port } => {
                w = Writer::new(Self::CONTROL);
                w.string("id", id, MAX_ID_LEN)?;
                w.string("secret", secret, MAX_SECRET_LEN)?;
                w.u16(*port);
            }
            IdRequest::LookupPunch { id } => {
                w = Writer::new(Self::LOOKUP_PUNCH);
                w.string("id", id, MAX_ID_LEN)?;
            }
            IdRequest::Punch { id } => {
                w = Writer::new(Self::PUNCH);
                w.string("id", id, MAX_ID_LEN)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(kind: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(payload);
        let request = match kind {
            Self::REGISTER => IdRequest::Register {
                id: r.string("id", MAX_ID_LEN)?,
                port: r.u16()?,
                secret: r.string("secret", MAX_SECRET_LEN)?,
            },
            Self::LOOKUP => IdRequest::Lookup {
                id: r.string("id", MAX_ID_LEN)?,
            },
            Self::SET_RELAY_SESSION => IdRequest::SetRelaySession {
                id: r.string("id", MAX_ID_LEN)?,
                secret: r.string("secret", MAX_SECRET_LEN)?,
                session_id: r.u64()?,
            },
            Self::HOST_TICKET => IdRequest::HostTicket {
                id: r.string("id", MAX_ID_LEN)?,
                secret: r.string("secret", MAX_SECRET_LEN)?,
            },
            Self::LOOKUP_RELAY => IdRequest::LookupRelay {
                id: r.string("id", MAX_ID_LEN)?,
            },
            Self::CONTROL => IdRequest::Control {
                id: r.string("id", MAX_ID_LEN)?,
                secret: r.string("secret", MAX_SECRET_LEN)?,
                port: r.u16()?,
            },
            Self::LOOKUP_PUNCH => IdRequest::LookupPunch {
                id: r.string("id", MAX_ID_LEN)?,
            },
            Self::PUNCH => IdRequest::Punch {
                id: r.string("id", MAX_ID_LEN)?,
            },
            other => return Err(ProtocolError::UnknownType(other)),
        };
        r.finish()?;
        Ok(request)
    }
}

/// ID 服务响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdResponse {
    Ok,
    Found {
        addr: String,
    },
    NotFound,
    Conflict,
    HostTicket {
        ticket: String,
    },
    FoundRelay {
        addr: String,
        relay_addr: String,
        relay_tcp_addr: String,
        session_id: u64,
        ticket: String,
    },
    ControlOk {
        public_addr: String,
    },
    FoundPunch {
        candidates: Vec<String>,
        relay_addr: String,
        relay_tcp_addr: String,
        session_id: u64,
        ticket: String,
    },
    PunchAccepted,
    PunchUnavailable,
    PunchNotify {
        client_addr: String,
    },
}

impl IdResponse {
    pub const OK: u8 = 1;
    pub const FOUND: u8 = 2;
    pub const NOT_FOUND: u8 = 3;
    pub const CONFLICT: u8 = 4;
    pub const HOST_TICKET: u8 = 5;
    pub const FOUND_RELAY: u8 = 6;
    pub const CONTROL_OK: u8 = 7;
    pub const FOUND_PUNCH: u8 = 8;
    pub const PUNCH_ACCEPTED: u8 = 9;
    pub const PUNCH_UNAVAILABLE: u8 = 10;
    pub const PUNCH_NOTIFY: u8 = 11;

    pub fn encode(&self) -> Result<(u8, Vec<u8>), ProtocolError> {
        let mut w;
        match self {
            IdResponse::Ok => w = Writer::new(Self::OK),
            IdResponse::Found { addr } => {
                w = Writer::new(Self::FOUND);
                w.string("addr", addr, MAX_ADDR_LEN)?;
            }
            IdResponse::NotFound => w = Writer::new(Self::NOT_FOUND),
            IdResponse::Conflict => w = Writer::new(Self::CONFLICT),
            IdResponse::HostTicket { ticket } => {
                w = Writer::new(Self::HOST_TICKET);
                w.string("ticket", ticket, MAX_TICKET_LEN)?;
            }
            IdResponse::FoundRelay {
                addr,
                relay_addr,
                relay_tcp_addr,
                session_id,
                ticket,
            } => {
                w = Writer::new(Self::FOUND_RELAY);
                w.string("addr", addr, MAX_ADDR_LEN)?;
                w.string("relay_addr", relay_addr, MAX_ADDR_LEN)?;
                w.string("relay_tcp_addr", relay_tcp_addr, MAX_ADDR_LEN)?;
                w.u64(*session_id);
                w.string("ticket", ticket, MAX_TICKET_LEN)?;
            }
            IdResponse::ControlOk { public_addr } => {
                w = Writer::new(Self::CONTROL_OK);
                w.string("public_addr", public_addr, MAX_ADDR_LEN)?;
            }
            IdResponse::FoundPunch {
                candidates,
                relay_addr,
                relay_tcp_addr,
                session_id,
                ticket,
            } => {
                w = Writer::new(Self::FOUND_PUNCH);
                w.string_list("candidate", candidates, MAX_ADDR_LEN)?;
                w.string("relay_addr", relay_addr, MAX_ADDR_LEN)?;
                w.string("relay_tcp_addr", relay_tcp_addr, MAX_ADDR_LEN)?;
                w.u64(*session_id);
                w.string("ticket", ticket, MAX_TICKET_LEN)?;
            }
            IdResponse::PunchAccepted => w = Writer::new(Self::PUNCH_ACCEPTED),
            IdResponse::PunchUnavailable => w = Writer::new(Self::PUNCH_UNAVAILABLE),
            IdResponse::PunchNotify { client_addr } => {
                w = Writer::new(Self::PUNCH_NOTIFY);
                w.string("client_addr", client_addr, MAX_ADDR_LEN)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(kind: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(payload);
        let response = match kind {
            Self::OK => IdResponse::Ok,
            Self::FOUND => IdResponse::Found {
                addr: r.string("addr", MAX_ADDR_LEN)?,
            },
            Self::NOT_FOUND => IdResponse::NotFound,
            Self::CONFLICT => IdResponse::Conflict,
            Self::HOST_TICKET => IdResponse::HostTicket {
                ticket: r.string("ticket", MAX_TICKET_LEN)?,
            },
            Self::FOUND_RELAY => IdResponse::FoundRelay {
                addr: r.string("addr", MAX_ADDR_LEN)?,
                relay_addr: r.string("relay_addr", MAX_ADDR_LEN)?,
                relay_tcp_addr: r.string("relay_tcp_addr", MAX_ADDR_LEN)?,
                session_id: r.u64()?,
                ticket: r.string("ticket", MAX_TICKET_LEN)?,
            },
            Self::CONTROL_OK => IdResponse::ControlOk {
                public_addr: r.string("public_addr", MAX_ADDR_LEN)?,
            },
            Self::FOUND_PUNCH => IdResponse::FoundPunch {
                candidates: r.string_list("candidate", MAX_ADDR_LEN)?,
                relay_addr: r.string("relay_addr", MAX_ADDR_LEN)?,
                relay_tcp_addr: r.string("relay_tcp_addr", MAX_ADDR_LEN)?,
                session_id: r.u64()?,
                ticket: r.string("ticket", MAX_TICKET_LEN)?,
            },
            Self::PUNCH_ACCEPTED => IdResponse::PunchAccepted,
            Self::PUNCH_UNAVAILABLE => IdResponse::PunchUnavailable,
            Self::PUNCH_NOTIFY => IdResponse::PunchNotify {
                client_addr: r.string("client_addr", MAX_ADDR_LEN)?,
            },
            other => return Err(ProtocolError::UnknownType(other)),
        };
        r.finish()?;
        Ok(response)
    }
}

/// 中继控制请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayRequest {
    AllocateHost { id: String, ticket: String },
    ConnectClient { session_id: u64, ticket: String },
}

impl RelayRequest {
    pub const ALLOCATE_HOST: u8 = 1;
    pub const CONNECT_CLIENT: u8 = 2;

    pub fn encode(&self) -> Result<(u8, Vec<u8>), ProtocolError> {
        let mut w;
        match self {
            RelayRequest::AllocateHost { id, ticket } => {
                w = Writer::new(Self::ALLOCATE_HOST);
                w.string("id", id, MAX_ID_LEN)?;
                w.string("ticket", ticket, MAX_TICKET_LEN)?;
            }
            RelayRequest::ConnectClient { session_id, ticket } => {
                w = Writer::new(Self::CONNECT_CLIENT);
                w.u64(*session_id);
                w.string("ticket", ticket, MAX_TICKET_LEN)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(kind: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(payload);
        let request = match kind {
            Self::ALLOCATE_HOST => RelayRequest::AllocateHost {
                id: r.string("id", MAX_ID_LEN)?,
                ticket: r.string("ticket", MAX_TICKET_LEN)?,
            },
            Self::CONNECT_CLIENT => RelayRequest::ConnectClient {
                session_id: r.u64()?,
                ticket: r.string("ticket", MAX_TICKET_LEN)?,
            },
            other => return Err(ProtocolError::UnknownType(other)),
        };
        r.finish()?;
        Ok(request)
    }
}

/// 中继控制响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayReply {
    Allocated { session_id: u64 },
    Paired,
    Error { message: String },
}

impl RelayReply {
    pub const ALLOCATED: u8 = 10;
    pub const PAIRED: u8 = 11;
    pub const ERROR: u8 = 12;

    pub fn encode(&self) -> Result<(u8, Vec<u8>), ProtocolError> {
        let mut w;
        match self {
            RelayReply::Allocated { session_id } => {
                w = Writer::new(Self::ALLOCATED);
                w.u64(*session_id);
            }
            RelayReply::Paired => w = Writer::new(Self::PAIRED),
            RelayReply::Error { message } => {
                w = Writer::new(Self::ERROR);
                w.string("message", message, MAX_ERROR_MESSAGE_LEN)?;
            }
        }
        Ok(w.finish())
    }

    pub fn decode(kind: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(payload);
        let reply = match kind {
            Self::ALLOCATED => RelayReply::Allocated {
                session_id: r.u64()?,
            },
            Self::PAIRED => RelayReply::Paired,
            Self::ERROR => RelayReply::Error {
                message: r.string("message", MAX_ERROR_MESSAGE_LEN)?,
            },
            other => return Err(ProtocolError::UnknownType(other)),
        };
        r.finish()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_vector() {
        let req = IdRequest::Lookup {
            id: "123456789".into(),
        };
        let (kind, payload) = req.encode().unwrap();
        assert_eq!(kind, 0x02);
        assert_eq!(hex::encode(&payload), "0900313233343536373839");
        let frame = Frame { kind, payload }.to_bytes();
        assert_eq!(hex::encode(frame), "0c000000020900313233343536373839");
    }

    #[test]
    fn found_vector() {
        let resp = IdResponse::Found {
            addr: "127.0.0.1:47820".into(),
        };
        let (kind, payload) = resp.encode().unwrap();
        let frame = Frame { kind, payload }.to_bytes();
        assert_eq!(
            hex::encode(frame),
            "12000000020f003132372e302e302e313a3437383230"
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let payload = [0x09u8, 0x00, b'1'];
        assert!(matches!(
            IdRequest::decode(IdRequest::LOOKUP, &payload),
            Err(ProtocolError::Truncated(_))
        ));
        let payload = [0x01u8, 0x00, b'1', 0xff];
        assert!(matches!(
            IdRequest::decode(IdRequest::LOOKUP, &payload),
            Err(ProtocolError::TrailingBytes(1))
        ));
    }
}
