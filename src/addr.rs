//! 地址格式化与解析。
//!
//! 规范见 `api.md` 6.5 节：IPv4 用 `a.b.c.d:port`，IPv6 用 `[addr]:port`。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use crate::protocol::MAX_ADDR_LEN;

/// 地址错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrError {
    /// 空字符串。
    Empty,
    /// 超过 128 字节上限。
    TooLong(usize),
    /// 缺少端口或格式非法。
    Malformed(String),
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrError::Empty => write!(f, "地址为空"),
            AddrError::TooLong(len) => write!(f, "地址长度 {len} 超过 {MAX_ADDR_LEN} 字节上限"),
            AddrError::Malformed(s) => write!(f, "地址格式非法: {s}"),
        }
    }
}

impl std::error::Error for AddrError {}

/// 格式化 `ip:port`（IPv6 加方括号）。
pub fn format_ip_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// 格式化 `SocketAddr`。
pub fn format_socket(addr: SocketAddr) -> String {
    format_ip_port(addr.ip(), addr.port())
}

/// 把主机名/IP 与端口拼成字符串（IPv6 字面量加方括号）。
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 拆分 `host:port`，兼容 `[v6]:port`。
pub fn split_host_port(value: &str) -> Result<(String, u16), AddrError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AddrError::Empty);
    }
    if value.len() > MAX_ADDR_LEN {
        return Err(AddrError::TooLong(value.len()));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| AddrError::Malformed(value.to_owned()))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| AddrError::Malformed(value.to_owned()))?;
        (host.to_owned(), port)
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| AddrError::Malformed(value.to_owned()))?;
        (host.to_owned(), port)
    };
    let port: u16 = port
        .parse()
        .map_err(|_| AddrError::Malformed(value.to_owned()))?;
    if host.is_empty() {
        return Err(AddrError::Malformed(value.to_owned()));
    }
    Ok((host, port))
}

/// 解析字面量 `ip:port`（不做 DNS）。
pub fn parse_socket(value: &str) -> Result<SocketAddr, AddrError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AddrError::Empty);
    }
    if value.len() > MAX_ADDR_LEN {
        return Err(AddrError::TooLong(value.len()));
    }
    SocketAddr::from_str(value).map_err(|_| AddrError::Malformed(value.to_owned()))
}

/// 解析监听/连接地址：字面量直通，否则做一次 DNS 解析（取第一个结果）。
pub async fn resolve_host_port(value: &str) -> Result<SocketAddr, AddrError> {
    if let Ok(addr) = parse_socket(value) {
        return Ok(addr);
    }
    let (host, port) = split_host_port(value)?;
    let mut addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| AddrError::Malformed(value.to_owned()))?;
    addrs
        .next()
        .ok_or_else(|| AddrError::Malformed(value.to_owned()))
}

/// 解析监听地址：`host:port` 中的 host 部分，允许 `::`/`0.0.0.0`。
pub fn bind_addr(bind: &str, port: u16) -> Result<SocketAddr, AddrError> {
    let bind = bind.trim();
    if bind.is_empty() {
        return Err(AddrError::Empty);
    }
    if let Ok(ip) = IpAddr::from_str(bind) {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(addr) = parse_socket(bind) {
        return Ok(addr);
    }
    Err(AddrError::Malformed(bind.to_owned()))
}

/// 判断地址是否属于本机回环/未指定（测试辅助）。
pub fn is_local(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(ip) => ip.is_loopback() || ip == Ipv6Addr::UNSPECIFIED,
    }
}

/// 连接超时用的辅助：把毫秒转成 `Duration`。
pub fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_format() {
        let addr: SocketAddr = "127.0.0.1:47820".parse().unwrap();
        assert_eq!(format_socket(addr), "127.0.0.1:47820");
    }

    #[test]
    fn ipv6_format_uses_brackets() {
        let addr: SocketAddr = "[2001:db8::1]:47820".parse().unwrap();
        assert_eq!(format_socket(addr), "[2001:db8::1]:47820");
        assert_eq!(format_host_port("::1", 47821), "[::1]:47821");
        assert_eq!(format_host_port("0.0.0.0", 1), "0.0.0.0:1");
    }

    #[test]
    fn split_host_port_handles_ipv6() {
        assert_eq!(
            split_host_port("[::1]:47821").unwrap(),
            ("::1".to_owned(), 47821)
        );
        assert_eq!(
            split_host_port("id.example.com:47821").unwrap(),
            ("id.example.com".to_owned(), 47821)
        );
        assert!(split_host_port("nope").is_err());
        assert!(split_host_port("").is_err());
    }

    #[test]
    fn parse_rejects_bad_values() {
        assert_eq!(parse_socket(""), Err(AddrError::Empty));
        assert!(matches!(
            parse_socket("1.2.3.4:99999"),
            Err(AddrError::Malformed(_))
        ));
        assert!(parse_socket(&"a".repeat(MAX_ADDR_LEN + 1)).is_err());
    }

    #[test]
    fn bind_addr_accepts_wildcards() {
        assert_eq!(bind_addr("0.0.0.0", 1).unwrap().to_string(), "0.0.0.0:1");
        assert_eq!(bind_addr("::", 1).unwrap().to_string(), "[::]:1");
        assert_eq!(
            bind_addr("127.0.0.1:9", 1).unwrap().to_string(),
            "127.0.0.1:9"
        );
    }
}
