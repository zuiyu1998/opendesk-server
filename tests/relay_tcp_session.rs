//! TCP/TLS 中继回退测试（含跨传输配对）。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use opendesk_server::protocol::{self, RelayReply};
use opendesk_server::relay::{self, RelayHandle};
use opendesk_server::ticket::Ticket;
use opendesk_server::tls;

const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ID: &str = "123456789";

fn cert_key(tag: &str) -> tls::CertKey {
    let dir = test_dir(tag);
    tls::load_or_create(&dir).expect("生成测试证书")
}

/// 工作区内可写目录（不依赖系统 `%TEMP%` 的权限）。
fn test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-tmp")
        .join(format!("relay-tcp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn start_relay(tag: &str, max_sessions: usize) -> RelayHandle {
    let mut config = relay::RelayConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        Some("127.0.0.1:0".parse().unwrap()),
        SECRET.to_owned(),
    );
    config.max_sessions = max_sessions;
    relay::start(config, cert_key(tag)).expect("启动中继")
}

/// 取出错误文本（`Duplex` 没有 `Debug`，不能用 `expect_err`）。
fn err_text<T>(result: Result<T, anyhow::Error>, what: &str) -> String {
    match result {
        Ok(_) => panic!("{what}"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn tcp_relay_pairs_and_forwards() {
    let handle = start_relay("tcp", 4);
    let tcp_addr = handle.tcp_addr().to_string();
    assert_ne!(handle.tcp_addr().port(), 0, "应开启 TCP 回退监听");

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, mut host) = relay::allocate_host_tcp(&tcp_addr, ID, &host_ticket)
        .await
        .expect("TCP 分配中继会话");

    let client_ticket = Ticket::client(ID, session_id).sign(SECRET).unwrap();
    let mut client = relay::connect_client_tcp(&tcp_addr, session_id, &client_ticket)
        .await
        .expect("TCP 客户端配对");

    // 主机侧收到 Paired。
    let frame = tokio::time::timeout(Duration::from_secs(3), protocol::read_frame(&mut *host))
        .await
        .expect("等待 Paired 超时")
        .expect("读取 Paired");
    assert_eq!(frame.kind, RelayReply::PAIRED);

    // 双向字节
    host.write_all(b"tcp-host").await.unwrap();
    let mut buf = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(3), client.stream.read_exact(&mut buf))
        .await
        .expect("转发超时")
        .expect("读取转发数据");
    assert_eq!(&buf, b"tcp-host");

    client.stream.write_all(b"tcp-client").await.unwrap();
    let mut buf = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(3), host.read_exact(&mut buf))
        .await
        .expect("转发超时")
        .expect("读取转发数据");
    assert_eq!(&buf, b"tcp-client");

    assert_eq!(handle.metrics().total_sessions, 1);
    handle.join().expect("停止中继");
}

#[tokio::test]
async fn cross_transport_pairing_quic_host_tcp_client() {
    let handle = start_relay("cross", 4);
    let quic_addr = handle.local_addr().to_string();
    let tcp_addr = handle.tcp_addr().to_string();
    let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, mut host) = relay::allocate_host_quic(&ep, &quic_addr, ID, &host_ticket)
        .await
        .expect("QUIC 分配中继会话");

    let client_ticket = Ticket::client(ID, session_id).sign(SECRET).unwrap();
    let mut client = relay::connect_client_tcp(&tcp_addr, session_id, &client_ticket)
        .await
        .expect("TCP 客户端配对");

    let frame = tokio::time::timeout(Duration::from_secs(3), protocol::read_frame(&mut *host))
        .await
        .expect("等待 Paired 超时")
        .expect("读取 Paired");
    assert_eq!(frame.kind, RelayReply::PAIRED);

    host.write_all(b"quic-to-tcp").await.unwrap();
    let mut buf = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(3), client.stream.read_exact(&mut buf))
        .await
        .expect("跨传输转发超时")
        .expect("读取跨传输数据");
    assert_eq!(&buf, b"quic-to-tcp");

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn tcp_rejects_bad_ticket() {
    let handle = start_relay("tcpbad", 4);
    let tcp_addr = handle.tcp_addr().to_string();

    let foreign = "ff".repeat(32);
    let ticket = Ticket::host(ID).sign(&foreign).unwrap();
    let err = err_text(
        relay::allocate_host_tcp(&tcp_addr, ID, &ticket).await,
        "应拒绝无效票据",
    );
    assert!(err.contains("invalid ticket"), "实际: {err}");

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn tcp_listener_can_be_disabled() {
    let config = relay::RelayConfig::new("127.0.0.1:0".parse().unwrap(), None, SECRET.to_owned());
    let handle = relay::start(config, cert_key("notcp")).expect("启动中继");
    assert_eq!(handle.tcp_addr().port(), 0, "关闭时端口为 0");

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let err = relay::allocate_host_tcp("127.0.0.1:1", ID, &host_ticket).await;
    assert!(err.is_err(), "未监听时连接应失败");

    handle.join().expect("停止中继");
}
