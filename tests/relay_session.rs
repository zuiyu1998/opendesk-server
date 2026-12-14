//! QUIC 中继端到端测试：分配/配对/转发、票据与容量约束。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use opendesk_server::protocol::{self, RelayReply};
use opendesk_server::relay::{self, RelayConfig, RelayHandle};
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
        .join(format!("relay-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn start_relay(tag: &str, max_sessions: usize, wait: Duration) -> RelayHandle {
    let mut config = relay::RelayConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        Some("127.0.0.1:0".parse().unwrap()),
        SECRET.to_owned(),
    );
    config.max_sessions = max_sessions;
    config.wait = wait;
    relay::start(config, cert_key(tag)).expect("启动中继")
}

async fn read_paired_frame(stream: &mut relay::Duplex) {
    let frame = tokio::time::timeout(Duration::from_secs(3), protocol::read_frame(&mut **stream))
        .await
        .expect("等待 Paired 超时")
        .expect("读取 Paired");
    assert_eq!(frame.kind, RelayReply::PAIRED);
    relay::decode_paired(&frame.payload).expect("Paired 负载");
}

fn endpoint() -> quinn::Endpoint {
    quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap()
}

/// 取出错误文本（`Duplex`/`RelayStream` 没有 `Debug`，不能用 `expect_err`）。
fn err_text<T>(result: Result<T, anyhow::Error>, what: &str) -> String {
    match result {
        Ok(_) => panic!("{what}"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn quic_relay_pairs_and_forwards_both_ways() {
    let handle = start_relay("quic", 4, Duration::from_secs(120));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, mut host) = relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket)
        .await
        .expect("分配中继会话");
    assert_ne!(session_id, 0);

    let client_ticket = Ticket::client(ID, session_id).sign(SECRET).unwrap();
    let mut client = relay::connect_client_quic(&ep, &relay_addr, session_id, &client_ticket)
        .await
        .expect("客户端配对");

    // 主机侧收到 Paired。
    read_paired_frame(&mut host).await;

    // 主机 → 客户端
    host.write_all(b"hello from host").await.unwrap();
    let mut buf = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(3), client.stream.read_exact(&mut buf))
        .await
        .expect("转发超时")
        .expect("读取转发数据");
    assert_eq!(&buf, b"hello from host");

    // 客户端 → 主机
    client.stream.write_all(b"hi host").await.unwrap();
    let mut buf = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(3), host.read_exact(&mut buf))
        .await
        .expect("转发超时")
        .expect("读取转发数据");
    assert_eq!(&buf, b"hi host");

    // 半关闭：主机关闭写端后客户端读到 EOF。
    host.shutdown().await.unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(3), client.stream.read(&mut buf))
        .await
        .expect("等待 EOF 超时")
        .expect("读取 EOF");
    assert_eq!(n, 0);

    let metrics = handle.metrics();
    assert_eq!(metrics.total_sessions, 1);

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn host_ticket_must_match_id() {
    let handle = start_relay("idmismatch", 4, Duration::from_secs(120));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();

    let wrong = Ticket::host("987654321").sign(SECRET).unwrap();
    let err = err_text(
        relay::allocate_host_quic(&ep, &relay_addr, ID, &wrong).await,
        "应拒绝 ID 不匹配的票据",
    );
    assert!(err.contains("invalid ticket id"), "实际: {err}");

    // 角色不匹配：client 票据不能用于 AllocateHost
    let until = Ticket::client(ID, 1).sign(SECRET).unwrap();
    let err = err_text(
        relay::allocate_host_quic(&ep, &relay_addr, ID, &until).await,
        "应拒绝角色不匹配的票据",
    );
    assert!(err.contains("invalid ticket"), "实际: {err}");

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn client_ticket_must_bind_session() {
    let handle = start_relay("sessionbind", 4, Duration::from_secs(120));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, host) = relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket)
        .await
        .expect("分配中继会话");

    // 用错误 session 的票据
    let wrong_ticket = Ticket::client(ID, session_id.wrapping_add(1))
        .sign(SECRET)
        .unwrap();
    let err = err_text(
        relay::connect_client_quic(&ep, &relay_addr, session_id, &wrong_ticket).await,
        "应拒绝 session 不匹配",
    );
    assert!(err.contains("invalid ticket"), "实际: {err}");

    // 未知 session
    let unknown = Ticket::client(ID, 12345).sign(SECRET).unwrap();
    let err = err_text(
        relay::connect_client_quic(&ep, &relay_addr, 12345, &unknown).await,
        "应拒绝未知 session",
    );
    assert!(err.contains("unknown or expired session"), "实际: {err}");

    drop(host);
    handle.join().expect("停止中继");
}

#[tokio::test]
async fn relay_full_rejects_new_allocation() {
    let handle = start_relay("full", 1, Duration::from_secs(120));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();
    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();

    let (_session_id, _host) = relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket)
        .await
        .expect("首个会话应成功");

    let err = err_text(
        relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket).await,
        "达到上限应拒绝",
    );
    assert!(err.contains("relay full"), "实际: {err}");

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn expired_session_is_rejected() {
    let handle = start_relay("expired", 4, Duration::from_millis(200));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, _host) = relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket)
        .await
        .expect("分配中继会话");

    tokio::time::sleep(Duration::from_millis(400)).await;

    let client_ticket = Ticket::client(ID, session_id).sign(SECRET).unwrap();
    let err = err_text(
        relay::connect_client_quic(&ep, &relay_addr, session_id, &client_ticket).await,
        "会话应已过期",
    );
    assert!(err.contains("unknown or expired session"), "实际: {err}");

    handle.join().expect("停止中继");
}

#[tokio::test]
async fn duplicate_connect_client_only_one_wins() {
    let handle = start_relay("dup", 4, Duration::from_secs(120));
    let relay_addr = handle.local_addr().to_string();
    let ep = endpoint();

    let host_ticket = Ticket::host(ID).sign(SECRET).unwrap();
    let (session_id, _host) = relay::allocate_host_quic(&ep, &relay_addr, ID, &host_ticket)
        .await
        .expect("分配中继会话");
    let client_ticket = Ticket::client(ID, session_id).sign(SECRET).unwrap();

    let first = relay::connect_client_quic(&ep, &relay_addr, session_id, &client_ticket).await;
    let second = relay::connect_client_quic(&ep, &relay_addr, session_id, &client_ticket).await;

    assert!(first.is_ok(), "首个客户端应配对成功");
    let err = err_text(second, "第二个客户端应被拒绝");
    assert!(
        err.contains("unknown or expired session"),
        "错误信息应说明会话已不存在"
    );

    handle.join().expect("停止中继");
}

#[test]
fn relay_config_defaults_match_docs() {
    let config = RelayConfig::new(
        "0.0.0.0:47822".parse().unwrap(),
        Some("0.0.0.0:47823".parse().unwrap()),
        SECRET.to_owned(),
    );
    assert_eq!(config.max_sessions, 1024);
    assert_eq!(config.max_bandwidth_mbps, 0);
    assert_eq!(config.wait, Duration::from_secs(120));
}
