//! ID 服务端到端测试：注册/查询/租约/票据/Control 与打洞。

use std::time::Duration;

use opendesk_server::ids::{self, ControlStart, IdRelay, IdServer, IdServerConfig};
use opendesk_server::protocol::IdResponse;
use opendesk_server::ticket::{self, Ticket};
use opendesk_server::tls;

const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const RELAY_ADDR: &str = "203.0.113.1:47822";
const RELAY_TCP: &str = "203.0.113.1:443";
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
        .join(format!("id-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn start_id(tag: &str, bind: &str, lease: Duration, relay: Option<IdRelay>) -> IdServer {
    ids::start(
        IdServerConfig {
            bind: bind.parse().expect("绑定地址"),
            relay,
            lease,
            ..IdServerConfig::default()
        },
        cert_key(tag),
    )
    .expect("启动 ID 服务")
}

fn relay_info() -> Option<IdRelay> {
    Some(IdRelay {
        addr: RELAY_ADDR.to_owned(),
        tcp_addr: RELAY_TCP.to_owned(),
        secret: SECRET.to_owned(),
    })
}

async fn register(server: &str, id: &str, port: u16, secret: &str) -> IdResponse {
    ids::request(
        server,
        opendesk_server::protocol::IdRequest::Register {
            id: id.to_owned(),
            port,
            secret: secret.to_owned(),
        },
    )
    .await
    .expect("Register 请求")
}

#[tokio::test]
async fn register_lookup_and_secret_conflict() {
    let server = start_id("reg", "127.0.0.1:0", Duration::from_secs(45), relay_info());
    let addr = server.local_addr().to_string();

    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);
    assert_eq!(
        ids::lookup(&addr, ID).await.unwrap(),
        Some("127.0.0.1:47820".to_owned())
    );
    assert_eq!(ids::lookup(&addr, "000000000").await.unwrap(), None);

    // secret 冲突
    let other = "ff".repeat(32);
    assert_eq!(
        register(&addr, ID, 47821, &other).await,
        IdResponse::Conflict
    );
    // 非法 ID / 端口 0
    assert_eq!(
        register(&addr, "abc", 47820, SECRET).await,
        IdResponse::Conflict
    );
    assert_eq!(
        register(&addr, "123", 47820, SECRET).await,
        IdResponse::Ok,
        "数字 ID 允许短长度"
    );

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn lease_expiry_and_takeover() {
    let server = start_id(
        "lease",
        "127.0.0.1:0",
        Duration::from_millis(300),
        relay_info(),
    );
    let addr = server.local_addr().to_string();

    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);
    assert!(ids::lookup(&addr, ID).await.unwrap().is_some());

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(ids::lookup(&addr, ID).await.unwrap(), None);

    // 租约过期后允许新 secret 接管
    let other = "ff".repeat(32);
    assert_eq!(register(&addr, ID, 47820, &other).await, IdResponse::Ok);

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn relay_tickets_and_endpoints() {
    let server = start_id(
        "tickets",
        "127.0.0.1:0",
        Duration::from_secs(45),
        relay_info(),
    );
    let addr = server.local_addr().to_string();
    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);

    // 未上报 relay session 时 LookupRelay → NotFound
    assert!(ids::lookup_relay(&addr, ID).await.unwrap().is_none());

    let host_ticket = ids::host_ticket(&addr, ID, SECRET)
        .await
        .expect("host 票据");
    let parsed =
        Ticket::verify(&host_ticket, SECRET, ticket::ROLE_HOST, None).expect("host 票据有效");
    assert_eq!(parsed.id, ID);
    assert_eq!(parsed.session_id, None);

    ids::set_relay_session(&addr, ID, SECRET, 42)
        .await
        .expect("上报会话");
    let endpoint = ids::lookup_relay(&addr, ID)
        .await
        .unwrap()
        .expect("中继端点");
    assert_eq!(endpoint.relay_addr, RELAY_ADDR);
    assert_eq!(endpoint.relay_tcp_addr, RELAY_TCP);
    assert_eq!(endpoint.session_id, 42);
    let parsed = Ticket::verify(&endpoint.ticket, SECRET, ticket::ROLE_CLIENT, Some(42))
        .expect("client 票据有效");
    assert_eq!(parsed.id, ID);

    // LookupPunch 同时返回候选与中继票据
    let punch = ids::request(
        &addr,
        opendesk_server::protocol::IdRequest::LookupPunch { id: ID.to_owned() },
    )
    .await
    .expect("LookupPunch");
    match punch {
        IdResponse::FoundPunch {
            candidates,
            relay_addr,
            session_id,
            ticket,
            ..
        } => {
            assert!(candidates.contains(&"127.0.0.1:47820".to_owned()));
            assert_eq!(relay_addr, RELAY_ADDR);
            assert_eq!(session_id, 42);
            Ticket::verify(&ticket, SECRET, ticket::ROLE_CLIENT, Some(42)).expect("票据有效");
        }
        other => panic!("期望 FoundPunch，实际 {other:?}"),
    }

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn control_and_punch_notification() {
    let server = start_id(
        "control",
        "127.0.0.1:0",
        Duration::from_secs(45),
        relay_info(),
    );
    let addr = server.local_addr().to_string();
    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);

    let host_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut link = ids::open_control(&host_endpoint, &addr, ID, SECRET, 47820)
        .await
        .expect("打开控制连接");
    assert_eq!(link.public_addr, host_endpoint.local_addr().unwrap());

    let client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(
        ids::request_punch(&client_endpoint, &addr, ID)
            .await
            .expect("Punch 请求")
    );

    let observed = tokio::time::timeout(Duration::from_secs(3), ids::read_punch(&mut link))
        .await
        .expect("等待 PunchNotify 超时")
        .expect("读取 PunchNotify");
    assert_eq!(observed, client_endpoint.local_addr().unwrap());

    // 限速：窗口内最多 6 次
    for _ in 0..5 {
        assert!(
            ids::request_punch(&client_endpoint, &addr, ID)
                .await
                .expect("Punch 请求"),
            "剩余配额应仍可用"
        );
    }
    assert!(
        !ids::request_punch(&client_endpoint, &addr, ID)
            .await
            .expect("Punch 请求"),
        "第 7 次应被限速"
    );

    link.close();
    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn control_requires_registration_and_secret() {
    let server = start_id(
        "controlauth",
        "127.0.0.1:0",
        Duration::from_secs(45),
        relay_info(),
    );
    let addr = server.local_addr().to_string();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();

    // 未注册
    assert!(
        ids::open_control(&endpoint, &addr, ID, SECRET, 47820)
            .await
            .is_err()
    );

    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);
    // secret 不匹配
    let other = "ff".repeat(32);
    assert!(
        ids::open_control(&endpoint, &addr, ID, &other, 47820)
            .await
            .is_err()
    );

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn punch_without_control_is_unavailable() {
    let server = start_id(
        "nopunch",
        "127.0.0.1:0",
        Duration::from_secs(45),
        relay_info(),
    );
    let addr = server.local_addr().to_string();
    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);

    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(
        !ids::request_punch(&endpoint, &addr, ID)
            .await
            .expect("Punch 请求")
    );

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn no_relay_returns_conflict_and_empty_punch_relay() {
    let server = start_id("norelay", "127.0.0.1:0", Duration::from_secs(45), None);
    let addr = server.local_addr().to_string();
    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);

    assert!(ids::host_ticket(&addr, ID, SECRET).await.is_err());
    let punch = ids::lookup_punch(
        &quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap(),
        &addr,
        ID,
    )
    .await
    .expect("LookupPunch")
    .expect("已注册");
    assert!(punch.relay.is_none());
    assert!(!punch.candidates.is_empty());

    server.join().expect("停止 ID 服务");
}

#[tokio::test]
async fn ipv6_lookup_formats_brackets() {
    let server = start_id("ipv6", "[::1]:0", Duration::from_secs(45), relay_info());
    let addr = server.local_addr().to_string();
    assert!(
        addr.starts_with("[::1]:"),
        "IPv6 监听地址应带方括号: {addr}"
    );

    assert_eq!(register(&addr, ID, 47820, SECRET).await, IdResponse::Ok);
    let found = ids::lookup(&addr, ID).await.unwrap().expect("已注册");
    assert_eq!(found, "[::1]:47820");

    server.join().expect("停止 ID 服务");
}

#[test]
fn state_machine_control_start_variants() {
    // 保证公开枚举可被匹配（文档中列出的失败分支）。
    let state = ids::IdState::new(IdServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        relay: None,
        lease: Duration::from_secs(45),
        ..IdServerConfig::default()
    });
    let peer = "127.0.0.1:5000".parse().unwrap();
    assert!(matches!(
        state.begin_control(peer, ID, SECRET, 47820),
        ControlStart::NotFound
    ));
}
