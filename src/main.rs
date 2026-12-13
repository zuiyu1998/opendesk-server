//! `opendesk-server` CLI：ID 服务与中继服务。
//!
//! 常用：
//! ```text
//! opendesk-server id-server --bind 0.0.0.0 --port 47821 --relay relay.example.com:47822
//! opendesk-server relay --bind 0.0.0.0 --port 47822 --tcp-port 443 --max-bandwidth-mbps 20
//! opendesk-server gen-secret
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use opendesk_server::{addr, config, ids, protocol, relay, tls};

/// opendesk 服务器。
#[derive(Debug, Parser)]
#[command(
    name = "opendesk-server",
    version,
    about = "opendesk ID 服务与中继服务（QUIC + TCP/TLS 回退）"
)]
struct Cli {
    /// 数据目录（默认 `$OPENDESK_HOME`，否则 `./data`）。
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// 配置文件（默认 `<home>/config.toml`）。
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 启动 ID 服务：地址解析、中继票据、打洞信令。
    IdServer {
        /// 监听地址（支持 IPv6 字面量，如 `::`）。
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// QUIC 监听端口。
        #[arg(long, default_value_t = protocol::ID_DEFAULT_PORT)]
        port: u16,
        /// 中继 QUIC 地址，如 `relay.example.com:47822`。
        #[arg(long = "relay", value_name = "ADDR")]
        relay_addr: Option<String>,
        /// 中继 TCP/TLS 地址；默认由中继地址与 `[relay].tcp_port` 推导。
        #[arg(long = "relay-tcp", value_name = "ADDR")]
        relay_tcp: Option<String>,
        /// `relay.secret`（默认读取 `<home>/relay.secret`，缺失时生成）。
        #[arg(long, value_name = "HEX")]
        secret: Option<String>,
        /// 不签发中继票据（客户端只能直连）。
        #[arg(long)]
        no_relay: bool,
    },
    /// 启动中继服务：QUIC + TCP/TLS 回退。
    Relay {
        /// 监听地址（支持 IPv6 字面量，如 `::`）。
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        /// QUIC 监听端口。
        #[arg(long, default_value_t = protocol::RELAY_DEFAULT_PORT)]
        port: u16,
        /// TCP/TLS 回退端口；`0` 表示关闭回退。
        #[arg(long, default_value_t = protocol::RELAY_TCP_DEFAULT_PORT)]
        tcp_port: u16,
        /// 最大并发会话。
        #[arg(long, default_value_t = 1024)]
        max_sessions: usize,
        /// 每会话带宽上限（Mbps，0 = 不限）。
        #[arg(long, default_value_t = 0)]
        max_bandwidth_mbps: u32,
        /// `relay.secret`（默认读取 `<home>/relay.secret`，缺失时生成）。
        #[arg(long, value_name = "HEX")]
        secret: Option<String>,
    },
    /// 生成一个 `relay.secret`（64 位十六进制）。
    GenSecret,
}

fn main() -> ExitCode {
    init_logging();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let home = cli.home.clone().unwrap_or_else(config::home_dir);
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| home.join(config::CONFIG_FILE));
    let config = config::Config::load(&config_path)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("创建 CLI 运行时")?;

    match cli.command {
        Command::IdServer {
            bind,
            port,
            relay_addr,
            relay_tcp,
            secret,
            no_relay,
        } => runtime.block_on(id_server(
            &home, &config, bind, port, relay_addr, relay_tcp, secret, no_relay,
        )),
        Command::Relay {
            bind,
            port,
            tcp_port,
            max_sessions,
            max_bandwidth_mbps,
            secret,
        } => runtime.block_on(relay_server(
            &home,
            bind,
            port,
            tcp_port,
            max_sessions,
            max_bandwidth_mbps,
            secret,
        )),
        Command::GenSecret => {
            println!("{}", opendesk_server::ticket::generate_secret());
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn id_server(
    home: &std::path::Path,
    config: &config::Config,
    bind: String,
    port: u16,
    relay_addr: Option<String>,
    relay_tcp: Option<String>,
    secret: Option<String>,
    no_relay: bool,
) -> Result<()> {
    let bind: SocketAddr = addr::bind_addr(&bind, port)?;
    let relay = if no_relay {
        None
    } else {
        let relay_addr = relay_addr.unwrap_or_else(|| config.relay.server.clone());
        let relay_tcp_addr =
            relay_tcp.unwrap_or_else(|| relay::tcp_addr_for(&relay_addr, config.relay.tcp_port));
        let secret = match secret {
            Some(secret) => secret,
            None => config::load_or_create_secret(home)?,
        };
        Some(ids::IdRelay {
            addr: relay_addr,
            tcp_addr: relay_tcp_addr,
            secret,
        })
    };

    let cert_key = tls::load_or_create(home)?;
    let relay_info = relay.clone();
    let server = ids::start(
        ids::IdServerConfig {
            bind,
            relay,
            ..ids::IdServerConfig::default()
        },
        cert_key,
    )?;
    let local = server.local_addr();
    println!(
        "ID 服务监听 quic://{local}（ALPN {}）",
        String::from_utf8_lossy(protocol::ID_ALPN)
    );
    match relay_info {
        Some(relay) => println!("中继 QUIC {}，TCP/TLS {}", relay.addr, relay.tcp_addr),
        None => println!("未启用中继票据（--no-relay）"),
    }
    println!("按 Ctrl+C 停止");
    tokio::signal::ctrl_c().await.context("等待 Ctrl+C")?;
    println!("正在停止 ID 服务…");
    server.stop();
    server.join()?;
    Ok(())
}

async fn relay_server(
    home: &std::path::Path,
    bind: String,
    port: u16,
    tcp_port: u16,
    max_sessions: usize,
    max_bandwidth_mbps: u32,
    secret: Option<String>,
) -> Result<()> {
    let quic_bind: SocketAddr = addr::bind_addr(&bind, port)?;
    let tcp_bind = if tcp_port == 0 {
        None
    } else {
        Some(addr::bind_addr(&bind, tcp_port)?)
    };
    let secret = match secret {
        Some(secret) => secret,
        None => config::load_or_create_secret(home)?,
    };
    let cert_key = tls::load_or_create(home)?;

    let mut config = relay::RelayConfig::new(quic_bind, tcp_bind, secret);
    config.max_sessions = max_sessions;
    config.max_bandwidth_mbps = max_bandwidth_mbps;

    let handle = relay::start(config, cert_key)?;
    println!(
        "中继监听 quic://{}（ALPN {}）",
        handle.local_addr(),
        String::from_utf8_lossy(protocol::RELAY_ALPN)
    );
    if handle.tcp_addr().port() != 0 {
        println!("中继 TCP/TLS 回退监听 {}", handle.tcp_addr());
    }
    println!("按 Ctrl+C 停止");
    tokio::signal::ctrl_c().await.context("等待 Ctrl+C")?;
    println!("正在停止中继…");
    let metrics = handle.metrics();
    handle.stop();
    handle.join()?;
    println!(
        "中继已停止：累计 {} 个配对会话，转发 {} 字节",
        metrics.total_sessions, metrics.bytes_forwarded
    );
    Ok(())
}
