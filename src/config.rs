//! 配置与 `relay.secret` 管理。
//!
//! 配置键见 `api.md` 第 7 节与 `deployment.md`：
//! 旧配置缺少 `[id]`/`[relay]`/`[connection]` 时自动补齐默认段并保留原内容。

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::protocol::{ID_DEFAULT_PORT, RELAY_DEFAULT_PORT, RELAY_TCP_DEFAULT_PORT};
use crate::ticket;

/// 配置文件名。
pub const CONFIG_FILE: &str = "config.toml";
/// `relay.secret` 文件名。
pub const SECRET_FILE: &str = "relay.secret";
/// 数据目录环境变量。
pub const HOME_ENV: &str = "OPENDESK_HOME";

/// 完整配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub id: IdSection,
    pub relay: RelaySection,
    pub connection: ConnectionSection,
}

/// `[id]` 段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IdSection {
    pub enabled: bool,
    pub server: String,
    pub bind: String,
    pub port: u16,
}

impl Default for IdSection {
    fn default() -> Self {
        IdSection {
            enabled: true,
            server: format!("127.0.0.1:{ID_DEFAULT_PORT}"),
            bind: "0.0.0.0".to_owned(),
            port: ID_DEFAULT_PORT,
        }
    }
}

/// `[relay]` 段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelaySection {
    pub enabled: bool,
    pub server: String,
    pub bind: String,
    pub port: u16,
    pub tcp_port: u16,
    pub max_bandwidth_mbps: u32,
    pub max_sessions: u32,
}

impl Default for RelaySection {
    fn default() -> Self {
        RelaySection {
            enabled: true,
            server: format!("127.0.0.1:{RELAY_DEFAULT_PORT}"),
            bind: "0.0.0.0".to_owned(),
            port: RELAY_DEFAULT_PORT,
            tcp_port: RELAY_TCP_DEFAULT_PORT,
            max_bandwidth_mbps: 0,
            max_sessions: 1024,
        }
    }
}

/// `[connection]` 段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionSection {
    pub prefer_direct: bool,
    pub direct_timeout_ms: u64,
    pub relay_timeout_ms: u64,
}

impl Default for ConnectionSection {
    fn default() -> Self {
        ConnectionSection {
            prefer_direct: true,
            direct_timeout_ms: 1500,
            relay_timeout_ms: 3000,
        }
    }
}

impl Config {
    /// 读取配置；文件不存在时写入默认值，缺段时原地补齐。
    pub fn load(path: &Path) -> Result<Config> {
        if !path.is_file() {
            let config = Config::default();
            config.save(path)?;
            return Ok(config);
        }
        let text =
            fs::read_to_string(path).with_context(|| format!("读取配置 {}", path.display()))?;
        let filled = fill_missing_sections(&text);
        if filled != text {
            fs::write(path, &filled).with_context(|| format!("补齐配置 {}", path.display()))?;
            tracing::info!(path = %path.display(), "已补齐缺失的配置段");
        }
        toml::from_str(&filled).with_context(|| format!("解析配置 {}", path.display()))
    }

    /// 写入配置。
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("序列化配置")?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).ok();
            }
        }
        fs::write(path, text).with_context(|| format!("写入配置 {}", path.display()))
    }
}

/// 补齐缺失的配置段，保留其余内容。
pub fn fill_missing_sections(text: &str) -> String {
    let mut out = text.to_owned();
    let sections = [
        ("id", toml::to_string(&IdSection::default()).ok()),
        ("relay", toml::to_string(&RelaySection::default()).ok()),
        (
            "connection",
            toml::to_string(&ConnectionSection::default()).ok(),
        ),
    ];
    for (name, body) in sections {
        let header = format!("[{name}]");
        let has_section = out.lines().any(|line| line.trim().starts_with(&header[..]));
        if !has_section {
            if let Some(body) = body {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
                out.push_str(&header);
                out.push('\n');
                out.push_str(&body);
            }
        }
    }
    out
}

/// 数据目录：`OPENDESK_HOME`，否则当前目录下的 `data`。
pub fn home_dir() -> PathBuf {
    if let Ok(dir) = std::env::var(HOME_ENV) {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from("data")
}

/// 读取或生成 `relay.secret`（64 位十六进制，仅服务账号可读）。
pub fn load_or_create_secret(dir: &Path) -> Result<String> {
    let path = dir.join(SECRET_FILE);
    if path.is_file() {
        let secret = fs::read_to_string(&path)
            .with_context(|| format!("读取 {}", path.display()))?
            .trim()
            .to_owned();
        ticket::parse_secret_hex(&secret)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        return Ok(secret);
    }
    let secret = ticket::generate_secret();
    fs::create_dir_all(dir).with_context(|| format!("创建目录 {}", dir.display()))?;
    fs::write(&path, format!("{secret}\n")).with_context(|| format!("写入 {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&path, perms)?;
    }
    tracing::info!(path = %path.display(), "已生成 relay.secret");
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_missing_sections() {
        let text = "[connection]\nprefer_direct = false\n";
        let filled = fill_missing_sections(text);
        assert!(filled.contains("[connection]"));
        assert!(filled.contains("prefer_direct = false"));
        assert!(filled.contains("[id]"));
        assert!(filled.contains("[relay]"));
        let config: Config = toml::from_str(&filled).unwrap();
        assert!(!config.connection.prefer_direct);
        assert_eq!(config.connection.direct_timeout_ms, 1500);
        assert_eq!(config.relay.port, RELAY_DEFAULT_PORT);
        assert_eq!(config.id.port, ID_DEFAULT_PORT);
    }

    #[test]
    fn keeps_existing_values() {
        let text = "[relay]\nserver = \"relay.example.com:47822\"\ntcp_port = 443\n";
        let config: Config = toml::from_str(&fill_missing_sections(text)).unwrap();
        assert_eq!(config.relay.server, "relay.example.com:47822");
        assert_eq!(config.relay.tcp_port, 443);
        assert_eq!(config.relay.max_sessions, 1024);
    }

    #[test]
    fn secret_roundtrip() {
        let dir = test_dir("config");
        let first = load_or_create_secret(&dir).expect("生成 secret");
        assert_eq!(first.len(), ticket::SECRET_HEX_LEN);
        let second = load_or_create_secret(&dir).expect("读取 secret");
        assert_eq!(first, second);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 工作区内可写目录（不依赖系统 `%TEMP%` 的权限）。
    fn test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }
}
