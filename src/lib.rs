//! opendesk 服务器：ID 服务（会合/信令）与中继服务（QUIC + TCP/TLS 回退）。
//!
//! 协议规范见 `docs/opendesk-server-docs/api.md`。

pub mod addr;
pub mod config;
pub mod ids;
pub mod protocol;
pub mod relay;
pub mod ticket;
pub mod tls;

pub use protocol::{
    ID_ALPN, ID_DEFAULT_PORT, RELAY_ALPN, RELAY_DEFAULT_PORT, RELAY_TCP_DEFAULT_PORT,
};
