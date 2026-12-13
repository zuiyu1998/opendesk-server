//! 中继票据：payload 编码 + HMAC-SHA256 签名。
//!
//! 规范见 `docs/opendesk-server-docs/api.md` 4.5 节：
//! `ticket = hex(payload) || "." || hex(HMAC-SHA256(relay_secret, payload))`。

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::protocol::{
    CLIENT_TICKET_TTL_SECS, HOST_TICKET_TTL_SECS, MAX_ID_LEN, ProtocolError, Reader, Writer,
};

type HmacSha256 = Hmac<Sha256>;

/// 票据版本。
pub const VERSION: u8 = 1;
/// 角色：主机。
pub const ROLE_HOST: u8 = 1;
/// 角色：客户端。
pub const ROLE_CLIENT: u8 = 2;
/// `relay.secret` 十六进制长度（32 字节）。
pub const SECRET_HEX_LEN: usize = 64;

/// 票据错误。
#[derive(Debug, PartialEq, Eq)]
pub enum TicketError {
    /// 缺少 `payload.tag` 分隔符。
    BadFormat,
    /// 十六进制解码失败。
    BadHex,
    /// 版本不匹配。
    BadVersion(u8),
    /// 角色不匹配。
    BadRole { expected: u8, got: u8 },
    /// 会话绑定不匹配。
    SessionMismatch {
        expected: Option<u64>,
        got: Option<u64>,
    },
    /// 已过期。
    Expired { expires_unix: u64, now: u64 },
    /// 签名不匹配。
    BadSignature,
    /// 字段编解码错误。
    Protocol(ProtocolError),
    /// `relay.secret` 不是 64 位十六进制。
    BadSecret,
}

impl fmt::Display for TicketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TicketError::BadFormat => write!(f, "票据格式错误"),
            TicketError::BadHex => write!(f, "票据不是合法十六进制"),
            TicketError::BadVersion(v) => write!(f, "票据版本 {v} 不受支持"),
            TicketError::BadRole { expected, got } => {
                write!(f, "票据角色不匹配：期望 {expected}，实际 {got}")
            }
            TicketError::SessionMismatch { expected, got } => {
                write!(f, "票据会话不匹配：期望 {expected:?}，实际 {got:?}")
            }
            TicketError::Expired { expires_unix, now } => {
                write!(f, "票据已过期（{expires_unix} < {now}）")
            }
            TicketError::BadSignature => write!(f, "票据签名无效"),
            TicketError::Protocol(e) => write!(f, "票据载荷错误: {e}"),
            TicketError::BadSecret => write!(f, "relay.secret 必须是 64 位十六进制"),
        }
    }
}

impl std::error::Error for TicketError {}

impl From<ProtocolError> for TicketError {
    fn from(value: ProtocolError) -> Self {
        TicketError::Protocol(value)
    }
}

/// 当前 Unix 时间（秒）。
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_u64() -> u64 {
    let mut rng = rand::rngs::OsRng;
    rng.next_u64()
}

/// 票据载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    pub id: String,
    pub role: u8,
    pub session_id: Option<u64>,
    pub expires_unix: u64,
    pub nonce: u64,
}

impl Ticket {
    /// 用当前时间与随机 nonce 创建票据。
    pub fn new(id: &str, role: u8, session_id: Option<u64>, ttl_secs: u64) -> Self {
        Ticket {
            id: id.to_owned(),
            role,
            session_id,
            expires_unix: now_unix().saturating_add(ttl_secs),
            nonce: random_u64(),
        }
    }

    /// 主机票据（300 s，无 session）。
    pub fn host(id: &str) -> Self {
        Ticket::new(id, ROLE_HOST, None, HOST_TICKET_TTL_SECS)
    }

    /// 客户端票据（60 s，绑定 session）。
    pub fn client(id: &str, session_id: u64) -> Self {
        Ticket::new(id, ROLE_CLIENT, Some(session_id), CLIENT_TICKET_TTL_SECS)
    }

    /// 载荷字节。
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = Writer::new(VERSION);
        w.string("id", &self.id, MAX_ID_LEN)?;
        w.u8(self.role);
        w.opt_u64(self.session_id);
        w.u64(self.expires_unix);
        w.u64(self.nonce);
        Ok(w.into_bytes())
    }

    /// 解析载荷字节。
    pub fn decode(data: &[u8]) -> Result<Self, TicketError> {
        let mut r = Reader::new(data);
        let version = r.u8()?;
        if version != VERSION {
            return Err(TicketError::BadVersion(version));
        }
        let ticket = Ticket {
            id: r.string("id", MAX_ID_LEN)?,
            role: r.u8()?,
            session_id: r.opt_u64()?,
            expires_unix: r.u64()?,
            nonce: r.u64()?,
        };
        r.finish()?;
        Ok(ticket)
    }

    /// 签发：`hex(payload).hex(tag)`。
    pub fn sign(&self, secret_hex: &str) -> Result<String, TicketError> {
        let key = parse_secret_hex(secret_hex)?;
        let payload = self.encode()?;
        let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC 接受任意长度密钥");
        mac.update(&payload);
        let tag = mac.finalize().into_bytes();
        Ok(format!(
            "{}.{}",
            hex::encode(&payload),
            hex::encode(tag.as_slice())
        ))
    }

    /// 校验：签名、版本、角色、会话绑定、有效期。
    pub fn verify(
        token: &str,
        secret_hex: &str,
        expected_role: u8,
        expected_session: Option<u64>,
    ) -> Result<Self, TicketError> {
        Self::verify_at(
            token,
            secret_hex,
            expected_role,
            expected_session,
            now_unix(),
        )
    }

    /// 以指定时间校验（测试用）。
    pub fn verify_at(
        token: &str,
        secret_hex: &str,
        expected_role: u8,
        expected_session: Option<u64>,
        now: u64,
    ) -> Result<Self, TicketError> {
        let (payload_hex, tag_hex) = token.split_once('.').ok_or(TicketError::BadFormat)?;
        let payload = hex::decode(payload_hex).map_err(|_| TicketError::BadHex)?;
        let tag = hex::decode(tag_hex).map_err(|_| TicketError::BadHex)?;
        let key = parse_secret_hex(secret_hex)?;

        let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC 接受任意长度密钥");
        mac.update(&payload);
        let expected_tag = mac.finalize().into_bytes();
        if expected_tag.as_slice().ct_eq(&tag).unwrap_u8() != 1 {
            return Err(TicketError::BadSignature);
        }

        let ticket = Ticket::decode(&payload)?;
        if ticket.role != expected_role {
            return Err(TicketError::BadRole {
                expected: expected_role,
                got: ticket.role,
            });
        }
        if ticket.session_id != expected_session {
            return Err(TicketError::SessionMismatch {
                expected: expected_session,
                got: ticket.session_id,
            });
        }
        if now > ticket.expires_unix {
            return Err(TicketError::Expired {
                expires_unix: ticket.expires_unix,
                now,
            });
        }
        Ok(ticket)
    }

    /// 是否在指定时间已过期。
    pub fn is_expired_at(&self, now: u64) -> bool {
        now > self.expires_unix
    }
}

/// 解析并校验 `relay.secret`（64 位十六进制 → 32 字节）。
pub fn parse_secret_hex(secret_hex: &str) -> Result<[u8; 32], TicketError> {
    if secret_hex.len() != SECRET_HEX_LEN {
        return Err(TicketError::BadSecret);
    }
    let bytes = hex::decode(secret_hex).map_err(|_| TicketError::BadSecret)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// 生成新的 `relay.secret`（64 位小写十六进制）。
pub fn generate_secret() -> String {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    hex::encode(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 规范 9.3 的固定测试票据。
    fn vector_ticket() -> Ticket {
        Ticket {
            id: "123456789".into(),
            role: ROLE_HOST,
            session_id: None,
            expires_unix: 2_000_000_000,
            nonce: 0x1112_1314_1516_1718,
        }
    }

    #[test]
    fn payload_matches_spec_vector() {
        let payload = vector_ticket().encode().unwrap();
        assert_eq!(
            hex::encode(&payload),
            "010900313233343536373839010000943577000000001817161514131211"
        );
    }

    #[test]
    fn hmac_matches_spec_vector() {
        let secret = "11".repeat(32);
        let token = vector_ticket().sign(&secret).unwrap();
        assert_eq!(
            token,
            "010900313233343536373839010000943577000000001817161514131211.\
             84f6e652e741958ac802ad45c9fd35e39a898160d8235220e44a0639ee35edbc"
        );
    }

    #[test]
    fn verify_roundtrip() {
        let secret = "11".repeat(32);
        let ticket = Ticket::client("123456789", 42);
        let token = ticket.sign(&secret).unwrap();
        let verified = Ticket::verify_at(&token, &secret, ROLE_CLIENT, Some(42), now_unix())
            .expect("应校验通过");
        assert_eq!(verified.id, "123456789");
        assert_eq!(verified.session_id, Some(42));
    }

    #[test]
    fn wrong_role_session_and_signature_rejected() {
        let secret = "11".repeat(32);
        let token = Ticket::client("123456789", 42).sign(&secret).unwrap();
        assert!(matches!(
            Ticket::verify(&token, &secret, ROLE_HOST, Some(42)),
            Err(TicketError::BadRole { .. })
        ));
        assert!(matches!(
            Ticket::verify(&token, &secret, ROLE_CLIENT, Some(43)),
            Err(TicketError::SessionMismatch { .. })
        ));
        let other = "22".repeat(32);
        assert_eq!(
            Ticket::verify(&token, &other, ROLE_CLIENT, Some(42)),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn expired_ticket_rejected() {
        let secret = "11".repeat(32);
        let ticket = Ticket {
            id: "123456789".into(),
            role: ROLE_HOST,
            session_id: None,
            expires_unix: 100,
            nonce: 7,
        };
        let token = ticket.sign(&secret).unwrap();
        assert!(matches!(
            Ticket::verify_at(&token, &secret, ROLE_HOST, None, 101),
            Err(TicketError::Expired { .. })
        ));
        assert!(Ticket::verify_at(&token, &secret, ROLE_HOST, None, 100).is_ok());
    }

    #[test]
    fn malformed_tokens_rejected() {
        let secret = "11".repeat(32);
        assert_eq!(
            Ticket::verify("nodot", &secret, ROLE_HOST, None),
            Err(TicketError::BadFormat)
        );
        assert_eq!(
            Ticket::verify("zz.zz", &secret, ROLE_HOST, None),
            Err(TicketError::BadHex)
        );
        assert_eq!(
            Ticket::verify("0100.00", "00", ROLE_HOST, None),
            Err(TicketError::BadSecret)
        );
    }

    #[test]
    fn generated_secret_is_well_formed() {
        let secret = generate_secret();
        assert_eq!(secret.len(), SECRET_HEX_LEN);
        assert!(parse_secret_hex(&secret).is_ok());
    }
}
