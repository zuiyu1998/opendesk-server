//! 自签证书与 rustls/quinn 配置。
//!
//! 规范见 `api.md` 2.3 节：TLS 1.3、自签证书、ALPN 由调用方指定；
//! ID 服务与中继的证书**不做固定**，但必须完成 TLS 握手。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// 自签证书的 SAN/SNI。
pub const SERVER_NAME: &str = "opendesk.local";
/// 证书文件名。
pub const CERT_FILE: &str = "cert.der";
/// 私钥文件名。
pub const KEY_FILE: &str = "key.der";
/// QUIC keepalive 间隔。
pub const KEEPALIVE: Duration = Duration::from_secs(5);
/// QUIC 空闲超时。
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// 证书 + 私钥（DER）。
pub struct CertKey {
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl Clone for CertKey {
    fn clone(&self) -> Self {
        CertKey {
            cert: self.cert.clone(),
            key: self.key.clone_key(),
        }
    }
}

/// 读取数据目录下的 `cert.der`/`key.der`；缺失时生成并落盘。
pub fn load_or_create(dir: &Path) -> Result<CertKey> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    if cert_path.is_file() && key_path.is_file() {
        let cert = fs::read(&cert_path).with_context(|| format!("读取 {}", cert_path.display()))?;
        let key = fs::read(&key_path).with_context(|| format!("读取 {}", key_path.display()))?;
        return Ok(CertKey {
            cert: CertificateDer::from(cert),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        });
    }

    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .context("生成自签证书失败")?;
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();

    fs::create_dir_all(dir).with_context(|| format!("创建目录 {}", dir.display()))?;
    write_private(&cert_path, &cert_der)?;
    write_private(&key_path, &key_der)?;
    tracing::info!(path = %cert_path.display(), "已生成自签证书");

    Ok(CertKey {
        cert: CertificateDer::from(cert_der),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
    })
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("写入 {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

// 只用 ring：aws-lc-rs 需要额外构建工具链，而本项目不需要后量子算法支持。
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn quic_transport() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEPALIVE));
    transport.max_idle_timeout(Some(
        quinn::VarInt::from_u64(IDLE_TIMEOUT.as_millis() as u64)
            .expect("超时值在 VarInt 范围内")
            .into(),
    ));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(64));
    Arc::new(transport)
}

/// QUIC 服务端配置。
pub fn quic_server_config(cert_key: &CertKey, alpn: &[u8]) -> Result<quinn::ServerConfig> {
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .context("rustls 协议版本")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_key.cert.clone()], cert_key.key.clone_key())
        .context("加载服务端证书失败")?;
    crypto.alpn_protocols = vec![alpn.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .context("构造 QUIC 服务端配置失败")?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    config.transport_config(quic_transport());
    Ok(config)
}

/// QUIC 客户端配置：完成 TLS 但不固定服务端证书（规范要求）。
pub fn quic_client_config(alpn: &[u8]) -> Result<quinn::ClientConfig> {
    let crypto = tls_client_config(alpn)?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .context("构造 QUIC 客户端配置失败")?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    config.transport_config(quic_transport());
    Ok(config)
}

/// TCP TLS 服务端配置。
pub fn tls_server_config(cert_key: &CertKey, alpn: &[u8]) -> Result<Arc<rustls::ServerConfig>> {
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .context("rustls 协议版本")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_key.cert.clone()], cert_key.key.clone_key())
        .context("加载服务端证书失败")?;
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// TCP TLS 客户端配置。
pub fn tls_client_config(alpn: &[u8]) -> Result<Arc<rustls::ClientConfig>> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .context("rustls 协议版本")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider())))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// 数据目录下的证书路径（供日志/文档引用）。
pub fn cert_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join(CERT_FILE), dir.join(KEY_FILE))
}

/// 接受任意服务端证书的校验器：ID 服务/中继证书本就不固定。
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_reloads_certificate() {
        let dir = test_dir("tls");
        let first = load_or_create(&dir).expect("生成证书");
        assert!(dir.join(CERT_FILE).is_file());
        assert!(dir.join(KEY_FILE).is_file());
        let second = load_or_create(&dir).expect("加载证书");
        assert_eq!(first.cert.as_ref(), second.cert.as_ref());
        for alpn in [crate::protocol::ID_ALPN, crate::protocol::RELAY_ALPN] {
            assert!(quic_server_config(&second, alpn).is_ok());
            assert!(tls_server_config(&second, alpn).is_ok());
            assert!(quic_client_config(alpn).is_ok());
            assert!(tls_client_config(alpn).is_ok());
        }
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
