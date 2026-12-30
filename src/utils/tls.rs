// stepby-axum/src/utils/tls.rs
//! 基础设施与出站 TLS 统一的材料加载 / 校验 / rustls 配置构造（b649）。
//!
//! 为什么独立成模块：
//! - 数据库（sqlx）、Redis（redis-rs）、HTTP 出站（reqwest）与 SMTP（lettre）共用同一套
//!   `ca_file` / `client_cert_file` / `client_key_file` 语义；如果各自解析 PEM，就会出现
//!   "DB 认 ER 证书、Redis 只认单张证书、出站静默回落系统根"的分裂。
//! - 启动期校验必须是**真解析**（不是只检查文件存在）：证书/私钥不匹配、CA 传了私钥、
//!   文件过大等错误必须在启动期暴露（fail-closed），而不是第一次外部请求才失败。
//!
//! 安全口径：
//! - 错误文案只带配置项名称/文件名，不打印私钥内容，也不打印绝对路径（AGENTS C.9）。
//! - 任何"未配置 CA"的默认路径都走内嵌 webpki 根证书（确定性），不静默信任任意证书。

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::fs;
use std::path::Path;
use std::sync::Once;

/// 进程级 rustls CryptoProvider 只安装一次。
///
/// 依赖图同时启用了 `aws-lc-rs`（reqwest/hyper-rustls 与直接 `rustls` 依赖）和
/// `ring`（sqlx/lettre 特性），当调用方使用 `ClientConfig::builder()` 而依赖图
/// 无法自动裁决单一 provider 时 rustls 会直接 panic（redis-rs 的 TLS 连接即走
/// 该路径，b687 真机首跑实证）。这里统一安装与出站/TLS 构造同源的 `aws-lc-rs`，
/// 必须在任何默认 provider TLS 客户端构造之前调用；多次调用幂等。
static RUSTLS_PROVIDER_INIT: Once = Once::new();

/// 安装进程级 rustls CryptoProvider（`aws-lc-rs`，与 `build_rustls_client_config` /
/// `outbound_client` 显式 provider 同源）。失败仅在已由其他组件安装时发生，因此忽略
/// 返回值；调用后进程必有可用默认 provider。
pub fn install_crypto_provider_once() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// PEM 文件大小上限：正常证书链/私钥远小于 1 MiB，超限直接拒绝以免启动期被大文件拖垮。
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// 仅取文件名用于错误文案（绝不把绝对路径写进启动日志/错误串）。
pub fn file_label(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("证书文件")
        .to_string()
}

fn read_bounded(path: &str, what: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{what} 不可读取（{}）", e.kind()))?;
    if !meta.is_file() {
        return Err(format!("{what} 不是普通文件"));
    }
    if meta.len() > MAX_PEM_FILE_BYTES {
        return Err(format!("{what} 超过 {} 字节上限", MAX_PEM_FILE_BYTES));
    }
    fs::read(path).map_err(|e| format!("{what} 读取失败（{}）", e.kind()))
}

/// 读取 PEM 原始字节（供 redis-rs `TlsCertificates` 这种要求整段 PEM 的客户端使用），
/// 同样做文件类型与大小上限校验。
pub fn read_pem_bytes(path: &str, what: &str) -> Result<Vec<u8>, String> {
    read_bounded(path, &format!("{what}（{}）", file_label(path)))
}

/// 读取并解析 PEM 证书链（可含多张证书，至少 1 张）。
pub fn load_cert_chain(path: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = read_bounded(path, &format!("{what}（{}）", file_label(path)))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{what} PEM 解析失败: {e}"))?;
    if certs.is_empty() {
        return Err(format!("{what} 中没有任何 CERTIFICATE 块"));
    }
    Ok(certs)
}

/// 读取并解析 PEM 私钥（PKCS#8 / PKCS#1 / SEC1 均可）。
pub fn load_private_key(path: &str, what: &str) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_bounded(path, &format!("{what}（{}）", file_label(path)))?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|e| format!("{what} PEM 解析失败: {e}"))
}

/// 用给定 CA / 客户端身份构造 rustls 客户端配置。
///
/// - `ca_file` 为空 ⇒ 使用内嵌 webpki 根证书（与 `outbound_client` 回落档同源）；
/// - `ca_file` 非空 ⇒ 仅信任该文件里的 CA（**不**混入系统根，保证"只信任指定 CA"的语义）；
/// - 客户端证书/私钥必须成对出现；`with_client_auth_cert` 会在此刻校验二者匹配。
pub fn build_rustls_client_config(
    ca_file: &str,
    client_cert_file: &str,
    client_key_file: &str,
) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    if ca_file.trim().is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        let certs = load_cert_chain(ca_file, "TLS CA 证书")?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("TLS CA 证书无效: {e}"))?;
        }
    }
    if roots.is_empty() {
        return Err("TLS 信任根集合为空（CA 未提供且内嵌根为空）".to_string());
    }

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS 协议版本配置失败: {e}"))?
        .with_root_certificates(roots);

    let cert = client_cert_file.trim();
    let key = client_key_file.trim();
    match (cert.is_empty(), key.is_empty()) {
        (true, true) => Ok(builder.with_no_client_auth()),
        (false, false) => {
            let chain = load_cert_chain(cert, "TLS 客户端证书")?;
            let private_key = load_private_key(key, "TLS 客户端私钥")?;
            builder
                .with_client_auth_cert(chain, private_key)
                .map_err(|e| format!("TLS 客户端证书与私钥不匹配或无效: {e}"))
        }
        _ => Err("TLS 客户端证书与私钥必须成对配置（当前只配置了其中一个）".to_string()),
    }
}

/// 启动期真校验：文件存在、PEM 可解析、证书/私钥成对且匹配、CA 可用于构建信任库。
///
/// 所有配置项均为空时直接 Ok（默认"不配置自定义材料"档）。
pub fn validate_tls_material(
    context: &str,
    ca_file: &str,
    client_cert_file: &str,
    client_key_file: &str,
) -> Result<(), String> {
    let ca = ca_file.trim();
    let cert = client_cert_file.trim();
    let key = client_key_file.trim();
    if ca.is_empty() && cert.is_empty() && key.is_empty() {
        return Ok(());
    }
    if cert.is_empty() != key.is_empty() {
        return Err(format!(
            "{context}: client_cert_file 与 client_key_file 必须成对配置（当前只配置了其中一个）"
        ));
    }
    build_rustls_client_config(ca, cert, key)
        .map(|_| ())
        .map_err(|e| format!("{context}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_material_is_allowed() {
        assert!(validate_tls_material("egress", "", "", "").is_ok());
    }

    #[test]
    fn crypto_provider_install_is_idempotent_and_leaves_default_available() {
        install_crypto_provider_once();
        install_crypto_provider_once();
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            "安装后进程级 rustls CryptoProvider 必须可用（redis-rs 等默认 builder 不再 panic）"
        );
    }

    #[test]
    fn lone_certificate_without_key_is_rejected() {
        let err = validate_tls_material("egress", "", "client.crt", "").unwrap_err();
        assert!(err.contains("成对"), "err={err}");
    }

    #[test]
    fn missing_file_error_does_not_leak_full_path() {
        let err = validate_tls_material("egress", "/tmp/very/secret/deploy/path/ca.pem", "", "")
            .unwrap_err();
        assert!(err.contains("ca.pem"), "err={err}");
        assert!(
            !err.contains("/tmp/very/secret/deploy/path"),
            "错误文案不得输出绝对路径：{err}"
        );
    }
}
