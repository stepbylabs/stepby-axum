// stepby-axum/src/common/http_body_limit.rs
//! 出站 HTTP 响应体的**有界读取**单一实现（b544）。
//!
//! 背景：`reqwest::Response::bytes()` / `.text()` 会把响应体一次性读入内存，远端（或中间
//! 代理/镜像）给出超大响应或无限流时没有上限。即便调用方在拿到 `Vec<u8>` 之后再做
//! `len() <= MAX` 判断，内存也已经被吃完（典型如同意页 logo 代理、IP 库下载、tar.gz
//! 解压炸弹）。本模块提供流式限长读取：先看 `Content-Length`，再逐 chunk 累加并校验
//! 上限，超限立即中止，绝不把超限字节留在内存里。
//!
//! 这里的错误区分「超过上限」与「读取失败」两档，调用方按各自业务语义映射即可；
//! 非 2xx 错误响应体的截断读取仍走 [`crate::common::outbound_error_body`]。

use std::fmt;

use crate::common::redact;

/// 读失败原因进入错误文本前的脱敏：`reqwest::Error` 可能回显带查询凭据/fragment 的 URL，
/// IO 错误可能带部署目录；与 `outbound_error_body` 共用同一套路径折叠 + 查询值遮蔽口径。
fn sanitize_read_detail(detail: &str) -> String {
    let folded = redact::redact_query_values(&redact::fold_abs_paths(detail));
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 出站响应体读取失败的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyLimitError {
    /// 响应体长度超过调用方声明的上限（`declared` 为响应头 `Content-Length` 声明值，
    /// 仅在长度预检就命中时存在；流式累加命中时为 `None`）。
    TooLarge { limit: usize, declared: Option<u64> },
    /// 网络读取失败或响应流异常（已脱敏为错误文本）。
    Read(String),
}

impl fmt::Display for BodyLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyLimitError::TooLarge { limit, declared } => match declared {
                Some(len) => write!(
                    f,
                    "响应体超过上限（上限 {limit} 字节，响应头声明 {len} 字节）"
                ),
                None => write!(f, "响应体超过上限（上限 {limit} 字节）"),
            },
            BodyLimitError::Read(msg) => write!(f, "响应体读取失败（{msg}）"),
        }
    }
}

impl std::error::Error for BodyLimitError {}

/// 将一段 chunk 追加到缓冲区，追加前用 `checked_add` 防止长度溢出；超过 `limit`
/// 时**不修改**缓冲区并返回 [`BodyLimitError::TooLarge`]。
pub fn append_chunk_limited(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
) -> Result<(), BodyLimitError> {
    let next = buf
        .len()
        .checked_add(chunk.len())
        .ok_or(BodyLimitError::TooLarge {
            limit,
            declared: None,
        })?;
    if next > limit {
        return Err(BodyLimitError::TooLarge {
            limit,
            declared: None,
        });
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// 流式读取整个出站响应体，超过 `limit` 立即中止。
///
/// 先检查 `Content-Length`：已声明超限的响应不会开始读取 body；随后逐 chunk 累加并做
/// 上限校验（防止 chunked 传输或伪造小 `Content-Length` 绕过预检）。
pub async fn read_response_limited(
    mut resp: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, BodyLimitError> {
    if let Some(len) = resp.content_length()
        && len > limit as u64
    {
        return Err(BodyLimitError::TooLarge {
            limit,
            declared: Some(len),
        });
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| BodyLimitError::Read(sanitize_read_detail(&e.to_string())))?
    {
        append_chunk_limited(&mut out, &chunk, limit)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn append_chunk_limited_accepts_exact_limit_and_rejects_overflow_without_mutation() {
        let mut buf = Vec::new();
        append_chunk_limited(&mut buf, b"1234", 4).expect("恰好等于上限必须允许");
        assert_eq!(buf, b"1234");

        let err = append_chunk_limited(&mut buf, b"5", 4).expect_err("超过上限必须拒绝");
        assert_eq!(
            err,
            BodyLimitError::TooLarge {
                limit: 4,
                declared: None
            }
        );
        assert_eq!(buf, b"1234", "拒绝后缓冲区不得被部分追加污染");

        let mut empty_buf = Vec::new();
        assert!(append_chunk_limited(&mut empty_buf, b"", 0).is_ok());
        assert!(
            append_chunk_limited(&mut empty_buf, b"x", 0).is_err(),
            "零上限只允许空 chunk"
        );
    }

    /// 启动一次性本机 HTTP 响应器：`declared_len` 提供时写 `Content-Length`，
    /// 否则不给长度（以连接关闭界定响应体，走流式 chunk 累加分支）。
    async fn spawn_once_server(declared_len: Option<u64>, body: &'static [u8]) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定本机临时端口");
        let addr = listener.local_addr().expect("读取本机端口");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let header = match declared_len {
                    Some(len) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                    ),
                    None => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(body).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{addr}/")
    }

    async fn fetch(url: &str) -> reqwest::Response {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("构建测试 HTTP 客户端")
            .get(url)
            .send()
            .await
            .expect("请求本机测试服务")
    }

    #[tokio::test]
    async fn read_response_limited_reads_exact_limit_body() {
        let url = spawn_once_server(Some(5), b"hello").await;
        let bytes = read_response_limited(fetch(&url).await, 5)
            .await
            .expect("恰好等于上限必须成功");
        assert_eq!(bytes, b"hello");
    }

    #[tokio::test]
    async fn read_response_limited_rejects_declared_content_length_over_limit() {
        let url = spawn_once_server(Some(10), b"0123456789").await;
        let err = read_response_limited(fetch(&url).await, 4)
            .await
            .expect_err("Content-Length 声明超限必须在读取 body 前拒绝");
        assert_eq!(
            err,
            BodyLimitError::TooLarge {
                limit: 4,
                declared: Some(10)
            }
        );
    }

    #[test]
    fn read_failure_detail_is_redacted_before_surfacing() {
        let raw = r"error reading body from https://h/cb?token=SECRET#access_token=TOK at D:\deploy\stepby\data\x.db";
        let sanitized = sanitize_read_detail(raw);
        for secret in ["SECRET", "TOK", r"D:\deploy"] {
            assert!(
                !sanitized.contains(secret),
                "读失败文本漏脱敏 {secret}: {sanitized}"
            );
        }
        assert!(
            sanitized.contains("<path>"),
            "绝对路径应折成占位: {sanitized}"
        );
        let err = BodyLimitError::Read(sanitized);
        assert!(!err.to_string().contains("SECRET"));
        assert!(!err.to_string().contains('\n'));
    }

    #[tokio::test]
    async fn read_response_limited_rejects_streamed_body_over_limit_without_length() {
        let url = spawn_once_server(None, b"0123456789").await;
        let err = read_response_limited(fetch(&url).await, 4)
            .await
            .expect_err("无 Content-Length 时流式累加也必须拦截超限");
        assert_eq!(
            err,
            BodyLimitError::TooLarge {
                limit: 4,
                declared: None
            }
        );
    }
}
