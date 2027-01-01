//! LLM Provider 抽象（NL2SQL 方案 X11：前端永不直连 provider，全部经后端代理）
//!
//! 当前实现 **OpenAI 兼容协议**（`POST {base_url}/chat/completions`），
//! 覆盖 OpenAI / DeepSeek / 通义千问（DashScope 兼容模式）/ Ollama（/v1）/ vLLM 等。
//! 新增 provider 只需实现 [`AiProvider`] trait，路由与服务层零改动。

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::Deserialize;
use std::pin::Pin;

/// Token 用量观测（§5.57 AI-02 token 计费可见性）：
/// OpenAI 兼容协议响应 `usage` 字段的标准三值；provider 未返回时为 None。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenUsage {
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
}

impl TokenUsage {
    /// 计费口径的 token 总数：优先 provider 上报的 `total_tokens`，它缺失/为 0 时
    /// 退回 `prompt_tokens + completion_tokens`（部分兼容端点只填分项不填总计）。
    pub fn effective_total(&self) -> i64 {
        if self.total_tokens > 0 {
            self.total_tokens
        } else {
            self.prompt_tokens
                .max(0)
                .saturating_add(self.completion_tokens.max(0))
        }
    }
}

/// 无 `usage` 回报时的保守 token 估算（R6-Q「token 估算/实耗」的估算侧）。
///
/// 规则刻意不引入分词依赖：CJK 字符按 1 token/字，其余非空白字符按 4 字符/token
/// 向上取整。中文场景不会明显低估，英文略偏保守；仅用于 provider 未上报 `usage`
/// 时的配额扣减与可观测兜底，不替代供应商账单口径。
pub fn estimate_tokens(text: &str) -> i64 {
    let mut cjk = 0i64;
    let mut other = 0i64;
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        let cp = ch as u32;
        let is_cjk = (0x2E80..=0x9FFF).contains(&cp)
            || (0xAC00..=0xD7AF).contains(&cp)
            || (0xF900..=0xFAFF).contains(&cp)
            || (0xFF00..=0xFFEF).contains(&cp)
            || (0x3000..=0x303F).contains(&cp);
        if is_cjk {
            cjk += 1;
        } else {
            other += 1;
        }
    }
    let total = cjk + (other + 3) / 4;
    if total > 0 { total } else { 0 }
}

/// 单轮补全结果（文本 + 可选用量）
#[derive(Debug, Clone)]
pub struct CompletionResult {
    pub text: String,
    pub usage: Option<TokenUsage>,
}

/// 流式补全事件：文本增量按上游到达顺序逐块产出，最终可选上报一次用量。
#[derive(Debug, Clone)]
pub enum CompletionChunk {
    Text(String),
    Usage(TokenUsage),
}

/// 流式补全事件流（`'static` 便于 handler 在 SSE 任务中独立持有）。
pub type CompletionStream = Pin<Box<dyn futures::Stream<Item = Result<CompletionChunk>> + Send>>;

/// Provider 能力抽象（ NL2SQL v4-X11：仅后端持有密钥与出站调用）
#[async_trait::async_trait]
pub trait AiProvider: Send + Sync {
    /// 单轮补全：给定 system 提示与用户问题，返回模型文本
    async fn complete(&self, system_prompt: &str, user_prompt: &str) -> Result<String> {
        Ok(self
            .complete_detailed(system_prompt, user_prompt)
            .await?
            .text)
    }

    /// 单轮补全（带用量观测）：默认实现委托 [`Self::complete`] 且 usage=None；
    /// 支持 usage 的 provider（如 OpenAI 兼容协议）覆写本方法返回真实用量。
    async fn complete_detailed(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionResult> {
        Ok(CompletionResult {
            text: self.complete(system_prompt, user_prompt).await?,
            usage: None,
        })
    }

    /// 流式补全（b702 / R6-X2）：默认退化为一次完整补全并作为单个文本块产出；
    /// 支持 SSE 的 provider（OpenAI 兼容协议）覆写本方法逐块读取上游增量。
    async fn complete_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionStream> {
        let result = self.complete_detailed(system_prompt, user_prompt).await?;
        let mut chunks: Vec<Result<CompletionChunk>> = vec![Ok(CompletionChunk::Text(result.text))];
        if let Some(usage) = result.usage {
            chunks.push(Ok(CompletionChunk::Usage(usage)));
        }
        Ok(Box::pin(futures::stream::iter(chunks)))
    }
}

/// OpenAI 兼容 provider（覆盖绝大多数 LLM 服务与本地推理栈）
pub struct OpenAiCompatibleProvider {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub timeout_secs: u64,
    /// 出站客户端；`None` 表示**系统信任库与内嵌根证书两路都建不起来**
    /// （[`crate::common::outbound_client`] 的终态）。此时每次请求给出可归因的错误，
    /// 而不是揣着一个必然失败的客户端。
    pub client: Option<reqwest::Client>,
    /// `client == None` 的原因原文——"取不到"必须说得出为什么取不到。
    build_failure: Option<String>,
}

#[derive(serde::Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: [ChatMessage<'a>; 2],
    temperature: f32,
    /// 仅流式请求带 `stream: true`；非流式请求保持与改造前逐字节一致的载荷。
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

#[derive(serde::Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<ChatChoice>,
    /// OpenAI 兼容协议的用量字段（部分 provider 不返回——Option 容忍）
    usage: Option<ChatUsage>,
}

#[derive(Deserialize)]
struct ChatUsage {
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    total_tokens: Option<i64>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatMessageOut,
}

#[derive(Deserialize)]
struct ChatMessageOut {
    content: Option<String>,
}

/// OpenAI 兼容流式分片（只取本系统需要的字段；`reasoning_content` 等思维链字段不
/// 外传给前端，避免把上游内部推理内容带进响应）。
#[derive(Deserialize)]
struct ChatStreamChunk {
    #[serde(default)]
    choices: Vec<ChatStreamChoice>,
    usage: Option<ChatUsage>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ChatStreamChoice {
    delta: Option<ChatStreamDelta>,
}

#[derive(Deserialize)]
struct ChatStreamDelta {
    content: Option<String>,
}

/// 单条 SSE `data:` 行的解析结果。
enum SseLineAction {
    Ignore,
    Done,
    Event {
        text: Option<String>,
        usage: Option<TokenUsage>,
    },
    UpstreamError,
}

fn parse_sse_data_line(raw: &[u8]) -> Result<SseLineAction> {
    let line = std::str::from_utf8(raw).context("LLM 流式响应行不是合法 UTF-8")?;
    let line = line.trim_end_matches('\r');
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return Ok(SseLineAction::Ignore);
    }
    let Some(rest) = trimmed.strip_prefix("data:") else {
        return Ok(SseLineAction::Ignore);
    };
    let payload = rest.trim_start();
    if payload == "[DONE]" {
        return Ok(SseLineAction::Done);
    }
    let chunk: ChatStreamChunk = serde_json::from_str(payload).context("LLM 流式响应解析失败")?;
    if chunk.error.is_some() {
        tracing::warn!("LLM 流式响应返回错误事件（内容不回传客户端）");
        return Ok(SseLineAction::UpstreamError);
    }
    let text = chunk
        .choices
        .first()
        .and_then(|c| c.delta.as_ref())
        .and_then(|d| d.content.as_deref())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let usage = chunk.usage.map(|u| TokenUsage {
        prompt_tokens: u.prompt_tokens.unwrap_or(0),
        completion_tokens: u.completion_tokens.unwrap_or(0),
        total_tokens: u.total_tokens.unwrap_or(0),
    });
    if text.is_none() && usage.is_none() {
        return Ok(SseLineAction::Ignore);
    }
    Ok(SseLineAction::Event { text, usage })
}

/// 把上游字节流解析成增量文本/用量事件；按字节找换行，保证跨 chunk 拆开的 UTF-8 字符
/// 不会被错误解码。`OutboundGuard` 随流状态一起存活：只有干净读到 `[DONE]` 或 EOF
/// 才记成功，客户端断流/上游错误/解析失败都会在 Drop 时记 `error`。
fn openai_sse_stream<S, B>(
    upstream: S,
    tel: crate::observability::metrics::OutboundGuard,
) -> CompletionStream
where
    S: futures::Stream<Item = reqwest::Result<B>> + Send + 'static,
    B: AsRef<[u8]> + Send + 'static,
{
    struct SseState<S> {
        upstream: Pin<Box<S>>,
        buffer: Vec<u8>,
        usage: Option<TokenUsage>,
        eof: bool,
        done: bool,
        finished: bool,
        tel: crate::observability::metrics::OutboundGuard,
    }
    let state = SseState {
        upstream: Box::pin(upstream),
        buffer: Vec::new(),
        usage: None,
        eof: false,
        done: false,
        finished: false,
        tel,
    };
    let stream = futures::stream::unfold(state, |mut state| async move {
        loop {
            if state.finished {
                return None;
            }
            // 收到 [DONE] 或上游 EOF 且残留行已处理完：先补发用量（若有），再干净收尾。
            if (state.done || state.eof) && state.buffer.is_empty() {
                if let Some(usage) = state.usage.take() {
                    return Some((Ok(CompletionChunk::Usage(usage)), state));
                }
                state.tel.succeeded();
                return None;
            }
            if let Some(pos) = state.buffer.iter().position(|b| *b == b'\n') {
                let mut raw: Vec<u8> = state.buffer.drain(..=pos).collect();
                raw.pop();
                match parse_sse_data_line(&raw) {
                    Ok(SseLineAction::Ignore) => continue,
                    Ok(SseLineAction::Done) => {
                        state.done = true;
                        state.buffer.clear();
                        continue;
                    }
                    Ok(SseLineAction::Event { text, usage }) => {
                        if let Some(usage) = usage {
                            state.usage = Some(usage);
                        }
                        if let Some(text) = text {
                            return Some((Ok(CompletionChunk::Text(text)), state));
                        }
                        continue;
                    }
                    Ok(SseLineAction::UpstreamError) => {
                        state.finished = true;
                        return Some((Err(anyhow::anyhow!("LLM 流式响应返回错误")), state));
                    }
                    Err(error) => {
                        state.finished = true;
                        return Some((Err(error), state));
                    }
                }
            }
            if state.eof {
                // 最后一行没有以换行结尾：补一个换行让它走同一解析路径。
                state.buffer.push(b'\n');
                continue;
            }
            match state.upstream.next().await {
                Some(Ok(chunk)) => {
                    state.buffer.extend_from_slice(chunk.as_ref());
                }
                Some(Err(error)) => {
                    state.finished = true;
                    return Some((
                        Err(anyhow::Error::new(error)
                            .context("LLM 流式响应读取失败（上游可能已断开连接）")),
                        state,
                    ));
                }
                None => {
                    state.eof = true;
                }
            }
        }
    });
    Box::pin(stream)
}

impl OpenAiCompatibleProvider {
    /// 统一的就绪校验：base_url/api_key/出站客户端任一缺失都在发请求前给出可归因错误。
    fn ready_client(&self) -> Result<reqwest::Client> {
        if self.base_url.is_empty() {
            anyhow::bail!("AI base_url 未配置（config [ai].base_url）");
        }
        if self.api_key.is_empty() {
            anyhow::bail!("AI api_key 未配置（建议通过环境变量 AI_API_KEY 注入）");
        }
        self.client.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "LLM 出站客户端不可用：{}",
                self.build_failure.as_deref().unwrap_or("未知原因")
            )
        })
    }

    fn post_chat(
        &self,
        client: &reqwest::Client,
        body: &ChatRequest<'_>,
    ) -> reqwest::RequestBuilder {
        let url = format!("{}/chat/completions", self.base_url);
        client
            .post(&url)
            // 请求级超时（与客户端级同值，取 max(1) 防"配 0 = 永不超时"的挂死形态）
            .timeout(std::time::Duration::from_secs(self.timeout_secs.max(1)))
            .bearer_auth(&self.api_key)
            .json(body)
    }

    pub fn new(base_url: &str, api_key: &str, model: &str, timeout_secs: u64) -> Self {
        // b144：裸 `Client::builder().build()` 的兜底是 `reqwest::Client::new()`——
        // 而 `new()` 内部就是 `builder().build().expect(...)`：**兜底路径自己会 panic**，
        // panic 的场景恰好是它要兜的那一个（宿主缺 `ca-certificates`，批八十一实测形状）。
        // 现在走 `outbound_client::build_with`：系统信任库失败 ⇒ 内嵌根证书；两路都失败 ⇒
        // `client = None`，请求期给可归因错误。超时仍**两处都挂**（客户端级 + 每请求级），
        // 因为原先 `.unwrap_or_default()` 给的是没有任何超时的客户端 ⇒ 上游挂住就整链无限等待
        // （本仓 fail-closed 取向禁止"取不到就换默认"）。
        let built = crate::common::outbound_client::build_with("ai", |b| {
            b.timeout(std::time::Duration::from_secs(timeout_secs.max(1)))
        });
        let (client, build_failure) = match built {
            Ok(c) => (Some(c), None),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    timeout_secs,
                    "AI provider HTTP 客户端构建失败（系统信任库与内嵌根证书两路都不通），AI 请求将逐次报错"
                );
                (None, Some(e))
            }
        };
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            timeout_secs,
            client,
            build_failure,
        }
    }
}

#[async_trait::async_trait]
impl AiProvider for OpenAiCompatibleProvider {
    async fn complete(&self, system_prompt: &str, user_prompt: &str) -> Result<String> {
        Ok(self
            .complete_detailed(system_prompt, user_prompt)
            .await?
            .text)
    }

    async fn complete_detailed(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionResult> {
        // b72（AGENTS #4）：LLM 出站遥测。本函数有 5 条失败出口（未配置 base_url/api_key、
        // 发送失败、非 2xx、解析失败、缺 choices 字段），故用 RAII 守卫保证"任何路径都记一次"。
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = ChatRequest {
            model: &self.model,
            messages: [
                ChatMessage {
                    role: "system",
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: user_prompt,
                },
            ],
            temperature: 0.1, // SQL 生成要确定性，压低随机性
            stream: None,
        };
        let resp = self
            .post_chat(&client, &body)
            .send()
            .await
            .context("LLM 请求发送失败")?;
        let status = resp.status();
        if !status.is_success() {
            // b145：先分岔再读体。旧写法在错误路径上已经把整个响应体拉进内存再丢弃
            // （provider 的 4xx 页面可以是大 HTML）。
            // 对外仍只给状态码——provider 错误体可能回显密钥/内部信息，这是 C.9 的既有取舍；
            // 但遮蔽后的摘要必须进服务端日志：运维不该只剩"HTTP 403"这一件事可看。
            let snippet =
                crate::common::outbound_error_body::read_error_body(resp, "ai:chat").await;
            tracing::warn!("LLM 服务返回异常状态 {status}，响应体摘要：{snippet}");
            anyhow::bail!("LLM 服务返回异常状态: {status}");
        }
        // 读失败必须上抛：旧写法折成空串后交给下一句的是"响应解析失败"，
        // 把"上游断开"报成了"上游给了坏 JSON"（同一族的第二个断面）
        let text = resp
            .text()
            .await
            .context("LLM 响应体读取失败（上游可能已断开连接）")?;
        let parsed: ChatResponse = serde_json::from_str(&text).context("LLM 响应解析失败")?;
        let content = parsed
            .choices
            .first()
            .and_then(|c| c.message.content.clone())
            .context("LLM 响应缺少 choices[0].message.content")?;
        let usage = parsed.usage.map(|u| TokenUsage {
            prompt_tokens: u.prompt_tokens.unwrap_or(0),
            completion_tokens: u.completion_tokens.unwrap_or(0),
            total_tokens: u.total_tokens.unwrap_or(0),
        });
        tel.succeeded();
        Ok(CompletionResult {
            text: content,
            usage,
        })
    }

    async fn complete_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionStream> {
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = ChatRequest {
            model: &self.model,
            messages: [
                ChatMessage {
                    role: "system",
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: user_prompt,
                },
            ],
            temperature: 0.1,
            stream: Some(true),
        };
        let resp = self
            .post_chat(&client, &body)
            .send()
            .await
            .context("LLM 流式请求发送失败")?;
        let status = resp.status();
        if !status.is_success() {
            let snippet =
                crate::common::outbound_error_body::read_error_body(resp, "ai:stream").await;
            tracing::warn!("LLM 流式服务返回异常状态 {status}，响应体摘要：{snippet}");
            anyhow::bail!("LLM 服务返回异常状态: {status}");
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        // 少数兼容端点忽略 `stream: true` 仍返回完整 JSON：读到什么就按什么解析，
        // 不把合法完整响应误报成 "SSE 解析失败"。
        if !content_type.contains("text/event-stream") {
            let text = resp
                .text()
                .await
                .context("LLM 流式响应体读取失败（上游可能已断开连接）")?;
            let parsed: ChatResponse =
                serde_json::from_str(&text).context("LLM 流式响应解析失败（非 SSE 完整响应）")?;
            let content = parsed
                .choices
                .first()
                .and_then(|c| c.message.content.clone())
                .context("LLM 响应缺少 choices[0].message.content")?;
            let usage = parsed.usage.map(|u| TokenUsage {
                prompt_tokens: u.prompt_tokens.unwrap_or(0),
                completion_tokens: u.completion_tokens.unwrap_or(0),
                total_tokens: u.total_tokens.unwrap_or(0),
            });
            tel.succeeded();
            let mut chunks: Vec<Result<CompletionChunk>> = vec![Ok(CompletionChunk::Text(content))];
            if let Some(usage) = usage {
                chunks.push(Ok(CompletionChunk::Usage(usage)));
            }
            return Ok(Box::pin(futures::stream::iter(chunks)));
        }
        Ok(openai_sse_stream(resp.bytes_stream(), tel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{ProdFile, Scan, prod_file};

    const FILE: &str = "src/ai/provider.rs";

    /// 把行集拼成"无空白"文本：`.build()` 与 `.unwrap_or_default()` 分行写也算同一句链式调用
    /// （真实缺陷形状就是分行的，逐行匹配看不见它）。
    fn unbounded_build_sites(lines: &[String]) -> usize {
        let joined: String = lines
            .iter()
            .flat_map(|l| l.chars().filter(|c| !c.is_whitespace()))
            .collect();
        let needle: String = concat!(".build()", ".unwrap_or_default()").to_string();
        joined.matches(&needle).count()
    }

    /// b89 项 E1：客户端构建失败不得退回"无超时默认客户端"，且必须有两处超时
    /// （客户端级 + 请求级）。这条锁的是**兜底路径的形状**，不是 happy path。
    #[test]
    fn provider_must_never_build_an_unbounded_http_client() {
        let ProdFile { lines, .. } = prod_file(FILE, &Scan::default());
        let bad = unbounded_build_sites(&lines);
        assert_eq!(
            bad, 0,
            "{FILE} 里出现 `.build().unwrap_or_default()`（{bad} 处）：构建失败时得到的是\
             **没有任何超时**的客户端，上游挂住就无限等待"
        );
        let text = lines.join("\n");
        let timeouts = text.matches(".timeout(").count();
        assert!(
            timeouts >= 2,
            "{FILE} 只数到 {timeouts} 处 `.timeout(`——客户端级与请求级必须各一处\
             （请求级是构建失败时的唯一兜底）"
        );
    }

    /// 判据自身双向：缺陷形状必须被抓、合规形状必须不抓（否则上一条测试等于没判）
    #[test]
    fn unbounded_build_detector_is_falsifiable() {
        let defect = vec![
            "client: reqwest::Client::builder()".to_string(),
            "    .timeout(d)".to_string(),
            "    .build()".to_string(),
            "    .unwrap_or_default(),".to_string(),
        ];
        assert_eq!(
            unbounded_build_sites(&defect),
            1,
            "分行写的链式调用必须被抓到（逐行匹配的写法在这里会漏）"
        );
        let ok = vec![
            "client: reqwest::Client::builder()".to_string(),
            "    .timeout(d)".to_string(),
            "    .build()".to_string(),
            "    .unwrap_or_else(|e| { tracing::error!(%e); reqwest::Client::new() }),".to_string(),
        ];
        assert_eq!(unbounded_build_sites(&ok), 0, "合规的响亮兜底不得误报");
    }

    // ==================== b702（R6-X2）SSE 流式解析与真实 HTTP 往返 ====================

    use futures::StreamExt;
    use std::convert::Infallible;

    /// 纯字节流解析：分片落在 JSON 中间、多字节 UTF-8 字符中间都能正确重组；
    /// usage 与 [DONE] 在末尾补发一次，不丢增量文本。
    #[tokio::test]
    async fn openai_sse_stream_reassembles_split_chunks_and_usage() {
        let payload = concat!(
            ": keep-alive\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"你好\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"，世界\"}}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":4,\"total_tokens\":11}}\n\n",
            "data: [DONE]\n\n"
        );
        let bytes = payload.as_bytes();
        // 每 3 字节切一刀：必然切开多字节 UTF-8 与 JSON 行
        let chunks: Vec<Vec<u8>> = bytes.chunks(3).map(|c| c.to_vec()).collect();
        let upstream = futures::stream::iter(
            chunks
                .into_iter()
                .map(Ok::<Vec<u8>, reqwest::Error>)
                .collect::<Vec<_>>(),
        );
        let tel = crate::observability::metrics::OutboundGuard::start("ai");
        let mut stream = openai_sse_stream(upstream, tel);
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("合法 SSE 分片不应报错") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        assert_eq!(text, "你好，世界");
        let usage = usage.expect("末尾 usage 必须被解析并产出");
        assert_eq!(usage.total_tokens, 11);
    }

    #[tokio::test]
    async fn openai_sse_stream_reports_malformed_and_upstream_error_events() {
        let malformed = futures::stream::iter(vec![Ok::<Vec<u8>, reqwest::Error>(
            b"data: {not-json}\n\n".to_vec(),
        )]);
        let mut stream = openai_sse_stream(
            malformed,
            crate::observability::metrics::OutboundGuard::start("ai"),
        );
        let err = stream
            .next()
            .await
            .expect("应产出一个错误项")
            .expect_err("畸形 JSON 必须报错");
        assert!(
            err.to_string().contains("LLM 流式响应解析失败"),
            "错误必须可归因: {err}"
        );

        let upstream_error = futures::stream::iter(vec![Ok::<Vec<u8>, reqwest::Error>(
            b"data: {\"error\":{\"message\":\"quota exceeded\"}}\n\n".to_vec(),
        )]);
        let mut stream = openai_sse_stream(
            upstream_error,
            crate::observability::metrics::OutboundGuard::start("ai"),
        );
        let err = stream
            .next()
            .await
            .expect("应产出一个错误项")
            .expect_err("上游 error 事件必须报错");
        assert!(
            err.to_string().contains("LLM 流式响应返回错误"),
            "不得把上游 error 当正常输出: {err}"
        );
    }

    #[tokio::test]
    async fn complete_stream_reads_openai_compatible_sse_endpoint() {
        use axum::response::sse::{Event, Sse};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(
                |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    assert_eq!(
                        body["stream"], true,
                        "流式请求必须向 OpenAI 兼容端点传 stream:true"
                    );
                    let chunks: Vec<Result<Event, Infallible>> = vec![
                        Ok(Event::default().data(
                            serde_json::json!({"choices":[{"delta":{"content":"SELECT "}}]})
                                .to_string(),
                        )),
                        Ok(Event::default().data(
                            serde_json::json!({"choices":[{"delta":{"content":"1"}}]}).to_string(),
                        )),
                        Ok(Event::default().data("[DONE]")),
                    ];
                    Sse::new(futures::stream::iter(chunks))
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = OpenAiCompatibleProvider::new(
            &format!("http://127.0.0.1:{}/v1", addr.port()),
            "test-key",
            "test-model",
            10,
        );
        let mut stream = provider
            .complete_stream("system", "question")
            .await
            .expect("发起流式请求");
        let mut text = String::new();
        while let Some(item) = stream.next().await {
            if let CompletionChunk::Text(delta) = item.expect("流式分片") {
                text.push_str(&delta);
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 1");
    }

    #[tokio::test]
    async fn complete_stream_falls_back_when_endpoint_returns_plain_json() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|| async {
                // 模拟忽略 stream:true、直接返回完整 JSON 的兼容端点
                axum::Json(serde_json::json!({
                    "choices": [{ "message": { "content": "SELECT 42" } }],
                    "usage": { "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5 }
                }))
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = OpenAiCompatibleProvider::new(
            &format!("http://127.0.0.1:{}/v1", addr.port()),
            "test-key",
            "test-model",
            10,
        );
        let mut stream = provider
            .complete_stream("system", "question")
            .await
            .expect("发起流式请求");
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("兼容回退分片") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 42");
        assert_eq!(usage.expect("usage").total_tokens, 5);
    }
}
