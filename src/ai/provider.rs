//! LLM Provider 抽象（NL2SQL 方案 X11：前端永不直连 provider，全部经后端代理）
//!
//! 支持三类真实协议：
//! - **OpenAI 兼容协议**（`provider = openai | custom`，`POST {base_url}/chat/completions`），
//!   覆盖 OpenAI / DeepSeek / 通义千问（DashScope 兼容模式）/ Ollama（/v1）/ vLLM 等；
//! - **Anthropic Messages API**（`provider = anthropic`，`POST {base_url}/messages`，
//!   `x-api-key` + `anthropic-version` 鉴权，system 顶层字段）；
//! - **Google Gemini generateContent API**（`provider = gemini`，
//!   `POST {base_url}/models/{model}:generateContent`，`x-goog-api-key` 鉴权）。
//!
//! R6-P：新增 provider 在 [`AiProviderKind`] 登记并由 [`build_provider`] 统一分派；
//! 连接测试与健康探活共用 `build_probe_request` / `build_reachability_request`（模块私有，
//! 由 `config_service` 与 `health_probes` 调用），路由与服务层零改动。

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

/// 受支持的原生协议族（R6-P）。
///
/// 配置里的 `provider` 取值是受控枚举：`openai`/`custom` 都走 OpenAI 兼容协议但保留
/// 各自的配置语义（`custom` 表示用户自建的兼容端点），`anthropic`、`gemini` 走各自
/// 原生协议。**未知取值一律拒绝（fail-closed）**——把未知值静默当成 OpenAI 兼容会
/// 把请求发到错误端点/错误鉴权头，错误信息还会伪装成上游 404。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProviderKind {
    OpenAiCompatible,
    Anthropic,
    Gemini,
}

/// 配置枚举的唯一归一化入口：返回写回配置的标准值。
pub fn normalize_provider(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "openai" => Some("openai"),
        "custom" => Some("custom"),
        "anthropic" => Some("anthropic"),
        "gemini" => Some("gemini"),
        _ => None,
    }
}

impl AiProviderKind {
    /// 解析配置里的 provider 值（大小写不敏感；只接受受控枚举）。
    pub fn parse(provider: &str) -> Option<Self> {
        match normalize_provider(provider)? {
            "openai" | "custom" => Some(Self::OpenAiCompatible),
            "anthropic" => Some(Self::Anthropic),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// 工厂层统一解析：把未知 provider 变成可归因错误。
pub fn parse_provider_kind(provider: &str) -> Result<AiProviderKind> {
    AiProviderKind::parse(provider).ok_or_else(|| {
        anyhow::anyhow!(
            "不支持的 AI provider: {}（支持 openai、custom、anthropic、gemini）",
            provider.trim()
        )
    })
}

/// 按配置构造真实 provider（`AiService` 与配置探活共用的唯一工厂）。
pub fn build_provider(
    provider: &str,
    base_url: &str,
    api_key: &str,
    model: &str,
    timeout_secs: u64,
) -> Result<Box<dyn AiProvider>> {
    let kind = parse_provider_kind(provider)?;
    Ok(match kind {
        AiProviderKind::OpenAiCompatible => Box::new(OpenAiCompatibleProvider::new(
            base_url,
            api_key,
            model,
            timeout_secs,
        )),
        AiProviderKind::Anthropic => Box::new(AnthropicProvider::new(
            base_url,
            api_key,
            model,
            timeout_secs,
        )),
        AiProviderKind::Gemini => {
            Box::new(GeminiProvider::new(base_url, api_key, model, timeout_secs))
        }
    })
}

const ANTHROPIC_VERSION: &str = "2023-06-01";
/// Anthropic Messages API 的 `max_tokens` 是必填字段；SQL 生成留足余量。
const ANTHROPIC_MAX_TOKENS: u32 = 2048;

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
    /// OpenAI 兼容/Anthropic/Gemini 三个 provider 均覆写本方法返回真实用量。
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
    /// 支持 SSE 的 provider 覆写本方法逐块读取上游增量；OpenAI 兼容、Anthropic、
    /// Gemini 三个 provider 均真实覆写。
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

fn parse_openai_data_line(raw: &[u8]) -> Result<SseLineAction> {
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

// ==================== Anthropic Messages API（R6-P） ====================

#[derive(Deserialize)]
struct AnthropicContentBlock {
    #[serde(rename = "type", default)]
    kind: String,
    text: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicUsage {
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
}

#[derive(Deserialize)]
struct AnthropicResponse {
    content: Vec<AnthropicContentBlock>,
    usage: Option<AnthropicUsage>,
}

#[derive(Deserialize)]
struct AnthropicResponseMessage {
    usage: Option<AnthropicUsage>,
}

#[derive(Deserialize)]
struct AnthropicDelta {
    #[serde(rename = "type", default)]
    kind: String,
    text: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicStreamEvent {
    #[serde(rename = "type", default)]
    kind: String,
    delta: Option<AnthropicDelta>,
    message: Option<AnthropicResponseMessage>,
    usage: Option<AnthropicUsage>,
    content_block: Option<AnthropicContentBlock>,
}

/// Anthropic 文本块提取：只拼接 `type == "text"` 的块，忽略 thinking/tool 块。
fn anthropic_extract_text(content: &[AnthropicContentBlock]) -> Result<String> {
    let mut out = String::new();
    let mut saw_text_block = false;
    for block in content {
        if block.kind == "text" {
            saw_text_block = true;
            if let Some(text) = block.text.as_deref() {
                out.push_str(text);
            }
        }
    }
    if !saw_text_block {
        anyhow::bail!("LLM 响应缺少 content 文本块");
    }
    Ok(out)
}

fn anthropic_usage(u: AnthropicUsage) -> TokenUsage {
    let prompt = u.input_tokens.unwrap_or(0).max(0);
    let completion = u.output_tokens.unwrap_or(0).max(0);
    TokenUsage {
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: prompt.saturating_add(completion),
    }
}

/// 流式事件里的 usage 是分次出现的（message_start 给 input、message_delta 给 output），
/// 单条事件只带自己那一半；total 由汇聚器在最终补发时按分项求和。
fn anthropic_stream_usage(u: AnthropicUsage) -> TokenUsage {
    TokenUsage {
        prompt_tokens: u.input_tokens.unwrap_or(0).max(0),
        completion_tokens: u.output_tokens.unwrap_or(0).max(0),
        total_tokens: 0,
    }
}

fn parse_anthropic_data_line(raw: &[u8]) -> Result<SseLineAction> {
    let line = std::str::from_utf8(raw).context("LLM 流式响应行不是合法 UTF-8")?;
    let line = line.trim_end_matches('\r');
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(':') || trimmed.starts_with("event:") {
        return Ok(SseLineAction::Ignore);
    }
    let Some(rest) = trimmed.strip_prefix("data:") else {
        return Ok(SseLineAction::Ignore);
    };
    let payload = rest.trim_start();
    if payload == "[DONE]" {
        return Ok(SseLineAction::Done);
    }
    let event: AnthropicStreamEvent =
        serde_json::from_str(payload).context("LLM 流式响应解析失败")?;
    match event.kind.as_str() {
        "error" => {
            tracing::warn!("LLM 流式响应返回错误事件（内容不回传客户端）");
            Ok(SseLineAction::UpstreamError)
        }
        "message_stop" => Ok(SseLineAction::Done),
        "content_block_delta" => {
            let text = event
                .delta
                .filter(|delta| delta.kind == "text_delta")
                .and_then(|delta| delta.text)
                .filter(|text| !text.is_empty());
            let usage = event.usage.map(anthropic_stream_usage);
            if text.is_none() && usage.is_none() {
                Ok(SseLineAction::Ignore)
            } else {
                Ok(SseLineAction::Event { text, usage })
            }
        }
        "content_block_start" => {
            let text = event
                .content_block
                .filter(|block| block.kind == "text")
                .and_then(|block| block.text)
                .filter(|text| !text.is_empty());
            if text.is_none() {
                Ok(SseLineAction::Ignore)
            } else {
                Ok(SseLineAction::Event { text, usage: None })
            }
        }
        "message_start" => {
            let usage = event
                .message
                .and_then(|message| message.usage)
                .map(anthropic_stream_usage);
            if usage.is_none() {
                Ok(SseLineAction::Ignore)
            } else {
                Ok(SseLineAction::Event { text: None, usage })
            }
        }
        "message_delta" => {
            let usage = event.usage.map(anthropic_stream_usage);
            if usage.is_none() {
                Ok(SseLineAction::Ignore)
            } else {
                Ok(SseLineAction::Event { text: None, usage })
            }
        }
        // ping / content_block_stop 等控制事件不产生文本
        _ => Ok(SseLineAction::Ignore),
    }
}

// ==================== Google Gemini API（R6-P） ====================

#[derive(Deserialize)]
struct GeminiPart {
    text: Option<String>,
    #[serde(default)]
    thought: bool,
}

#[derive(Deserialize)]
struct GeminiContent {
    #[serde(default)]
    parts: Vec<GeminiPart>,
}

#[derive(Deserialize)]
struct GeminiCandidate {
    content: Option<GeminiContent>,
}

#[derive(Deserialize)]
struct GeminiPromptFeedback {
    #[serde(rename = "blockReason")]
    block_reason: Option<String>,
}

#[derive(Deserialize)]
struct GeminiUsage {
    #[serde(rename = "promptTokenCount")]
    prompt_token_count: Option<i64>,
    #[serde(rename = "candidatesTokenCount")]
    candidates_token_count: Option<i64>,
    #[serde(rename = "thoughtsTokenCount")]
    thoughts_token_count: Option<i64>,
    #[serde(rename = "totalTokenCount")]
    total_token_count: Option<i64>,
}

#[derive(Deserialize)]
struct GeminiResponse {
    #[serde(default)]
    candidates: Vec<GeminiCandidate>,
    #[serde(rename = "usageMetadata")]
    usage_metadata: Option<GeminiUsage>,
    #[serde(rename = "promptFeedback")]
    prompt_feedback: Option<GeminiPromptFeedback>,
    error: Option<serde_json::Value>,
}

fn gemini_usage(u: GeminiUsage) -> TokenUsage {
    let prompt = u.prompt_token_count.unwrap_or(0).max(0);
    let completion = u
        .candidates_token_count
        .unwrap_or(0)
        .max(0)
        .saturating_add(u.thoughts_token_count.unwrap_or(0).max(0));
    let total = u.total_token_count.unwrap_or(0).max(0);
    TokenUsage {
        prompt_tokens: prompt,
        completion_tokens: completion,
        total_tokens: if total > 0 {
            total
        } else {
            prompt.saturating_add(completion)
        },
    }
}

/// 只取第一个 candidate 的非 thought 文本片段（思考内容不外传，与 OpenAI 忽略
/// `reasoning_content` 同口径）。
fn gemini_extract_text(candidates: &[GeminiCandidate]) -> Option<String> {
    let mut out = String::new();
    let mut saw_text = false;
    for part in candidates
        .first()
        .and_then(|candidate| candidate.content.as_ref())
        .into_iter()
        .flat_map(|content| content.parts.iter())
    {
        if part.thought {
            continue;
        }
        if let Some(text) = part.text.as_deref().filter(|text| !text.is_empty()) {
            saw_text = true;
            out.push_str(text);
        }
    }
    if saw_text { Some(out) } else { None }
}

fn gemini_block_reason(response: &GeminiResponse) -> bool {
    response
        .prompt_feedback
        .as_ref()
        .and_then(|feedback| feedback.block_reason.as_deref())
        .is_some_and(|reason| !reason.trim().is_empty())
}

fn parse_gemini_data_line(raw: &[u8]) -> Result<SseLineAction> {
    let line = std::str::from_utf8(raw).context("LLM 流式响应行不是合法 UTF-8")?;
    let line = line.trim_end_matches('\r');
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(':') || trimmed.starts_with("event:") {
        return Ok(SseLineAction::Ignore);
    }
    let Some(rest) = trimmed.strip_prefix("data:") else {
        return Ok(SseLineAction::Ignore);
    };
    let payload = rest.trim_start();
    if payload == "[DONE]" {
        return Ok(SseLineAction::Done);
    }
    let chunk: GeminiResponse = serde_json::from_str(payload).context("LLM 流式响应解析失败")?;
    if chunk.error.is_some() {
        tracing::warn!("LLM 流式响应返回错误事件（内容不回传客户端）");
        return Ok(SseLineAction::UpstreamError);
    }
    if gemini_block_reason(&chunk) {
        tracing::warn!("LLM 流式响应被上游安全策略阻断（细节不回传客户端）");
        return Ok(SseLineAction::UpstreamError);
    }
    let text = gemini_extract_text(&chunk.candidates);
    let usage = chunk.usage_metadata.map(gemini_usage);
    if text.is_none() && usage.is_none() {
        return Ok(SseLineAction::Ignore);
    }
    Ok(SseLineAction::Event { text, usage })
}

fn merge_usage(acc: &mut Option<TokenUsage>, incoming: TokenUsage) {
    let merged = acc.get_or_insert(TokenUsage::default());
    if incoming.prompt_tokens > 0 {
        merged.prompt_tokens = incoming.prompt_tokens;
    }
    if incoming.completion_tokens > 0 {
        merged.completion_tokens = incoming.completion_tokens;
    }
    if incoming.total_tokens > 0 {
        merged.total_tokens = incoming.total_tokens;
    }
}

/// 通用 SSE 字节流解析器：按字节找换行，保证跨 chunk 拆开的 UTF-8 字符不会被错误
/// 解码；各 provider 只提供自己的 `data:` 行解析函数（[`parse_openai_data_line`] /
/// [`parse_anthropic_data_line`] / [`parse_gemini_data_line`]）。`OutboundGuard`
/// 随流状态一起存活：只有干净读到完成事件或 EOF 才记成功，客户端断流/上游错误/
/// 解析失败都会在 Drop 时记 `error`。
fn sse_json_stream<S, B, F>(
    upstream: S,
    tel: crate::observability::metrics::OutboundGuard,
    parse_line: F,
) -> CompletionStream
where
    S: futures::Stream<Item = reqwest::Result<B>> + Send + 'static,
    B: AsRef<[u8]> + Send + 'static,
    F: Fn(&[u8]) -> Result<SseLineAction> + Send + Sync + 'static,
{
    struct SseState<S, F> {
        upstream: Pin<Box<S>>,
        buffer: Vec<u8>,
        usage: Option<TokenUsage>,
        eof: bool,
        done: bool,
        finished: bool,
        parse_line: F,
        tel: crate::observability::metrics::OutboundGuard,
    }
    let state = SseState {
        upstream: Box::pin(upstream),
        buffer: Vec::new(),
        usage: None,
        eof: false,
        done: false,
        finished: false,
        parse_line,
        tel,
    };
    let stream = futures::stream::unfold(state, |mut state| async move {
        loop {
            if state.finished {
                return None;
            }
            // 收到完成事件或上游 EOF 且残留行已处理完：先补发用量（若有），再干净收尾。
            if (state.done || state.eof) && state.buffer.is_empty() {
                if let Some(mut usage) = state.usage.take() {
                    if usage.total_tokens <= 0 {
                        usage.total_tokens = usage
                            .prompt_tokens
                            .max(0)
                            .saturating_add(usage.completion_tokens.max(0));
                    }
                    return Some((Ok(CompletionChunk::Usage(usage)), state));
                }
                state.tel.succeeded();
                return None;
            }
            if let Some(pos) = state.buffer.iter().position(|b| *b == b'\n') {
                let mut raw: Vec<u8> = state.buffer.drain(..=pos).collect();
                raw.pop();
                match (state.parse_line)(&raw) {
                    Ok(SseLineAction::Ignore) => continue,
                    Ok(SseLineAction::Done) => {
                        state.done = true;
                        state.buffer.clear();
                        continue;
                    }
                    Ok(SseLineAction::Event { text, usage }) => {
                        if let Some(usage) = usage {
                            merge_usage(&mut state.usage, usage);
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

fn openai_sse_stream<S, B>(
    upstream: S,
    tel: crate::observability::metrics::OutboundGuard,
) -> CompletionStream
where
    S: futures::Stream<Item = reqwest::Result<B>> + Send + 'static,
    B: AsRef<[u8]> + Send + 'static,
{
    sse_json_stream(upstream, tel, parse_openai_data_line)
}

/// 所有 provider 共用的出站客户端构造（R6-P 起单一构造点；`outbound_metrics_guard`
/// 按构造点登记，新增 provider 不得各自再建一个客户端）。
fn build_shared_client(timeout_secs: u64) -> (Option<reqwest::Client>, Option<String>) {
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
    match built {
        Ok(c) => (Some(c), None),
        Err(e) => {
            tracing::error!(
                error = %e,
                timeout_secs,
                "AI provider HTTP 客户端构建失败（系统信任库与内嵌根证书两路都不通），AI 请求将逐次报错"
            );
            (None, Some(e))
        }
    }
}

/// 统一的就绪校验：base_url/api_key/出站客户端任一缺失都在发请求前给出可归因错误。
fn ready_provider_client(
    client: &Option<reqwest::Client>,
    build_failure: Option<&str>,
    base_url: &str,
    api_key: &str,
) -> Result<reqwest::Client> {
    if base_url.is_empty() {
        anyhow::bail!("AI base_url 未配置（config [ai].base_url）");
    }
    if api_key.is_empty() {
        anyhow::bail!("AI api_key 未配置（建议通过环境变量 AI_API_KEY 注入）");
    }
    client.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "LLM 出站客户端不可用：{}",
            build_failure.unwrap_or("未知原因")
        )
    })
}

fn gemini_endpoint(base_url: &str, model: &str, stream: bool) -> Result<String> {
    let base = base_url.trim_end_matches('/');
    if base.is_empty() {
        anyhow::bail!("AI base_url 未配置（config [ai].base_url）");
    }
    let model = model.trim();
    let model = model.strip_prefix("models/").unwrap_or(model).trim();
    if model.is_empty() {
        anyhow::bail!("AI model 未配置（config [ai].model）");
    }
    let mut url = reqwest::Url::parse(base)
        .with_context(|| format!("AI base_url 不合法（provider=gemini）: {base}"))?;
    let action = if stream {
        "streamGenerateContent"
    } else {
        "generateContent"
    };
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("AI base_url 不能用于 Gemini 路径拼接: {base}"))?;
        segments
            .pop_if_empty()
            .push("models")
            .push(&format!("{model}:{action}"));
    }
    if stream {
        url.query_pairs_mut().append_pair("alt", "sse");
    }
    Ok(url.to_string())
}

/// 管理端"测试连接"的请求构造（唯一构造点；`config_service::probe` 直接 send）。
/// 三分支都发一次最小补全：验证 base_url、鉴权头、模型名与协议版本是否同时成立。
pub(crate) fn build_probe_request(
    kind: AiProviderKind,
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
    model: &str,
) -> Result<reqwest::RequestBuilder> {
    let base = base_url.trim_end_matches('/');
    match kind {
        AiProviderKind::OpenAiCompatible => Ok(client
            .post(format!("{base}/chat/completions"))
            .bearer_auth(api_key)
            .json(&serde_json::json!({
                "model": model,
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1
            }))),
        AiProviderKind::Anthropic => Ok(client
            .post(format!("{base}/messages"))
            .header("x-api-key", api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&serde_json::json!({
                "model": model,
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1
            }))),
        AiProviderKind::Gemini => Ok(client
            .post(gemini_endpoint(base_url, model, false)?)
            .header("x-goog-api-key", api_key)
            .json(&serde_json::json!({
                "contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                "generationConfig": {"maxOutputTokens": 1}
            }))),
    }
}

/// 健康探活的零 token 成本请求构造：统一 `GET {base_url}/models`，只按 provider
/// 切换鉴权头（OpenAI Bearer / Anthropic x-api-key + anthropic-version /
/// Gemini x-goog-api-key）。密钥只放请求头，不进 URL（避免代理/访问日志泄露）。
pub(crate) fn build_reachability_request(
    kind: AiProviderKind,
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
) -> Result<reqwest::RequestBuilder> {
    let base = base_url.trim_end_matches('/');
    if base.is_empty() {
        anyhow::bail!("AI base_url 未配置（config [ai].base_url）");
    }
    let url = format!("{base}/models");
    Ok(match kind {
        AiProviderKind::OpenAiCompatible => client.get(&url).bearer_auth(api_key),
        AiProviderKind::Anthropic => client
            .get(&url)
            .header("x-api-key", api_key)
            .header("anthropic-version", ANTHROPIC_VERSION),
        AiProviderKind::Gemini => client.get(&url).header("x-goog-api-key", api_key),
    })
}

impl OpenAiCompatibleProvider {
    fn ready_client(&self) -> Result<reqwest::Client> {
        ready_provider_client(
            &self.client,
            self.build_failure.as_deref(),
            &self.base_url,
            &self.api_key,
        )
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
        let (client, build_failure) = build_shared_client(timeout_secs);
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

// ==================== Anthropic Messages API provider（R6-P） ====================

#[derive(serde::Serialize)]
struct AnthropicRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    temperature: f32,
    system: &'a str,
    messages: [ChatMessage<'a>; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
}

pub struct AnthropicProvider {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub timeout_secs: u64,
    pub client: Option<reqwest::Client>,
    build_failure: Option<String>,
}

impl AnthropicProvider {
    pub fn new(base_url: &str, api_key: &str, model: &str, timeout_secs: u64) -> Self {
        let (client, build_failure) = build_shared_client(timeout_secs);
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            timeout_secs,
            client,
            build_failure,
        }
    }

    fn ready_client(&self) -> Result<reqwest::Client> {
        ready_provider_client(
            &self.client,
            self.build_failure.as_deref(),
            &self.base_url,
            &self.api_key,
        )
    }

    fn post_messages(
        &self,
        client: &reqwest::Client,
        body: &AnthropicRequest<'_>,
    ) -> reqwest::RequestBuilder {
        let url = format!("{}/messages", self.base_url);
        client
            .post(&url)
            .timeout(std::time::Duration::from_secs(self.timeout_secs.max(1)))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(body)
    }
}

fn anthropic_completion_from(parsed: AnthropicResponse) -> Result<CompletionResult> {
    let text = anthropic_extract_text(&parsed.content)?;
    Ok(CompletionResult {
        text,
        usage: parsed.usage.map(anthropic_usage),
    })
}

#[async_trait::async_trait]
impl AiProvider for AnthropicProvider {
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
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = AnthropicRequest {
            model: &self.model,
            max_tokens: ANTHROPIC_MAX_TOKENS,
            temperature: 0.1,
            system: system_prompt,
            messages: [ChatMessage {
                role: "user",
                content: user_prompt,
            }],
            stream: None,
        };
        let resp = self
            .post_messages(&client, &body)
            .send()
            .await
            .context("LLM 请求发送失败")?;
        let status = resp.status();
        if !status.is_success() {
            let snippet =
                crate::common::outbound_error_body::read_error_body(resp, "ai:chat").await;
            tracing::warn!("LLM 服务返回异常状态 {status}，响应体摘要：{snippet}");
            anyhow::bail!("LLM 服务返回异常状态: {status}");
        }
        let text = resp
            .text()
            .await
            .context("LLM 响应体读取失败（上游可能已断开连接）")?;
        let parsed: AnthropicResponse = serde_json::from_str(&text).context("LLM 响应解析失败")?;
        let result = anthropic_completion_from(parsed)?;
        tel.succeeded();
        Ok(result)
    }

    async fn complete_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionStream> {
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = AnthropicRequest {
            model: &self.model,
            max_tokens: ANTHROPIC_MAX_TOKENS,
            temperature: 0.1,
            system: system_prompt,
            messages: [ChatMessage {
                role: "user",
                content: user_prompt,
            }],
            stream: Some(true),
        };
        let resp = self
            .post_messages(&client, &body)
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
        if !content_type.contains("text/event-stream") {
            let text = resp
                .text()
                .await
                .context("LLM 流式响应体读取失败（上游可能已断开连接）")?;
            let parsed: AnthropicResponse =
                serde_json::from_str(&text).context("LLM 流式响应解析失败（非 SSE 完整响应）")?;
            let result = anthropic_completion_from(parsed)?;
            tel.succeeded();
            let mut chunks: Vec<Result<CompletionChunk>> =
                vec![Ok(CompletionChunk::Text(result.text))];
            if let Some(usage) = result.usage {
                chunks.push(Ok(CompletionChunk::Usage(usage)));
            }
            return Ok(Box::pin(futures::stream::iter(chunks)));
        }
        Ok(sse_json_stream(
            resp.bytes_stream(),
            tel,
            parse_anthropic_data_line,
        ))
    }
}

// ==================== Google Gemini generateContent provider（R6-P） ====================

#[derive(serde::Serialize)]
struct GeminiTextPartReq<'a> {
    text: &'a str,
}

#[derive(serde::Serialize)]
struct GeminiSystemInstruction<'a> {
    parts: [GeminiTextPartReq<'a>; 1],
}

#[derive(serde::Serialize)]
struct GeminiContentReq<'a> {
    role: &'a str,
    parts: [GeminiTextPartReq<'a>; 1],
}

#[derive(serde::Serialize)]
struct GeminiGenerationConfig {
    temperature: f32,
}

#[derive(serde::Serialize)]
struct GeminiRequest<'a> {
    #[serde(rename = "systemInstruction")]
    system_instruction: GeminiSystemInstruction<'a>,
    contents: [GeminiContentReq<'a>; 1],
    #[serde(rename = "generationConfig")]
    generation_config: GeminiGenerationConfig,
}

pub struct GeminiProvider {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub timeout_secs: u64,
    pub client: Option<reqwest::Client>,
    build_failure: Option<String>,
}

impl GeminiProvider {
    pub fn new(base_url: &str, api_key: &str, model: &str, timeout_secs: u64) -> Self {
        let (client, build_failure) = build_shared_client(timeout_secs);
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            timeout_secs,
            client,
            build_failure,
        }
    }

    fn ready_client(&self) -> Result<reqwest::Client> {
        ready_provider_client(
            &self.client,
            self.build_failure.as_deref(),
            &self.base_url,
            &self.api_key,
        )
    }

    fn post_generate(
        &self,
        client: &reqwest::Client,
        body: &GeminiRequest<'_>,
        stream: bool,
    ) -> Result<reqwest::RequestBuilder> {
        let url = gemini_endpoint(&self.base_url, &self.model, stream)?;
        Ok(client
            .post(url)
            .timeout(std::time::Duration::from_secs(self.timeout_secs.max(1)))
            .header("x-goog-api-key", &self.api_key)
            .json(body))
    }
}

fn gemini_completion_from(parsed: GeminiResponse) -> Result<CompletionResult> {
    if parsed.error.is_some() {
        tracing::warn!("Gemini 响应返回错误对象（内容不回传客户端）");
        anyhow::bail!("LLM 响应返回错误");
    }
    if gemini_block_reason(&parsed) {
        tracing::warn!("Gemini 响应被上游安全策略阻断（细节不回传客户端）");
        anyhow::bail!("LLM 响应被上游安全策略阻断");
    }
    let text = gemini_extract_text(&parsed.candidates)
        .context("LLM 响应缺少 candidates[0].content.parts 文本内容")?;
    Ok(CompletionResult {
        text,
        usage: parsed.usage_metadata.map(gemini_usage),
    })
}

fn gemini_stream_json_fallback(text: &str) -> Result<CompletionResult> {
    let value: serde_json::Value =
        serde_json::from_str(text).context("LLM 流式响应解析失败（非 SSE 完整响应）")?;
    let items: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(_) => vec![value],
        _ => anyhow::bail!("LLM 流式响应解析失败（非 SSE 完整响应）"),
    };
    let mut out = String::new();
    let mut saw_text = false;
    let mut usage = None;
    for item in items {
        let parsed: GeminiResponse =
            serde_json::from_value(item).context("LLM 流式响应解析失败（非 SSE 完整响应）")?;
        if parsed.error.is_some() {
            tracing::warn!("Gemini 流式响应返回错误对象（内容不回传客户端）");
            anyhow::bail!("LLM 流式响应返回错误");
        }
        if gemini_block_reason(&parsed) {
            tracing::warn!("Gemini 流式响应被上游安全策略阻断（细节不回传客户端）");
            anyhow::bail!("LLM 响应被上游安全策略阻断");
        }
        if let Some(delta) = gemini_extract_text(&parsed.candidates) {
            saw_text = true;
            out.push_str(&delta);
        }
        if let Some(u) = parsed.usage_metadata {
            usage = Some(gemini_usage(u));
        }
    }
    if !saw_text {
        anyhow::bail!("LLM 响应缺少 candidates[0].content.parts 文本内容");
    }
    Ok(CompletionResult { text: out, usage })
}

#[async_trait::async_trait]
impl AiProvider for GeminiProvider {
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
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = GeminiRequest {
            system_instruction: GeminiSystemInstruction {
                parts: [GeminiTextPartReq {
                    text: system_prompt,
                }],
            },
            contents: [GeminiContentReq {
                role: "user",
                parts: [GeminiTextPartReq { text: user_prompt }],
            }],
            generation_config: GeminiGenerationConfig { temperature: 0.1 },
        };
        let resp = self
            .post_generate(&client, &body, false)?
            .send()
            .await
            .context("LLM 请求发送失败")?;
        let status = resp.status();
        if !status.is_success() {
            let snippet =
                crate::common::outbound_error_body::read_error_body(resp, "ai:chat").await;
            tracing::warn!("LLM 服务返回异常状态 {status}，响应体摘要：{snippet}");
            anyhow::bail!("LLM 服务返回异常状态: {status}");
        }
        let text = resp
            .text()
            .await
            .context("LLM 响应体读取失败（上游可能已断开连接）")?;
        let parsed: GeminiResponse = serde_json::from_str(&text).context("LLM 响应解析失败")?;
        let result = gemini_completion_from(parsed)?;
        tel.succeeded();
        Ok(result)
    }

    async fn complete_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> Result<CompletionStream> {
        let mut tel = crate::observability::metrics::OutboundGuard::start("ai");
        let client = self.ready_client()?;
        let body = GeminiRequest {
            system_instruction: GeminiSystemInstruction {
                parts: [GeminiTextPartReq {
                    text: system_prompt,
                }],
            },
            contents: [GeminiContentReq {
                role: "user",
                parts: [GeminiTextPartReq { text: user_prompt }],
            }],
            generation_config: GeminiGenerationConfig { temperature: 0.1 },
        };
        let resp = self
            .post_generate(&client, &body, true)?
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
        if !content_type.contains("text/event-stream") {
            let text = resp
                .text()
                .await
                .context("LLM 流式响应体读取失败（上游可能已断开连接）")?;
            let result = gemini_stream_json_fallback(&text)?;
            tel.succeeded();
            let mut chunks: Vec<Result<CompletionChunk>> =
                vec![Ok(CompletionChunk::Text(result.text))];
            if let Some(usage) = result.usage {
                chunks.push(Ok(CompletionChunk::Usage(usage)));
            }
            return Ok(Box::pin(futures::stream::iter(chunks)));
        }
        Ok(sse_json_stream(
            resp.bytes_stream(),
            tel,
            parse_gemini_data_line,
        ))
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

    // ==================== b703（R6-P）原生 provider 协议与真实 HTTP 往返 ====================

    #[test]
    fn provider_kind_parse_is_fail_closed_enum() {
        assert_eq!(
            AiProviderKind::parse("openai"),
            Some(AiProviderKind::OpenAiCompatible)
        );
        assert_eq!(
            AiProviderKind::parse(" Custom "),
            Some(AiProviderKind::OpenAiCompatible)
        );
        assert_eq!(normalize_provider(" Custom "), Some("custom"));
        assert_eq!(
            AiProviderKind::parse("Anthropic"),
            Some(AiProviderKind::Anthropic)
        );
        assert_eq!(
            AiProviderKind::parse("gemini"),
            Some(AiProviderKind::Gemini)
        );
        assert_eq!(AiProviderKind::parse("deepseek"), None);
        assert_eq!(AiProviderKind::parse(""), None);
        let err = build_provider("deepseek", "https://example.com/v1", "key", "model", 10)
            .err()
            .expect("未知 provider 必须 fail-closed 拒绝");
        assert!(
            err.to_string().contains("不支持的 AI provider"),
            "拒绝文案应可归因: {err}"
        );
    }

    #[tokio::test]
    async fn anthropic_complete_detailed_uses_native_messages_protocol() {
        use axum::http::{HeaderMap, header};
        use axum::response::Json;
        use axum::routing::post;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/messages",
            post(
                |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(
                        headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                        Some("test-key")
                    );
                    assert_eq!(
                        headers
                            .get("anthropic-version")
                            .and_then(|v| v.to_str().ok()),
                        Some("2023-06-01")
                    );
                    assert!(
                        headers.get(header::AUTHORIZATION).is_none(),
                        "Anthropic 原生协议必须用 x-api-key，不得混用 Bearer"
                    );
                    assert_eq!(body["model"], "claude-test");
                    assert_eq!(body["system"], "system-prompt");
                    assert_eq!(body["messages"][0]["role"], "user");
                    assert_eq!(body["messages"][0]["content"], "question");
                    assert!(body["max_tokens"].as_u64().unwrap_or(0) >= 1);
                    assert!(
                        (body["temperature"].as_f64().unwrap_or(0.0) - 0.1).abs() < 1e-5,
                        "temperature 应传 0.1"
                    );
                    assert!(body.get("stream").is_none());
                    Json(serde_json::json!({
                        "content": [
                            {"type": "thinking", "thinking": "hidden"},
                            {"type": "text", "text": "SELECT "},
                            {"type": "text", "text": "1"}
                        ],
                        "usage": {"input_tokens": 12, "output_tokens": 4}
                    }))
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "anthropic",
            &format!("http://127.0.0.1:{}/v1", addr.port()),
            "test-key",
            "claude-test",
            10,
        )
        .expect("构造 Anthropic provider");
        let result = provider
            .complete_detailed("system-prompt", "question")
            .await
            .expect("Anthropic 请求");
        server.abort();
        assert_eq!(result.text, "SELECT 1");
        let usage = result.usage.expect("Anthropic usage");
        assert_eq!(usage.prompt_tokens, 12);
        assert_eq!(usage.completion_tokens, 4);
        assert_eq!(usage.total_tokens, 16);
    }

    #[tokio::test]
    async fn anthropic_complete_stream_reads_native_sse_text_and_usage() {
        use axum::http::header;
        use axum::response::Json;
        use axum::response::sse::{Event, Sse};
        use axum::routing::post;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/messages",
            post(
                |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(
                        headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                        Some("test-key")
                    );
                    assert_eq!(body["stream"], true, "Anthropic 流式请求必须传 stream:true");
                    let chunks: Vec<Result<Event, Infallible>> = vec![
                        Ok(Event::default().event("message_start").data(
                            serde_json::json!({
                                "type": "message_start",
                                "message": {"usage": {"input_tokens": 9, "output_tokens": 0}}
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().event("content_block_delta").data(
                            serde_json::json!({
                                "type": "content_block_delta",
                                "delta": {"type": "thinking_delta", "thinking": "hidden"}
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().event("content_block_delta").data(
                            serde_json::json!({
                                "type": "content_block_delta",
                                "delta": {"type": "text_delta", "text": "SELECT "}
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().event("content_block_delta").data(
                            serde_json::json!({
                                "type": "content_block_delta",
                                "delta": {"type": "text_delta", "text": "7"}
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().event("message_delta").data(
                            serde_json::json!({
                                "type": "message_delta",
                                "delta": {"stop_reason": "end_turn"},
                                "usage": {"output_tokens": 3}
                            })
                            .to_string(),
                        )),
                        Ok(Event::default()
                            .event("message_stop")
                            .data(serde_json::json!({"type": "message_stop"}).to_string())),
                    ];
                    let sse = Sse::new(futures::stream::iter(chunks));
                    ([(header::CONTENT_TYPE, "text/event-stream")], sse)
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "anthropic",
            &format!("http://127.0.0.1:{}/v1", addr.port()),
            "test-key",
            "claude-test",
            10,
        )
        .expect("构造 Anthropic provider");
        let mut stream = provider
            .complete_stream("system", "question")
            .await
            .expect("发起 Anthropic 流式请求");
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("Anthropic 流式分片") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 7");
        let usage = usage.expect("Anthropic 流式 usage 必须汇总 input/output");
        assert_eq!(usage.prompt_tokens, 9);
        assert_eq!(usage.completion_tokens, 3);
        assert_eq!(usage.total_tokens, 12);
    }

    #[tokio::test]
    async fn anthropic_stream_falls_back_to_plain_json() {
        use axum::routing::post;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = axum::Router::new().route(
            "/v1/messages",
            post(|| async {
                axum::Json(serde_json::json!({
                    "content": [{"type": "text", "text": "SELECT 8"}],
                    "usage": {"input_tokens": 2, "output_tokens": 1}
                }))
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "anthropic",
            &format!("http://127.0.0.1:{}/v1", addr.port()),
            "k",
            "m",
            10,
        )
        .expect("provider");
        let mut stream = provider.complete_stream("s", "q").await.expect("stream");
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("fallback chunk") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 8");
        assert_eq!(usage.expect("usage").total_tokens, 3);
    }

    #[tokio::test]
    async fn gemini_complete_detailed_uses_native_generate_content_protocol() {
        use axum::http::{HeaderMap, header};
        use axum::response::Json;
        use axum::routing::post;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1beta/models/gemini-test:generateContent",
            post(
                |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(
                        headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                        Some("gem-key")
                    );
                    assert!(
                        headers.get(header::AUTHORIZATION).is_none(),
                        "Gemini 原生协议必须用 x-goog-api-key，密钥不得进 URL 或 Bearer"
                    );
                    assert_eq!(
                        body["systemInstruction"]["parts"][0]["text"],
                        "system-prompt"
                    );
                    assert_eq!(body["contents"][0]["role"], "user");
                    assert_eq!(body["contents"][0]["parts"][0]["text"], "question");
                    assert!(
                        (body["generationConfig"]["temperature"]
                            .as_f64()
                            .unwrap_or(0.0)
                            - 0.1)
                            .abs()
                            < 1e-5
                    );
                    Json(serde_json::json!({
                        "candidates": [{
                            "content": {
                                "role": "model",
                                "parts": [
                                    {"text": "hidden", "thought": true},
                                    {"text": "SELECT "},
                                    {"text": "99"}
                                ]
                            }
                        }],
                        "usageMetadata": {
                            "promptTokenCount": 10,
                            "candidatesTokenCount": 3,
                            "thoughtsTokenCount": 2,
                            "totalTokenCount": 15
                        }
                    }))
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "gemini",
            &format!("http://127.0.0.1:{}/v1beta", addr.port()),
            "gem-key",
            "gemini-test",
            10,
        )
        .expect("构造 Gemini provider");
        let result = provider
            .complete_detailed("system-prompt", "question")
            .await
            .expect("Gemini 请求");
        server.abort();
        assert_eq!(result.text, "SELECT 99");
        let usage = result.usage.expect("Gemini usage");
        assert_eq!(usage.prompt_tokens, 10);
        assert_eq!(usage.completion_tokens, 5);
        assert_eq!(usage.total_tokens, 15);
    }

    #[tokio::test]
    async fn gemini_complete_stream_reads_native_sse_with_alt_sse_query() {
        use axum::extract::Query;
        use axum::http::HeaderMap;
        use axum::response::sse::{Event, Sse};
        use std::collections::HashMap;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1beta/models/gemini-test:streamGenerateContent",
            axum::routing::post(
                |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| async move {
                    assert_eq!(query.get("alt").map(String::as_str), Some("sse"));
                    assert_eq!(
                        headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                        Some("gem-key")
                    );
                    let chunks: Vec<Result<Event, Infallible>> = vec![
                        Ok(Event::default().data(
                            serde_json::json!({
                                "candidates": [{"content": {"parts": [{"text": "SELECT "}]}}]
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().data(
                            serde_json::json!({
                                "candidates": [{"content": {"parts": [
                                    {"text": "hidden", "thought": true},
                                    {"text": "5"}
                                ]}}],
                                "usageMetadata": {
                                    "promptTokenCount": 8,
                                    "candidatesTokenCount": 3,
                                    "totalTokenCount": 11
                                }
                            })
                            .to_string(),
                        )),
                    ];
                    Sse::new(futures::stream::iter(chunks))
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "gemini",
            &format!("http://127.0.0.1:{}/v1beta", addr.port()),
            "gem-key",
            "gemini-test",
            10,
        )
        .expect("构造 Gemini provider");
        let mut stream = provider
            .complete_stream("system", "question")
            .await
            .expect("发起 Gemini 流式请求");
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("Gemini 流式分片") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 5");
        let usage = usage.expect("Gemini 流式 usage");
        assert_eq!(usage.total_tokens, 11);
        assert_eq!(usage.prompt_tokens, 8);
        assert_eq!(usage.completion_tokens, 3);
    }

    #[tokio::test]
    async fn gemini_stream_accepts_json_array_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = axum::Router::new().route(
            "/v1beta/models/gemini-test:streamGenerateContent",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!([
                    {"candidates": [{"content": {"parts": [{"text": "SELECT "}]}}]},
                    {
                        "candidates": [{"content": {"parts": [{"text": "8"}]}}],
                        "usageMetadata": {
                            "promptTokenCount": 6,
                            "candidatesTokenCount": 3,
                            "totalTokenCount": 9
                        }
                    }
                ]))
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let provider = build_provider(
            "gemini",
            &format!("http://127.0.0.1:{}/v1beta", addr.port()),
            "gem-key",
            "gemini-test",
            10,
        )
        .expect("provider");
        let mut stream = provider.complete_stream("s", "q").await.expect("stream");
        let mut text = String::new();
        let mut usage = None;
        while let Some(item) = stream.next().await {
            match item.expect("fallback chunk") {
                CompletionChunk::Text(delta) => text.push_str(&delta),
                CompletionChunk::Usage(u) => usage = Some(u),
            }
        }
        server.abort();
        assert_eq!(text, "SELECT 8");
        assert_eq!(usage.expect("usage").total_tokens, 9);
    }

    #[test]
    fn native_stream_parsers_report_upstream_error_and_blocked_events() {
        let anth =
            br#"data: {"type":"error","error":{"type":"overloaded_error","message":"busy"}}"#;
        assert!(matches!(
            parse_anthropic_data_line(anth).expect("parse anthropic error"),
            SseLineAction::UpstreamError
        ));
        let gem_block = br#"data: {"promptFeedback":{"blockReason":"SAFETY"}}"#;
        assert!(matches!(
            parse_gemini_data_line(gem_block).expect("parse gemini block"),
            SseLineAction::UpstreamError
        ));
        let gem_error = br#"data: {"error":{"code":429,"message":"quota"}}"#;
        assert!(matches!(
            parse_gemini_data_line(gem_error).expect("parse gemini error"),
            SseLineAction::UpstreamError
        ));
        assert!(parse_gemini_data_line(b"data: {bad-json").is_err());
        assert!(matches!(
            parse_anthropic_data_line(b"event: ping").expect("event line ignored"),
            SseLineAction::Ignore
        ));
    }

    #[test]
    fn reachability_requests_use_provider_specific_auth_headers() {
        let client = reqwest::Client::new();

        let req = build_reachability_request(
            AiProviderKind::OpenAiCompatible,
            &client,
            "https://api.openai.com/v1/",
            "oa-key",
        )
        .expect("openai reachability")
        .build()
        .expect("openai request");
        assert_eq!(req.method(), reqwest::Method::GET);
        assert_eq!(req.url().as_str(), "https://api.openai.com/v1/models");
        assert_eq!(
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer oa-key")
        );

        let req = build_reachability_request(
            AiProviderKind::Anthropic,
            &client,
            "https://api.anthropic.com/v1/",
            "anth-key",
        )
        .expect("anthropic reachability")
        .build()
        .expect("anthropic request");
        assert_eq!(req.url().as_str(), "https://api.anthropic.com/v1/models");
        assert_eq!(
            req.headers().get("x-api-key").and_then(|v| v.to_str().ok()),
            Some("anth-key")
        );
        assert_eq!(
            req.headers()
                .get("anthropic-version")
                .and_then(|v| v.to_str().ok()),
            Some("2023-06-01")
        );
        assert!(req.headers().get("authorization").is_none());

        let req = build_reachability_request(
            AiProviderKind::Gemini,
            &client,
            "https://generativelanguage.googleapis.com/v1beta/",
            "gem-key",
        )
        .expect("gemini reachability")
        .build()
        .expect("gemini request");
        assert_eq!(
            req.url().as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models"
        );
        assert_eq!(
            req.headers()
                .get("x-goog-api-key")
                .and_then(|v| v.to_str().ok()),
            Some("gem-key")
        );
        assert!(!req.url().as_str().contains("gem-key"), "密钥不得进入 URL");
    }
}
