//! AI SSE 流式辅助：事件协议、流生命周期与并发许可绑定。
//!
//! 设计要点（b702 / R6-X2）：
//! - SSE 事件协议固定为 `stage` / `delta` / `result` / `error` 四类，编码逻辑集中在本模块，
//!   路由与单测共用同一份 `encode_stream_message`；
//! - 推理并发许可 [`InferencePermit`] 由 [`GuardedEventStream`] 持有：只要响应流还活着
//!   （包括等待上游 token 的空档）许可就不会归还；客户端断开或响应体结束时 `Drop`
//!   立即归还许可并置位取消信号，后台任务据此中止上游请求并做取消结算；
//! - 后台任务与响应流之间用有界 `mpsc` 传递事件（背压自然传导到上游读取速度），
//!   客户端断开后发送失败会让任务尽快退出。

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::response::sse::Event;
use futures::Stream;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use crate::ai::gate::InferencePermit;
use crate::ai::provider::estimate_tokens;

/// 流式进度阶段（前端按阶段 key 做本地化展示；服务端不传输文案）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiStreamStage {
    LoadingContext,
    Generating,
    Validating,
    Rewriting,
    Executing,
    Finalizing,
}

impl AiStreamStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LoadingContext => "loading_context",
            Self::Generating => "generating",
            Self::Validating => "validating",
            Self::Rewriting => "rewriting",
            Self::Executing => "executing",
            Self::Finalizing => "finalizing",
        }
    }
}

/// SSE 传输消息（服务层只发送 Stage/Delta；Result/Error 由 handler 任务发送）。
#[derive(Debug, Clone, PartialEq)]
pub enum AiStreamMessage {
    Stage(AiStreamStage),
    Delta {
        attempt: u8,
        text: String,
    },
    /// 终态成功：字段结构与 `/ai/chat` 的 `data` 完全一致（camelCase）。
    Result(Value),
    /// 终态失败：给前端展示的脱敏消息（不回传上游内部细节/密钥）。
    Error(String),
}

/// 把消息编码成 SSE 的 `(event 名, data 字符串)`。
///
/// JSON 序列化统一走 `serde_json`：多行文本会被转义成 `\n`，不会破坏 SSE 的
/// “空行分帧”边界（直接拼裸文本会把一条 delta 拆成两帧）。
pub fn encode_stream_message(message: &AiStreamMessage) -> (&'static str, String) {
    match message {
        AiStreamMessage::Stage(stage) => ("stage", json!({ "stage": stage.as_str() }).to_string()),
        AiStreamMessage::Delta { attempt, text } => (
            "delta",
            json!({ "attempt": attempt, "text": text }).to_string(),
        ),
        AiStreamMessage::Result(value) => ("result", value.to_string()),
        AiStreamMessage::Error(message) => ("error", json!({ "message": message }).to_string()),
    }
}

pub fn sse_event_for_message(message: &AiStreamMessage) -> Event {
    let (name, data) = encode_stream_message(message);
    Event::default().event(name).data(data)
}

/// 记录本轮流式请求已发生的提示词/增量文本，供客户端断开时做保守计费估算。
#[derive(Default)]
struct StreamProgress {
    system_prompt: String,
    /// attempt → 该次调用的用户提示词（首次生成 / 受控重写各一条）
    user_prompts: BTreeMap<u8, String>,
    /// attempt → 已收到的模型文本增量（重写时两轮分别累计）
    answers: BTreeMap<u8, String>,
}

/// 服务层向 SSE 事件通道发送事件的入口（clone 开销低）。
#[derive(Clone)]
pub struct AiStreamSink {
    tx: mpsc::Sender<AiStreamMessage>,
    progress: Arc<Mutex<StreamProgress>>,
}

impl AiStreamSink {
    pub fn new(tx: mpsc::Sender<AiStreamMessage>) -> Self {
        Self {
            tx,
            progress: Arc::new(Mutex::new(StreamProgress::default())),
        }
    }

    async fn send(&self, message: AiStreamMessage) -> anyhow::Result<()> {
        self.tx
            .send(message)
            .await
            .map_err(|_| anyhow::anyhow!("客户端连接已关闭"))
    }

    pub async fn stage(&self, stage: AiStreamStage) -> anyhow::Result<()> {
        self.send(AiStreamMessage::Stage(stage)).await
    }

    /// 记录该次尝试的提示词（用于断流时的保守 token 估算）。
    pub fn note_attempt(&self, attempt: u8, system_prompt: &str, user_prompt: &str) {
        let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if progress.system_prompt.is_empty() {
            progress.system_prompt = system_prompt.to_string();
        }
        progress
            .user_prompts
            .insert(attempt, user_prompt.to_string());
    }

    pub async fn delta(&self, attempt: u8, text: String) -> anyhow::Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        {
            let mut progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            progress.answers.entry(attempt).or_default().push_str(&text);
        }
        self.send(AiStreamMessage::Delta { attempt, text }).await
    }

    /// 与 [`crate::ai::service::AiService`] 正常结算口径一致的保守估算：
    /// system prompt 计一次 + 每次尝试的用户提示词 + 每次已收到的回答文本。
    pub fn estimate_accounted_tokens(&self) -> i64 {
        let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        let mut total = estimate_tokens(&progress.system_prompt);
        for prompt in progress.user_prompts.values() {
            total = total.saturating_add(estimate_tokens(prompt.trim()));
        }
        for answer in progress.answers.values() {
            total = total.saturating_add(estimate_tokens(answer));
        }
        total
    }
}

/// 流式请求结局的单一记账点：正常结束、失败、客户端断开三种终态只允许记录一次。
pub struct StreamLifecycle {
    endpoint: &'static str,
    started: Instant,
    finalized: AtomicBool,
}

impl StreamLifecycle {
    pub fn new(endpoint: &'static str, started: Instant) -> Self {
        Self {
            endpoint,
            started,
            finalized: AtomicBool::new(false),
        }
    }

    /// 原子收口；返回 `true` 表示本次调用完成了终态记录（后续再调用是 no-op）。
    pub fn finish(&self, outcome: &'static str) -> bool {
        if self
            .finalized
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        crate::observability::metrics::MetricsRegistry::global().record_ai_request(
            self.endpoint,
            outcome,
            self.started.elapsed().as_secs_f64(),
        );
        true
    }
}

/// 把响应流与推理许可/取消信号绑定在一起。
///
/// `Drop` 顺序：先置位取消信号（后台任务据此中止上游请求并做取消结算），
/// 再立即 `take()` 掉许可（不依赖后台任务何时被唤醒/调度）。
pub struct GuardedEventStream<S> {
    pin: std::pin::Pin<Box<S>>,
    permit: Option<InferencePermit>,
    cancel: watch::Sender<bool>,
    lifecycle: Arc<StreamLifecycle>,
}

impl<S> GuardedEventStream<S> {
    pub fn new(
        inner: S,
        permit: InferencePermit,
        cancel: watch::Sender<bool>,
        lifecycle: Arc<StreamLifecycle>,
    ) -> Self {
        Self {
            pin: Box::pin(inner),
            permit: Some(permit),
            cancel,
            lifecycle,
        }
    }
}

impl<S: Stream> Stream for GuardedEventStream<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.pin.as_mut().poll_next(cx)
    }
}

impl<S> Drop for GuardedEventStream<S> {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        self.lifecycle.finish("cancelled");
        drop(self.permit.take());
    }
}

/// 把事件通道转换为 SSE 事件流，并补上“任务异常消失时”的终止错误帧。
///
/// 正常路径下任务先发 `result` / `error` 终态，再关闭通道；只有任务被 panic/超时外层
/// 掐断（或未来某个分支忘记发终态）时才会走到 `None` 兜底——此时必须显式发一条
/// `error`，不能让前端把“半截流自然结束”误当成成功。
pub fn event_stream_from_receiver(
    rx: mpsc::Receiver<AiStreamMessage>,
    lifecycle: Arc<StreamLifecycle>,
    fallback_error: String,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    futures::stream::unfold(
        (rx, lifecycle, false, false),
        move |(mut rx, lifecycle, done, emitted_fallback)| {
            let fallback_error = fallback_error.clone();
            async move {
                if done {
                    return None;
                }
                match rx.recv().await {
                    Some(message) => {
                        let is_terminal = matches!(
                            message,
                            AiStreamMessage::Result(_) | AiStreamMessage::Error(_)
                        );
                        let event = sse_event_for_message(&message);
                        Some((Ok(event), (rx, lifecycle, is_terminal, emitted_fallback)))
                    }
                    None => {
                        if emitted_fallback {
                            return None;
                        }
                        lifecycle.finish("failed");
                        let event = sse_event_for_message(&AiStreamMessage::Error(fallback_error));
                        Some((Ok(event), (rx, lifecycle, true, true)))
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    #[test]
    fn message_encoding_keeps_event_names_and_multiline_text_safe() {
        let (name, data) =
            encode_stream_message(&AiStreamMessage::Stage(AiStreamStage::Generating));
        assert_eq!(name, "stage");
        let parsed: Value = serde_json::from_str(&data).expect("stage data 必须是合法 JSON");
        assert_eq!(parsed["stage"], "generating");

        let (name, data) = encode_stream_message(&AiStreamMessage::Delta {
            attempt: 1,
            text: "第一行\n第二行".to_string(),
        });
        assert_eq!(name, "delta");
        assert!(
            !data.contains('\n'),
            "data 内不得出现裸换行（会破坏 SSE 空行分帧）: {data}"
        );
        let parsed: Value = serde_json::from_str(&data).expect("delta data 必须是合法 JSON");
        assert_eq!(parsed["attempt"], 1);
        assert_eq!(parsed["text"], "第一行\n第二行");

        let (name, data) = encode_stream_message(&AiStreamMessage::Error("失败".to_string()));
        assert_eq!(name, "error");
        let parsed: Value = serde_json::from_str(&data).expect("error data 必须是合法 JSON");
        assert_eq!(parsed["message"], "失败");

        let (name, data) = encode_stream_message(&AiStreamMessage::Result(json!({
            "answer": "ok",
            "sql": "SELECT 1",
            "rows": [],
            "rowCount": 0
        })));
        assert_eq!(name, "result");
        let parsed: Value = serde_json::from_str(&data).expect("result data 必须是合法 JSON");
        assert_eq!(parsed["rowCount"], 0);
    }

    #[tokio::test]
    async fn stream_permit_is_held_for_lifetime_and_released_immediately_on_drop() {
        let gate = Arc::new(crate::ai::gate::InferenceGate::new(1));
        let permit = gate.try_admit().expect("首个许可应放行");
        assert!(gate.try_admit().is_none(), "占满后第二个请求必须被拒");

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let lifecycle = Arc::new(StreamLifecycle::new("chat_stream", Instant::now()));
        let inner = futures::stream::pending::<Result<Event, Infallible>>();
        let guarded = GuardedEventStream::new(inner, permit, cancel_tx, lifecycle);

        assert!(
            gate.try_admit().is_none(),
            "响应流存活期间（含等待上游 token 的空档）必须继续持有许可"
        );
        drop(guarded);
        assert!(
            gate.try_admit().is_some(),
            "客户端断开/响应流释放后许可必须立即可用"
        );
        assert!(
            *cancel_rx.borrow_and_update(),
            "流释放时必须置位取消信号，通知后台任务中止上游请求"
        );
    }

    #[tokio::test]
    async fn stream_permit_survives_terminal_event_until_body_drops() {
        let gate = Arc::new(crate::ai::gate::InferenceGate::new(1));
        let permit = gate.try_admit().expect("首个许可应放行");
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let lifecycle = Arc::new(StreamLifecycle::new("chat_stream", Instant::now()));
        let inner = futures::stream::iter(vec![Ok::<Event, Infallible>(sse_event_for_message(
            &AiStreamMessage::Result(json!({ "answer": "ok" })),
        ))]);
        let mut guarded = GuardedEventStream::new(inner, permit, cancel_tx, lifecycle);

        assert!(guarded.next().await.is_some(), "应产出终态事件");
        assert!(guarded.next().await.is_none(), "终态后流应结束");
        assert!(
            gate.try_admit().is_none(),
            "终态帧被消费后、响应体尚未释放前许可仍须持有（避免尾帧未写出就放新请求）"
        );
        drop(guarded);
        assert!(gate.try_admit().is_some(), "响应体释放后许可归还");
    }

    #[tokio::test]
    async fn channel_close_without_terminal_emits_error_frame_and_finalizes_failed() {
        let (tx, rx) = mpsc::channel(4);
        let lifecycle = Arc::new(StreamLifecycle::new("chat_stream", Instant::now()));
        let stream = event_stream_from_receiver(rx, lifecycle.clone(), "异常终止".to_string());
        drop(tx);

        let events: Vec<_> = stream.collect().await;
        assert_eq!(events.len(), 1, "通道无终态关闭必须补一帧 error");
        assert!(
            events[0].is_ok(),
            "补出的错误帧本身应为可正常序列化的 SSE 事件"
        );
        assert!(
            !lifecycle.finish("success"),
            "兜底终止已记录 failed 终态，不得被后续成功覆盖"
        );
    }

    #[tokio::test]
    async fn stream_sink_tracks_partial_progress_for_cancel_settlement() {
        let (tx, mut rx) = mpsc::channel(4);
        let sink = AiStreamSink::new(tx);
        sink.note_attempt(1, "system", "问题");
        sink.delta(1, "SELECT".to_string()).await.expect("发送增量");
        let estimated = sink.estimate_accounted_tokens();
        let expected =
            estimate_tokens("system") + estimate_tokens("问题") + estimate_tokens("SELECT");
        assert_eq!(estimated, expected, "断流估算必须覆盖提示词与已收到文本");
        assert!(rx.recv().await.is_some(), "增量事件必须送达通道");
        drop(rx);
        assert!(
            sink.delta(1, "more".to_string()).await.is_err(),
            "客户端断开后发送必须立刻失败，驱动任务收口"
        );
    }
}
