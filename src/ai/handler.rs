//! AI 助手 Handler（NL2SQL v4.1：三层开关 + PAT 拒绝 + 受控执行）
//!
//! - `POST /ai/chat`：`ai:chat` perm（fail-closed 权限映射）+ 能力位 `ai.copilot`
//!   + 平台层 `[ai].enabled` 三重校验；PAT 会话一律 403（v4.1-B2）。

use axum::{
    extract::{ConnectInfo, Query, State},
    http::HeaderMap,
    response::{
        IntoResponse, Response,
        sse::{KeepAlive, Sse},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use utoipa::ToSchema;

use crate::ai::FEATURE_AI_COPILOT;
use crate::ai::config_service;
use crate::ai::service::AiService;
use crate::ai::stream::{
    AiStreamMessage, AiStreamSink, AiStreamStage, GuardedEventStream, StreamLifecycle,
    event_stream_from_receiver,
};
use crate::common::i18n::pick_owned;
use crate::common::{AjaxResult, AppError, ValidatedJson};
use crate::config::settings::AiConfig;
use crate::middleware::auth::Operator;
use crate::state::AppState;
use crate::tr;

#[derive(Debug, Deserialize, garde::Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiChatDto {
    /// 自然语言问题（≤500 字）
    #[garde(length(chars, min = 1, max = 500))]
    pub question: String,
    /// b701（R6-X1）：多轮会话 ID（可选；缺省/空白 = 单轮模式，与旧客户端等价）
    #[garde(skip)]
    pub conversation_id: Option<String>,
}

/// AI 问数响应数据（b665：从裸 `Json<Value>` 收敛为具名 ToSchema VO，JSON 字段名保持不变）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiChatVo {
    pub answer: String,
    pub sql: String,
    pub tables: Vec<String>,
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    pub row_count: usize,
    pub token_usage: Option<crate::ai::provider::TokenUsage>,
    /// b701（R6-X1）：服务端确认的多轮会话 ID（单轮模式省略，保持旧响应形状）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

/// AI 历史重放响应数据（重放不返回 tokenUsage，保持既有前端契约）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiReplayVo {
    pub answer: String,
    pub sql: String,
    pub tables: Vec<String>,
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    pub row_count: usize,
}

/// R6-Q：管理端历史页用量统计聚合（与列表同一租户范围）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiHistoryUsageVo {
    pub total_requests: i64,
    pub success_requests: i64,
    pub failed_requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub avg_duration_ms: f64,
    pub today_requests: i64,
    pub today_tokens: i64,
}

impl From<crate::ai::service::AiHistoryUsageSummary> for AiHistoryUsageVo {
    fn from(s: crate::ai::service::AiHistoryUsageSummary) -> Self {
        Self {
            total_requests: s.total_requests,
            success_requests: s.success_requests,
            failed_requests: s.failed_requests,
            prompt_tokens: s.prompt_tokens,
            completion_tokens: s.completion_tokens,
            total_tokens: s.total_tokens,
            avg_duration_ms: s.avg_duration_ms,
            today_requests: s.today_requests,
            today_tokens: s.today_tokens,
        }
    }
}

/// AI 历史分页响应数据（items 的单行结构见 `ai::service::history_item`）。
///
/// `usage` 仅管理/平台视图返回（个人视图不聚合，保持既有响应形状不变）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiHistoryPageVo {
    pub items: Vec<Value>,
    pub total: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<AiHistoryUsageVo>,
}

/// 删除本人 AI 历史结果。
#[derive(Debug, Serialize, ToSchema)]
pub struct AiDeletedVo {
    pub deleted: bool,
}

/// 白名单表的一列。
#[derive(Debug, Serialize, ToSchema)]
pub struct AiTableColumnVo {
    pub name: String,
    #[serde(rename = "type")]
    pub data_type: String,
}

/// 白名单表 schema。
#[derive(Debug, Serialize, ToSchema)]
pub struct AiTableSchemaVo {
    pub table: String,
    pub columns: Vec<AiTableColumnVo>,
}

/// b72（AGENTS A.2 资源硬上限 + 背压）：占用一个推理许可。
///
/// 闸满 ⇒ 记 `stepby_outbound_requests_total{component="ai",outcome="rejected"}` + WARN + 429
/// （`error.ai.busy`）。`/ai/chat` 与 `/ai/replay` **共用本函数**，两条入口的背压口径不得分叉。
///
/// 上限取 `[ai].max_concurrency`（启动只读，改后需重启）：刻意不读 `sys.ai.*` 运行态热配置，
/// 否则会出现"管理端改了上限、闸门仍是首次建闸的值"的行为分裂（AGENTS C.7 配置归类明确）。
fn admit_inference(state: &AppState) -> Result<crate::ai::gate::InferencePermit, AppError> {
    let gate = crate::ai::gate::inference_gate(state.config.ai.max_concurrency);
    gate.try_admit().ok_or_else(|| {
        crate::observability::metrics::MetricsRegistry::global()
            .record_outbound("ai", "rejected", 0.0);
        tracing::warn!(
            limit = state.config.ai.max_concurrency,
            "AI 推理并发闸已满，请求被拒（429）"
        );
        let err = AppError::new(429, tr!("error.ai.busy"));
        match gate.retry_after_secs() {
            Some(secs) => err.with_retry_after(secs),
            None => err,
        }
    })
}

/// R6-Q：记录一次 AI 请求结局与耗时（chat/replay 共用，含早退拒绝路径）。
fn record_ai_request(endpoint: &'static str, outcome: &'static str, started: std::time::Instant) {
    crate::observability::metrics::MetricsRegistry::global().record_ai_request(
        endpoint,
        outcome,
        started.elapsed().as_secs_f64(),
    );
}

/// R6-Q：配额阻断 → 可读 429/503 错误 + 指标 outcome。
fn quota_block_to_error(block: crate::ai::quota::QuotaBlock) -> (AppError, &'static str) {
    use crate::ai::quota::{QuotaBlock, QuotaMetric, QuotaScope};
    match block {
        QuotaBlock::Unavailable => {
            tracing::error!("AI 配额共享态不可用，按 fail-closed 拒绝请求（503）");
            (
                AppError::new(503, tr!("error.ai.quota_unavailable")),
                "rejected_quota_unavailable",
            )
        }
        QuotaBlock::Exceeded {
            metric,
            scope,
            limit,
            retry_after_secs,
        } => {
            let outcome = match metric {
                QuotaMetric::Requests => "rejected_quota_requests",
                QuotaMetric::Tokens => "rejected_quota_tokens",
            };
            let msg = match (metric, scope) {
                (QuotaMetric::Requests, QuotaScope::User) => tr!(
                    "error.ai.quota_user_requests",
                    limit = limit,
                    retry_after = retry_after_secs
                ),
                (QuotaMetric::Requests, QuotaScope::Tenant) => tr!(
                    "error.ai.quota_tenant_requests",
                    limit = limit,
                    retry_after = retry_after_secs
                ),
                (QuotaMetric::Tokens, QuotaScope::User) => tr!(
                    "error.ai.quota_user_tokens",
                    limit = limit,
                    retry_after = retry_after_secs
                ),
                (QuotaMetric::Tokens, QuotaScope::Tenant) => tr!(
                    "error.ai.quota_tenant_tokens",
                    limit = limit,
                    retry_after = retry_after_secs
                ),
            };
            tracing::warn!(
                metric = ?metric,
                scope = ?scope,
                limit,
                retry_after_secs,
                "AI 日配额超限，请求被拒（429）"
            );
            (
                AppError::new(429, msg).with_retry_after(retry_after_secs),
                outcome,
            )
        }
    }
}

/// R6-Q：请求配额准入（token 预检 → 请求占位；`check_tokens=false` 用于不调 LLM 的重放）。
///
/// 顺序有意义：token 预检只读，失败时不消耗请求数；请求占位原子 +1 后判超限。
async fn enforce_ai_quota(
    state: &AppState,
    limits: &crate::ai::quota::AiQuotaLimits,
    tenant_id: i64,
    user_id: i64,
    check_tokens: bool,
) -> Result<(), (AppError, &'static str)> {
    if !limits.any_enabled() {
        return Ok(());
    }
    let quota = crate::ai::quota::AiQuotaService::new(state.store.as_ref());
    if check_tokens && let Err(block) = quota.check_tokens(tenant_id, user_id, limits).await {
        return Err(quota_block_to_error(block));
    }
    if let Err(block) = quota.reserve_request(tenant_id, user_id, limits).await {
        return Err(quota_block_to_error(block));
    }
    Ok(())
}

/// R6-Q：LLM 调用后的 token 结算（指标 + 配额扣减；响应已产生，扣减失败只 WARN 不 500）。
async fn settle_ai_tokens(
    state: &AppState,
    limits: &crate::ai::quota::AiQuotaLimits,
    tenant_id: i64,
    user_id: i64,
    token_usage: Option<crate::ai::provider::TokenUsage>,
    accounted_tokens: i64,
) {
    let metrics = crate::observability::metrics::MetricsRegistry::global();
    match token_usage {
        Some(u) if u.effective_total() > 0 => {
            metrics.record_ai_tokens(
                u.prompt_tokens.max(0),
                u.completion_tokens.max(0),
                u.effective_total(),
                0,
            );
        }
        _ if accounted_tokens > 0 => {
            // provider 未上报 usage（或只填了 0）：按服务层保守估算记 estimated 桶
            metrics.record_ai_tokens(0, 0, 0, accounted_tokens);
        }
        _ => {}
    }
    let tokens = accounted_tokens.max(0) as u64;
    if tokens > 0 {
        let quota = crate::ai::quota::AiQuotaService::new(state.store.as_ref());
        if quota
            .charge_tokens(tenant_id, user_id, limits, tokens)
            .await
            .is_err()
        {
            tracing::warn!("AI token 配额扣减失败（响应已返回；计数随自然日 TTL 自动清理）");
        }
    }
}

/// 当前调用者的字段级权限（M2）隐藏列：按 `FIELD_PERM_TABLES` 全量求值（新增受控表
/// 自动纳入，不需要逐个 handler 记得加），读取失败一律上抛（fail-closed，不放开隐藏列）。
async fn load_hidden_fields(
    state: &AppState,
    operator: &Operator,
) -> Result<HashMap<String, HashSet<String>>, AppError> {
    let uid = operator.user_id_i64()?;
    let tid = operator.tenant_id();
    let mut out = HashMap::new();
    for (table_key, _) in crate::service::sys_role_field_perm_service::FIELD_PERM_TABLES {
        let hidden = state
            .field_perm_service
            .hidden_fields(Some(uid), tid, table_key)
            .await?;
        if !hidden.is_empty() {
            out.insert((*table_key).to_string(), hidden);
        }
    }
    Ok(out)
}

/// 入口公共前置（平台开关/PAT/租户能力位/会话 ID 校验）：`/ai/chat` 与 `/ai/chat/stream`
/// 必须走同一份校验，避免两条入口的拒绝口径（403/400 文案、指标 outcome）漂开。
struct ChatBase {
    effective: AiConfig,
    tid: i64,
    uid: i64,
    conversation_id: String,
    started: std::time::Instant,
}

async fn prepare_chat_base(
    state: &AppState,
    operator: &Operator,
    raw_conversation_id: Option<&str>,
    endpoint: &'static str,
) -> Result<ChatBase, AppError> {
    let started = std::time::Instant::now();
    // 1. 平台层开关（§5.39 AI-01：运行时有效配置 sys.ai.* 覆盖 config.toml）
    let effective = state.ai_config_service.get_effective().await?;
    if !effective.enabled {
        record_ai_request(endpoint, "rejected_disabled", started);
        return Err(AppError::forbidden(&tr!("error.ai.disabled")));
    }
    // 2. PAT 会话拒绝（v4.1-B2：AI 面板仅对交互式会话开放）
    if operator.is_pat() {
        record_ai_request(endpoint, "rejected_pat", started);
        return Err(AppError::forbidden(&tr!("error.ai.pat_forbidden")));
    }
    // 3. 租户层能力位 ai.copilot（平台租户恒 on——平台层开关已单独校验；租户 fail-closed）
    let tid = operator.tenant_id();
    let fs = state.tenant_service.tenant_features(tid).await?;
    if tid != 0 && !fs.is_on(FEATURE_AI_COPILOT) {
        record_ai_request(endpoint, "rejected_capability", started);
        return Err(AppError::forbidden(&tr!("error.ai.capability_off")));
    }
    // 4. 角色层：ai:chat 由 permission_middleware fail-closed 校验（路由映射已登记）。
    let uid = operator.user_id_i64()?;
    // 4.1 b701（R6-X1）：会话 ID 校验放在推理闸/配额之前——非法参数不得消耗配额或占用许可
    let conversation_id = match crate::ai::service::normalize_conversation_id(raw_conversation_id) {
        Ok(id) => id,
        Err(_) => {
            return Err(AppError::bad_request(&pick_owned(
                "conversationId 仅允许字母、数字、-、_，且最长 64 个字符".to_string(),
                "conversationId allows only letters, digits, - and _ (max 64 chars)".to_string(),
            )));
        }
    };
    Ok(ChatBase {
        effective,
        tid,
        uid,
        conversation_id,
        started,
    })
}

/// 推理闸之后的后置准备（配额/隐藏列/语义层/服务装配）：两入口共用，不重复写口径。
struct PreparedChat {
    base: ChatBase,
    limits: crate::ai::quota::AiQuotaLimits,
    service: AiService,
    inference_permit: crate::ai::gate::InferencePermit,
}

async fn prepare_chat_after_gate(
    state: &AppState,
    operator: &Operator,
    base: ChatBase,
    inference_permit: crate::ai::gate::InferencePermit,
    endpoint: &'static str,
) -> Result<PreparedChat, AppError> {
    // R6-Q：token 预检 + 请求数原子占位（限额全 0 时零共享态访问）
    let limits = crate::ai::quota::AiQuotaLimits::from(&base.effective);
    if let Err((e, outcome)) = enforce_ai_quota(state, &limits, base.tid, base.uid, true).await {
        record_ai_request(endpoint, outcome, base.started);
        return Err(e);
    }
    let hidden = match load_hidden_fields(state, operator).await {
        Ok(h) => h,
        Err(e) => {
            record_ai_request(endpoint, "failed", base.started);
            return Err(e);
        }
    };
    let semantic = match state.ai_config_service.semantic_config().await {
        Ok(s) => s,
        Err(e) => {
            record_ai_request(endpoint, "failed", base.started);
            return Err(e.into());
        }
    };
    let service = AiService::new(state.db.clone(), base.effective.clone())
        .with_hidden_fields(hidden)
        .with_semantic_config(semantic);
    Ok(PreparedChat {
        base,
        limits,
        service,
        inference_permit,
    })
}

/// AI-02 失败留痕（异步，不阻塞响应；写入失败只由 `spawn_tracked` 记背景指标）。
fn spawn_ai_failure_history(
    state: &AppState,
    effective: &AiConfig,
    tid: i64,
    uid: i64,
    conversation_id: &str,
    question: &str,
    started: std::time::Instant,
    error_message: String,
    token_usage: Option<crate::ai::provider::TokenUsage>,
) {
    let db = state.db.clone();
    let eff = effective.clone();
    let q = question.to_string();
    let cid = conversation_id.to_string();
    crate::common::background::spawn_tracked(
        "ai_save_history",
        crate::common::background::LIGHT_DB_BUDGET,
        Some(crate::observability::metrics::MetricsRegistry::global()),
        async move {
            let svc = AiService::new(db, eff);
            svc.save_history(
                tid,
                uid,
                &cid,
                &q,
                "",
                &[],
                &[],
                0,
                started.elapsed().as_millis(),
                false,
                Some(&error_message),
                token_usage,
            )
            .await;
        },
    );
}

/// 流式任务的完整上下文（避免 10+ 参数散落；也便于单测直接构造）。
struct ChatStreamTask {
    state: Arc<AppState>,
    service: AiService,
    effective: AiConfig,
    limits: crate::ai::quota::AiQuotaLimits,
    tid: i64,
    uid: i64,
    conversation_id: String,
    question: String,
    started: std::time::Instant,
    tx: mpsc::Sender<AiStreamMessage>,
    sink: AiStreamSink,
    cancel_rx: watch::Receiver<bool>,
    lifecycle: Arc<StreamLifecycle>,
    error_prefix: String,
}

/// 等待客户端断开信号；取消发送端被 drop 也按取消处理（宁可保守收口，不留悬挂任务）。
async fn wait_for_stream_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn finalize_cancelled_stream(task: &ChatStreamTask) {
    task.lifecycle.finish("cancelled");
    let estimated = task.sink.estimate_accounted_tokens();
    settle_ai_tokens(
        &task.state,
        &task.limits,
        task.tid,
        task.uid,
        None,
        estimated,
    )
    .await;
    spawn_ai_failure_history(
        &task.state,
        &task.effective,
        task.tid,
        task.uid,
        &task.conversation_id,
        &task.question,
        task.started,
        "客户端已断开连接（流式请求已取消）".to_string(),
        None,
    );
}

async fn run_chat_stream_task(task: ChatStreamTask) {
    let mut cancel_rx = task.cancel_rx.clone();
    let result = {
        let chat_future = task.service.chat_with_conversation_stream(
            &task.question,
            task.tid,
            task.uid,
            &task.conversation_id,
            task.sink.clone(),
        );
        tokio::pin!(chat_future);
        tokio::select! {
            res = &mut chat_future => res,
            _ = wait_for_stream_cancel(&mut cancel_rx) => {
                finalize_cancelled_stream(&task).await;
                return;
            }
        }
    };
    if *cancel_rx.borrow() && result.is_err() {
        finalize_cancelled_stream(&task).await;
        return;
    }
    match result {
        Ok(outcome) => {
            // 终态一确定就先收口指标：此后即使客户端断开，也不应把已完成的推理记成 cancelled。
            task.lifecycle.finish("success");
            settle_ai_tokens(
                &task.state,
                &task.limits,
                task.tid,
                task.uid,
                outcome.token_usage,
                outcome.accounted_tokens,
            )
            .await;
            let _ = task.sink.stage(AiStreamStage::Finalizing).await;
            task.service
                .save_history(
                    task.tid,
                    task.uid,
                    &task.conversation_id,
                    &task.question,
                    &outcome.sql,
                    &outcome.tables,
                    &outcome.columns,
                    outcome.rows.len(),
                    task.started.elapsed().as_millis(),
                    true,
                    None,
                    outcome.token_usage,
                )
                .await;
            let row_count = outcome.rows.len();
            let vo = AiChatVo {
                answer: outcome.answer,
                sql: outcome.sql,
                tables: outcome.tables,
                columns: outcome.columns,
                rows: outcome.rows,
                row_count,
                token_usage: outcome.token_usage,
                conversation_id: if task.conversation_id.is_empty() {
                    None
                } else {
                    Some(task.conversation_id.clone())
                },
            };
            let payload = match serde_json::to_value(&vo) {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(error = %error, "AI 流式结果序列化失败");
                    Value::Null
                }
            };
            let _ = task.tx.send(AiStreamMessage::Result(payload)).await;
        }
        Err(failure) => {
            task.lifecycle.finish("failed");
            settle_ai_tokens(
                &task.state,
                &task.limits,
                task.tid,
                task.uid,
                failure.token_usage,
                failure.accounted_tokens,
            )
            .await;
            let emsg = failure.error.to_string();
            spawn_ai_failure_history(
                &task.state,
                &task.effective,
                task.tid,
                task.uid,
                &task.conversation_id,
                &task.question,
                task.started,
                emsg.clone(),
                failure.token_usage,
            );
            let _ = task
                .tx
                .send(AiStreamMessage::Error(format!(
                    "{}: {}",
                    task.error_prefix, emsg
                )))
                .await;
        }
    }
}

/// 问数链路在 LLM/SQL 阶段之外的固定余量（秒）：覆盖上下文/语义层加载、权限规则求值、
/// 配额结算与历史落库。与中间件长任务档的 60s 余量相互独立，不替代它。
pub(crate) const AI_CHAT_SLACK_SECS: u64 = 30;

/// 问数链路最坏阶段预算（秒）：首次 LLM + 受控重写 LLM + 受控 SQL 执行共 3 段，
/// 每段都独立受 `timeout_secs` 约束，再叠加固定余量。
///
/// b704 修正：旧公式只计 `2 * timeout + 30`，漏掉同样独立的 SQL 执行预算，
/// 默认 30s 配置下最坏 2×30 + 30（SQL）+ DB 权限读取 > 90s，外层追踪会提前中止
/// 仍在正常执行的请求并跳过终态结算/落库；流式与非流式都按同一口径计算。
pub(crate) fn chat_stage_budget_secs(timeout_secs: u64) -> u64 {
    timeout_secs
        .max(1)
        .saturating_mul(3)
        .saturating_add(AI_CHAT_SLACK_SECS)
}

fn chat_stream_budget(effective: &AiConfig) -> std::time::Duration {
    std::time::Duration::from_secs(chat_stage_budget_secs(effective.timeout_secs))
}

/// POST /ai/chat —— 自然语言问数据
#[utoipa::path(
    post,
    path = "/ai/chat",
    request_body = AiChatDto,
    responses(
        (status = 200, description = "问数结果（含 rows/rowCount/tokenUsage）", body = AjaxResult<AiChatVo>),
        (status = 400, description = "问题为空或超长"),
        (status = 403, description = "AI 未启用、租户能力位关闭或 PAT 会话被拒"),
        (status = 429, description = "推理并发闸已满或租户/用户日请求数/token 配额超限（Retry-After 给出重试秒数）"),
        (status = 500, description = "服务器错误"),
        (status = 503, description = "AI 配额共享态不可用（fail-closed）"),
    ),
    tag = "ai"
)]
pub async fn chat(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<AiChatDto>,
) -> Result<AjaxResult<AiChatVo>, AppError> {
    let base = prepare_chat_base(&state, &operator, dto.conversation_id.as_deref(), "chat").await?;
    // 4.5 b72（AGENTS A.2）：推理并发闸，闸满立即 429（口径见 [`admit_inference`]）
    let inference_permit = match admit_inference(&state) {
        Ok(p) => p,
        Err(e) => {
            record_ai_request("chat", "rejected_busy", base.started);
            return Err(e);
        }
    };
    let prepared =
        prepare_chat_after_gate(&state, &operator, base, inference_permit, "chat").await?;
    let PreparedChat {
        base,
        limits,
        service,
        inference_permit: _,
    } = prepared;
    let ChatBase {
        effective,
        tid,
        uid,
        conversation_id,
        started,
    } = base;
    // AI-02：成功/失败都留痕（spawn 不阻塞响应；写入失败仅日志）
    // b348：失败分支携带 LLM 已消耗的 token 用量（守卫拒绝时计费已发生，
    // 此前 usage 随 Err 丢弃 ⇒ 失败留痕三列 NULL，失败流量成本观测整体失真）
    let outcome = match service
        .chat_with_conversation(&dto.question, tid, uid, &conversation_id)
        .await
    {
        Ok(o) => o,
        Err(failure) => {
            settle_ai_tokens(
                &state,
                &limits,
                tid,
                uid,
                failure.token_usage,
                failure.accounted_tokens,
            )
            .await;
            record_ai_request("chat", "failed", started);
            spawn_ai_failure_history(
                &state,
                &effective,
                tid,
                uid,
                &conversation_id,
                &dto.question,
                started,
                failure.error.to_string(),
                failure.token_usage,
            );
            return Err(AppError::bad_request(&pick_owned(
                format!("AI 查询失败: {}", failure.error),
                format!("AI query failed: {}", failure.error),
            )));
        }
    };
    settle_ai_tokens(
        &state,
        &limits,
        tid,
        uid,
        outcome.token_usage,
        outcome.accounted_tokens,
    )
    .await;
    record_ai_request("chat", "success", started);
    // b701（R6-X1）：成功历史改为**等待写入**后再响应——多轮下一轮依赖本轮成功历史作为
    // 上下文，原先后台 spawn 存在「下一轮已到、上一轮尚未落库」的竞态（首轮追问丢上下文）。
    // 写入失败仍只记日志不改变成功响应（与 save_history 既有语义一致）。
    service
        .save_history(
            tid,
            uid,
            &conversation_id,
            &dto.question,
            &outcome.sql,
            &outcome.tables,
            &outcome.columns,
            outcome.rows.len(),
            started.elapsed().as_millis(),
            true,
            None,
            outcome.token_usage,
        )
        .await;

    let row_count = outcome.rows.len();
    Ok(AjaxResult::success_with_msg(
        "ok",
        AiChatVo {
            answer: outcome.answer,
            sql: outcome.sql,
            tables: outcome.tables,
            columns: outcome.columns,
            rows: outcome.rows,
            row_count,
            token_usage: outcome.token_usage,
            conversation_id: if conversation_id.is_empty() {
                None
            } else {
                Some(conversation_id)
            },
        },
    ))
}

/// POST /ai/chat/stream —— 自然语言问数据（SSE 流式版，b702 / R6-X2）
///
/// 协议：`text/event-stream`；事件 `stage`（进度阶段）/ `delta`（模型文本增量，
/// `attempt` 区分首次与受控重写）/ `result`（终态完整 `AiChatVo`）/ `error`（终态脱敏错误）。
/// 入口前的平台开关/PAT/租户能力位/会话 ID/推理闸/配额/隐藏列/语义层与 `/ai/chat`
/// 共用同一份前置函数，任何一项拒绝都在建立 SSE 之前返回普通 JSON 错误响应。
#[utoipa::path(
    post,
    path = "/ai/chat/stream",
    request_body = AiChatDto,
    responses(
        (status = 200, description = "SSE 事件流（stage/delta/result/error）；终态 result 的 data 与 /ai/chat 的 data 同构", content_type = "text/event-stream"),
        (status = 400, description = "问题为空或超长"),
        (status = 403, description = "AI 未启用、租户能力位关闭或 PAT 会话被拒"),
        (status = 429, description = "推理并发闸已满或租户/用户日请求数/token 配额超限（Retry-After 给出重试秒数）"),
        (status = 500, description = "服务器错误"),
        (status = 503, description = "AI 配额共享态不可用（fail-closed）"),
    ),
    tag = "ai"
)]
pub async fn chat_stream(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<AiChatDto>,
) -> Result<Response, AppError> {
    let base = prepare_chat_base(
        &state,
        &operator,
        dto.conversation_id.as_deref(),
        "chat_stream",
    )
    .await?;
    let inference_permit = match admit_inference(&state) {
        Ok(p) => p,
        Err(e) => {
            record_ai_request("chat_stream", "rejected_busy", base.started);
            return Err(e);
        }
    };
    let prepared =
        prepare_chat_after_gate(&state, &operator, base, inference_permit, "chat_stream").await?;
    let PreparedChat {
        base,
        limits,
        service,
        inference_permit,
    } = prepared;
    let ChatBase {
        effective,
        tid,
        uid,
        conversation_id,
        started,
    } = base;

    let (tx, rx) = mpsc::channel::<AiStreamMessage>(64);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let lifecycle = Arc::new(StreamLifecycle::new("chat_stream", started));
    let sink = AiStreamSink::new(tx.clone());
    let error_prefix = pick_owned("AI 查询失败".to_string(), "AI query failed".to_string());
    let fallback_error = pick_owned(
        "AI 流式响应异常终止".to_string(),
        "AI streaming response terminated unexpectedly".to_string(),
    );
    let task = ChatStreamTask {
        state: state.clone(),
        service,
        effective: effective.clone(),
        limits,
        tid,
        uid,
        conversation_id,
        question: dto.question,
        started,
        tx,
        sink,
        cancel_rx,
        lifecycle: lifecycle.clone(),
        error_prefix,
    };
    crate::common::background::spawn_tracked(
        "ai_chat_stream",
        chat_stream_budget(&effective),
        Some(crate::observability::metrics::MetricsRegistry::global()),
        run_chat_stream_task(task),
    );

    let events = event_stream_from_receiver(rx, lifecycle.clone(), fallback_error);
    let guarded = GuardedEventStream::new(events, inference_permit, cancel_tx, lifecycle);
    let response = Sse::new(guarded)
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)))
        .into_response();
    Ok(response)
}

/// GET /ai/tables —— 白名单表 schema（供前端展示"可查询范围"）
#[utoipa::path(
    get,
    path = "/ai/tables",
    responses(
        (status = 200, description = "白名单表与列结构", body = AjaxResult<Vec<AiTableSchemaVo>>),
        (status = 403, description = "AI 未启用或 PAT 会话被拒"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn tables(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<AiTableSchemaVo>>, AppError> {
    let effective = state.ai_config_service.get_effective().await?;
    if !effective.enabled {
        return Err(AppError::forbidden(&tr!("error.ai.disabled")));
    }
    if operator.is_pat() {
        return Err(AppError::forbidden(&tr!("error.ai.pat_forbidden")));
    }
    let hidden = load_hidden_fields(&state, &operator).await?;
    let service = AiService::new(state.db.clone(), effective).with_hidden_fields(hidden);
    let schema = service.build_schema().await?;
    let data = schema
        .into_iter()
        .map(|t| AiTableSchemaVo {
            table: t.name,
            columns: t
                .columns
                .into_iter()
                .map(|(name, data_type)| AiTableColumnVo { name, data_type })
                .collect(),
        })
        .collect();
    Ok(AjaxResult::success(data))
}

// ==================== AI-01：运行时配置管理（§5.39，平台专属） ====================

/// 平台操作者门控（非平台租户一律 403）
fn ensure_platform(operator: &Operator) -> Result<(), AppError> {
    if operator.tenant_id() != 0 {
        return Err(AppError::forbidden(&tr!("error.common.forbidden")));
    }
    Ok(())
}

/// GET /system/aiConfig —— 读有效配置（api_key 掩码回显，永不返回明文）
#[utoipa::path(
    get,
    path = "/system/aiConfig",
    responses(
        (status = 200, description = "AI 有效配置（api_key 掩码回显）", body = AjaxResult<config_service::AiConfigMaskedVo>),
        (status = 403, description = "仅平台租户可访问"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn get_config(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<config_service::AiConfigMaskedVo>, AppError> {
    ensure_platform(&operator)?;
    Ok(AjaxResult::success(state.ai_config_service.masked().await?))
}

/// PUT /system/aiConfig —— 更新配置（api_key 传空保留原值；SSRF 校验 base_url；
/// 写后 refreshCache 热生效）
#[utoipa::path(
    put,
    path = "/system/aiConfig",
    request_body = config_service::AiConfigUpdateDto,
    responses(
        (status = 200, description = "更新成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数校验失败或 base_url 未通过 SSRF 校验"),
        (status = 403, description = "仅平台租户可访问"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<config_service::AiConfigUpdateDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    ensure_platform(&operator)?;
    let operator_name = operator.user_id();
    state.ai_config_service.update(&dto).await?;
    tracing::info!(operator = %operator_name, "AI 助手配置已由平台管理员更新");
    Ok(AjaxResult::success_msg(&tr!("msg.success.operation")))
}

/// POST /system/aiConfig/test —— 连通性测试（独立 10s 超时，返回延迟或错误摘要）
///
/// **入参 = 屏上那份草稿**（与 PUT 同一个 DTO，字段集合因此不可能与保存路径漂开）：
/// - `provider` / `model` / `enabled` / `allowedTables` 等按 DTO 必填校验；
/// - `baseUrl` 留空、`apiKey` 留空或省略 ⇒ 沿用已存/有效配置（测的是草稿与已存值叠加后的结果）；
/// - 填了 `provider` / `baseUrl` / `model` ⇒ 用草稿字段探活（provider 走受控枚举校验）。
///
/// b341 立项：改造前该端点没有 body，只能测已存配置——管理员改完 base_url/model 点"测试"
/// 拿到的是旧值结果（与 `upload_config` 的同类坑同一判据，那边已有 draft 通道）。
#[utoipa::path(
    post,
    path = "/system/aiConfig/test",
    request_body = config_service::AiConfigUpdateDto,
    responses(
        (status = 200, description = "连通性测试结果消息", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数校验失败"),
        (status = 403, description = "仅平台租户可访问"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn test_config(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<config_service::AiConfigUpdateDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    ensure_platform(&operator)?;
    let msg = state
        .ai_config_service
        .test_connectivity_draft(&dto)
        .await?;
    Ok(AjaxResult::success_msg(&msg))
}

// ==================== AI-02：查询历史（§5.42） ====================

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiHistoryPageDto {
    pub page: Option<u64>,
    pub size: Option<u64>,
    /// 管理视图租户筛选（仅平台 tid=0 有效；租户管理员被 service 强制本租户）
    pub tenant_filter: Option<i64>,
}

/// GET /system/ai/history —— 本人历史分页（ai:chat 自查）
#[utoipa::path(
    get,
    path = "/system/ai/history",
    params(
        ("page" = Option<u64>, Query, description = "页码（默认 1）"),
        ("size" = Option<u64>, Query, description = "每页条数（默认 20）"),
    ),
    responses(
        (status = 200, description = "本人 AI 问数历史分页（data.items/data.total）", body = AjaxResult<AiHistoryPageVo>),
        (status = 401, description = "未授权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn list_my_history(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(q): Query<AiHistoryPageDto>,
) -> Result<AjaxResult<AiHistoryPageVo>, AppError> {
    let tid = operator.tenant_id();
    let uid = operator.user_id_i64()?;
    let effective = state.ai_config_service.get_effective().await?;
    let service = AiService::new(state.db.clone(), effective);
    let (items, total) = service
        .list_my_history(tid, uid, q.page.unwrap_or(1), q.size.unwrap_or(20))
        .await
        .map_err(|e| {
            // b339：`{e}` 是 anyhow 链，可能带 SQL/表列名；500 只回稳定文案，原文进日志
            tracing::error!(error = %e, "查询 AI 历史失败");
            AppError::internal(&crate::tr!("error.common.internal"))
        })?;
    Ok(AjaxResult::success_with_msg(
        "ok",
        AiHistoryPageVo {
            items,
            total,
            usage: None,
        },
    ))
}

/// GET /system/ai/history/admin —— 管理/平台视图（monitor:aiHistory:list）
#[utoipa::path(
    get,
    path = "/system/ai/history/admin",
    params(
        ("page" = Option<u64>, Query, description = "页码（默认 1）"),
        ("size" = Option<u64>, Query, description = "每页条数（默认 20）"),
        ("tenantFilter" = Option<i64>, Query, description = "租户筛选（仅平台租户有效，租户管理员强制本租户）"),
    ),
    responses(
        (status = 200, description = "AI 问数历史分页（data.items/data.total）", body = AjaxResult<AiHistoryPageVo>),
        (status = 403, description = "无权访问或租户越权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn list_admin_history(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(q): Query<AiHistoryPageDto>,
) -> Result<AjaxResult<AiHistoryPageVo>, AppError> {
    let tid = operator.tenant_id();
    let effective = state.ai_config_service.get_effective().await?;
    let service = AiService::new(state.db.clone(), effective);
    let (items, total) = service
        .list_admin_history(
            tid,
            q.tenant_filter,
            q.page.unwrap_or(1),
            q.size.unwrap_or(20),
        )
        .await
        .map_err(|e| {
            // b339：`{e}` 是 anyhow 链，可能带 SQL/表列名；500 只回稳定文案，原文进日志
            tracing::error!(error = %e, "查询 AI 历史失败");
            AppError::internal(&crate::tr!("error.common.internal"))
        })?;
    // R6-Q：管理/平台历史页附带用量统计聚合（与列表共用同一租户范围谓词）
    let usage = service
        .admin_history_usage(tid, q.tenant_filter)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "查询 AI 历史用量统计失败");
            AppError::internal(&crate::tr!("error.common.internal"))
        })?;
    Ok(AjaxResult::success_with_msg(
        "ok",
        AiHistoryPageVo {
            items,
            total,
            usage: Some(usage.into()),
        },
    ))
}

/// GET /system/ai/history/admin/export —— AI 问数历史导出（Excel，monitor:aiHistory:list）
#[utoipa::path(
    get,
    path = "/system/ai/history/admin/export",
    params(
        ("tenantFilter" = Option<i64>, Query, description = "租户筛选（仅平台租户有效，租户管理员强制本租户）"),
    ),
    responses(
        (status = 200, description = "AI 问数历史 Excel 文件流", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 403, description = "无权访问或租户越权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn export_admin_history(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<AiHistoryPageDto>,
) -> Result<axum::response::Response, AppError> {
    let tid = operator.tenant_id();
    let tenant_filter = q.tenant_filter;
    let effective = state.ai_config_service.get_effective().await?;
    let service = AiService::new(state.db.clone(), effective);
    let items = service
        .export_admin_history(tid, tenant_filter, crate::common::page::EXPORT_MAX_ROWS)
        .await
        .map_err(|e| {
            // b339：`{e}` 是 anyhow 链，可能带 SQL/表列名；500 只回稳定文案，原文进日志
            tracing::error!(error = %e, "导出 AI 历史失败");
            AppError::internal(&crate::tr!("error.common.internal"))
        })?;

    use crate::common::excel::{CellValue, ExcelColumn, export_to_excel_with_fields};
    let columns = [
        ExcelColumn {
            key: "id",
            header: ("历史ID", "History ID"),
            getter: |r: &serde_json::Value| CellValue::Number(r["id"].as_i64().unwrap_or(0) as f64),
        },
        ExcelColumn {
            key: "tenantId",
            header: ("租户ID", "Tenant ID"),
            getter: |r: &serde_json::Value| {
                CellValue::Number(r["tenantId"].as_i64().unwrap_or(0) as f64)
            },
        },
        ExcelColumn {
            key: "userId",
            header: ("用户ID", "User ID"),
            getter: |r: &serde_json::Value| {
                CellValue::Number(r["userId"].as_i64().unwrap_or(0) as f64)
            },
        },
        ExcelColumn {
            key: "question",
            header: ("问题", "Question"),
            getter: |r: &serde_json::Value| {
                CellValue::Text(r["question"].as_str().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "sql",
            header: ("SQL", "SQL"),
            getter: |r: &serde_json::Value| {
                CellValue::Text(r["sql"].as_str().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "rowsCount",
            header: ("行数", "Rows"),
            getter: |r: &serde_json::Value| {
                CellValue::Number(r["rowsCount"].as_i64().unwrap_or(0) as f64)
            },
        },
        ExcelColumn {
            key: "durationMs",
            header: ("耗时(ms)", "Duration (ms)"),
            getter: |r: &serde_json::Value| {
                CellValue::Number(r["durationMs"].as_i64().unwrap_or(0) as f64)
            },
        },
        ExcelColumn {
            key: "success",
            header: ("状态", "Status"),
            getter: |r: &serde_json::Value| {
                CellValue::Text(
                    if r["success"].as_bool() == Some(true) {
                        "成功"
                    } else {
                        "失败"
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "errorMsg",
            header: ("错误信息", "Error"),
            getter: |r: &serde_json::Value| {
                CellValue::Text(r["errorMsg"].as_str().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "createTime",
            header: ("时间", "Time"),
            getter: |r: &serde_json::Value| {
                CellValue::Text(r["createTime"].as_str().unwrap_or_default().into())
            },
        },
    ];

    let response = export_to_excel_with_fields(
        &crate::tr!("excel.sheet.ai_history"),
        &crate::tr!("excel.sheet.ai_history"),
        &columns,
        &items,
        None,
        // b441：`export_admin_history` 取数上限就是 `EXPORT_MAX_ROWS`（见上方 :327），
        // 超了会被砍断。这里曾硬编码 `false`，靠 `export_to_excel_with_fields` 内部
        // 那条 `auto_truncated` **启发式**兜底才没丢提示——判据两处各有一份，
        // 删掉任一侧都不报错（b441 实测：把构造点的兜底去掉，全仓测试仍然绿）。
        // 收敛成显式传入后，这一处的"会不会提示"不再取决于远端启发式是否还在。
        crate::common::excel::export_is_truncated(items.len()),
    )
    .await?;

    // b137：跨租户 AI 历史（用户提问 + SQL）批量导出是 GET 外带面，oper_log 中间件
    // 只记写方法。放在 xlsx 构造成功之后——只有真的产出了下载载荷才叫"带出去了"。
    let client_ip = crate::utils::ip::extract_client_ip(
        &headers,
        peer_addr.ip(),
        &state.config.server.trusted_proxies,
    );
    crate::common::egress_audit::record_egress(
        &state,
        &operator,
        &client_ip,
        crate::common::egress_audit::EgressEvent {
            kind: crate::common::egress_audit::EgressKind::AiHistoryExport,
            // 查询串不进 oper_url（tenantFilter 见 oper_param）
            oper_url: "/system/ai/history/admin/export".to_string(),
            oper_param: json!({ "tenantFilter": tenant_filter }),
            detail: json!({ "rows": items.len() }),
            target_tenant_id: tenant_filter.filter(|t| *t != tid),
        },
    );
    Ok(response)
}

/// DELETE /system/ai/history/{id} —— 删除本人历史（横向越权防护在 service 层）
#[utoipa::path(
    delete,
    path = "/system/ai/history/{id}",
    params(("id" = i64, Path, description = "AI 历史记录 ID")),
    responses(
        (status = 200, description = "删除结果（data.deleted 为是否实际删除；不存在或非本人记录返回 false，不泄露归属）", body = AjaxResult<AiDeletedVo>),
        (status = 401, description = "未授权"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "ai"
)]
pub async fn remove_my_history(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<AjaxResult<AiDeletedVo>, AppError> {
    let tid = operator.tenant_id();
    let uid = operator.user_id_i64()?;
    let effective = state.ai_config_service.get_effective().await?;
    let service = AiService::new(state.db.clone(), effective);
    let deleted = service.delete_my_history(tid, uid, id).await.map_err(|e| {
        // b339：`{e}` 是 anyhow 链，可能带 SQL/表列名；500 只回稳定文案，原文进日志
        tracing::error!(error = %e, "删除 AI 历史失败");
        AppError::internal(&crate::tr!("error.common.internal"))
    })?;
    Ok(AjaxResult::success_with_msg("ok", AiDeletedVo { deleted }))
}

/// POST /ai/replay —— 重放本人历史（AI-02 决策 2；三层校验同 chat，
/// 历史 SQL 重新过 sql_guard——白名单/租户范围变更后重放被拒是预期语义）
///
/// `rename_all` 不是装饰：serde 缺省按 Rust 字段名（`history_id`）解线上键，而前端全站
/// 用 camelCase（`views/ai/panel/index.vue` 发 `{historyId}`、`api/ai/index.ts` 也这么声明）。
/// 少了这一行时**重放按钮必然 400 `error.common.parse_failed`**——b85 实测本仓 48 个
/// `ValidatedJson/Query` DTO 里只有这一处漏了，所以它是漏网而非另一种约定。
/// 由 `api_contract_guard::dto_wire_shape_hits` 常驻钉住（含"这个 DTO 必须在采集面里"的真实文件正控）。
#[derive(Debug, Deserialize, garde::Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiReplayDto {
    #[garde(range(min = 1))]
    pub history_id: i64,
}

#[utoipa::path(
    post,
    path = "/ai/replay",
    request_body = AiReplayDto,
    responses(
        (status = 200, description = "重放结果（含 rows/rowCount 的 JSON 响应体）", body = AjaxResult<AiReplayVo>),
        (status = 400, description = "historyId 非法、历史不存在/非本人或历史 SQL 未通过白名单/安全校验"),
        (status = 403, description = "AI 未启用、租户能力位关闭或 PAT 会话被拒"),
        (status = 429, description = "推理并发闸已满或租户/用户日请求数配额超限（Retry-After 给出重试秒数）"),
        (status = 500, description = "服务器错误"),
        (status = 503, description = "AI 配额共享态不可用（fail-closed）"),
    ),
    tag = "ai"
)]
pub async fn replay(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<AiReplayDto>,
) -> Result<AjaxResult<AiReplayVo>, AppError> {
    let started = std::time::Instant::now();
    // 1. 平台层开关（运行时有效配置）
    let effective = state.ai_config_service.get_effective().await?;
    if !effective.enabled {
        record_ai_request("replay", "rejected_disabled", started);
        return Err(AppError::forbidden(&tr!("error.ai.disabled")));
    }
    // 2. PAT 会话拒绝（与 chat 同口径：AI 面板仅交互式会话）
    if operator.is_pat() {
        record_ai_request("replay", "rejected_pat", started);
        return Err(AppError::forbidden(&tr!("error.ai.pat_forbidden")));
    }
    // 3. 租户层能力位
    let tid = operator.tenant_id();
    let fs = state.tenant_service.tenant_features(tid).await?;
    if tid != 0 && !fs.is_on(FEATURE_AI_COPILOT) {
        record_ai_request("replay", "rejected_capability", started);
        return Err(AppError::forbidden(&tr!("error.ai.capability_off")));
    }
    let uid = operator.user_id_i64()?;
    // 重放**不调 LLM**（`service.replay` 只重跑库里存的 SQL），但仍占一个推理额度：
    // 它与 chat 打的是同一个 DB 与同一族结果集，放开它等于给"批量重跑历史"留一条无闸通道。
    // 与 chat 共用同一个闸（不得一条有闸一条没有）。
    let _inference_permit = match admit_inference(&state) {
        Ok(p) => p,
        Err(e) => {
            record_ai_request("replay", "rejected_busy", started);
            return Err(e);
        }
    };
    // R6-Q：请求数配额对重放同样生效（不消耗 token 配额，因为不调用 LLM）
    let limits = crate::ai::quota::AiQuotaLimits::from(&effective);
    if let Err((e, outcome)) = enforce_ai_quota(&state, &limits, tid, uid, false).await {
        record_ai_request("replay", outcome, started);
        return Err(e);
    }
    let hidden = match load_hidden_fields(&state, &operator).await {
        Ok(h) => h,
        Err(e) => {
            record_ai_request("replay", "failed", started);
            return Err(e);
        }
    };
    let service = AiService::new(state.db.clone(), effective.clone()).with_hidden_fields(hidden);
    let outcome = match service.replay(dto.history_id, tid, uid).await {
        Ok(o) => o,
        Err(e) => {
            record_ai_request("replay", "failed", started);
            let db = state.db.clone();
            let eff = effective.clone();
            let q = format!("重放#{id}", id = dto.history_id);
            let emsg = e.to_string();
            crate::common::background::spawn_tracked(
                "ai_save_history",
                crate::common::background::LIGHT_DB_BUDGET,
                Some(crate::observability::metrics::MetricsRegistry::global()),
                async move {
                    let svc = AiService::new(db, eff);
                    svc.save_history(
                        tid,
                        uid,
                        "",
                        &q,
                        "",
                        &[],
                        &[],
                        0,
                        started.elapsed().as_millis(),
                        false,
                        Some(&emsg),
                        None,
                    )
                    .await;
                },
            );
            return Err(AppError::bad_request(&pick_owned(
                format!("重放失败: {e}"),
                format!("Replay failed: {e}"),
            )));
        }
    };
    record_ai_request("replay", "success", started);
    {
        let db = state.db.clone();
        let eff = effective.clone();
        let q = outcome.answer.clone();
        let oc = outcome.clone();
        crate::common::background::spawn_tracked(
            "ai_save_history",
            crate::common::background::LIGHT_DB_BUDGET,
            Some(crate::observability::metrics::MetricsRegistry::global()),
            async move {
                let svc = AiService::new(db, eff);
                svc.save_history(
                    tid,
                    uid,
                    "",
                    &q,
                    &oc.sql,
                    &oc.tables,
                    &oc.columns,
                    oc.rows.len(),
                    started.elapsed().as_millis(),
                    true,
                    None,
                    oc.token_usage,
                )
                .await;
            },
        );
    }
    let row_count = outcome.rows.len();
    Ok(AjaxResult::success_with_msg(
        "ok",
        AiReplayVo {
            answer: outcome.answer,
            sql: outcome.sql,
            tables: outcome.tables,
            columns: outcome.columns,
            rows: outcome.rows,
            row_count,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b704：问数最坏链路 = 首次 LLM + 受控重写 LLM + 受控 SQL 执行，三段都要计入预算。
    #[test]
    fn chat_stage_budget_covers_two_llm_calls_and_one_sql_execution() {
        assert_eq!(chat_stage_budget_secs(30), 120);
        assert_eq!(chat_stage_budget_secs(60), 210);
        // 0 不是"立即超时"的逃生口：按服务层一致的 max(1) 口径至少保留 1s 每阶段。
        assert_eq!(chat_stage_budget_secs(0), 33);
        // 极端配置不得溢出 panic。
        assert_eq!(chat_stage_budget_secs(u64::MAX), u64::MAX);
    }

    /// 默认 30s 配置下的同步请求最坏预算落在长任务档（360s）内，客户端也有更长等待上限。
    #[test]
    fn default_chat_stage_budget_fits_the_long_task_tier() {
        let default_budget = chat_stage_budget_secs(30);
        assert!(
            default_budget < crate::middleware::request_timeout::LONG_RUNNING_TIMEOUT_SECS,
            "默认问数最坏预算 {default_budget}s 必须严格小于服务端长任务档，\
             否则 /ai/chat 仍会在收尾/结算前被传输层砍断"
        );
    }
}
