//! b662：Prometheus Alertmanager 入站 webhook receiver 与告警通知路由模板。
//!
//! ## 方案取舍（compared in b662 报告 §2）
//! - **选定**：独立 `[alertmanager]` 配置段 + 公开 `POST /public/alertmanager/webhook`
//!   （关闭态 404、Bearer 校验走共享 `common::bearer_auth`、IP 限流挂在路由层）+
//!   单条可配路由模板（receiver/status/severity → channel_code + template_code）+
//!   SharedStore `set_nx_ex` 按指纹去重 + 复用 `SysMsgService::resolve_send_targets /
//!   send_resolved` 与 `SysAlertService::recipient_for` 投递。
//! - **不选**「把 Alertmanager 告警注入既有规则引擎 `sys_alert_rule`」：规则引擎是
//!   指标阈值拉模式，与 webhook 推模式的状态/指纹/恢复通知模型不同，硬塞会产生一套
//!   伪指标与双份静默语义；也**不选**「在 receiver 里直连 SMTP/IM」：会复制通知渠道
//!   偏好、模板渲染、重试日志三套既有实现。
//! - **不选**「HMAC 签名 / mTLS 专用协议」：Alertmanager 原生 webhook 只支持自定义
//!   HTTP headers（通常放 Bearer），服务端已有 SCIM 同款 Bearer 通道（`ALERTMANAGER_BEARER_TOKEN`
//!   ≥32 字节）；mTLS 由部署层 ingress/egress 终止，不在应用层再造一套证书管理。
//!
//! ## 可靠性与安全边界
//! - 关闭态先于鉴权返回 404，不暴露端点存在性；鉴权失败 401 不透露任何内部信息。
//! - 请求体按 `max_alerts`、字段数量/长度校验，防止大 payload 与模板膨胀；所有变量
//!   HTML 转义后再注入消息模板（告警 annotations 是不可信外部输入）。
//! - 去重键 = SHA-256(receiver|fingerprint|status|channel|template)，不含任何 PII；
//!   SharedStore 写失败一律 fail-closed（503 让 Alertmanager 重试）。
//! - 消息投递内部复用 `send_resolved`：失败时既有消息重试链以 status='2' 行兜底，
//!   此时保留去重键避免「内部重试 + Alertmanager 重试」双重投递；仅当发送日志本身
//!   落库失败（无任何重试载体，`SendLogPersistFailed`）时删除去重键并 503。
//! - 路由引用的模板/渠道/收件人缺失属于服务端配置错误：返回 503 而不是 200 静默丢告警，
//!   让 Alertmanager 持续重试并在指标 `misconfigured` 上可见。

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use sea_orm::DatabaseConnection;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::config::settings::{AlertmanagerStatusFilter, Settings};
use crate::observability::metrics::MetricsRegistry;
use crate::service::sys_alert_service::SysAlertService;
use crate::service::sys_msg_service::{SendDto, SendLogPersistFailed, SysMsgService};
use crate::shared_store::SharedStore;
use crate::utils::crypto::token_hash;
use crate::utils::sanitize::html_escape;

const MAX_RECEIVER_CHARS: usize = 128;
const MAX_STATUS_CHARS: usize = 16;
const MAX_LABELS: usize = 64;
const MAX_ANNOTATIONS: usize = 64;
const MAX_KEY_CHARS: usize = 64;
const MAX_VALUE_CHARS: usize = 1024;
const MAX_FINGERPRINT_CHARS: usize = 128;
const MAX_TIME_CHARS: usize = 64;
const TEMPLATE_VALUE_CHARS: usize = 256;

/// Alertmanager webhook payload（Prometheus Alertmanager v4 webhook 格式子集）。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertmanagerWebhookPayload {
    /// 接收器名称（Alertmanager 配置里的 receiver 名）
    pub receiver: String,
    /// 组级状态（可选；逐 alert 以 `alerts[].status` 为准）
    #[serde(default)]
    pub status: Option<String>,
    /// 本批告警（必须非空，数量受 `alertmanager.max_alerts` 限制）
    pub alerts: Vec<AlertmanagerAlert>,
    #[serde(default)]
    pub group_labels: HashMap<String, String>,
    #[serde(default)]
    pub external_url: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub truncated_alerts: Option<u64>,
}

/// 单条 Alertmanager 告警。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlertmanagerAlert {
    /// `firing` | `resolved`
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub annotations: HashMap<String, String>,
    #[serde(default)]
    pub starts_at: Option<String>,
    #[serde(default)]
    pub ends_at: Option<String>,
    #[serde(default)]
    pub generator_url: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// 接收结局摘要（仅 200 响应；503/400/401 走统一 `{code,msg}` 错误体）。
#[derive(Debug, Clone, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlertmanagerWebhookResult {
    /// 收到的告警条数
    pub received: usize,
    /// 已成功投递（即时送达）的条数
    pub sent: usize,
    /// 去重窗口内已处理而跳过的条数
    pub duplicates: usize,
    /// 未命中路由模板而忽略的条数
    pub ignored: usize,
    /// 已落消息重试日志（status='2'）等待内部重试链的条数
    pub queued: usize,
}

/// Service 错误（handler 映射为 HTTP 状态/统一错误体；不发回内部细节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertmanagerWebhookError {
    /// 请求 payload 不合规（400，Alertmanager 不应重试）
    InvalidPayload(&'static str),
    /// 路由引用的配置/模板/渠道/收件人不可用（503，配置修复前持续重试）
    Misconfigured,
    /// SharedStore 或发送日志落库失败（503，fail-closed）
    StorageUnavailable,
}

pub struct AlertmanagerService {
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    msg_service: SysMsgService,
    config: Arc<Settings>,
    metrics: Arc<MetricsRegistry>,
}

impl AlertmanagerService {
    pub fn new(
        db: DatabaseConnection,
        store: Arc<dyn SharedStore>,
        config: Arc<Settings>,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        Self {
            msg_service: SysMsgService::new(db.clone(), config.clone(), store.clone()),
            db,
            store,
            config,
            metrics,
        }
    }

    /// 处理一批 Alertmanager 告警。
    pub async fn process(
        &self,
        payload: AlertmanagerWebhookPayload,
    ) -> Result<AlertmanagerWebhookResult, AlertmanagerWebhookError> {
        let cfg = &self.config.alertmanager;
        if let Err(reason) = validate_payload(&payload, cfg.max_alerts) {
            self.metrics.record_alertmanager_event("rejected");
            return Err(AlertmanagerWebhookError::InvalidPayload(reason));
        }
        let filter = match cfg.route_status_filter() {
            Some(f) => f,
            None => {
                self.metrics.record_alertmanager_event("misconfigured");
                tracing::error!(
                    route_status = %cfg.route.status,
                    "Alertmanager 路由 status 非法（启动校验被绕过），拒绝受理"
                );
                return Err(AlertmanagerWebhookError::Misconfigured);
            }
        };

        let mut result = AlertmanagerWebhookResult {
            received: payload.alerts.len(),
            sent: 0,
            duplicates: 0,
            ignored: 0,
            queued: 0,
        };
        // 路由目标按需解析一次并复用（同一批 payload 共享同一路由模板）
        let mut resolved: Option<ResolvedRoute> = None;

        for alert in &payload.alerts {
            if !route_matches(cfg, filter, &payload.receiver, alert) {
                result.ignored += 1;
                self.metrics.record_alertmanager_event("ignored");
                continue;
            }
            if resolved.is_none() {
                match self.resolve_route().await {
                    Ok(r) => resolved = Some(r),
                    Err(()) => {
                        self.metrics.record_alertmanager_event("misconfigured");
                        return Err(AlertmanagerWebhookError::Misconfigured);
                    }
                }
            }
            let Some(route) = resolved.as_ref() else {
                return Err(AlertmanagerWebhookError::Misconfigured);
            };

            let fingerprint_raw = alert_fingerprint(alert);
            let dedup_key = dedup_key(&payload.receiver, &fingerprint_raw, &alert.status, route);
            let dedup_enabled = cfg.dedup_ttl_secs > 0;
            if dedup_enabled {
                match self
                    .store
                    .set_nx_ex(&dedup_key, "1", cfg.dedup_ttl_secs)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        result.duplicates += 1;
                        self.metrics.record_alertmanager_event("duplicate");
                        continue;
                    }
                    Err(err) => {
                        self.metrics.record_alertmanager_event("store_error");
                        tracing::error!(
                            error = %err,
                            "Alertmanager webhook 去重共享态写入失败，fail-closed 返回 503"
                        );
                        return Err(AlertmanagerWebhookError::StorageUnavailable);
                    }
                }
            }

            let params = template_params(&payload.receiver, alert, &fingerprint_raw);
            let dto = SendDto {
                template_code: route.template.template_code.clone(),
                channel_code: Some(route.channel.channel_code.clone()),
                to_addr: route.to_addr.clone(),
                params,
            };
            match self
                .msg_service
                .send_resolved(
                    dto,
                    route.template.clone(),
                    route.channel.clone(),
                    "alertmanager",
                )
                .await
            {
                Ok(_) => {
                    result.sent += 1;
                    self.metrics.record_alertmanager_event("sent");
                }
                Err(err) => {
                    let persist_failed = err
                        .source
                        .as_deref()
                        .and_then(|s| s.downcast_ref::<SendLogPersistFailed>())
                        .is_some();
                    if persist_failed {
                        if dedup_enabled {
                            // 删除失败无法再保证重试幂等，仍按存储不可用返回；键会按 TTL 自愈
                            let _ = self.store.del(&[dedup_key]).await;
                        }
                        self.metrics.record_alertmanager_event("send_failed");
                        tracing::error!(
                            code = err.code,
                            "Alertmanager webhook 发送日志落库失败，无重试载体，返回 503"
                        );
                        return Err(AlertmanagerWebhookError::StorageUnavailable);
                    }
                    // 发送日志已落 status='2' 待重试行，由既有消息重试链兜底；
                    // 保留去重键避免 Alertmanager 重试造成双投。
                    result.queued += 1;
                    self.metrics.record_alertmanager_event("queued");
                    tracing::warn!(
                        code = err.code,
                        "Alertmanager webhook 投递失败但已进入消息重试队列，本次受理"
                    );
                }
            }
        }

        self.metrics.record_alertmanager_event("accepted");
        Ok(result)
    }

    async fn resolve_route(&self) -> Result<ResolvedRoute, ()> {
        let route = &self.config.alertmanager.route;
        let (template, channel) = self
            .msg_service
            .resolve_send_targets(
                route.template_code.trim(),
                Some(route.channel_code.trim()),
                0,
            )
            .await
            .map_err(|err| {
                tracing::warn!(
                    template_code = %route.template_code,
                    channel_code = %route.channel_code,
                    code = err.code,
                    "Alertmanager 路由模板/渠道不可用"
                );
            })?;
        let to_addr = SysAlertService::recipient_for(&self.db, &channel)
            .await
            .map_err(|err| {
                tracing::warn!(
                    channel_code = %route.channel_code,
                    channel_type = %channel.channel_type,
                    code = err.code,
                    "Alertmanager 路由收件人不可用"
                );
            })?;
        Ok(ResolvedRoute {
            template,
            channel,
            to_addr,
        })
    }
}

struct ResolvedRoute {
    template: crate::entity::sys_msg_template::Model,
    channel: crate::entity::sys_msg_channel::Model,
    to_addr: String,
}

/// 校验 payload 结构约束（不触碰 DB）。
pub fn validate_payload(
    payload: &AlertmanagerWebhookPayload,
    max_alerts: usize,
) -> Result<(), &'static str> {
    let receiver = payload.receiver.trim();
    if receiver.is_empty() || receiver.chars().count() > MAX_RECEIVER_CHARS {
        return Err("receiver must be non-empty and at most 128 characters");
    }
    if let Some(status) = &payload.status
        && (status.trim().is_empty() || status.chars().count() > MAX_STATUS_CHARS)
    {
        return Err("status must be non-empty and at most 16 characters");
    }
    if payload.alerts.is_empty() {
        return Err("alerts must not be empty");
    }
    if payload.alerts.len() > max_alerts {
        return Err("too many alerts in one webhook payload");
    }
    for alert in &payload.alerts {
        if !matches!(alert.status.as_str(), "firing" | "resolved") {
            return Err("alert status must be firing or resolved");
        }
        if alert.labels.len() > MAX_LABELS {
            return Err("too many labels on one alert");
        }
        if alert.annotations.len() > MAX_ANNOTATIONS {
            return Err("too many annotations on one alert");
        }
        for (k, v) in &alert.labels {
            if k.is_empty()
                || k.chars().count() > MAX_KEY_CHARS
                || v.chars().count() > MAX_VALUE_CHARS
            {
                return Err("label key/value exceeds length limits");
            }
        }
        for (k, v) in &alert.annotations {
            if k.is_empty()
                || k.chars().count() > MAX_KEY_CHARS
                || v.chars().count() > MAX_VALUE_CHARS
            {
                return Err("annotation key/value exceeds length limits");
            }
        }
        if let Some(fp) = &alert.fingerprint
            && fp.chars().count() > MAX_FINGERPRINT_CHARS
        {
            return Err("fingerprint exceeds length limit");
        }
        for ts in [&alert.starts_at, &alert.ends_at].into_iter().flatten() {
            if ts.chars().count() > MAX_TIME_CHARS {
                return Err("timestamp exceeds length limit");
            }
        }
    }
    Ok(())
}

fn route_matches(
    cfg: &crate::config::settings::AlertmanagerConfig,
    filter: AlertmanagerStatusFilter,
    receiver: &str,
    alert: &AlertmanagerAlert,
) -> bool {
    let route = &cfg.route;
    let receiver_ok = route.receiver.trim() == "*" || route.receiver.trim() == receiver.trim();
    if !receiver_ok || !filter.accepts(alert.status.as_str()) {
        return false;
    }
    let severity_filter = route.severity.trim();
    if severity_filter == "*" {
        return true;
    }
    alert
        .labels
        .get("severity")
        .map(|s| s.trim().eq_ignore_ascii_case(severity_filter))
        .unwrap_or(false)
}

fn alert_fingerprint(alert: &AlertmanagerAlert) -> String {
    if let Some(fp) = alert
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fp.to_string();
    }
    // 无指纹时按排序后的 labels 计算稳定摘要（HashMap 顺序不稳定，必须 BTreeMap）
    let sorted: BTreeMap<&str, &str> = alert
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let canonical = serde_json::to_string(&sorted).unwrap_or_default();
    token_hash(&canonical)
}

fn dedup_key(receiver: &str, fingerprint: &str, status: &str, route: &ResolvedRoute) -> String {
    let canonical = format!(
        "{}|{}|{}|{}|{}",
        receiver.trim(),
        fingerprint,
        status,
        route.channel.channel_code,
        route.template.template_code
    );
    format!("alertmanager:dedup:{}", token_hash(&canonical))
}

fn bounded_escaped(raw: &str, max_chars: usize) -> String {
    let bounded: String = raw.chars().take(max_chars).collect();
    html_escape(&bounded)
}

fn template_params(
    receiver: &str,
    alert: &AlertmanagerAlert,
    fingerprint: &str,
) -> HashMap<String, String> {
    let alert_name = alert
        .labels
        .get("alertname")
        .map(String::as_str)
        .unwrap_or("unknown");
    let severity = alert
        .labels
        .get("severity")
        .map(String::as_str)
        .unwrap_or("unknown");
    let summary = alert
        .annotations
        .get("summary")
        .map(String::as_str)
        .unwrap_or("");
    let description = alert
        .annotations
        .get("description")
        .map(String::as_str)
        .unwrap_or("");
    let status_label = if alert.status == "firing" {
        "触发"
    } else {
        "已恢复"
    };
    HashMap::from([
        (
            "receiver".to_string(),
            bounded_escaped(receiver, TEMPLATE_VALUE_CHARS),
        ),
        (
            "alert_name".to_string(),
            bounded_escaped(alert_name, TEMPLATE_VALUE_CHARS),
        ),
        ("status_label".to_string(), status_label.to_string()),
        (
            "severity".to_string(),
            bounded_escaped(severity, TEMPLATE_VALUE_CHARS),
        ),
        (
            "summary".to_string(),
            bounded_escaped(summary, MAX_VALUE_CHARS),
        ),
        (
            "description".to_string(),
            bounded_escaped(description, MAX_VALUE_CHARS),
        ),
        (
            "fingerprint".to_string(),
            bounded_escaped(fingerprint, MAX_FINGERPRINT_CHARS),
        ),
        (
            "starts_at".to_string(),
            bounded_escaped(alert.starts_at.as_deref().unwrap_or(""), MAX_TIME_CHARS),
        ),
        (
            "ends_at".to_string(),
            bounded_escaped(alert.ends_at.as_deref().unwrap_or(""), MAX_TIME_CHARS),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings::{AlertmanagerConfig, AlertmanagerRouteConfig};

    fn alert(status: &str, labels: &[(&str, &str)]) -> AlertmanagerAlert {
        AlertmanagerAlert {
            status: status.to_string(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            annotations: HashMap::new(),
            starts_at: None,
            ends_at: None,
            generator_url: None,
            fingerprint: Some("fp-1".to_string()),
        }
    }

    fn payload(alerts: Vec<AlertmanagerAlert>) -> AlertmanagerWebhookPayload {
        AlertmanagerWebhookPayload {
            receiver: "stepby".to_string(),
            status: None,
            alerts,
            group_labels: HashMap::new(),
            external_url: None,
            version: None,
            truncated_alerts: None,
        }
    }

    #[test]
    fn validates_alert_count_status_and_field_limits() {
        assert!(validate_payload(&payload(vec![]), 200).is_err());
        assert!(validate_payload(&payload(vec![alert("firing", &[])]), 200).is_ok());
        assert!(validate_payload(&payload(vec![alert("firing", &[])]), 0).is_err());
        assert!(validate_payload(&payload(vec![alert("resolved", &[])]), 200).is_ok());
        assert!(validate_payload(&payload(vec![alert("pending", &[])]), 200).is_err());
        let too_many = vec![alert("firing", &[]); 3];
        assert!(validate_payload(&payload(too_many), 2).is_err());

        let mut p = payload(vec![alert("firing", &[])]);
        p.alerts[0]
            .annotations
            .insert("description".to_string(), "x".repeat(MAX_VALUE_CHARS + 1));
        assert!(validate_payload(&p, 200).is_err());

        let mut p = payload(vec![alert("firing", &[])]);
        p.receiver = " ".to_string();
        assert!(validate_payload(&p, 200).is_err());
    }

    #[test]
    fn route_match_honors_receiver_status_and_severity() {
        let mut cfg = AlertmanagerConfig {
            route: AlertmanagerRouteConfig {
                receiver: "ops".to_string(),
                status: "firing".to_string(),
                severity: "critical".to_string(),
                channel_code: "site".to_string(),
                template_code: "alertmanager_alert".to_string(),
            },
            ..AlertmanagerConfig::default()
        };
        let filter = cfg.route_status_filter().unwrap();
        let critical = alert("firing", &[("severity", "critical")]);
        assert!(route_matches(&cfg, filter, "ops", &critical));
        assert!(!route_matches(&cfg, filter, "other", &critical));
        assert!(!route_matches(
            &cfg,
            filter,
            "ops",
            &alert("resolved", &[("severity", "critical")])
        ));
        assert!(!route_matches(
            &cfg,
            filter,
            "ops",
            &alert("firing", &[("severity", "warning")])
        ));

        cfg.route.receiver = "*".to_string();
        cfg.route.severity = "*".to_string();
        cfg.route.status = "any".to_string();
        let filter = cfg.route_status_filter().unwrap();
        assert!(route_matches(
            &cfg,
            filter,
            "anything",
            &alert("resolved", &[])
        ));
        cfg.route.status = "bogus".to_string();
        assert!(cfg.route_status_filter().is_none());
    }

    #[test]
    fn template_params_escape_external_html_and_use_stable_fingerprint() {
        let mut a = alert(
            "firing",
            &[("alertname", "<img src=x>"), ("severity", "critical")],
        );
        a.annotations.insert(
            "summary".to_string(),
            "<script>alert(1)</script>".to_string(),
        );
        let fp = alert_fingerprint(&a);
        let params = template_params("ops&team", &a, &fp);
        assert_eq!(params["alert_name"], "&lt;img src=x&gt;");
        assert_eq!(params["summary"], "&lt;script&gt;alert(1)&lt;/script&gt;");
        assert_eq!(params["receiver"], "ops&amp;team");
        assert_eq!(params["status_label"], "触发");
        assert_eq!(params["fingerprint"], "fp-1");
        // 缺少指纹时，label 顺序不同的两条 alert 必须得出相同指纹
        let mut a1 = alert("firing", &[("b", "2"), ("a", "1")]);
        a1.fingerprint = None;
        let mut a2 = alert("firing", &[("a", "1"), ("b", "2")]);
        a2.fingerprint = None;
        assert_eq!(alert_fingerprint(&a1), alert_fingerprint(&a2));
    }

    #[test]
    fn alertmanager_config_validation_is_fail_closed_when_enabled() {
        let mut cfg = AlertmanagerConfig::default();
        assert!(cfg.validate_self().is_ok(), "关闭态不阻断启动");
        cfg.enabled = true;
        assert!(cfg.validate_self().is_err(), "开启但无 token 必须拒绝启动");
        cfg.bearer_token = "short".to_string();
        assert!(cfg.validate_self().is_err());
        cfg.bearer_token = "x".repeat(32);
        assert!(cfg.validate_self().is_ok());
        cfg.max_alerts = 0;
        assert!(cfg.validate_self().is_err());
        cfg.max_alerts = 200;
        cfg.dedup_ttl_secs = 86_401;
        assert!(cfg.validate_self().is_err());
        cfg.dedup_ttl_secs = 0;
        assert!(cfg.validate_self().is_ok(), "0 表示显式关闭去重");
        cfg.route.status = "unknown".to_string();
        assert!(cfg.validate_self().is_err());
    }
}
