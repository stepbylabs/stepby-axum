//! R6-Q：AI 助手日配额（按租户 + 按用户，请求数 + token 数）。
//!
//! 设计要点：
//! - **配置热生效**：四项限额来自 `sys.ai.daily_request_limit` / `sys.ai.daily_token_limit` /
//!   `sys.ai.tenant_daily_request_limit` / `sys.ai.tenant_daily_token_limit`（`0` = 不限额，
//!   缺省全 0 = 保持改造前行为），由 [`crate::ai::config_service::AiConfigService`] 读成
//!   [`AiConfig`] 的四个字段；
//! - **共享态走 `SharedStore`**：计数键按本地自然日分桶（`ai:quota:{YYYYMMDD}:...`），
//!   跨日自动换键即重置；首写设 TTL（到次日 + 60s 缓冲），多实例/两档语义一致；
//! - **请求数在同窗口原子判定**：`add_with_ttl(+1)` 返回新值后判 `> limit`，不存在
//!   "先读后加"窗口；租户桶先占、用户桶拒绝时回滚租户桶（拒绝的请求不消耗租户额度）；
//! - **token 数两段式**：LLM 调用前只读预检（已用 >= 上限 → 429，不调用上游）；调用后
//!   用 provider 实耗 `total_tokens`（缺失时由服务层按字符保守估算）原子累加两桶；
//! - **存储不可用 fail-closed**：只在限额开启（>0）时访问共享态；`get`/`add` 失败或计数
//!   值损坏一律返回 [`QuotaBlock::Unavailable`]，由 handler 映射 503；限额为 0 时零访问，
//!   不因开启 AI 配额治理而给原本可用的部署引入共享态依赖。

use chrono::{Local, Timelike};

use crate::config::settings::AiConfig;
use crate::shared_store::SharedStore;

/// 配额指标维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaMetric {
    Requests,
    Tokens,
}

/// 配额作用域维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaScope {
    Tenant,
    User,
}

/// 限额快照（由生效 `AiConfig` 派生）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AiQuotaLimits {
    pub user_daily_requests: u64,
    pub user_daily_tokens: u64,
    pub tenant_daily_requests: u64,
    pub tenant_daily_tokens: u64,
}

impl From<&AiConfig> for AiQuotaLimits {
    fn from(cfg: &AiConfig) -> Self {
        Self {
            user_daily_requests: cfg.daily_request_limit,
            user_daily_tokens: cfg.daily_token_limit,
            tenant_daily_requests: cfg.tenant_daily_request_limit,
            tenant_daily_tokens: cfg.tenant_daily_token_limit,
        }
    }
}

impl AiQuotaLimits {
    pub fn any_enabled(&self) -> bool {
        self.user_daily_requests > 0
            || self.user_daily_tokens > 0
            || self.tenant_daily_requests > 0
            || self.tenant_daily_tokens > 0
    }
}

/// 配额拒绝原因（`Unavailable` 代表共享态故障，由调用方 fail-closed 503）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaBlock {
    Exceeded {
        metric: QuotaMetric,
        scope: QuotaScope,
        limit: u64,
        retry_after_secs: u64,
    },
    Unavailable,
}

/// 本地自然日短键（`YYYYMMDD`）。
pub fn local_day_bucket() -> String {
    crate::common::datetime::today_local()
        .format("%Y%m%d")
        .to_string()
}

/// 距离下一个本地自然日零点的秒数（下限 1，避免 Retry-After=0）。
///
/// 以本地墙钟计算（与 [`crate::common::datetime::today_local`] 同一时区来源）；
/// 不使用 UTC 日界，否则 UTC+8 用户的"日配额"会在早上 8 点重置，与界面口径不符。
pub fn seconds_until_next_local_day(now: chrono::NaiveTime) -> u64 {
    let elapsed = now.num_seconds_from_midnight() as u64;
    86_400u64.saturating_sub(elapsed).max(1)
}

/// 当前本地时区下距离下一个自然日的秒数。
pub fn retry_after_secs() -> u64 {
    seconds_until_next_local_day(Local::now().time())
}

/// 计数键（按日分桶；tenant_id=0 为平台，uid 为调用者 ID）。
///
/// 键不进入日志/响应，仅存共享态；租户隔离由 `tenant_id` 作为键段保证。
pub fn quota_key(
    day: &str,
    scope: QuotaScope,
    tenant_id: i64,
    user_id: i64,
    metric: QuotaMetric,
) -> String {
    let metric_seg = match metric {
        QuotaMetric::Requests => "req",
        QuotaMetric::Tokens => "tok",
    };
    match scope {
        QuotaScope::Tenant => format!("ai:quota:{day}:tenant:{tenant_id}:{metric_seg}"),
        QuotaScope::User => {
            format!("ai:quota:{day}:user:{tenant_id}:{user_id}:{metric_seg}")
        }
    }
}

/// 当前自然日对应键的 TTL：到次日零点 + 60s 缓冲（键含日期，跨日自动切换新键）。
pub fn quota_ttl_secs() -> u64 {
    retry_after_secs().saturating_add(60)
}

/// 解析共享态里的非负整数计数：缺失按 0；非整数/负数视为存储损坏（fail-closed）。
fn parse_counter(raw: Option<String>) -> Result<u64, ()> {
    match raw {
        None => Ok(0),
        Some(s) => s.trim().parse::<u64>().map_err(|_| ()),
    }
}

/// token 配额结算未能写入共享态（响应已产生，调用方只记 WARN，不阻断返回）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaChargeError;

/// AI 日配额服务（借用共享态；无内部可变状态）。
pub struct AiQuotaService<'a> {
    store: &'a dyn SharedStore,
}

impl<'a> AiQuotaService<'a> {
    pub fn new(store: &'a dyn SharedStore) -> Self {
        Self { store }
    }

    /// LLM 调用前的 token 配额预检（只读）：已用 >= 上限即拒绝。
    ///
    /// 需要两段式的原因：实际 token 只有上游返回后才能知道；预检挡住已超限后的
    /// 后续调用，调用后的 [`Self::charge_tokens`] 把真实消耗记入两桶，超限后的下一次
    /// 请求即被拒。并发在途请求最多为推理并发闸上限（默认 4）个，不会无限放大。
    pub async fn check_tokens(
        &self,
        tenant_id: i64,
        user_id: i64,
        limits: &AiQuotaLimits,
    ) -> Result<(), QuotaBlock> {
        if limits.tenant_daily_tokens == 0 && limits.user_daily_tokens == 0 {
            return Ok(());
        }
        let day = local_day_bucket();
        let retry_after = retry_after_secs();
        if limits.tenant_daily_tokens > 0 {
            let key = quota_key(&day, QuotaScope::Tenant, tenant_id, 0, QuotaMetric::Tokens);
            let used = self.read_counter(&key).await?;
            if used >= limits.tenant_daily_tokens {
                return Err(QuotaBlock::Exceeded {
                    metric: QuotaMetric::Tokens,
                    scope: QuotaScope::Tenant,
                    limit: limits.tenant_daily_tokens,
                    retry_after_secs: retry_after,
                });
            }
        }
        if limits.user_daily_tokens > 0 {
            let key = quota_key(
                &day,
                QuotaScope::User,
                tenant_id,
                user_id,
                QuotaMetric::Tokens,
            );
            let used = self.read_counter(&key).await?;
            if used >= limits.user_daily_tokens {
                return Err(QuotaBlock::Exceeded {
                    metric: QuotaMetric::Tokens,
                    scope: QuotaScope::User,
                    limit: limits.user_daily_tokens,
                    retry_after_secs: retry_after,
                });
            }
        }
        Ok(())
    }

    /// 请求数配额：原子占位（租户桶 + 用户桶），任一超限返回 [`QuotaBlock::Exceeded`]。
    ///
    /// 已经通过后一个桶但前一个桶超限时，回滚已占的前桶（仅当本次刚 +1 的桶需要撤销），
    /// 避免"被用户级限额拒绝的尝试把租户池耗光"。回滚失败只记 WARN（TTL 到期自动清）。
    pub async fn reserve_request(
        &self,
        tenant_id: i64,
        user_id: i64,
        limits: &AiQuotaLimits,
    ) -> Result<(), QuotaBlock> {
        if limits.tenant_daily_requests == 0 && limits.user_daily_requests == 0 {
            return Ok(());
        }
        let day = local_day_bucket();
        let retry_after = retry_after_secs();
        let ttl = retry_after.saturating_add(60);
        let mut tenant_charged = false;
        let mut tenant_key = String::new();
        if limits.tenant_daily_requests > 0 {
            tenant_key = quota_key(
                &day,
                QuotaScope::Tenant,
                tenant_id,
                0,
                QuotaMetric::Requests,
            );
            let n = self.add_counter(&tenant_key, 1, ttl).await?;
            if n.max(0) as u64 > limits.tenant_daily_requests {
                self.rollback(&tenant_key, ttl).await;
                return Err(QuotaBlock::Exceeded {
                    metric: QuotaMetric::Requests,
                    scope: QuotaScope::Tenant,
                    limit: limits.tenant_daily_requests,
                    retry_after_secs: retry_after,
                });
            }
            tenant_charged = true;
        }
        if limits.user_daily_requests > 0 {
            let user_key = quota_key(
                &day,
                QuotaScope::User,
                tenant_id,
                user_id,
                QuotaMetric::Requests,
            );
            let n = match self.add_counter(&user_key, 1, ttl).await {
                Ok(n) => n,
                Err(block) => {
                    if tenant_charged {
                        self.rollback(&tenant_key, ttl).await;
                    }
                    return Err(block);
                }
            };
            if n.max(0) as u64 > limits.user_daily_requests {
                // 拒绝的请求不消耗任何配额：回滚本次已 +1 的个人桶（否则连续被拒会把
                // 计数无界推高，且与"租户桶已回滚"口径分裂），再回滚已占的租户桶。
                self.rollback(&user_key, ttl).await;
                if tenant_charged {
                    self.rollback(&tenant_key, ttl).await;
                }
                return Err(QuotaBlock::Exceeded {
                    metric: QuotaMetric::Requests,
                    scope: QuotaScope::User,
                    limit: limits.user_daily_requests,
                    retry_after_secs: retry_after,
                });
            }
        }
        Ok(())
    }

    /// LLM 调用后扣减 token 配额（实耗/估算值；0 直接跳过）。两桶都尽力累加：
    /// 即使一个桶失败也继续尝试另一个，返回 [`QuotaChargeError`] 由调用方记 WARN
    /// （响应已成功，不把已产生的回答改成 500）。
    pub async fn charge_tokens(
        &self,
        tenant_id: i64,
        user_id: i64,
        limits: &AiQuotaLimits,
        tokens: u64,
    ) -> Result<(), QuotaChargeError> {
        if tokens == 0 || (limits.tenant_daily_tokens == 0 && limits.user_daily_tokens == 0) {
            return Ok(());
        }
        let day = local_day_bucket();
        let ttl = quota_ttl_secs();
        let delta = tokens.min(i64::MAX as u64) as i64;
        let mut first_err = false;
        if limits.tenant_daily_tokens > 0 {
            let key = quota_key(&day, QuotaScope::Tenant, tenant_id, 0, QuotaMetric::Tokens);
            if self.add_counter(&key, delta, ttl).await.is_err() {
                first_err = true;
            }
        }
        if limits.user_daily_tokens > 0 {
            let key = quota_key(
                &day,
                QuotaScope::User,
                tenant_id,
                user_id,
                QuotaMetric::Tokens,
            );
            if self.add_counter(&key, delta, ttl).await.is_err() {
                first_err = true;
            }
        }
        if first_err {
            Err(QuotaChargeError)
        } else {
            Ok(())
        }
    }

    async fn read_counter(&self, key: &str) -> Result<u64, QuotaBlock> {
        let raw = self
            .store
            .get(key)
            .await
            .map_err(|_| QuotaBlock::Unavailable)?;
        parse_counter(raw).map_err(|_| QuotaBlock::Unavailable)
    }

    async fn add_counter(&self, key: &str, delta: i64, ttl: u64) -> Result<i64, QuotaBlock> {
        self.store
            .add_with_ttl(key, delta, ttl)
            .await
            .map_err(|_| QuotaBlock::Unavailable)
    }

    async fn rollback(&self, key: &str, ttl: u64) {
        if self.store.add_with_ttl(key, -1, ttl).await.is_err() {
            tracing::warn!("AI 日配额回滚失败（键按 TTL 自动过期，不影响后续自然日）");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimated_tokens_is_conservative_for_cjk_and_ascii() {
        use crate::ai::provider::estimate_tokens;
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("   "), 0);
        // 4 个汉字 = 4 tokens；8 个 ASCII 字母 = 2 tokens
        assert_eq!(estimate_tokens("用户查询"), 4);
        assert_eq!(estimate_tokens("abcdefgh"), 2);
        assert_eq!(estimate_tokens("用户 select 1"), 2 + 2);
    }

    #[test]
    fn quota_key_separates_day_scope_tenant_user_and_metric() {
        let a = quota_key("20270101", QuotaScope::User, 7, 9, QuotaMetric::Requests);
        let b = quota_key("20270102", QuotaScope::User, 7, 9, QuotaMetric::Requests);
        assert_ne!(a, b, "跨日必须换键（日配额自动重置）");
        assert_eq!(a, "ai:quota:20270101:user:7:9:req");
        assert_eq!(
            quota_key("20270101", QuotaScope::Tenant, 7, 9, QuotaMetric::Tokens),
            "ai:quota:20270101:tenant:7:tok",
            "同一租户下不同用户的租户桶必须共用同一键"
        );
        assert_ne!(
            quota_key("20270101", QuotaScope::Tenant, 7, 0, QuotaMetric::Tokens),
            quota_key("20270101", QuotaScope::Tenant, 8, 0, QuotaMetric::Tokens),
            "租户桶必须按租户隔离"
        );
        assert_ne!(
            quota_key("20270101", QuotaScope::User, 7, 9, QuotaMetric::Requests),
            quota_key("20270101", QuotaScope::User, 7, 9, QuotaMetric::Tokens),
            "请求数与 token 数必须分桶"
        );
    }

    #[test]
    fn retry_after_counts_down_to_local_midnight() {
        let t = chrono::NaiveTime::from_hms_opt(23, 59, 50).unwrap();
        assert_eq!(seconds_until_next_local_day(t), 10);
        let midnight = chrono::NaiveTime::from_hms_opt(0, 0, 0).unwrap();
        assert_eq!(seconds_until_next_local_day(midnight), 86_400);
        let _ = chrono::NaiveTime::from_hms_opt(12, 0, 0).unwrap();
        assert!(quota_ttl_secs() > 60);
    }

    #[test]
    fn limits_snapshot_maps_all_four_config_fields() {
        let cfg = AiConfig {
            daily_request_limit: 20,
            daily_token_limit: 30_000,
            tenant_daily_request_limit: 500,
            tenant_daily_token_limit: 800_000,
            ..AiConfig::default()
        };
        let limits = AiQuotaLimits::from(&cfg);
        assert!(limits.any_enabled());
        assert_eq!(limits.user_daily_requests, 20);
        assert_eq!(limits.user_daily_tokens, 30_000);
        assert_eq!(limits.tenant_daily_requests, 500);
        assert_eq!(limits.tenant_daily_tokens, 800_000);
        assert!(!AiQuotaLimits::default().any_enabled(), "缺省全 0 = 不限额");
    }

    #[test]
    fn parse_counter_rejects_corruption_and_defaults_missing_to_zero() {
        assert_eq!(parse_counter(None), Ok(0));
        assert_eq!(parse_counter(Some("42".to_string())), Ok(42));
        assert_eq!(parse_counter(Some("-1".to_string())), Err(()));
        assert_eq!(parse_counter(Some("abc".to_string())), Err(()));
    }
}
