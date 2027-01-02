// stepby-axum/src/ai/config_service.rs
//! AI 助手运行时配置服务（AI-01，§5.39 设计文档 ai01-02-design-2026-10-06.md）
//!
//! **双源语义**：config.toml `[ai]` 段为出厂缺省（startup 快照）；`sys.ai.*`
//! 热键（sys_config，管理页可改热生效）存在且非空即覆盖：基础六键（enabled/provider/
//! base_url/api_key/model/allowed_tables）+ R6-Q 配额四键（daily_request_limit/
//! daily_token_limit/tenant_daily_request_limit/tenant_daily_token_limit）。
//! R6-U 语义层四项（业务术语/few-shot/提示词模板/字典映射）是长自由文本，落独立表
//! `ai_semantic_config`（固定 id=1 单行、TEXT 列），与 `sys.ai.*` 同一更新事务提交；
//! 不塞入 `sys_config.config_value`（其列宽 varchar(255)，MySQL/PG 会拒绝长文本）。
//!
//! 安全：
//! - api_key 信封加密存储（`seal_sensitive_value`，enc2: 前缀），读取时
//!   `unseal_sensitive_value` 解密喂给 provider，管理页只回显掩码；
//! - base_url 变更时走 `common::ssrf` 校验（防 DNS rebinding/私网穿透）；
//! - 平台专属（handler 层 `tenant_id == 0` 门控）。

use serde::Serialize;
use std::sync::Arc;
use ts_rs::TS;
use utoipa::ToSchema;

use crate::ai::provider::{self, AiProviderKind};
use crate::common::ServiceError;
use crate::common::i18n::pick_owned;
use crate::config::settings::AiConfig;
use crate::service::sys_config_service::SysConfigService;
use crate::utils::crypto::{seal_sensitive_value, unseal_sensitive_for_credential};

const KEY_ENABLED: &str = "sys.ai.enabled";
const KEY_PROVIDER: &str = "sys.ai.provider";
const KEY_BASE_URL: &str = "sys.ai.base_url";
const KEY_API_KEY: &str = "sys.ai.api_key";
const KEY_MODEL: &str = "sys.ai.model";
const KEY_ALLOWED_TABLES: &str = "sys.ai.allowed_tables";
/// R6-Q 日配额热键（0 = 不限额；缺失/非法回落 startup 缺省）
const KEY_DAILY_REQUEST_LIMIT: &str = "sys.ai.daily_request_limit";
const KEY_DAILY_TOKEN_LIMIT: &str = "sys.ai.daily_token_limit";
const KEY_TENANT_DAILY_REQUEST_LIMIT: &str = "sys.ai.tenant_daily_request_limit";
const KEY_TENANT_DAILY_TOKEN_LIMIT: &str = "sys.ai.tenant_daily_token_limit";
use crate::ai::semantic::{
    AiSemanticConfig, MAX_DICT_MAPPINGS_RAW_CHARS, MAX_FEW_SHOT_CHARS, MAX_PROMPT_TEMPLATE_CHARS,
    MAX_SEMANTIC_NOTES_CHARS,
};

pub struct AiConfigService {
    pub db: Arc<sea_orm::DatabaseConnection>,
    pub config_service: SysConfigService,
    /// config.toml `[ai]` 段出厂缺省快照（sys.ai.* 键为空时回落）
    pub startup: AiConfig,
    pub enc_key: String,
}

/// 管理页回显 VO（api_key 掩码，永不回显明文）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct AiConfigMaskedVo {
    pub enabled: bool,
    pub provider: String,
    pub base_url: String,
    pub api_key_masked: String,
    pub has_api_key: bool,
    pub model: String,
    pub allowed_tables: Vec<String>,
    /// R6-Q：日配额生效值（`0` = 不限额）
    pub daily_request_limit: u64,
    pub daily_token_limit: u64,
    pub tenant_daily_request_limit: u64,
    pub tenant_daily_token_limit: u64,
    /// R6-U：语义层配置（空串 = 关闭对应增强；来自 `ai_semantic_config` 单行 id=1）
    pub semantic_notes: String,
    pub few_shot_examples: String,
    pub prompt_template: String,
    pub dict_mappings: String,
}

/// 管理页更新入参（api_key 为 None/空串 = 保留原值）
#[derive(Debug, Clone, serde::Deserialize, garde::Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AiConfigUpdateDto {
    #[garde(skip)]
    pub enabled: bool,
    /// LLM 提供方受控枚举：`openai` / `custom`（OpenAI 兼容协议）、`anthropic`（Messages API）、
    /// `gemini`（generateContent API）；大小写/首尾空白规范化，未知值 400 拒绝。
    /// **最小长度不在 DTO 层校验**：草稿连通测试允许 provider 留空回落已存值
    /// （`test_connectivity_draft`）；保存路径在 `update` 内显式拒绝空值。
    #[garde(length(chars, max = 64))]
    pub provider: String,
    #[garde(length(chars, max = 300))]
    pub base_url: String,
    /// None/空串 = 保留原值；有值 = 更新（服务端 seal 后落库，请求体由
    /// oper_log is_sensitive_key 自动脱敏）
    #[garde(length(chars, max = 200))]
    pub api_key: Option<String>,
    /// 同 provider：草稿测试空白回落已存 model，保存路径在 `update` 内显式拒绝空值。
    #[garde(length(chars, max = 100))]
    pub model: String,
    #[garde(length(max = 2000))]
    pub allowed_tables: Vec<String>,
    /// R6-Q 日配额（`None` = 兼容旧客户端/草稿测试：不写对应键，保留库内现值）
    #[garde(skip)]
    #[serde(default)]
    pub daily_request_limit: Option<u64>,
    #[garde(skip)]
    #[serde(default)]
    pub daily_token_limit: Option<u64>,
    #[garde(skip)]
    #[serde(default)]
    pub tenant_daily_request_limit: Option<u64>,
    #[garde(skip)]
    #[serde(default)]
    pub tenant_daily_token_limit: Option<u64>,
    /// R6-U 语义层四项（`None` = 不修改；`Some("")` = 清空关闭该增强；超长校验见 update）
    #[garde(skip)]
    #[serde(default)]
    pub semantic_notes: Option<String>,
    #[garde(skip)]
    #[serde(default)]
    pub few_shot_examples: Option<String>,
    #[garde(skip)]
    #[serde(default)]
    pub prompt_template: Option<String>,
    #[garde(skip)]
    #[serde(default)]
    pub dict_mappings: Option<String>,
}

/// R6-P：provider 枚举校验（写库 / 测试连接 / 健康探活共用同一判据）。
/// 返回 `(协议族, 写回配置的标准值)`；未知值 400 并点名当前值。
fn validated_provider(provider: &str) -> Result<(AiProviderKind, &'static str), ServiceError> {
    let normalized = provider::normalize_provider(provider).ok_or_else(|| {
        ServiceError::bad_request(&crate::tr!(
            "error.ai.provider_unsupported",
            provider = provider.trim()
        ))
    })?;
    let kind = AiProviderKind::parse(normalized).ok_or_else(|| {
        ServiceError::bad_request(&crate::tr!(
            "error.ai.provider_unsupported",
            provider = provider.trim()
        ))
    })?;
    Ok((kind, normalized))
}

impl AiConfigService {
    pub fn new(
        db: Arc<sea_orm::DatabaseConnection>,
        config_service: SysConfigService,
        startup: AiConfig,
        enc_key: String,
    ) -> Self {
        Self {
            db,
            config_service,
            startup,
            enc_key,
        }
    }

    /// 读单个 `sys.ai.*` 键（cache-aside）
    async fn raw(&self, key: &str) -> Result<Option<String>, ServiceError> {
        self.config_service
            .get_config_value_by_key_cached(key, None)
            .await
    }

    /// 非空覆盖，否则回落 startup 缺省
    async fn effective_string(&self, key: &str, fallback: &str) -> Result<String, ServiceError> {
        match self.raw(key).await? {
            Some(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
            _ => Ok(fallback.to_string()),
        }
    }

    /// 非负整数热键：缺失/空白回落 startup 缺省；非数字或溢出视为脏值 → WARN 后回落
    /// startup（不让脏配置把限额意外放宽成"无限"，也不因一处笔误让 AI 整体 500）。
    async fn effective_u64(&self, key: &str, fallback: u64) -> Result<u64, ServiceError> {
        match self.raw(key).await? {
            Some(v) if !v.trim().is_empty() => match v.trim().parse::<u64>() {
                Ok(n) => Ok(n),
                Err(_) => {
                    tracing::warn!(key, "AI 配额配置不是合法非负整数，已回落启动缺省值");
                    Ok(fallback)
                }
            },
            _ => Ok(fallback),
        }
    }

    /// **运行时有效配置**（chat/tables 每次调用 resolve，方案 Y：cache-aside O(1)）
    pub async fn get_effective(&self) -> Result<AiConfig, ServiceError> {
        let enabled = match self.raw(KEY_ENABLED).await? {
            Some(v) if !v.trim().is_empty() => v.trim().eq_ignore_ascii_case("true"),
            _ => self.startup.enabled,
        };
        let provider = self
            .effective_string(KEY_PROVIDER, &self.startup.provider)
            .await?;
        let base_url = self
            .effective_string(KEY_BASE_URL, &self.startup.base_url)
            .await?;
        let model = self
            .effective_string(KEY_MODEL, &self.startup.model)
            .await?;
        let allowed_tables_raw = self
            .effective_string(KEY_ALLOWED_TABLES, &self.startup.allowed_tables.join(","))
            .await?;
        // 白名单表名会被拼进 `PRAGMA table_info(...)` / information_schema 语句
        // （SQLite 的 PRAGMA 不支持绑定参数）⇒ 这里按标识符形状过滤。非法条目
        // 直接剔除（收窄可查询面是安全方向），但必须留痕——否则"面板里少了一张
        // 表"将无从归因。管理端保存路径另有 400 拒绝（见 `update`）。
        let mut allowed_tables: Vec<String> = Vec::new();
        let mut invalid_tables: Vec<&str> = Vec::new();
        for s in allowed_tables_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if crate::common::sql_dialect::is_valid_identifier(s) {
                allowed_tables.push(s.to_string());
            } else {
                invalid_tables.push(s);
            }
        }
        if !invalid_tables.is_empty() {
            tracing::warn!(
                invalid = ?invalid_tables,
                "AI 配置 allowed_tables 含非法标识符，已忽略这些条目"
            );
        }
        // api_key：sys.ai.api_key 存的是信封密文——unseal 回明文；
        // 键缺失/空回落 startup（env/config.toml 注入）；密文解不开时按未配置处理
        // （fail-closed，绝不把密文当 Bearer 凭据发给 provider 或在掩码中回显密文片段）
        let api_key = match self.raw(KEY_API_KEY).await? {
            Some(stored) if !stored.trim().is_empty() => {
                match unseal_sensitive_for_credential(&stored, &self.enc_key) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::error!(
                            "AI 配置 api_key 解密失败，按未配置处理（请检查 CONFIG_ENC_KEY 与密钥轮换）: {}",
                            e
                        );
                        String::new()
                    }
                }
            }
            _ => self.startup.api_key.clone(),
        };
        let daily_request_limit = self
            .effective_u64(KEY_DAILY_REQUEST_LIMIT, self.startup.daily_request_limit)
            .await?;
        let daily_token_limit = self
            .effective_u64(KEY_DAILY_TOKEN_LIMIT, self.startup.daily_token_limit)
            .await?;
        let tenant_daily_request_limit = self
            .effective_u64(
                KEY_TENANT_DAILY_REQUEST_LIMIT,
                self.startup.tenant_daily_request_limit,
            )
            .await?;
        let tenant_daily_token_limit = self
            .effective_u64(
                KEY_TENANT_DAILY_TOKEN_LIMIT,
                self.startup.tenant_daily_token_limit,
            )
            .await?;
        Ok(AiConfig {
            enabled,
            provider,
            base_url,
            api_key,
            model,
            max_rows: self.startup.max_rows,
            timeout_secs: self.startup.timeout_secs,
            // b72：并发上限**不透传 sys.ai.* 热更值**（本字段无对应热键，恒为启动配置），
            // 与 `ai::gate` 的"闸门上限启动只读"口径保持一致，避免管理端出现改不动的假入口
            max_concurrency: self.startup.max_concurrency,
            allowed_tables,
            daily_request_limit,
            daily_token_limit,
            tenant_daily_request_limit,
            tenant_daily_token_limit,
            // b404：历史窗口上限同 max_concurrency 口径——无对应热键，恒为启动配置
            //（裁剪发生在写入路径，改热键不影响已部署实例的行为一致性）
            history_max_per_user: self.startup.history_max_per_user,
        })
    }

    /// R6-U：读取语义层配置（`ai_semantic_config` 固定 id=1 单行；缺失行按全空处理 =
    /// 关闭全部增强，提示词逐字不变；列 NULL 按空串）。读取失败上抛（无法确认配置就
    /// 不应带着未知语义去调模型）；配置只在 `chat` 构造 `AiService` 时注入。
    pub async fn semantic_config(&self) -> Result<AiSemanticConfig, ServiceError> {
        use sea_orm::ConnectionTrait;
        let backend = self.db.get_database_backend();
        let stmt = crate::common::sql_dialect::stmt(
            backend,
            "SELECT semantic_notes, few_shot_examples, prompt_template, dict_mappings \
             FROM ai_semantic_config WHERE id = ?",
            [1i32.into()],
        );
        let row = self
            .db
            .query_one_raw(stmt)
            .await
            .map_err(|e| ServiceError::internal("读取 AI 语义层配置失败").with_source(e))?;
        let (notes, examples, template, mappings) = match row {
            Some(r) => {
                let read = |col: &str| -> Result<String, ServiceError> {
                    let v: Option<String> = r.try_get("", col).map_err(|e| {
                        ServiceError::internal("解析 AI 语义层配置失败").with_source(e)
                    })?;
                    Ok(v.unwrap_or_default())
                };
                (
                    read("semantic_notes")?,
                    read("few_shot_examples")?,
                    read("prompt_template")?,
                    read("dict_mappings")?,
                )
            }
            None => (String::new(), String::new(), String::new(), String::new()),
        };
        Ok(AiSemanticConfig::bounded(
            notes, examples, template, mappings,
        ))
    }

    /// 管理页回显（api_key 掩码）
    pub async fn masked(&self) -> Result<AiConfigMaskedVo, ServiceError> {
        let effective = self.get_effective().await?;
        let stored = self.raw(KEY_API_KEY).await?.unwrap_or_default();
        let semantic = self.semantic_config().await?;
        let has_api_key = !stored.trim().is_empty() && !effective.api_key.is_empty();
        let api_key_masked = if effective.api_key.is_empty() {
            String::new()
        } else {
            mask_api_key(&effective.api_key)
        };
        Ok(AiConfigMaskedVo {
            enabled: effective.enabled,
            provider: effective.provider,
            base_url: effective.base_url,
            api_key_masked,
            has_api_key,
            model: effective.model,
            allowed_tables: effective.allowed_tables,
            daily_request_limit: effective.daily_request_limit,
            daily_token_limit: effective.daily_token_limit,
            tenant_daily_request_limit: effective.tenant_daily_request_limit,
            tenant_daily_token_limit: effective.tenant_daily_token_limit,
            semantic_notes: semantic.semantic_notes,
            few_shot_examples: semantic.few_shot_examples,
            prompt_template: semantic.prompt_template,
            dict_mappings: semantic.dict_mappings_raw,
        })
    }

    /// 管理页更新：SSRF 校验 base_url + api_key seal + 六键写入 + 缓存失效
    pub async fn update(&self, dto: &AiConfigUpdateDto) -> Result<(), ServiceError> {
        // 空值拒绝从 DTO garde 下沉到保存路径：草稿测试需要允许 provider/model 留空
        // 回落已存值，但保存绝不能把空 provider/model 写进 sys_config（否则页面显示已保存、
        // 推理必然 missing）。两条路径共用同一 DTO，校验边界在 service 内分开。
        if dto.provider.trim().is_empty() {
            return Err(ServiceError::bad_request(&pick_owned(
                "模型提供方不能为空".to_string(),
                "Model provider is required".to_string(),
            )));
        }
        if dto.model.trim().is_empty() {
            return Err(ServiceError::bad_request(&pick_owned(
                "模型名称不能为空".to_string(),
                "Model name is required".to_string(),
            )));
        }
        // R6-P：provider 是受控枚举（openai/custom/anthropic/gemini）。未知取值在写库前
        // 400 拒绝（fail-closed：静默按 OpenAI 兼容协议发请求会把流量发到错误端点/鉴权头）。
        let provider_value = validated_provider(&dto.provider)?.1;
        // base_url 非空 → SSRF 校验（防 DNS rebinding/私网穿透；对齐既有出站防护）
        if !dto.base_url.trim().is_empty() {
            let url = crate::common::ssrf::validate_url(dto.base_url.trim()).map_err(|e| {
                ServiceError::bad_request(&pick_owned(
                    format!("base_url 不被允许: {e}"),
                    format!("base_url is not allowed: {e}"),
                ))
            })?;
            let port = url.port_or_known_default().unwrap_or(443);
            crate::common::ssrf::validate_host_resolution(url.host_str().unwrap_or_default(), port)
                .await
                .map_err(|e| {
                    ServiceError::bad_request(&pick_owned(
                        format!("base_url 主机不可用: {e}"),
                        format!("base_url host is unreachable: {e}"),
                    ))
                })?;
        }
        // 表名要拼进语句，保存时就把非法形状挡在门外——且必须排在任何写库动作
        // **之前**：校验放在写了一半之后就会留下半应用配置（b336 起六键已收进单事务，
        // 这条前置校验仍是第一道闸，报 400 时不触碰任何行）。
        if let Some(bad) = dto
            .allowed_tables
            .iter()
            .map(|s| s.trim())
            .find(|s| !s.is_empty() && !crate::common::sql_dialect::is_valid_identifier(s))
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.ai.allowed_table_invalid",
                name = bad
            )));
        }
        // R6-U：语义层自由文本超长在写库前拒绝（不静默截断；上限与 ai::semantic 同源）
        let semantic_specs = [
            (
                "semantic_notes",
                dto.semantic_notes.as_deref(),
                MAX_SEMANTIC_NOTES_CHARS,
                "业务术语与指标口径",
            ),
            (
                "few_shot_examples",
                dto.few_shot_examples.as_deref(),
                MAX_FEW_SHOT_CHARS,
                "示例问法与 SQL",
            ),
            (
                "prompt_template",
                dto.prompt_template.as_deref(),
                MAX_PROMPT_TEMPLATE_CHARS,
                "提示词模板补充",
            ),
            (
                "dict_mappings",
                dto.dict_mappings.as_deref(),
                MAX_DICT_MAPPINGS_RAW_CHARS,
                "字典映射",
            ),
        ];
        for (field, value, max, label) in semantic_specs {
            if let Some(v) = value
                && v.chars().count() > max
            {
                let msg = pick_owned(
                    format!("语义层配置「{label}」超过 {max} 字上限"),
                    format!("AI semantic config `{field}` exceeds {max} characters"),
                );
                return Err(ServiceError::bad_request(&msg));
            }
        }
        // b336：六键收进**一个事务**（原为 6 次独立 UPDATE）。逐条写的两条实际后果：
        // ① 中途失败留下半应用配置（`enabled=true` 而 `base_url` 空 = 页面显示开着、
        //    推理必然失败）；② 缺行时单条 UPDATE 影响 0 行仍返回成功（假保存）。
        let mut pairs: Vec<(&str, String)> = vec![
            (
                KEY_ENABLED,
                if dto.enabled { "true" } else { "false" }.to_string(),
            ),
            (KEY_PROVIDER, provider_value.to_string()),
            (KEY_BASE_URL, dto.base_url.trim().to_string()),
        ];
        if let Some(k) = dto.api_key.as_deref()
            && !k.trim().is_empty()
        {
            let sealed = seal_sensitive_value(k.trim(), &self.enc_key)
                .map_err(|e| ServiceError::internal("api_key 加密失败").with_source(e))?;
            pairs.push((KEY_API_KEY, sealed));
        }
        pairs.push((KEY_MODEL, dto.model.trim().to_string()));
        pairs.push((
            KEY_ALLOWED_TABLES,
            dto.allowed_tables
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(","),
        ));
        // R6-Q：日配额四项只在客户端显式提交时写入（None = 旧客户端/草稿探活，不改库值）
        if let Some(v) = dto.daily_request_limit {
            pairs.push((KEY_DAILY_REQUEST_LIMIT, v.to_string()));
        }
        if let Some(v) = dto.daily_token_limit {
            pairs.push((KEY_DAILY_TOKEN_LIMIT, v.to_string()));
        }
        if let Some(v) = dto.tenant_daily_request_limit {
            pairs.push((KEY_TENANT_DAILY_REQUEST_LIMIT, v.to_string()));
        }
        if let Some(v) = dto.tenant_daily_token_limit {
            pairs.push((KEY_TENANT_DAILY_TOKEN_LIMIT, v.to_string()));
        }
        let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        // R6-U：仅在客户端显式提交语义层字段时更新 ai_semantic_config，并与 sys.ai.*
        // 在同一事务提交（要么全落库要么全不落库；行缺失按错误回滚，不静默假成功）。
        let mut sets: Vec<&str> = Vec::new();
        let mut values: Vec<sea_orm::Value> = Vec::new();
        for (value, col_sql) in [
            (dto.semantic_notes.as_deref(), "semantic_notes = ?"),
            (dto.few_shot_examples.as_deref(), "few_shot_examples = ?"),
            (dto.prompt_template.as_deref(), "prompt_template = ?"),
            (dto.dict_mappings.as_deref(), "dict_mappings = ?"),
        ] {
            if let Some(v) = value {
                sets.push(col_sql);
                values.push(v.trim().to_string().into());
            }
        }
        let extra_stmt = if sets.is_empty() {
            None
        } else {
            sets.push("update_by = 'system'");
            sets.push("update_time = ?");
            values.push(crate::common::datetime::now_naive().into());
            values.push(1i32.into());
            let backend = self.db.get_database_backend();
            Some(crate::common::sql_dialect::stmt(
                backend,
                &format!(
                    "UPDATE ai_semantic_config SET {} WHERE id = ?",
                    sets.join(", ")
                ),
                values,
            ))
        };
        self.config_service
            .set_platform_values_with_stmt(&refs, extra_stmt)
            .await?;
        // 热生效：失效 sys_config 缓存（cache-aside 下次读新值）。
        // 旁路语义：热键已写库，刷新失败不把"保存成功"变成 5xx（b105 收口假成功时拆出的两档）。
        self.config_service
            .refresh_cache_best_effort("ai.config")
            .await;
        tracing::info!(
            operator_manual = true,
            "AI 助手配置已更新（sys.ai.* 热键，热生效）"
        );
        Ok(())
    }

    /// 连通性测试：最小 completions 请求（独立 10s 超时，不消耗业务超时预算）
    pub async fn test_connectivity(&self) -> Result<String, ServiceError> {
        let effective = self.get_effective().await?;
        Self::probe(
            &effective.provider,
            &effective.base_url,
            &effective.api_key,
            &effective.model,
        )
        .await
    }

    /// **草稿**连通性测试（b341）：以屏上这份表单为准，空字段回落已存/出厂值后再探活。
    ///
    /// 立项原因（与 `upload_config_service::test_connectivity_draft` 同一判据）：AI 面板的
    /// 「测试」按钮此前只测**已保存**配置——管理员改了 base_url/model 点测试，拿到的是旧值的
    /// 结果，于是"测通了、保存后推理全挂"与"测失败了、但改的其实是对的"两种误导都无解
    /// （AGENTS 67(a)：屏上那句话必须有判据支撑）。
    ///
    /// 叠加口径：`base_url` 留空、`api_key` 留空/缺省（掩码回显的输入框提交时是空的，
    /// 把空串当真值就是"测试必然失败"的假信号），以及 `provider`/`model` 纯空白时沿用已存值；
    /// 其余非空草稿字段覆盖已存值。`provider` 走受控枚举校验（未知值 400 拒绝）。
    /// SSRF 只判**草稿里填的** base_url（与 `update` 同一条件），不给已存配置新增拒绝理由。
    pub async fn test_connectivity_draft(
        &self,
        draft: &AiConfigUpdateDto,
    ) -> Result<String, ServiceError> {
        if !draft.base_url.trim().is_empty() {
            let url = crate::common::ssrf::validate_url(draft.base_url.trim()).map_err(|e| {
                ServiceError::bad_request(&pick_owned(
                    format!("base_url 不被允许: {e}"),
                    format!("base_url is not allowed: {e}"),
                ))
            })?;
            let port = url.port_or_known_default().unwrap_or(443);
            crate::common::ssrf::validate_host_resolution(url.host_str().unwrap_or_default(), port)
                .await
                .map_err(|e| {
                    ServiceError::bad_request(&pick_owned(
                        format!("base_url 主机不可用: {e}"),
                        format!("base_url host is unreachable: {e}"),
                    ))
                })?;
        }
        let effective = self.get_effective().await?;
        let provider = draft_or_stored(&effective.provider, &draft.provider);
        let base_url = draft_or_stored(&effective.base_url, &draft.base_url);
        let model = draft_or_stored(&effective.model, &draft.model);
        let api_key = draft
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(effective.api_key.as_str());
        Self::probe(&provider, &base_url, api_key, &model).await
    }

    /// 最小 completions 探活——已存配置与草稿两条入口共用（禁止两处各写一份请求构造）。
    /// R6-P：请求按 provider 分派到各自真实协议（`provider::build_probe_request` 单点）。
    async fn probe(
        provider: &str,
        base_url: &str,
        api_key: &str,
        model: &str,
    ) -> Result<String, ServiceError> {
        let (kind, _) = validated_provider(provider)?;
        if base_url.trim().is_empty() || api_key.trim().is_empty() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.ai.config_missing"
            )));
        }
        // b144：走 `outbound_client::build_with` ⇒ 宿主缺系统信任库时仍能用内嵌根证书出站
        // （裸构造在这种宿主上必然失败，于是"测试连接"报的是"client 构建失败"，
        // 而真正缺的是 ca-certificates——把人支使去查 AI 配置）。
        let client = crate::common::outbound_client::build_with("ai_config_test", |b| {
            b.timeout(std::time::Duration::from_secs(10))
        })
        .map_err(|e| ServiceError::internal("client 构建失败").with_source(e))?;
        let request = provider::build_probe_request(kind, &client, base_url, api_key, model)
            .map_err(|e| {
                ServiceError::bad_request(&pick_owned(
                    format!("连通测试配置无效: {e}"),
                    format!("Invalid connectivity test configuration: {e}"),
                ))
            })?;
        // b74（AGENTS B.4）：管理端"测试连接"是**独立故障面**（显式动作、会产生 token 费用），
        // 与业务推理（component="ai"）、探针（component="probe:ai"）分开计数，
        // 否则"探针慢/推理拒签"会被这个低频动作平均掉。
        let mut outbound = crate::observability::metrics::OutboundGuard::start("ai_config_test");
        let started = std::time::Instant::now();
        let resp = request
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| {
                ServiceError::bad_request(&pick_owned(
                    format!("连通失败: {e}"),
                    format!("Connectivity check failed: {e}"),
                ))
            })?;
        let ms = started.elapsed().as_millis();
        let status = resp.status().as_u16();
        if status == 200 {
            outbound.succeeded();
            Ok(pick_owned(
                format!("连通正常（模型 {model}，{ms}ms）"),
                format!("Connectivity OK (model {model}, {ms}ms)"),
            ))
        } else {
            // b145：上游给的理由（配额 / 无效凭据 / 地区限制）就在响应体里。
            // 旧写法 `text().unwrap_or_default()` 把"读不到"折成空串，消息只剩 `status=403: `。
            let body =
                crate::common::outbound_error_body::read_error_body(resp, "ai:config_test").await;
            Err(ServiceError::bad_request(&pick_owned(
                format!("连通异常 status={status}: {body}"),
                format!("Connectivity check failed: status={status}: {body}"),
            )))
        }
    }

    /// 外部依赖探活（AGENTS #5，接入 `/health`）：**零 token 成本**的可达性判定。
    ///
    /// 与 [`Self::test_connectivity`] 的分工必须清楚：后者是管理端"保存并测试"的显式
    /// 动作，会发一次最小 completion（**产生 token 费用**），不能接进周期探针；本方法
    /// 只 `GET {base_url}/models`（OpenAI 兼容 / Anthropic / Gemini 都提供模型元数据
    /// 列表接口，鉴权头按 provider 分派），2xx 即判可达。
    ///
    /// 返回 `Ok(None)` = 依赖未启用/未配置 ⇒ 探针语义为 SKIPPED（可选依赖没配不是故障）。
    /// 失败信息只带状态码与耗时：供应商响应体可能含其内部信息，不进公开端点。
    pub async fn probe_reachability(&self) -> Result<Option<String>, ServiceError> {
        let effective = self.get_effective().await?;
        if !effective.enabled
            || effective.base_url.trim().is_empty()
            || effective.api_key.trim().is_empty()
        {
            return Ok(None);
        }
        let (kind, _) = validated_provider(&effective.provider)?;
        // b144：与 chat/completions 那一支同口径（内嵌根证书回落），label 单独成桶——
        // "列模型"与"测试连接"是两个动作，故障时运维需要知道是哪一条。
        let client = crate::common::outbound_client::build_with("ai_config_models", |b| {
            b.timeout(std::time::Duration::from_secs(10))
        })
        .map_err(|e| ServiceError::internal("client 构建失败").with_source(e))?;
        let request = provider::build_reachability_request(
            kind,
            &client,
            &effective.base_url,
            &effective.api_key,
        )
        .map_err(|e| {
            ServiceError::bad_request(&pick_owned(
                format!("AI provider 配置无效: {e}"),
                format!("Invalid AI provider configuration: {e}"),
            ))
        })?;
        let started = std::time::Instant::now();
        let resp = request
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| {
                ServiceError::bad_request(&pick_owned(
                    format!("AI provider 不可达: {e}"),
                    format!("AI provider is unreachable: {e}"),
                ))
            })?;
        let ms = started.elapsed().as_millis();
        let code = resp.status().as_u16();
        if resp.status().is_success() {
            Ok(Some(pick_owned(
                format!("连通正常（HTTP {code}，{ms}ms）"),
                format!("Connectivity OK (HTTP {code}, {ms}ms)"),
            )))
        } else {
            Err(ServiceError::bad_request(&pick_owned(
                format!("AI provider 返回 HTTP {code}（{ms}ms）"),
                format!("AI provider returned HTTP {code} ({ms}ms)"),
            )))
        }
    }
}

/// API key 回显掩码（b525）：形态沿用 `masking::mask_keep(3, 4)`（前 3 后 4、中段
/// 按实际长度补 `*`），但总长不足 14 时整值替换为同长 `*`——`mask_keep` 的通用
/// 契约只保证"至少掩码 1 位"，8 位 key 会被回显成 `123*5678`（暴露 7/8）；
/// 与 b149 encrypted_value 的"可见位数不得大于隐藏位数"凭据口径对齐。
fn mask_api_key(value: &str) -> String {
    let trimmed = value.trim();
    let n = trimmed.chars().count();
    if n == 0 {
        return String::new();
    }
    if n < 14 {
        return "*".repeat(n);
    }
    crate::utils::masking::mask_keep(trimmed, 3, 4)
}

/// 草稿字段非空则取草稿、否则沿用已存值（b341：与 `update` 的"空串 = 保留原值"逐字一致，
/// 也与 `upload_config_service::merge_draft` 同口径——两处各写一遍会漂）。
fn draft_or_stored(stored: &str, draft: &str) -> String {
    let d = draft.trim();
    if d.is_empty() {
        stored.to_string()
    } else {
        d.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AiConfig, AiConfigService, AiConfigUpdateDto, MAX_SEMANTIC_NOTES_CHARS, SysConfigService,
        draft_or_stored, mask_api_key,
    };
    use crate::shared_store::{LocalStore, SharedStore};
    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::MigratorTrait;
    use std::sync::Arc;

    fn base_update_dto() -> AiConfigUpdateDto {
        AiConfigUpdateDto {
            enabled: true,
            provider: "openai".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key: None,
            model: "gpt-4o-mini".into(),
            allowed_tables: vec!["sys_user".into()],
            daily_request_limit: None,
            daily_token_limit: None,
            tenant_daily_request_limit: None,
            tenant_daily_token_limit: None,
            semantic_notes: None,
            few_shot_examples: None,
            prompt_template: None,
            dict_mappings: None,
        }
    }

    #[tokio::test]
    async fn semantic_config_round_trips_with_long_text_and_update_is_atomic() {
        let db = Arc::new(
            Database::connect("sqlite::memory:")
                .await
                .expect("sqlite memory"),
        );
        migration::Migrator::up(db.as_ref(), None)
            .await
            .expect("migrator up");
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new((*db).clone()));
        let svc = AiConfigService::new(
            db.clone(),
            SysConfigService::new((*db).clone(), store),
            AiConfig::default(),
            "test-enc-key".into(),
        );
        // 超过 sys_config.config_value varchar(255) 的长文本必须能保存并原样回显
        let long_notes = "订单口径=已完成订单金额合计；".repeat(30);
        assert!(long_notes.chars().count() > 255);
        let mut dto = base_update_dto();
        dto.semantic_notes = Some(long_notes.clone());
        dto.few_shot_examples = Some("问：用户总数 => SELECT COUNT(user_id) FROM sys_user".into());
        dto.prompt_template = Some("优先使用 status 列判断账号是否可用。".into());
        dto.dict_mappings = Some("sys_user.status=sys_normal_disable".into());
        svc.update(&dto).await.expect("保存语义层配置");
        let masked = svc.masked().await.expect("读取回显");
        assert_eq!(masked.semantic_notes, long_notes);
        assert_eq!(
            masked.few_shot_examples,
            "问：用户总数 => SELECT COUNT(user_id) FROM sys_user"
        );
        assert_eq!(masked.dict_mappings, "sys_user.status=sys_normal_disable");
        let semantic = svc.semantic_config().await.expect("读取语义配置");
        assert_eq!(semantic.semantic_notes, long_notes);
        assert_eq!(
            semantic.prompt_template,
            "优先使用 status 列判断账号是否可用。"
        );

        // 未提交语义字段（None）的更新保留已存语义层值，只改基础配置
        let mut partial = base_update_dto();
        partial.model = "gpt-4o".into();
        svc.update(&partial).await.expect("部分更新");
        let masked2 = svc.masked().await.expect("再次回显");
        assert_eq!(masked2.model, "gpt-4o");
        assert_eq!(masked2.semantic_notes, long_notes, "None 不得清空语义层");

        // 超限在写库前 400 拒绝，基础配置也不能被写入
        let mut too_long = base_update_dto();
        too_long.model = "should-not-save".into();
        too_long.semantic_notes = Some("长".repeat(MAX_SEMANTIC_NOTES_CHARS + 1));
        assert!(svc.update(&too_long).await.is_err(), "超限必须拒绝");
        assert_eq!(
            svc.masked().await.expect("回显").model,
            "gpt-4o",
            "校验失败不得留下半应用配置"
        );

        // 种子行缺失时附加语句受影响 0 行 → 整个事务回滚，sys.ai.model 不得被改
        db.execute_unprepared("DELETE FROM ai_semantic_config WHERE id = 1")
            .await
            .expect("delete seed row");
        let mut missing_row = base_update_dto();
        missing_row.model = "rolled-back".into();
        missing_row.semantic_notes = Some("x".into());
        assert!(svc.update(&missing_row).await.is_err(), "缺行必须报错");
        let backend = db.get_database_backend();
        let row = db
            .query_one_raw(crate::common::sql_dialect::stmt(
                backend,
                "SELECT config_value FROM sys_config WHERE tenant_id = ? AND config_key = ?",
                [0i64.into(), "sys.ai.model".into()],
            ))
            .await
            .expect("query model")
            .expect("row exists");
        let model: Option<String> = row.try_get("", "config_value").expect("decode model");
        assert_eq!(
            model.as_deref(),
            Some("gpt-4o"),
            "语义表写失败必须回滚 sys.ai.* 事务"
        );
    }

    #[test]
    fn api_key_mask_hides_short_keys_and_keeps_long_shape() {
        // 短 key 整值掩码：8 位 key 不能被回显成 `123*5678`（暴露 7/8）
        assert_eq!(mask_api_key(""), "");
        assert_eq!(mask_api_key("12345678"), "********");
        assert_eq!(mask_api_key("1234567890123"), "*************");
        // 总长 14 起隐藏位数 ≥ 可见位数（7 + 7 星号）
        assert_eq!(mask_api_key("12345678901234"), "123*******1234");
        let long = mask_api_key("sk-1234567890abcdef");
        assert!(long.starts_with("sk-") && long.ends_with("cdef"));
        assert!(!long.contains("1234567890"), "中段明文不得回显：{long}");
    }

    #[test]
    fn draft_overrides_only_when_non_empty() {
        // 填了 ⇒ 用草稿（测试的是屏上这份配置）
        assert_eq!(
            draft_or_stored("https://old/v1", " https://new/v1 "),
            "https://new/v1"
        );
        // 空串 / 纯空白 ⇒ 沿用已存（掩码回显的 api_key、未改的 model 都是这种形状）
        assert_eq!(draft_or_stored("gpt-4o-mini", ""), "gpt-4o-mini");
        assert_eq!(draft_or_stored("gpt-4o-mini", "   "), "gpt-4o-mini");
        // 已存为空 + 草稿为空 ⇒ 仍为空（上层 probe 会报 config_missing，不在这里伪造缺省）
        assert_eq!(draft_or_stored("", ""), "");
    }

    // ==================== b703（R6-P）provider 校验 / 探活 / 健康探测 ====================

    async fn migrated_db() -> Arc<sea_orm::DatabaseConnection> {
        let db = Arc::new(
            Database::connect("sqlite::memory:")
                .await
                .expect("sqlite memory"),
        );
        migration::Migrator::up(db.as_ref(), None)
            .await
            .expect("migrator up");
        db
    }

    fn service_with_startup(
        db: Arc<sea_orm::DatabaseConnection>,
        startup: AiConfig,
    ) -> AiConfigService {
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new((*db).clone()));
        let config_service = SysConfigService::new((*db).clone(), store);
        AiConfigService::new(db, config_service, startup, "test-enc-key".into())
    }

    #[tokio::test]
    async fn update_rejects_unknown_provider_without_writing() {
        let db = migrated_db().await;
        let svc = service_with_startup(db, AiConfig::default());

        let mut native = base_update_dto();
        native.provider = " Anthropic ".into();
        svc.update(&native).await.expect("受控枚举值应可保存");
        assert_eq!(
            svc.masked().await.expect("回显").provider,
            "anthropic",
            "provider 应按受控枚举规范化写回"
        );

        let mut bad = base_update_dto();
        bad.provider = "deepseek".into();
        bad.model = "should-not-write".into();
        let err = svc
            .update(&bad)
            .await
            .expect_err("未知 provider 必须 400 拒绝");
        assert_eq!(err.code, 400);
        assert!(
            !err.message.contains("error.ai."),
            "拒绝文案不得是裸 i18n key: {}",
            err.message
        );
        let masked = svc.masked().await.expect("回显");
        assert_eq!(masked.provider, "anthropic", "拒绝后 provider 不得被改");
        assert_ne!(masked.model, "should-not-write", "拒绝后不得写入任何键");
    }

    #[tokio::test]
    async fn probe_dispatches_each_provider_to_its_native_protocol() {
        use axum::http::HeaderMap;
        use axum::response::Json;
        use axum::routing::post;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new()
            .route(
                "/v1/chat/completions",
                post(
                    |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer key")
                        );
                        assert_eq!(body["max_tokens"], 1);
                        Json(serde_json::json!({"choices": []}))
                    },
                ),
            )
            .route(
                "/v1/messages",
                post(
                    |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(
                            headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                            Some("key")
                        );
                        assert_eq!(
                            headers
                                .get("anthropic-version")
                                .and_then(|v| v.to_str().ok()),
                            Some("2023-06-01")
                        );
                        assert_eq!(body["max_tokens"], 1);
                        assert_eq!(body["model"], "claude-test");
                        Json(serde_json::json!({"content": [{"type": "text", "text": "ok"}]}))
                    },
                ),
            )
            .route(
                "/v1beta/models/gemini-test:generateContent",
                post(
                    |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(
                            headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                            Some("gem-key")
                        );
                        assert_eq!(body["generationConfig"]["maxOutputTokens"], 1);
                        Json(serde_json::json!({"candidates": []}))
                    },
                ),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());

        let msg = AiConfigService::probe("openai", &format!("{base}/v1"), "key", "gpt-test")
            .await
            .expect("OpenAI 兼容探活");
        assert!(
            msg.contains("连通正常") && msg.contains("gpt-test"),
            "{msg}"
        );
        let msg = AiConfigService::probe("anthropic", &format!("{base}/v1"), "key", "claude-test")
            .await
            .expect("Anthropic 原生探活");
        assert!(
            msg.contains("连通正常") && msg.contains("claude-test"),
            "{msg}"
        );
        let msg = AiConfigService::probe(
            "gemini",
            &format!("{base}/v1beta"),
            "gem-key",
            "gemini-test",
        )
        .await
        .expect("Gemini 原生探活");
        assert!(
            msg.contains("连通正常") && msg.contains("gemini-test"),
            "{msg}"
        );

        let err = AiConfigService::probe("unknown", &format!("{base}/v1"), "key", "m")
            .await
            .expect_err("未知 provider 探活必须拒绝");
        assert_eq!(err.code, 400);
        server.abort();
    }

    #[tokio::test]
    async fn update_still_rejects_blank_provider_or_model() {
        let db = migrated_db().await;
        let svc = service_with_startup(
            db,
            AiConfig {
                enabled: true,
                provider: "openai".into(),
                base_url: "https://api.openai.com/v1".into(),
                api_key: "k".into(),
                model: "stored-model".into(),
                ..AiConfig::default()
            },
        );
        for (provider, model) in [("", "m"), ("   ", "m"), ("openai", ""), ("openai", "  ")] {
            let mut dto = base_update_dto();
            dto.provider = provider.into();
            dto.model = model.into();
            let err = svc
                .update(&dto)
                .await
                .expect_err("保存路径必须拒绝空 provider/model");
            assert_eq!(err.code, 400, "{provider:?}/{model:?}: {err:?}");
        }
    }

    #[tokio::test]
    async fn blank_draft_provider_and_model_fall_back_to_stored_values() {
        use axum::http::HeaderMap;
        use axum::routing::post;
        use garde::Validate;

        // DTO 层必须放行留空（历史 garde min=1 会让 HTTP 401/400 早退，草稿回落逻辑不可达）
        let mut blank = base_update_dto();
        blank.provider = String::new();
        blank.model = "   ".into();
        assert!(
            blank.validate().is_ok(),
            "草稿测试允许 provider/model 留空回落已存值"
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/chat/completions",
            post(
                |headers: HeaderMap, axum::Json(body): axum::Json<serde_json::Value>| async move {
                    assert_eq!(
                        headers.get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer stored-key")
                    );
                    assert_eq!(body["model"], "stored-model");
                    axum::Json(serde_json::json!({"choices": [{"message": {"content": "ok"}}]}))
                },
            ),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let db = migrated_db().await;
        // 迁移种子会写入 sys.ai.model=gpt-4o-mini；显式改成 stored-model，验证空白草稿回落
        // 的是“已存运行时值”而不是启动参数或迁移缺省。
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = 'stored-model' WHERE config_key = 'sys.ai.model'",
        )
        .await
        .expect("seed stored model");
        let startup = AiConfig {
            enabled: true,
            provider: "openai".into(),
            base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
            api_key: "stored-key".into(),
            model: "startup-model".into(),
            ..AiConfig::default()
        };
        let svc = service_with_startup(db, startup);
        let mut draft = base_update_dto();
        draft.provider = String::new();
        draft.base_url = String::new();
        draft.model = "  ".into();
        draft.api_key = None;
        let msg = svc
            .test_connectivity_draft(&draft)
            .await
            .expect("留空 provider/model 必须回落已存配置完成探活");
        assert!(msg.contains("stored-model"), "{msg}");
        server.abort();
    }

    #[tokio::test]
    async fn draft_connectivity_uses_draft_provider_with_stored_endpoint() {
        use axum::http::HeaderMap;
        use axum::routing::post;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new().route(
            "/v1/messages",
            post(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                    Some("stored-key")
                );
                axum::Json(serde_json::json!({"content": [{"type": "text", "text": "ok"}]}))
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let db = migrated_db().await;
        let startup = AiConfig {
            enabled: true,
            provider: "openai".into(),
            base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
            api_key: "stored-key".into(),
            model: "stored-model".into(),
            ..AiConfig::default()
        };
        let svc = service_with_startup(db, startup);

        // 草稿只改 provider/model（base_url 留空 ⇒ 走已存端点，不触发草稿 SSRF 校验）
        let mut draft = base_update_dto();
        draft.provider = "anthropic".into();
        draft.base_url = String::new();
        draft.model = "claude-draft".into();
        let msg = svc
            .test_connectivity_draft(&draft)
            .await
            .expect("草稿 provider 必须生效并走 Anthropic 协议");
        assert!(msg.contains("claude-draft"), "应使用草稿模型名: {msg}");
        server.abort();
    }

    #[tokio::test]
    async fn reachability_probe_uses_provider_specific_auth_headers() {
        use axum::http::HeaderMap;
        use axum::routing::get;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        let app = axum::Router::new()
            .route(
                "/v1/models",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                        Some("anth-key")
                    );
                    assert_eq!(
                        headers
                            .get("anthropic-version")
                            .and_then(|v| v.to_str().ok()),
                        Some("2023-06-01")
                    );
                    assert!(headers.get("authorization").is_none());
                    axum::Json(serde_json::json!({"data": []}))
                }),
            )
            .route(
                "/v1beta/models",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                        Some("gem-key")
                    );
                    axum::Json(serde_json::json!({"models": []}))
                }),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let db = migrated_db().await;
        // 种子迁移写入 sys.ai.enabled=false（运行时键优先于启动配置），探活前显式热开启。
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = 'true' WHERE config_key = 'sys.ai.enabled'",
        )
        .await
        .expect("enable sys.ai.enabled");
        // 种子同样写入 sys.ai.provider=openai（非空运行时键优先于启动配置），按用例切换。
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = 'anthropic' WHERE config_key = 'sys.ai.provider'",
        )
        .await
        .expect("set sys.ai.provider=anthropic");

        let startup = AiConfig {
            enabled: true,
            provider: "anthropic".into(),
            base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
            api_key: "anth-key".into(),
            ..AiConfig::default()
        };
        let svc = service_with_startup(db, startup);
        let detail = svc
            .probe_reachability()
            .await
            .expect("Anthropic 探活")
            .expect("启用且已配置应返回 Some");
        assert!(detail.contains("连通正常"), "{detail}");

        // 第二组用独立内存库避免复用上一实例的配置缓存；种子值同样按用例改写后再探活。
        let db = migrated_db().await;
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = 'true' WHERE config_key = 'sys.ai.enabled'",
        )
        .await
        .expect("enable sys.ai.enabled");
        db.execute_unprepared(
            "UPDATE sys_config SET config_value = 'gemini' WHERE config_key = 'sys.ai.provider'",
        )
        .await
        .expect("set sys.ai.provider=gemini");
        let startup = AiConfig {
            enabled: true,
            provider: "gemini".into(),
            base_url: format!("http://127.0.0.1:{}/v1beta", addr.port()),
            api_key: "gem-key".into(),
            ..AiConfig::default()
        };
        let svc = service_with_startup(db, startup);
        let detail = svc
            .probe_reachability()
            .await
            .expect("Gemini 探活")
            .expect("启用且已配置应返回 Some");
        assert!(detail.contains("连通正常"), "{detail}");
        server.abort();
    }
}
