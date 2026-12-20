//! sys_web_hook_log 实体定义（WebHook 投递记录表）
//!
//! 每次出站投递留痕：事件类型、目标 URL、请求体、结果状态、响应/错误、耗时。
//! status:    "0"=成功 "1"=失败
//! status_code: HTTP 状态码（网络/超时错误为 NULL 或 0），供重试与审计。

use chrono::NaiveDateTime;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::datetime;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize, TS, ToSchema)]
#[sea_orm(table_name = "sys_web_hook_log")]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "SysWebHookLog",
    export_to = "SysWebHookLog.ts",
    rename_all = "camelCase"
)]
#[schema(as = SysWebHookLog)]
pub struct Model {
    /// 多租户归属（Phase 2 立项铺开，迁移 m20260925_000001；0=平台租户）
    pub tenant_id: i64,
    #[sea_orm(primary_key)]
    pub id: i64,
    /// 关联回调 id（回调查删后可能为 NULL）
    pub hook_id: Option<i64>,
    /// 回调名称快照
    pub hook_name: Option<String>,
    /// 触发的事件类型
    pub event_type: String,
    /// 投递目标 URL
    pub target_url: String,
    /// 请求体（JSON 序列化）
    pub payload: Option<String>,
    /// 结果状态（0=成功 1=失败）
    pub status: String,
    /// HTTP 状态码
    pub status_code: Option<i32>,
    /// b658：重试序号（0=首次投递，N=第 N 次重试；手动与自动重试共用同一计数）
    pub retry_count: i32,
    /// b658：自动重试上限快照（默认 3；测试来源或截断载荷为 0）
    pub max_retry_count: i32,
    /// b658：下次自动重试到期时间（UTC；NULL=不再排队：成功/死信/测试/存量行）
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub next_retry_time: Option<NaiveDateTime>,
    /// b658：落库 payload 是否被截断（截断体不得作为重试原文重发，fail-closed）
    pub payload_truncated: bool,
    /// b658：死信标记（自动重试耗尽或不可自动重试的失败终态，仍可人工重试）
    pub dead_letter: bool,
    /// 响应体（截断存储）
    pub response: Option<String>,
    /// 错误信息
    pub error_msg: Option<String>,
    /// 耗时（毫秒）
    pub cost_ms: i32,
    /// 投递来源（NULL=业务事件派发，'test'=手动测试发送；迁移 m20261003_000002）
    pub source: Option<String>,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub create_time: Option<NaiveDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

/// 推送记录为只追加日志，仅 create_time，无 update_time。
/// 不能复用 impl_timestamped_active_model!（该宏会写 update_time），故自定义 ActiveModelBehavior。
#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if insert {
            self.create_time = sea_orm::Set(Some(crate::common::datetime::now_naive()));
        }
        Ok(self)
    }
}
