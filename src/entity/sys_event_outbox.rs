//! sys_event_outbox 实体定义（b682 可插拔 MQ 事务型 outbox）。
//!
//! - `status`: `pending` / `published` / `dead`；
//! - `payload`: 既有领域事件信封 JSON（`{ source, event, occurredAt, data }`），
//!   投递时在顶层追加 `id` / `attempt` 后作为 MQ 线消息体；
//! - `lease_owner` + `lease_until`: 多实例抢占租约（到期可被其它实例接管）；
//! - 迁移：`m20261230_000001_event_outbox`；启动兜底：
//!   `initialize::schema::ensure_event_outbox_table`（两者等价，存量库不跑迁移）。

use chrono::NaiveDateTime;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "sys_event_outbox")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub event_id: String,
    pub tenant_id: i64,
    pub event_type: String,
    pub payload: String,
    pub status: String,
    pub attempts: i32,
    pub next_retry_at: Option<NaiveDateTime>,
    pub lease_owner: Option<String>,
    pub lease_until: Option<NaiveDateTime>,
    pub last_error: Option<String>,
    pub created_at: NaiveDateTime,
    pub published_at: Option<NaiveDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
