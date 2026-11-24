//! sys_recording_command 实体（录制快捷命令）
//!
//! 一条命令 = 一条录制好的操作序列 + 展示配置 + 回放选项，用户可在不同界面调用。
//! - placement：context（右键）/ workbench（工作台）/ both
//! - scope：右键可见的路由作用域，`*` 表示全部，或逗号分隔的路由前缀
//! - options_json：回放选项（stopOnError/maxSteps/vars/timeoutSecs），不含 dryRun
//!
//! **安全边界**：本表只存「配置」，不存凭据、不授予权限。执行时服务端必须重新
//! 校验 `tool:recording:replay` 权限与目标录制在同一租户可见——配置命令不能绕过
//! 回放权限，也不能借命令引用他租录制。

use chrono::NaiveDateTime;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;

use crate::common::datetime;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize, TS, ToSchema)]
#[sea_orm(table_name = "sys_recording_command")]
#[serde(rename_all = "camelCase")]
#[ts(
    export,
    rename = "SysRecordingCommand",
    export_to = "SysRecordingCommand.ts",
    rename_all = "camelCase"
)]
#[schema(as = SysRecordingCommand)]
pub struct Model {
    pub tenant_id: i64,
    #[sea_orm(primary_key)]
    pub command_id: i64,
    /// 属主 user_id（个人数据，仅本人可见/可管）
    pub owner_id: i64,
    /// 命令显示名
    pub name: String,
    /// 图标名（Element Plus 组件名或 svg-icon class）
    pub icon: String,
    /// 绑定的录制 ID
    pub recording_id: i64,
    /// 放置位置：context / workbench / both
    pub placement: String,
    /// 右键作用域：`*` 或逗号分隔路由前缀
    pub scope: String,
    /// 回放选项 JSON（可空）
    pub options_json: Option<String>,
    /// 是否启用：'1' 启用 / '0' 停用
    pub enabled: String,
    /// 排序号（小在前）
    pub sort: i32,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub create_time: Option<NaiveDateTime>,
    #[serde(
        serialize_with = "datetime::serialize_opt",
        deserialize_with = "datetime::deserialize_opt"
    )]
    #[ts(as = "Option<String>")]
    pub update_time: Option<NaiveDateTime>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
