// stepby-axum/src/repository/recording_command.rs
//! 录制快捷命令（sys_recording_command 表）数据访问层
//!
//! 个人数据：所有查询都强制带 tenant_id + owner_id 双谓词——这是「命令只能本人
//! 可见/可管」的结构性保证，不依赖调用方记得传 owner（service 层也无法绕过）。
//! 单个删除同样带双谓词，杜绝「改 id 删别人的命令」。

use sea_orm::*;

use crate::entity::sys_recording_command::{
    ActiveModel as CommandActive, Column, Entity as RecordingCommand, Model,
};
use crate::repository::base::BaseRepository;

#[derive(Clone)]
pub struct RecordingCommandRepository {
    base: BaseRepository<RecordingCommand>,
}

impl RecordingCommandRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<RecordingCommand> {
        &self.base
    }

    /// 列出某用户在某租户下的全部命令（按 sort, command_id 排序）
    pub async fn list_owned(&self, tenant_id: i64, owner_id: i64) -> Result<Vec<Model>, DbErr> {
        RecordingCommand::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::OwnerId.eq(owner_id))
            .order_by_asc(Column::Sort)
            .order_by_asc(Column::CommandId)
            .all(self.base.db())
            .await
    }

    /// 按主键取一条，强制 tenant + owner 双谓词（跨用户/跨租户一律 None）
    pub async fn find_owned(
        &self,
        command_id: i64,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        RecordingCommand::find()
            .filter(Column::CommandId.eq(command_id))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::OwnerId.eq(owner_id))
            .one(self.base.db())
            .await
    }

    pub async fn insert(&self, model: CommandActive) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    pub async fn update(&self, model: CommandActive) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 删除一条，强制 tenant + owner 双谓词；返回是否真的删到行（供上层判 404）
    pub async fn delete_owned(
        &self,
        command_id: i64,
        tenant_id: i64,
        owner_id: i64,
    ) -> Result<u64, DbErr> {
        let result = RecordingCommand::delete_many()
            .filter(Column::CommandId.eq(command_id))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::OwnerId.eq(owner_id))
            .exec(self.base.db())
            .await?;
        Ok(result.rows_affected)
    }
}
