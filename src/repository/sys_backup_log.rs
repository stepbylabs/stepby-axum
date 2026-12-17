// stepby-axum/src/repository/sys_backup_log.rs
//! sys_backup_log 数据访问层（数据备份日志表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展备份日志特有查询：
//! - 多条件分页查询（backup_type / status / 时间范围）
//! - 按 ID 查询
//! - 批量删除

use chrono::NaiveDateTime;
use sea_orm::*;

use crate::common::sort::SortOrder;
use crate::entity::sys_backup_log::{ActiveModel, Column, Entity as SysBackupLog, Model};
use crate::repository::base::BaseRepository;

/// 数据备份日志 Repository
#[derive(Clone)]
pub struct SysBackupLogRepository {
    base: BaseRepository<SysBackupLog>,
}

impl SysBackupLogRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysBackupLog> {
        &self.base
    }

    /// 多条件分页查询
    ///
    /// 支持 backup_type 精确、status 精确、时间范围筛选，按 create_time 倒序；
    /// `tenant_id = Some(t)` 时按租户收窄；`tenant_export_only = true` 时只返回
    /// `backup_type = 'tenant_export'` 的行。
    ///
    /// 批次 2：租户自助只读路径复用本方法——同时传 `tenant_id = Some(自己)` 与
    /// `tenant_export_only = true` ⇒ 结构性保证租户看不到整库备份行（含路径/大小元数据）。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `create_time DESC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        backup_type: Option<&str>,
        status: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_id: Option<i64>,
        tenant_export_only: bool,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysBackupLog::find();
        if let Some(tid) = tenant_id {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if tenant_export_only {
            query = query.filter(
                Column::BackupType
                    .eq(crate::service::sys_backup_service::BACKUP_TYPE_TENANT_EXPORT),
            );
        }
        if let Some(bt) = backup_type {
            query = query.filter(Column::BackupType.eq(bt));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 create_time DESC
        // b283 稳定分页：备份与恢复日志可能同秒写入（一次备份两行）⇒ 主键兜底
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_desc(Column::BackupId),
            None => query
                .order_by_desc(Column::CreateTime)
                .order_by_desc(Column::BackupId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 按 ID 查询
    pub async fn find_by_id(&self, backup_id: i64) -> Result<Option<Model>, DbErr> {
        SysBackupLog::find_by_id(backup_id)
            .one(self.base.db())
            .await
    }

    /// 按 ID 批量查询（避免 N+1 查询）
    pub async fn find_by_ids(&self, ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        SysBackupLog::find()
            .filter(Column::BackupId.is_in(ids.iter().copied()))
            .all(self.base.db())
            .await
    }

    /// 查询超出保留数量的 success 状态整库备份 ID 列表（按 BackupId 倒序，跳过最新 keep 条）
    ///
    /// 仅统计 `manual` / `auto` 整库备份：
    /// - `tenant_export` 是租户数据包留档，不参与轮转计数；
    /// - `restore` 只是恢复记录、无落盘文件，同样不参与。
    pub async fn find_excess_success_ids(&self, keep: usize) -> Result<Vec<i64>, DbErr> {
        let rows = SysBackupLog::find()
            .filter(
                Condition::any()
                    .add(Column::BackupType.eq("manual"))
                    .add(Column::BackupType.eq("auto")),
            )
            .filter(Column::Status.eq("success"))
            .order_by_desc(Column::BackupId)
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().skip(keep).map(|r| r.backup_id).collect())
    }

    /// 查询超出保留数量的 `success` **租户数据包** ID 列表（倒序，跳过最新 keep 条）。
    ///
    /// b420：`tenant_export` 被 `find_excess_success_ids` 明确排除（留档语义），于是它
    /// 成了全仓唯一只增不减的备份产物——每次导出几十~几百 MB，清理只有"逐条手删"。
    /// 本方法给配置化的收敛手段（`[backup].tenant_export_retain_count`，默认 0 = 不清理）。
    ///
    /// 与整库备份**分池计数**而不是混在一起：两者的保留语义不同（整库要留底若干代，
    /// 数据包要按合规周期留档），混池会让"导一次数据包挤掉一份整库备份"——那是最坏的
    /// 交叉影响：留档动作导致可恢复性下降。
    ///
    /// 仍只收 `success`：`running` 正在写、`failed` 无落盘文件（`export_tenant_package`
    /// 失败时同样走唯一的半份产物清理出口），都不该进删除清单。
    pub async fn find_excess_tenant_export_ids(&self, keep: usize) -> Result<Vec<i64>, DbErr> {
        let rows = SysBackupLog::find()
            .filter(Column::BackupType.eq("tenant_export"))
            .filter(Column::Status.eq("success"))
            .order_by_desc(Column::BackupId)
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().skip(keep).map(|r| r.backup_id).collect())
    }

    /// 查出「卡在 running」且创建时间早于 `before` 的备份日志（b73 启动期收敛用）。
    ///
    /// 为什么需要：`create_backup` 先插一条 `status='running'` 的占位行，再由子进程写终态。
    /// 进程被杀（发布重启 / OOM / Ctrl-C）时该行**永久停在 running**——备份列表页显示一个
    /// 永远在跑的备份，运维无法判断结局，且 `find_excess_success_ids` 的轮转口径也绕开它。
    /// 阈值由调用方给出（须显著大于备份子进程超时，见 `sys_backup_service::BACKUP_TIMEOUT`），
    /// 以免误判**另一个实例正在执行**的备份（多副本共用一库时仍可能读到在跑的行）。
    pub async fn find_stale_running(&self, before: NaiveDateTime) -> Result<Vec<Model>, DbErr> {
        SysBackupLog::find()
            .filter(Column::Status.eq("running"))
            .filter(Column::CreateTime.lt(before))
            .all(self.base.db())
            .await
    }

    /// 插入一条记录
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(clamp_error_msg(model)).await
    }

    /// 状态机 CAS：仅当 `status='running'` 时把备份日志推进到终态。
    ///
    /// b581：备份创建 / 租户导出 / 启动期收敛原先都从旧 `Model` 整行 `into()` 后按主键
    /// 无条件回写：并发删除会把已删行写回（或报 RecordNotUpdated），启动期收敛会把刚写好的
    /// success 覆盖成 failed，终态回写也会覆盖另一路已经落库的结局。这里只写终态所需列，
    /// 并以 `backup_id + status='running'` 作为状态 CAS：影响 1 行才算推进成功，0 行表示
    /// 记录已被删除或已落终态，由调用方按「不覆盖、不复活」处理。
    ///
    /// `error_msg` 是 `VARCHAR(1000)`；内容来自 pg_dump/mysql stderr（"每条失败语句
    /// 一行"，大库可达几十 KB）与 `format!("{e}")`。SQLite 不校验列宽 ⇒ 本仓测试看不见；
    /// MySQL 严格模式/PG 会拒绝这条**失败留痕**，恢复记录丢掉失败结论。钳制必须覆盖
    /// 所有写入形状，本方法在 set 前先按字符钳制。
    pub async fn finish_running(
        &self,
        backup_id: i64,
        status: &str,
        error_msg: Option<String>,
        file_size: Option<i64>,
    ) -> Result<bool, DbErr> {
        let mut am = ActiveModel {
            status: Set(status.to_string()),
            error_msg: Set(error_msg.map(clamp_error_text)),
            ..Default::default()
        };
        if let Some(size) = file_size {
            am.file_size = Set(size);
        }
        let result = SysBackupLog::update_many()
            .set(am)
            .filter(Column::BackupId.eq(backup_id))
            .filter(Column::Status.eq("running"))
            .exec(self.base.db())
            .await?;
        Ok(result.rows_affected == 1)
    }

    /// 批量删除（物理删除）
    pub async fn delete_by_ids(&self, ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysBackupLog::delete_many()
            .filter(Column::BackupId.is_in(ids))
            .exec(self.base.db())
            .await
    }
}

/// `error_msg` 列宽钳制（按字符，见 `common::text_limit`）。
fn clamp_error_text(msg: String) -> String {
    crate::common::text_limit::clamp_chars(
        &msg,
        crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
    )
}

/// 插入路径的 `error_msg` 列宽钳制（`finish_running` 走 [`clamp_error_text`]）。
fn clamp_error_msg(mut model: ActiveModel) -> ActiveModel {
    if let sea_orm::ActiveValue::Set(Some(msg)) = &model.error_msg {
        model.error_msg = sea_orm::ActiveValue::Set(Some(crate::common::text_limit::clamp_chars(
            msg,
            crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
        )));
    }
    model
}
