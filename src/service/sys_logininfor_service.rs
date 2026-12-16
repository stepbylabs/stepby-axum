//! 登录日志模块 Service 层
//!
//! 职责：
//! - 登录日志分页查询（多条件筛选：ipaddr / user_name / status / 时间范围）
//! - 登录日志批量删除（物理删除）
//! - 解锁用户（删除该用户的登录失败日志）
//! - 清空登录日志
//!
//! 不依赖任何 Web 框架类型（axum / tower / tower-http）

use chrono::NaiveDateTime;
use sea_orm::{DatabaseConnection, Set};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_logininfor::{
    ActiveModel as LogininforAM, Column as LogininforColumn, Model as SysLogininforModel,
};
use crate::repository::sys_logininfor::SysLogininforRepository;

// ==================== DTO ====================

/// 登录日志分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogininforQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    /// 登录 IP 地址（模糊查询，字段名对齐前端 ipaddr 全小写）
    pub ipaddr: Option<String>,
    /// 用户名称（模糊查询）
    pub user_name: Option<String>,
    /// 登录状态（"0"=成功 "1"=失败，精确查询）
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
    /// 游标（keyset 深分页）：上一页最后一条 info_id。存在时启用深分页（PK < last_id），
    /// 不存在时沿用 pageNum/pageSize 的 OFFSET 分页，向后兼容。
    pub last_id: Option<i64>,
    /// 显式「按租户筛选」（`[ui].tenant_filter` 决定前端是否给出入口）。
    ///
    /// 服务层把它与 `tenant_scope` **相与**（AND）⇒ 只能收窄、永不放宽。
    pub tenant_id: Option<i64>,
}

impl From<&LogininforQueryDto> for PageDomain {
    fn from(dto: &LogininforQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

// ==================== Service 实现 ====================

/// 允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖登录日志业务展示列；`tenant_id` / `user_agent` 等内部列不开放动态排序。
const SORTABLE_COLUMNS: &[(&str, LogininforColumn)] = &[
    ("info_id", LogininforColumn::InfoId),
    ("ipaddr", LogininforColumn::Ipaddr),
    ("user_name", LogininforColumn::UserName),
    ("status", LogininforColumn::Status),
    ("login_time", LogininforColumn::LoginTime),
];

/// 登录每日统计窗口上限（b557）：repository 按天回填桶，无上限会让用户可写的
/// 报表 config `days` 触发巨量循环/内存分配，极端值还会令 `Duration::days` panic。
pub const MAX_DAILY_STATS_DAYS: i64 = 365;

/// 统计窗口归一：始终落在 1..=MAX_DAILY_STATS_DAYS（服务层最后一道防线）
pub fn normalize_daily_stats_days(days: i64) -> i64 {
    days.clamp(1, MAX_DAILY_STATS_DAYS)
}

/// 登录日志模块 Service
pub struct SysLogininforService {
    logininfor_repo: SysLogininforRepository,
}

impl SysLogininforService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            logininfor_repo: SysLogininforRepository::new(db),
        }
    }

    /// 写入一条 SSO 令牌签发登录日志（B-2：handler 层 ORM 下沉）
    ///
    /// 原 `sso_handler` 在 spawn 任务内直接构造 `ActiveModel` 并 `insert`，
    /// 违反分层。此处收敛为服务方法，handler 只负责并发调度与 best-effort 容错。
    ///
    /// 参数与字段口径保持与原实现一致（browser="SSO"、os="-"、status="0"）。
    pub async fn write_sso_issue_log(
        &self,
        tenant_id: i64,
        user_id: i64,
        user_name: String,
        ipaddr: String,
        client_id: String,
    ) -> Result<(), ServiceError> {
        let now = crate::common::datetime::now_naive();
        let mut am = LogininforAM {
            ..Default::default()
        };
        am.tenant_id = Set(tenant_id);
        am.user_id = Set(user_id);
        am.user_name = Set(Some(user_name));
        am.ipaddr = Set(Some(ipaddr));
        am.login_location = Set(None);
        am.browser = Set(Some("SSO".to_string()));
        am.os = Set(Some("-".to_string()));
        am.status = Set(Some("0".to_string()));
        am.msg = Set(Some(format!("SSO 令牌签发: {client_id}")));
        am.login_time = Set(Some(now));
        self.logininfor_repo.insert(am).await?;
        Ok(())
    }

    /// 分页查询登录日志
    ///
    /// 支持 ipaddr 模糊、user_name 模糊、status 精确、时间范围筛选，按 login_time 倒序。
    /// begin_time / end_time 为 `%Y-%m-%d` 格式字符串，解析失败返回 `ServiceError::bad_request`。
    pub async fn get_logininfor_page(
        &self,
        query: LogininforQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysLogininforModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_logininfor::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin_time = __time_range.begin;
        let end_time = __time_range.end;

        let (rows, total) = self
            .logininfor_repo
            .find_page_filtered(
                offset,
                limit,
                query.ipaddr.as_deref(),
                query.user_name.as_deref(),
                None,
                query.status.as_deref(),
                begin_time,
                end_time,
                query.last_id,
                tenant_scope,
                query.tenant_id,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 自助入口（`GET /monitor/my-login/list`）：**强制只返回本人**的登录记录。
    ///
    /// 与 [`Self::get_logininfor_page`] 的区别只有一条：属主谓词。
    /// `sys_logininfor` 表没有 `user_id` 列，故属主用 `user_name` **精确相等**
    /// （`eq`，不是 `like`）——模糊匹配会让"用户名是他人前缀"的账号看到他人记录
    /// （IP、失败原因、登录时刻），与 b419 的 my-session 越界同一形态。
    ///
    /// 调用方传进来的 `user_name` 查询条件被**忽略**（前端不得指定他人），
    /// 属主恒由登录态决定；`tenant_scope` 继续与属主谓词相与（双保险）。
    pub async fn get_my_logininfor_page(
        &self,
        query: LogininforQueryDto,
        tenant_scope: Option<i64>,
        owner: (i64, &str),
    ) -> Result<(Vec<SysLogininforModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_logininfor::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin_time = __time_range.begin;
        let end_time = __time_range.end;

        let (owner_user_id, owner_user_name) = owner;
        // 属主为空（不该发生：Operator 保证已登录）⇒ fail-closed 返回空集，
        // 绝不放宽成"不过滤"（那会把自助入口变成全租户读取面）。
        if owner_user_name.trim().is_empty() || owner_user_id <= 0 {
            return Ok((Vec::new(), 0));
        }

        let (rows, total) = self
            .logininfor_repo
            .find_page_filtered(
                offset,
                limit,
                query.ipaddr.as_deref(),
                // 管理员侧的 LIKE 条件**不传入**：自助入口的筛选面只有属主 + 时间/状态/IP
                None,
                Some((owner_user_id, owner_user_name)),
                query.status.as_deref(),
                begin_time,
                end_time,
                query.last_id,
                tenant_scope,
                // 平台代管筛选对自助入口无意义（属主已定死），不传
                None,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 导出登录日志（受 EXPORT_MAX_ROWS 限制，绕过 PageDomain 的 100 行截断）
    ///
    /// 与 `get_logininfor_page` 的差异：使用 EXPORT_MAX_ROWS 作为 limit，
    /// 而非 PageDomain.limit()（受 MAX_PAGE_SIZE=100 限制），避免静默截断。
    pub async fn export_logininfors(
        &self,
        query: LogininforQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysLogininforModel>, ServiceError> {
        let page = PageDomain::from(&query);
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_logininfor::Entity>(prop, SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin_time = __time_range.begin;
        let end_time = __time_range.end;

        let (rows, _) = self
            .logininfor_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.ipaddr.as_deref(),
                query.user_name.as_deref(),
                None,
                query.status.as_deref(),
                begin_time,
                end_time,
                None, // 导出固定走 OFFSET 全量路径，不走 keyset
                tenant_scope,
                query.tenant_id,
                sort,
            )
            .await?;
        Ok(rows)
    }

    /// 批量删除登录日志（物理删除）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户日志；`None`（平台）→ 不过滤。
    pub async fn delete_logininfors(
        &self,
        info_ids: Vec<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        self.logininfor_repo
            .delete_by_ids(info_ids, tenant_scope)
            .await?;
        Ok(())
    }

    /// 解锁用户（删除该用户的登录失败日志，status=1）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅删除本租户日志；`None`（平台）→ 不过滤。
    pub async fn unlock_user(
        &self,
        user_name: &str,
        tenant_scope: Option<i64>,
    ) -> Result<(), ServiceError> {
        self.logininfor_repo
            .delete_by_user_name(user_name, tenant_scope)
            .await?;
        Ok(())
    }

    /// 清空登录日志（物理删除）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅清空本租户日志；`None`（平台）→ 清空全部。
    pub async fn clean_logininfors(&self, tenant_scope: Option<i64>) -> Result<(), ServiceError> {
        self.logininfor_repo.clean_all(tenant_scope).await?;
        Ok(())
    }

    /// 清理 N 天前的登录日志（按 login_time 过滤，保留最近 N 天）
    ///
    /// 供定时任务 cleanup_expired_logs 调用（P0-R81-019）。
    /// 默认保留 90 天，避免登录日志无限增长导致生产崩溃。
    pub async fn cleanup_old_logs(&self, days: i64) -> Result<u64, ServiceError> {
        let cutoff = crate::common::datetime::cutoff_days_ago(days);
        // 后台定时清理无操作人上下文，按平台视角（None）全量清理
        let result = self.logininfor_repo.delete_older_than(cutoff, None).await?;
        Ok(result.rows_affected)
    }

    /// 按时间范围清理登录日志（物理删除 `[begin, end]` 区间的日志，边界含端点）
    ///
    /// 供 `DELETE /monitor/logininfor/clean?params[beginTime]=&params[endTime]=` 使用：
    /// 传入 `begin_time` / `end_time`（`%Y-%m-%d`）显式清理指定时间段的日志。
    /// 单侧不传时该侧不设边界。解析失败返回 `ServiceError::bad_request`。
    pub async fn clean_logininfors_by_range(
        &self,
        begin_time: Option<String>,
        end_time: Option<String>,
        tenant_scope: Option<i64>,
    ) -> Result<u64, ServiceError> {
        // b419：区间判据收敛到 `common::cleanup_range` 单一事实源。
        // 旧实现把空白串解析成 `None` 后直接交给 `delete_by_time_range(None, None)`
        // ⇒ 两侧都传空串时**删除该租户全部登录日志**（与"按区间清理"的契约相反）。
        // 本入口是 `*_by_range`：拿不到区间必须 400，不能退回"不限制"。
        let Some(range) = crate::common::cleanup_range::parse_cleanup_range(
            begin_time.as_deref(),
            end_time.as_deref(),
        )?
        else {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.common.cleanup_range_both_required"
            )));
        };
        let result = self
            .logininfor_repo
            .delete_by_time_range(Some(range.begin), Some(range.end), tenant_scope)
            .await?;
        Ok(result.rows_affected)
    }

    /// 登录统计：最近 N 天每天成功/失败次数（首页仪表盘用）
    ///
    /// tenant_scope=Some(t) 时按租户维度统计（报表快照等按租户）。
    pub async fn daily_stats(
        &self,
        days: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<LoginDailyStat>, ServiceError> {
        let days = normalize_daily_stats_days(days);
        let rows = self.logininfor_repo.daily_stats(days, tenant_scope).await?;
        Ok(rows
            .into_iter()
            .map(|(date, success, fail)| LoginDailyStat {
                date,
                success,
                fail,
            })
            .collect())
    }

    /// 查询自 since 以来失败登录按 IP 分组，返回 count >= min_count 的 (ip, count) 列表
    ///
    /// 用于登录异常检测 scheduler 任务。
    pub async fn find_failed_group_by_ip(
        &self,
        since: NaiveDateTime,
        min_count: i64,
    ) -> Result<Vec<(String, i64)>, ServiceError> {
        Ok(self
            .logininfor_repo
            .find_failed_group_by_ip(since, min_count)
            .await?)
    }

    /// 统计今日登录失败的不重复 IP 数（dashboard stats 用）
    pub async fn count_today_failed_ips(
        &self,
        tenant_scope: Option<i64>,
    ) -> Result<i64, ServiceError> {
        Ok(self
            .logininfor_repo
            .count_today_failed_ips(tenant_scope)
            .await?)
    }

    /// 查询在线用户（最近 30 分钟内登录成功的记录）
    ///
    /// 简化实现：当前未在 Redis 中存储登录 token 列表，故通过 sys_logininfor 表
    /// 查询 status="0" 且 login_time 在最近 30 分钟内的记录，按 login_time 倒序返回。
    /// 限制返回数量上限（默认 500），避免单次查询返回过多记录。
    ///
    /// # 已废弃（P1-19 方案 B）
    ///
    /// 在线用户列表已改用 Redis `online:{token_hash}` → `OnlineSession` JSON 方案
    /// （见 `monitor_online_handler::list`），本方法仅作为 Redis 故障时的 fallback。
    ///
    /// 已知问题（已由新方案修复）：
    /// - 30 分钟硬窗口：登录 31 分钟后从列表消失，即使 JWT 24h 仍有效
    /// - 无法反映登出状态：logout 未删除 online key，登出后仍显示在线 30 分钟
    #[deprecated(
        since = "0.1.0",
        note = "P1-19 方案 B：改用 monitor_online_handler::list 的 Redis SCAN + MGET 方案，本方法仅作 Redis 故障 fallback"
    )]
    pub async fn get_online_users(
        &self,
        ipaddr: Option<&str>,
        user_name: Option<&str>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysLogininforModel>, ServiceError> {
        let since = crate::common::datetime::now_naive() - chrono::Duration::minutes(30);
        let rows = self
            .logininfor_repo
            .find_online(
                since,
                ipaddr,
                user_name,
                crate::common::constants::DROPDOWN_MAX_ROWS,
                tenant_scope,
            )
            .await?;
        Ok(rows)
    }
}

/// 登录每日统计项
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, ts_rs::TS)]
#[serde(rename_all = "camelCase")]
#[ts(export, export_to = "LoginDailyStat.ts", rename_all = "camelCase")]
pub struct LoginDailyStat {
    /// 日期（YYYY-MM-DD）
    pub date: String,
    /// 成功登录次数
    pub success: i64,
    /// 失败登录次数
    pub fail: i64,
}

#[cfg(test)]
mod tests {
    use super::{MAX_DAILY_STATS_DAYS, normalize_daily_stats_days};

    #[test]
    fn test_normalize_daily_stats_days() {
        assert_eq!(normalize_daily_stats_days(0), 1);
        assert_eq!(normalize_daily_stats_days(-30), 1);
        assert_eq!(normalize_daily_stats_days(7), 7);
        assert_eq!(
            normalize_daily_stats_days(MAX_DAILY_STATS_DAYS),
            MAX_DAILY_STATS_DAYS
        );
        assert_eq!(normalize_daily_stats_days(i64::MAX), MAX_DAILY_STATS_DAYS);
    }
}
