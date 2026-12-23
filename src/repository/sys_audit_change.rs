// stepby-axum/src/repository/sys_audit_change.rs
//! sys_audit_change 数据访问层（业务数据变更留痕表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展审计查询：
//! - 多条件分页（table_name / row_pk / action 精确，operator_name 模糊，时间范围）
//! - 动态排序（白名单在 service 层解析为 `SortOrder`）
//! - 导出全量（受 EXPORT_MAX_ROWS 限制）

use chrono::NaiveDateTime;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_audit_change::{Column, Entity as SysAuditChange, Model};
use crate::repository::base::BaseRepository;

/// 审计留痕导出行（列投影，**不含 before/after 快照**）。
///
/// CSV 只输出八列元信息，而 `before_data` / `after_data` 是整行 JSON 快照（业务
/// 表有多宽就多大）。原实现走整表 `Model`，在 `EXPORT_MAX_ROWS = 50000` 上限下
/// 能把数百 MB 的 JSON 读进内存——这些字节 `build_csv` 一个都不用，属"闸住的是
/// 构建段、内存在 DB 读时就已经爆掉"的形态。列投影让导出内存只随八列增长。
#[derive(Debug, Clone, sea_orm::FromQueryResult)]
pub struct AuditChangeExportRow {
    pub id: i64,
    pub operator_id: Option<i64>,
    pub operator_name: Option<String>,
    pub table_name: String,
    pub row_pk: String,
    pub action: String,
    pub changed_fields: String,
    pub operated_at: NaiveDateTime,
}

/// 审计变更 Repository
#[derive(Clone)]
pub struct SysAuditChangeRepository {
    base: BaseRepository<SysAuditChange>,
}

impl SysAuditChangeRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysAuditChange> {
        &self.base
    }

    /// 保留期清理：删除 operated_at 早于 cutoff 的留痕行（批五十七）
    ///
    /// 无防篡改链（变更留痕为写后只读快照域），直删安全；
    /// tenant_scope=Some(t) 仅清理该租户；None（平台兜底清理）→ 全量。
    pub async fn delete_older_than(
        &self,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysAuditChange::delete_many().filter(Column::OperatedAt.lt(cutoff));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.exec(self.base.db()).await
    }

    /// 插入一条变更留痕（支持事务上下文）
    pub async fn insert_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        model: crate::entity::sys_audit_change::ActiveModel,
    ) -> Result<Model, DbErr> {
        self.base.insert_conn(conn, model).await
    }

    /// 多条件分页查询
    ///
    /// 过滤：table_name / row_pk / action 精确，operator_name 模糊（含转义），
    /// 时间范围 `[begin, end]` 闭区间；`tenant_scope = Some(tid)` 时仅返回本租户记录。
    ///
    /// `sort`：动态排序（白名单已在 service 层解析）；None 回退默认 operated_at DESC。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        table_name: Option<&str>,
        row_pk: Option<&str>,
        action: Option<&str>,
        operator_name: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let query = Self::build_filtered(
            table_name,
            row_pk,
            action,
            operator_name,
            begin_time,
            end_time,
            tenant_scope,
        );

        // 过滤条件已齐备，统计总数
        let total = query.clone().count(self.base.db()).await?;

        let rows = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_desc(Column::Id),
            None => query.order_by_desc(Column::Id),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 导出全量查询（与 `find_page_filtered` 同过滤口径，不截断分页；
    /// 上限由调用方以 limit = EXPORT_MAX_ROWS 控制）
    ///
    /// 返回列投影 [`AuditChangeExportRow`]：**不加载 before/after 快照大字段**。
    /// 排序/过滤列与分页路径共用 `Self::build_filtered`，保证口径一致。
    ///
    /// `sort` 与分页路径同源：导出必须复现用户当前表头排序（b485）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_all_filtered(
        &self,
        limit: u64,
        table_name: Option<&str>,
        row_pk: Option<&str>,
        action: Option<&str>,
        operator_name: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<Vec<AuditChangeExportRow>, DbErr> {
        let query = Self::build_filtered(
            table_name,
            row_pk,
            action,
            operator_name,
            begin_time,
            end_time,
            tenant_scope,
        )
        .select_only()
        .columns([
            Column::Id,
            Column::OperatorId,
            Column::OperatorName,
            Column::TableName,
            Column::RowPk,
            Column::Action,
            Column::ChangedFields,
            Column::OperatedAt,
        ]);
        let query = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_desc(Column::Id),
            None => query.order_by_desc(Column::Id),
        };
        query
            .limit(limit)
            .into_model::<AuditChangeExportRow>()
            .all(self.base.db())
            .await
    }

    /// 组装过滤条件（分页与导出共用，保证口径一致）
    #[allow(clippy::too_many_arguments)]
    fn build_filtered(
        table_name: Option<&str>,
        row_pk: Option<&str>,
        action: Option<&str>,
        operator_name: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
    ) -> Select<SysAuditChange> {
        let mut query = SysAuditChange::find();
        // 多租户：租户操作者仅见本租户记录；平台（None）全量
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(t) = table_name {
            query = query.filter(Column::TableName.eq(t));
        }
        if let Some(pk) = row_pk {
            query = query.filter(Column::RowPk.eq(pk));
        }
        if let Some(a) = action {
            query = query.filter(Column::Action.eq(a));
        }
        if let Some(name) = operator_name {
            query = query.filter(Column::OperatorName.like(like_contains(name)));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::OperatedAt.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::OperatedAt.lte(end));
        }
        query
    }
}

#[cfg(test)]
mod tests {
    /// b471：变更留痕（`sys_audit_change`）必须接进每日清理轮。
    ///
    /// ## 立的案（一次真实的误判，值得完整记下来）
    ///
    /// 我最初 grep「`audit_change` + delete/clean/purge」时**什么都没搜到**，
    /// 于是判定「配置三处都定义好了、仓储也有 `delete_older_than`、
    /// **但调度器从未调用**」，并写了一份直接调 repository 的实现。
    ///
    /// 结果跑变异时 M2（把配置键改名）**判据仍然绿** —— 回码才发现：
    /// 调度器第 2636 行早就有
    /// `audit_change_service.clean_expired(ac_retention)`，
    /// 走的是 **service 层的 `clean_expired`**，而不是直接调 repository 的
    /// `delete_older_than`。我搜的是**下游方法名**，而生产用的是**上游服务方法名**。
    ///
    /// > 这与 b470 立的那条是同族、但方向相反：
    /// > b470 是「判据扫下游、该扫上游」；这次是「**人搜下游、该搜上游**」。
    /// > 结论一样：**判断"有没有做"要看数据流出口，不要看某个具体方法名**。
    ///
    /// 我已经写的那份实现是**重复的**（会每天多删一遍、多打一行日志），已撤掉。
    ///
    /// ## 判据钉什么
    ///
    /// 钉**真实存在的那条路径**（`clean_expired`）+ **单一配置源** + **启用/禁用语义**。
    /// 三者缺一都会让清理退化成"看起来有、实际不对"。
    #[test]
    fn b471_cleanup_round_includes_audit_change_branch() {
        let sched = include_str!("../scheduler/mod.rs");
        let sched_prod = sched.split("#[cfg(test)]").next().unwrap_or(sched);

        assert!(
            sched_prod.contains("SysAuditChangeService::new"),
            "保留期清理轮必须构造变更留痕的 service（无限增长表回归）"
        );
        assert!(
            sched_prod.contains("clean_expired("),
            "变更留痕清理必须调 service 的 clean_expired（而非绕到 repository 另写一套）"
        );
        assert!(
            sched_prod.contains("audit_change_retention_days"),
            "变更留痕清理必须读 [sys_log].audit_change_retention_days \
             （单一事实源；写死天数 = 口径分裂）"
        );
        // ⚠ 这条判据是**在文本层面**做子串匹配，而配置键名在注释里也出现过 ——
        // 首版因此被"自吞"（改掉真实调用后注释仍在，判据照绿）。
        // 修法：钉的是**调用形态**（`clean_expired(` 与 `audit_change_retention_days()`）
        // 而不是裸键名，让注释里的纯文本无法满足它。
        assert!(
            sched_prod.contains("audit_change_retention_days()"),
            "必须**调用** audit_change_retention_days() accessor（只出现在注释里不算）"
        );
    }

    /// b471：`clean_expired` 的「0 = 禁用」语义必须显式分流。
    ///
    /// 本仓 `*_retention_days` 这族的 `0` 语义**不统一**：
    /// - `[sys_log].*_retention_days` 在 oper_log 那一族是「删光」
    /// - `[log].file_retention_days = 0` 是「禁用」
    /// - `[ai].history_max_per_user = 0` 是「禁用」
    ///
    /// 审计按**禁用**实现（保留历史更符合合规直觉）。若有人把
    /// `days <= 0` 直接透传成 cutoff=now，会**把整张审计表删光** ——
    /// 而这个后果在测试里很难被发现（删光了也只是"没有审计记录"）。
    ///
    /// 所以钉住 service 层的显式分流。
    #[test]
    fn b471_clean_expired_treats_zero_as_disabled_not_purge_all() {
        let src = include_str!("../service/sys_audit_change_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let fn_start = prod
            .find("pub async fn clean_expired(")
            .expect("clean_expired 必须存在");
        let body = &prod[fn_start..];
        // 取函数体前 800 字符，足够覆盖禁用分支
        let window = match body.char_indices().nth(800) {
            Some((i, _)) => &body[..i],
            None => body,
        };
        assert!(
            window.contains("<= 0") || window.contains("<=0"),
            "clean_expired 必须以 `days <= 0` 显式分流 —— 否则 0 会被当作 \
             cutoff=now 把整张审计表删光（该后果在测试里几乎不可见：\
             「删光了」与「本来就没有」长得一样）"
        );
    }

    /// b471：**配置键必须有消费方**（防「配了但没人读」整族缺陷）。
    ///
    /// 这条判据不是针对审计表一次性的：它把 `config_schema` 里登记的**全部**配置键
    /// 与「生产代码里是否有人读」做对账。
    ///
    /// ## 为什么这一族特别容易漏
    ///
    /// `config_schema` 是**允许写的键白名单** —— 加一个键只意味着"管理端能改"，
    /// 不意味着"改了有作用"。两者之间没有任何编译器检查，只有人去读。
    /// b471 抓到的第一个实例是 `[sys_log].audit_change_retention_days`：
    /// schema 白名单、settings 字段、accessor 三处都定义好了，仓储也有
    /// `delete_older_than`，**但调度器从未调用** ⇒ 审计表只增不减，
    /// 而管理端看起来"已经能配"。
    ///
    /// ## 判据为什么不能只查字段名
    ///
    /// 本仓约定：配置字段经常由 accessor **改名后**暴露给业务层
    /// （`probe_timeout_ms` → `probe_timeout()`、`auto_purge_retention_days` →
    /// `retention_days()`、`login_ua_blocklist` → `ua_filter()`）。
    /// 只查原始字段名会把这类**合法**消费误报成"没人读"
    /// （首版实测误报 6 个，全部是 accessor 形态）。
    ///
    /// 所以判定是**三选一**：生产代码里出现
    /// ① 完整键名、② 字段短名、③ 该字段的 accessor 名（从 `impl` 块里抽）。
    ///
    /// ## 采集面自检
    ///
    /// 键数下限 100（实有 155）—— 解析逻辑一坏就恒绿，必须让它响。
    #[test]
    fn every_config_key_has_a_production_reader() {
        use std::collections::BTreeSet;
        use std::fs;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let schema = fs::read_to_string(root.join("src/config/config_schema.rs"))
            .expect("读 config_schema.rs");

        // ---- 1. 抽出全部配置键 ----
        let mut keys: BTreeSet<String> = BTreeSet::new();
        for line in schema.lines() {
            let t = line.trim();
            if !t.starts_with('"') {
                continue;
            }
            let Some(end) = t[1..].find('"') else {
                continue;
            };
            let k = &t[1..1 + end];
            if k.contains('.') && !k.contains(' ') {
                keys.insert(k.to_string());
            }
        }
        assert!(
            keys.len() >= 100,
            "采集面塌陷：只认出 {} 个配置键（下限 100，实有约 155）—— \
             解析逻辑坏了，不是「全部有消费方」",
            keys.len()
        );

        // ---- 2. 从 settings.rs 抽 accessor：`fn xxx(&self)` 里读到的字段 ----
        //
        // 只做**同 impl 块内**的粗略关联：一个 accessor 函数体里出现某字段名，
        // 就把该 accessor 名记到该字段名下。这足够覆盖本仓的 accessor 写法，
        // 且误判方向是"多认消费方"（宽松），不会把真缺陷洗成绿。
        let settings =
            fs::read_to_string(root.join("src/config/settings.rs")).expect("读 settings.rs");
        let settings_prod = settings.split("#[cfg(test)]").next().unwrap_or(&settings);
        // field -> accessor 名集合
        let mut accessors: std::collections::HashMap<String, BTreeSet<String>> =
            std::collections::HashMap::new();
        let mut cur_fn: Option<String> = None;
        for line in settings_prod.lines() {
            let t = line.trim();
            // 只认 `pub fn name(&self)` / `fn name(&self)`
            if (t.starts_with("pub fn ") || t.starts_with("fn ")) && t.contains("(&self") {
                let after = t.trim_start_matches("pub fn ").trim_start_matches("fn ");
                if let Some(paren) = after.find('(') {
                    let name = &after[..paren];
                    if !name.is_empty() {
                        cur_fn = Some(name.to_string());
                    }
                }
            } else if t == "}" {
                cur_fn = None;
            } else if let Some(fname) = &cur_fn {
                // 函数体里出现的 `self.<field>` 认作该 accessor 读取了该字段
                for seg in t.split("self.").skip(1) {
                    let field: String = seg
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !field.is_empty() {
                        accessors.entry(field).or_default().insert(fname.clone());
                    }
                }
            }
        }

        // ---- 3. 收集生产代码（排除 config 自身与测试段）----
        let mut prod = String::new();
        let mut stack = vec![root.join("src")];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if !p.extension().is_some_and(|x| x == "rs") {
                    continue;
                }
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                // 排除配置定义与白名单本身，但不排除 `src/config/external_secrets.rs`
                // 这类真正消费配置字段的运行时模块（b649 消费方就在 config 目录内，
                // 整目录排除会把真实 reader 误报成孤儿）。
                if rel == "src/config/settings.rs" || rel == "src/config/config_schema.rs" {
                    continue;
                }
                let Ok(src) = fs::read_to_string(&p) else {
                    continue;
                };
                prod.push_str(src.split("#[cfg(test)]").next().unwrap_or(&src));
                prod.push('\n');
            }
        }

        // ---- 4. 三选一判定 ----
        let mut orphans: Vec<&str> = Vec::new();
        for key in &keys {
            let short = key.rsplit('.').next().unwrap_or(key);
            let hit_field = prod.contains(short);
            let hit_accessor = accessors
                .get(short)
                .is_some_and(|names| names.iter().any(|n| prod.contains(n.as_str())));
            if !hit_field && !hit_accessor {
                orphans.push(key);
            }
        }
        assert!(
            orphans.is_empty(),
            "以下配置键**在生产代码里没有任何消费方**（配了但没人读）：\n{}\n\
             这类键会让管理端看起来已经能配，而实际行为不变 —— \
             查出它靠的是把键清单与读取点对账，编译器帮不上忙。\n\
             处置：接上消费方，或从 config_schema 白名单里删掉（不留假入口）。",
            orphans
                .iter()
                .map(|s| format!("  - {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
