//! 用户私有数据的**唯一清理点**（b400）。
//!
//! ## 为什么需要这个模块
//!
//! 「删除用户」在本仓是**软删除 + 同事务物理清理私有数据**：`sys_user` 行保留（审计与
//! 唯一键释放），而该用户自己的关联行、凭据、偏好一律物理删除。改造前这份清单**写了两
//! 遍**——单条 `delete_user` 与批量 `delete_users` 各维护一套 `delete_many` 序列。两份
//! 清单没有任何判据钉住"同一集合"，新增一张用户私有表只改一边就会留下一半孤儿；
//! 实际已经发生：`ai_chat_history`（用户提问 + 生成的 SQL）、`sys_oauth_consent`（授权同意）、
//! `sys_scim_group_member`（组成员关系）、`sys_report_board`（个人看板）四张 user 私属表
//! **两条路径都没有清理**。
//!
//! 其中 `sys_scim_group_member` 是**功能缺陷**而不只是存储残留：SCIM `GET /Groups`
//! 按 `group_id` 展开成员行、昵称从 `sys_user` 批查（**不过滤 `del_flag`**，行还在）——
//! 于是 IdP 拿到的成员列表里仍挂着已删用户，而该成员的 `value` 指向
//! `GET /scim/v2/Users/{id}`（`find_active` 过滤 `del_flag='2'`）会 404：**成员可枚举、
//! 资源不可解析**，组成员数与实际授权面同时失真。
//!
//! ## 口径
//!
//! - 本模块是清理清单的**唯一事实源**：两个删除入口（`delete_user` / `delete_users`）
//!   只调用 [`purge`]，不得各自再写 `delete_many` 清单；擦除（`anonymize_user`）按自己的
//!   契约只清内容（见 `user_erasure_service` 的注释）。
//! - 删除谓词只用 `user_id`（全库主键，全局唯一）。调用方**必须**已完成租户与垂直越权
//!   校验（`delete_user` 的 `tenant_allowed` + `check_vertical_auth_by_user_id`、
//!   批量路径的事务前预校验）——这与改造前各表 `delete_many().filter(user_id)` 的判据
//!   一致，不因多一个谓词产生新的越权面。
//! - 未物理删的表必须进 [`EXEMPT_TABLES`] 并给出自足理由。`user_private_data_guard`
//!   把 `src/entity/*.rs` 里所有 `pub user_id` / `pub owner_id` 字段的表集合与本模块
//!   逐条对账（多一个未登记的表名即红），并按实体别名数 [`purge`] 体内的 `delete_many`
//!   调用次数（登记了没接线同样红）。
//! - 审计域（登录日志 / 变更留痕）**刻意不删**：合规要求保留操作痕迹，它们由各自的
//!   保留期清理任务按时间截断，与"用户私有内容"是两种语义。

use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter};

use crate::entity::sys_notice_read::{Column as NoticeReadColumn, Entity as SysNoticeRead};
use crate::entity::sys_oauth_consent::{Column as OauthConsentColumn, Entity as SysOauthConsent};
use crate::entity::sys_oauth_user::{Column as OauthUserColumn, Entity as SysOauthUser};
use crate::entity::sys_pat::{Column as PatColumn, Entity as SysPat};
use crate::entity::sys_report_board::{Column as ReportBoardColumn, Entity as SysReportBoard};
use crate::entity::sys_scim_group_member::{
    Column as ScimMemberColumn, Entity as SysScimGroupMember,
};
use crate::entity::sys_user_credential::{
    Column as UserCredentialColumn, Entity as SysUserCredential,
};
use crate::entity::sys_user_dept::{Column as UserDeptColumn, Entity as SysUserDept};
use crate::entity::sys_user_post::{Column as UserPostColumn, Entity as SysUserPost};
use crate::entity::sys_user_pref::{Column as UserPrefColumn, Entity as SysUserPref};
use crate::entity::sys_user_role::{Column as UserRoleColumn, Entity as SysUserRole};

/// 一条清理登记。
pub struct Purged {
    /// 表名（与 `src/entity/*.rs` 的 `table_name` 逐字一致）
    pub table: &'static str,
    /// 本模块里该表 `delete_many` 调用所用的实体别名。
    ///
    /// 形状锁按它数调用次数——登记了却没写删除语句（或写了两遍）即红。
    /// `None` 表示该表**没有 SeaORM 实体**（裸 SQL 建表），删除语句住在别处，
    /// 由 [`Purged::delegated_to`] 给出唯一构造点。
    pub entity: Option<&'static str>,
    /// 无实体表：本模块里转发到的唯一构造点（必须在 [`purge`] 体内出现且只在别处定义一次）。
    pub delegated_to: Option<&'static str>,
}

const fn purged(table: &'static str, entity: &'static str) -> Purged {
    Purged {
        table,
        entity: Some(entity),
        delegated_to: None,
    }
}

const fn purged_via(table: &'static str, call: &'static str) -> Purged {
    Purged {
        table,
        entity: None,
        delegated_to: Some(call),
    }
}

/// 会被 [`purge`] 物理删除的表（逐条 + 落地证据）。
///
/// 新增用户私有表时：先在这里登记，再在 [`purge`] 里补对应删除语句；
/// `every_user_owned_table_is_registered` 与 `purge_body_has_one_delete_per_registry_entry`
/// 会同时变红直到两件事都做完。
pub const PURGED_TABLES: &[Purged] = &[
    // —— 关联与凭据（改造前既有条目，本轮从两条路径上收到此单一清单）——
    purged("sys_user_role", "SysUserRole"),
    purged("sys_user_post", "SysUserPost"),
    purged("sys_user_dept", "SysUserDept"),
    purged("sys_notice_read", "SysNoticeRead"),
    purged("sys_pat", "SysPat"),
    purged("sys_user_credential", "SysUserCredential"),
    purged("sys_user_pref", "SysUserPref"),
    purged("sys_oauth_user", "SysOauthUser"),
    // —— 本轮补漏的私属表 ——
    purged("sys_oauth_consent", "SysOauthConsent"),
    purged("sys_scim_group_member", "SysScimGroupMember"),
    purged("sys_report_board", "SysReportBoard"),
    // 无实体：AI 模块裸 SQL 建表/读写，删除语句的唯一构造点在 `ai::service`
    purged_via(
        "ai_chat_history",
        "crate::ai::service::purge_user_history(conn, &ids)",
    ),
];

/// 含 `user_id` / `owner_id` 字段但**不随用户删除清理**的表：理由必须自足（禁"同上"）。
pub const EXEMPT_TABLES: &[(&str, &str)] = &[
    (
        "sys_user",
        "用户行本身是软删除（del_flag='2' + 唯一键改名释放），物理删会摧毁审计留痕与 sys_audit_change 的关联语义",
    ),
    (
        "sys_logininfor",
        "登录审计：合规要求保留操作痕迹至保留期（[sys_log].retention_days），与用户私有内容不同语义",
    ),
    (
        "sys_op_recording",
        "录制任务可经快捷命令跨用户使用（scope 可到租户级），删除属主会打断他人在用的入口；属租户资产，不随人删",
    ),
    (
        "sys_recording_command",
        "快捷命令引用录制任务，同上：随录制保留而不是随属主删除",
    ),
];

/// 用户私有数据的唯一清理出口。
///
/// 必须在**调用方的事务**里执行：部分清理会让用户处于"人已删、凭据还在"的中间态。
/// `user_ids` 为空时直接返回（批量删除的空集合不该发一条 `IN ()` 语句）。
pub async fn purge<C>(conn: &C, user_ids: &[i64]) -> Result<(), DbErr>
where
    C: ConnectionTrait,
{
    if user_ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<i64> = user_ids.to_vec();

    // 1) 关联关系与凭据
    SysUserRole::delete_many()
        .filter(UserRoleColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysUserPost::delete_many()
        .filter(UserPostColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysUserDept::delete_many()
        .filter(UserDeptColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysPat::delete_many()
        .filter(PatColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysUserCredential::delete_many()
        .filter(UserCredentialColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysUserPref::delete_many()
        .filter(UserPrefColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysOauthUser::delete_many()
        .filter(OauthUserColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    SysNoticeRead::delete_many()
        .filter(NoticeReadColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;

    // 2) b400 补漏：用户私属内容（授权同意 / SCIM 组成员 / 个人看板）
    //
    //    `sys_oauth_consent` 的软删（del_flag='2'）是**用户自助撤销**的审计语义；
    //    用户被删除后该行再无读者（consent 按 user_id 查询，user_id 永不复用），
    //    留着只会让"用户已删、授权关系仍在"的事实长期可见。
    SysOauthConsent::delete_many()
        .filter(OauthConsentColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    //    `sys_scim_group_member` 不删的后果不止是残留：SCIM `GET /Groups` 按 group_id
    //    展开成员（昵称从 sys_user 批查、**不过滤 del_flag**），而该成员的
    //    `GET /scim/v2/Users/{id}` 因 del_flag=2 恒 404 ⇒ 成员可枚举、资源不可解析。
    SysScimGroupMember::delete_many()
        .filter(ScimMemberColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;
    //    `sys_report_board` 是"v1 仅本人可读写"的个人看板：属主删除后无人可读，纯死行。
    SysReportBoard::delete_many()
        .filter(ReportBoardColumn::UserId.is_in(ids.clone()))
        .exec(conn)
        .await?;

    // 3) 无实体表：AI 查询历史（提问文本 + 生成的 SQL），表结构归 ai 模块所有，
    //    删除语句也收敛在那边（禁在本模块复制一份 DDL 知识）。
    crate::ai::service::purge_user_history(conn, &ids).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{self, Scan};
    use std::collections::{BTreeMap, BTreeSet};

    /// 占位符个数必须等于 id 个数（少一个 = 绑定错位，多一个 = SQL 语法错）。
    #[test]
    fn placeholders_match_id_count() {
        assert_eq!(crate::common::sql_dialect::in_placeholders(0), "");
        assert_eq!(crate::common::sql_dialect::in_placeholders(1), "?");
        assert_eq!(crate::common::sql_dialect::in_placeholders(3), "?,?,?");
        assert_eq!(crate::common::sql_dialect::bigint_values(&[7, 8]).len(), 2);
    }

    /// 登记表内部自洽：无重复、两表不重叠、豁免理由自足、有实体的登记必须有别名。
    #[test]
    fn registry_is_self_consistent() {
        let mut seen = BTreeSet::new();
        for p in PURGED_TABLES {
            assert!(
                seen.insert(p.table),
                "PURGED_TABLES 出现重复表名: {}",
                p.table
            );
            match (p.entity, p.delegated_to) {
                (Some(_), None) | (None, Some(_)) => {}
                _ => panic!(
                    "{} 必须恰有 entity / delegated_to 之一（有实体别写转发，无实体别写别名）",
                    p.table
                ),
            }
        }
        for (t, why) in EXEMPT_TABLES {
            assert!(
                !seen.contains(t),
                "同一张表不得同时进 PURGED 与 EXEMPT: {t}"
            );
            assert!(
                why.chars().count() >= 12,
                "豁免理由必须自足（≥12 字），当前 {t}: {why}"
            );
        }
        // 四张本轮补漏的表必须在清理清单里（防有人"简化"回去）
        for t in [
            "ai_chat_history",
            "sys_oauth_consent",
            "sys_scim_group_member",
            "sys_report_board",
        ] {
            assert!(
                PURGED_TABLES.iter().any(|p| p.table == t),
                "{t} 必须在清理清单内"
            );
        }
    }

    /// 从 `src/entity/*.rs` 采集「拥有 user_id / owner_id 字段的表名」。
    ///
    /// 采集口径：`table_name = "…"` + 字段行 `pub user_id:` / `pub owner_id:`。
    /// 用生产码视图（默认剔除 `#[cfg(test)]` 与注释），避免测试夹具里的伪表名混进来。
    fn entity_tables_with_user_field() -> BTreeMap<String, String> {
        let files = prod_scan::prod_files(&Scan {
            roots: &["src/entity"],
            ..Default::default()
        });
        prod_scan::require_volume(&files, 50, 800, "user_private_data.entity_scan");
        let mut out = BTreeMap::new();
        for f in &files {
            let text = f.text();
            let Some(table) = text
                .split("table_name = \"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
            else {
                continue;
            };
            if text.contains("pub user_id:") || text.contains("pub owner_id:") {
                out.insert(table.to_string(), f.rel.clone());
            }
        }
        out
    }

    /// 第一腿：实体集合 ⊆ 登记表，且登记表不得腐化（表已无该字段 / 表已改名）。
    ///
    /// 这是「同类横向检索」的机械版：新加一张带 `user_id` 的表，作者必须回答
    /// "用户删除时清不清"，答不出就没法合并。
    #[test]
    fn every_user_owned_table_is_registered() {
        let found = entity_tables_with_user_field();
        assert!(
            found.len() >= 12,
            "采集面异常：含 user_id/owner_id 的实体只剩 {} 张（{}）",
            found.len(),
            found.keys().cloned().collect::<Vec<_>>().join(",")
        );
        let registered: BTreeSet<&str> = PURGED_TABLES
            .iter()
            .filter(|p| p.entity.is_some())
            .map(|p| p.table)
            .chain(EXEMPT_TABLES.iter().map(|(t, _)| *t))
            .collect();

        let unregistered: Vec<&String> = found
            .keys()
            .filter(|t| !registered.contains(t.as_str()))
            .collect();
        assert!(
            unregistered.is_empty(),
            "这些表带 user_id/owner_id 但既没进 PURGED_TABLES 也没进 EXEMPT_TABLES：{:?}",
            unregistered
        );

        let stale: Vec<&str> = registered
            .iter()
            .copied()
            .filter(|t| !found.contains_key(*t))
            .collect();
        assert!(
            stale.is_empty(),
            "登记表腐化：这些表在 src/entity 里已没有 user_id/owner_id 字段（或已改名）{:?}",
            stale
        );
    }

    /// 第二腿：[`purge`] 体内每条登记都必须真的有一条删除语句。
    ///
    /// 用折叠空白的生产码视图（`cargo fmt` 折行不影响判据），按实体别名数
    /// `{Alias}::delete_many()` 的出现次数——0 次 = 登记未落地，2 次 = 同一张表删两遍
    /// （后一次是无效语句，且说明有人又开了一份清单）。
    #[test]
    fn purge_body_has_one_delete_per_registry_entry() {
        let text = prod_scan::squeezed_prod_view("src/service/user_private_data.rs");
        // 只看 purge 函数体：登记表字面量里也有同样的路径串（`delegated_to`），
        // 全文件计数会把"登记"当成"接线"（自吞判据的典型形态）。
        let body = prod_scan::fn_body(&text, "pub async fn purge")
            .expect("采集面异常：本文件应包含 purge 定义");
        for p in PURGED_TABLES {
            if let Some(alias) = p.entity {
                let needle = format!("{alias}::delete_many()");
                assert_eq!(
                    body.matches(&needle).count(),
                    1,
                    "{} 的删除语句必须恰出现 1 次（当前 {} 次）——登记未落地或写了第二份清单",
                    p.table,
                    body.matches(&needle).count()
                );
            } else if let Some(call) = p.delegated_to {
                assert_eq!(
                    body.matches(call).count(),
                    1,
                    "{} 的转发调用必须恰出现 1 次：{call}",
                    p.table
                );
            }
        }
    }

    /// 第三腿：两个删除入口都只调 [`purge`]，且原清单不得回流。
    ///
    /// 判据是"服务文件里不再出现逐表 `delete_many` 清单"——一旦有人为了"少改一处"
    /// 把某张表加回入口里，两条路径立刻重新分叉。
    #[test]
    fn delete_paths_delegate_and_keep_no_local_lists() {
        let text = prod_scan::squeezed_prod_view("src/service/sys_user_service.rs");
        assert_eq!(
            text.matches("crate::service::user_private_data::purge(")
                .count(),
            2,
            "单条与批量删除都必须调用唯一清理点（当前次数不符）"
        );
        for p in PURGED_TABLES {
            if let Some(alias) = p.entity {
                assert!(
                    !text.contains(&format!("{alias}::delete_many()")),
                    "{} 的删除语句不得留在 sys_user_service（清单必须只住 user_private_data）",
                    p.table
                );
            }
        }
        // 擦除入口必须清 AI 历史（内容属可识别信息），且不得复制实体清单
        let erasure = prod_scan::squeezed_prod_view("src/service/user_erasure_service.rs");
        assert_eq!(
            erasure
                .matches("crate::ai::service::purge_user_history(")
                .count(),
            1,
            "擦除必须清理 AI 查询历史（提问原文是 PII）"
        );
        assert!(
            !erasure.contains("user_private_data::purge("),
            "擦除的契约是「身份匿名化 + 停用 + 审计保留」，不得复用删除路径的全量清理"
        );
    }
}
