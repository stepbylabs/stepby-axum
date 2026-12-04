//! 批量操作入参归一（b130）：**去重保序**的唯一实现。
//!
//! ## 立案（真机取证，台账 b130 §1）
//!
//! 批量删除的存在性校验原来拿**原始列表长度**与查回的行数比：
//!
//! ```text
//! DELETE /system/msg/channel/735,735   →  404 消息渠道不存在   （而 735 存在，且零删除）
//! ```
//!
//! 同一个真实 id 写两遍是**完全合法的幂等请求**（前端勾选后重复拼参、脚本重试、
//! `?ids=` 拼接都会出现），得到的却是"不存在"——用户无法自行修复，只能改客户端。
//! 同一形状在后端有 9 处（字典类型 / 消息渠道 / 消息模板 / 发送记录 / 通知公告 /
//! OAuth 提供商 / 报表定义 / 报表订阅 / 代码生成表）。
//!
//! ## 为什么归一必须在**存在性校验之前**、且只有一份实现
//!
//! 去重放在校验之后等于没做（`existing.len()` 已经按原始长度比过了）；放到各站点
//! 各写一遍则必然漂——b127 的 SCIM 组是手写 `Vec::contains` 的 O(n²) 版本，本模块
//! 上线时把它也换成了这一份。判据 `batch_delete_dedupes_before_existence_check`
//! 按**函数体**反查这 9 处（去重调用必须出现在长度比较之前），合成双向钉住方向。
//!
//! ## 语义边界（刻意保留的行为）
//!
//! - `{真实 id},{不存在的 id}` ⇒ **404 + 零删除**（b127 立的"整批要么全做、要么一条不做"）；
//! - `{不存在的 id}` ⇒ 404（批量删除是"点名缺失"，与单条 DELETE 的幂等语义不同族）；
//! - 空列表 ⇒ 200/Ok(0) 无操作；
//! - 顺序保留：审计留痕与错误点名按**输入顺序**给出。
//!
//! ## b131：第二族同形缺陷（同一语义换了个面）
//!
//! b130 收的是「拿原始长度当分母」；b131 真机取证的是**逐行重查**与**批量插入**两面：
//!
//! ```text
//! DELETE /system/post/974,974                     → 404 岗位不存在（零删除，974 就在库里）
//! PUT    /system/role/authUser/selectAll?userIds=4783,4783
//!                                                 → 400 数据重复（零绑定）
//! ```
//!
//! 前者：第一轮软删了 974，第二轮按 id 重查读到 `del_flag='2'` ⇒ 整批回滚；
//! 后者：同一 user_id 进 `insert_many` 两行 ⇒ 撞 `UNIQUE(user_id, role_id)`。
//! 同一形状另有 `delete_users` / `delete_roles` / `delete_configs` / 用户表单的
//! `post_ids` / 角色与兼职部门的幂等授权（`upsert_admin_*_conn`）。
//! 判据 `batch_write_entries_dedupe_before_use` 按**函数体**反查每个消费点之前
//! 是否已调用去重且遮蔽原名（表 `DEDUPE_USAGE_SITES`），合成双向钉住两个方向。

use std::collections::HashSet;

/// `IN (...)` 的参数分片大小（b283）
///
/// 为什么是 900：SQLite 在 3.32 之前 `SQLITE_MAX_VARIABLE_NUMBER` 默认 999，之后 32766；
/// 取 900 同时兼容老版本，并让单条 SQL 的长度保持在可控范围。任何"把行集里的 id
/// 原样塞进 IN"的批量读（导出后处理是典型：上限 50_000 行 > 32766）都必须按它分片，
/// 否则 SQLite 直接报 "too many SQL variables"、PG/MySQL 生成巨量参数列表。
pub const IN_CHUNK: usize = 900;

/// 请求集里**未解析到任何行**的 id（去重后升序，b284）
///
/// 用途：从属 id 归属校验（部门/岗位/角色/规则）在批量查询后必须知道"哪些 id 根本没
/// 查到"。这些 id 有两种成因——从未存在、已软删——对调用方是同一件事：**不能静默接受**。
/// 分配关系是声明（"这个用户属于部门 X"），静默接受一个不存在的 id，读侧过滤后关系
/// 不生效，管理员以为已分配、实际没有；数据范围场景更糟：不存在的部门让"限制"变成
/// 空约束，是 fail-open 方向。判据交给调用方（各资源自己的 400 文案）。
///
/// 去重是必须的：`{7,7}` 传入时"缺失数"不能算 2（与 b130 的"原始长度当分母"同族陷阱）。
pub fn unresolved_ids(requested: &[i64], resolved: &[i64]) -> Vec<i64> {
    let mut uniq = requested.to_vec();
    uniq.sort_unstable();
    uniq.dedup();
    let resolved: HashSet<i64> = resolved.iter().copied().collect();
    uniq.into_iter()
        .filter(|id| !resolved.contains(id))
        .collect()
}

/// 错误文案里点名缺失 id：最多列 [`MAX_LISTED_IDS`] 个，其余以 `…` 收尾（b284）。
///
/// 为什么要**点名**而不是只回数量：管理员看到"有 1 个角色不存在"却不知道是哪一个，
/// 只能靠猜或重试；点名后可以直接对照表单修正（既有测试
/// `test_missing_role_rejects_whole_batch_with_no_rows_written` 钉的就是这条契约）。
/// 上限防止 500 个 id 拼成一条不可读的 400 响应体。
pub const MAX_LISTED_IDS: usize = 10;

pub fn format_ids_for_error(ids: &[i64]) -> String {
    let mut shown: Vec<String> = ids
        .iter()
        .take(MAX_LISTED_IDS)
        .map(|i| i.to_string())
        .collect();
    if ids.len() > MAX_LISTED_IDS {
        shown.push("…".to_string());
    }
    shown.join(", ")
}

/// 去重并保留首次出现的顺序（O(n)）。
pub fn dedupe_preserving_order(ids: &[i64]) -> Vec<i64> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if seen.insert(id) {
            out.push(id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::common::prod_scan::{Scan, prod_files, require_volume};
    use std::path::Path;

    use super::dedupe_preserving_order;
    use super::format_ids_for_error;
    use super::unresolved_ids;

    /// b284：错误文案点名缺失 id——列表有上限，超出以 `…` 收尾（防止 500 个 id
    /// 拼成一条不可读的 400 响应体），且空集不得渲染成空串加逗号。
    #[test]
    fn format_ids_for_error_caps_long_lists() {
        assert_eq!(format_ids_for_error(&[]), "");
        assert_eq!(format_ids_for_error(&[7]), "7");
        assert_eq!(format_ids_for_error(&[7, 9, 11]), "7, 9, 11");
        let many: Vec<i64> = (1..=25).collect();
        let got = format_ids_for_error(&many);
        assert!(got.starts_with("1, 2, 3, 4, 5, 6, 7, 8, 9, 10"), "{got}");
        assert!(got.ends_with('…'), "超上限必须以省略号收尾：{got}");
        assert!(!got.contains("11"), "第 11 个及以后不得出现：{got}");
        // 恰好上限：不省略
        let exact: Vec<i64> = (1..=10).collect();
        assert_eq!(
            format_ids_for_error(&exact),
            "1, 2, 3, 4, 5, 6, 7, 8, 9, 10"
        );
    }

    /// b284：缺失 id 的计算必须**去重**（`{7,7}` 传两次时缺失数是 1 不是 2）。
    ///
    /// 这条判据的反面是本轮实测到的一个真缺陷：调用方曾把「租户 id 集合」当
    /// 「已解析的资源 id 集合」传进来（`role_id=2` 属 `tenant_id=0` ⇒ 2 不在 {0} 里），
    /// 导致**正常分配全部被判缺失 400**。所以这里同时钉住"比的是 id 集合"这一语义。
    #[test]
    fn unresolved_ids_dedupes_and_compares_like_for_like() {
        assert_eq!(unresolved_ids(&[], &[]), Vec::<i64>::new());
        assert_eq!(unresolved_ids(&[1, 2, 3], &[1, 2, 3]), Vec::<i64>::new());
        assert_eq!(unresolved_ids(&[3, 1, 2], &[1, 2, 3]), Vec::<i64>::new());
        assert_eq!(unresolved_ids(&[1, 2, 3], &[1, 3]), vec![2]);
        // 去重：同一 id 请求两次只算一个缺失
        assert_eq!(unresolved_ids(&[7, 7], &[]), vec![7]);
        assert_eq!(unresolved_ids(&[5, 9, 5, 9], &[5]), vec![9]);
        // 升序输出（错误文案只回数量，但顺序稳定便于测试与日志比对）
        assert_eq!(unresolved_ids(&[9, 3, 5], &[]), vec![3, 5, 9]);
        // 空请求集恒为空（不得因"没有请求"被判缺失）
        assert_eq!(unresolved_ids(&[], &[1, 2]), Vec::<i64>::new());
    }

    #[test]
    fn dedupe_keeps_first_seen_order() {
        assert_eq!(dedupe_preserving_order(&[]), Vec::<i64>::new());
        assert_eq!(dedupe_preserving_order(&[7]), vec![7]);
        assert_eq!(dedupe_preserving_order(&[3, 1, 3, 2, 1, 3]), vec![3, 1, 2]);
        assert_eq!(dedupe_preserving_order(&[9, 9, 9, 9]), vec![9]);
        assert_eq!(
            dedupe_preserving_order(&[i64::MIN, 0, i64::MAX, 0]),
            vec![i64::MIN, 0, i64::MAX]
        );
    }

    /// 生产码（`src/service/**`）里每处「批量存在性判定」都必须在**同一函数体内、
    /// 且在长度比较之前**调用去重归一。
    ///
    /// 返回违规描述；空集 = 通过。抽成纯函数是为了给合成双向用例喂坏形状。
    fn dedupe_violations(files: &[(String, String)]) -> Vec<String> {
        /// 长度比较的坏形状：`<查回集合>.len() != <原变量>.len()`（= 拿原始长度当分母）。
        /// 两个前缀都是「查询结果 vs 入参」：`existing` 是通用名，`models` 是字典类型的命名。
        const BAD: [&str; 2] = ["existing.len() != ", "models.len() != "];
        let mut out = Vec::new();
        for (rel, text) in files {
            for bad in BAD {
                let mut from = 0usize;
                while let Some(pos) = text[from..].find(bad).map(|p| from + p) {
                    from = pos + bad.len();
                    let Some(body_start) = enclosing_fn_start(text, pos) else {
                        out.push(format!(
                            "{rel}: 找不到 {bad:?} 所在的函数体（判据输入形状变了）"
                        ));
                        continue;
                    };
                    let body = text[body_start..pos].to_string();
                    if !body.contains("dedupe_preserving_order(") {
                        let line = text[..pos].matches('\n').count() + 1;
                        let fname = fn_name_at(text, body_start);
                        out.push(format!(
                            "{rel}:{line} 函数 {fname} 用原始长度判缺失，且在此之前没有调用 dedupe_preserving_order(（重复 id 会被判成不存在）"
                        ));
                        continue;
                    }
                    // 光"调用过"不够：结果必须**遮蔽原名**。写成
                    // `let seen = dedupe_preserving_order(&ids)` 再继续用 `ids`，
                    // 去重对判据毫无影响，静态上看却是"调用在前"（本锁第一版只能抓第一种）。
                    if let Some(bad) = dedupe_shadow_violation(&body) {
                        let line = text[..pos].matches('\n').count() + 1;
                        let fname = fn_name_at(text, body_start);
                        out.push(format!(
                            "{rel}:{line} 函数 {fname} 去重后没有遮蔽原名（{bad}），后续仍可能使用未去重的列表"
                        ));
                    }
                }
            }
        }
        out
    }

    /// 去重结果必须写回**同名**绑定（`let ids = dedupe_preserving_order(&ids)`）。
    /// 返回 `Some(说明)` 表示最后一次去重调用没有遮蔽原名。
    fn dedupe_shadow_violation(body: &str) -> Option<String> {
        const CALL: &str = "dedupe_preserving_order(&";
        let pos = body.rfind(CALL)?;
        let arg: String = body[pos + CALL.len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let line_start = body[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let head = &body[line_start..pos];
        let shadow = format!("let {arg} = ");
        if head.contains(&shadow) {
            None
        } else {
            Some(format!("入参是 {arg}，绑定却写成 `{}`", head.trim()))
        }
    }

    /// 从 `pos` 向前找最近的、缩进严格更浅的 `fn` 定义行。
    fn enclosing_fn_start(text: &str, pos: usize) -> Option<usize> {
        let head = &text[..pos];
        let target_indent = indent_of(head.rsplit('\n').next().unwrap_or(""));
        let mut cursor = head.len();
        while let Some(nl) = head[..cursor].rfind('\n') {
            let line = &head[nl + 1..cursor];
            let trimmed = line.trim_start();
            let is_fn = {
                let t = trimmed
                    .strip_prefix("pub(crate) ")
                    .or_else(|| trimmed.strip_prefix("pub "))
                    .unwrap_or(trimmed);
                let t = t.strip_prefix("async ").unwrap_or(t);
                t.starts_with("fn ")
            };
            if is_fn && indent_of(line) < target_indent {
                return Some(nl + 1);
            }
            cursor = nl;
        }
        None
    }

    fn indent_of(line: &str) -> usize {
        line.chars().take_while(|c| *c == ' ').count()
    }

    fn fn_name_at(text: &str, start: usize) -> String {
        let line = text[start..].lines().next().unwrap_or("");
        line.split("fn ")
            .nth(1)
            .map(|s| s.split(['(', '<']).next().unwrap_or("").trim().to_string())
            .unwrap_or_default()
    }

    #[test]
    fn batch_delete_dedupes_before_existence_check() {
        let cfg = Scan::default();
        let all = prod_files(&cfg);
        require_volume(&all, 350, 40_000, "批量语义形状锁");
        let scoped: Vec<(String, String)> = all
            .iter()
            .filter(|f| f.rel.starts_with("src/service/"))
            .map(|f| (f.rel.clone(), f.text()))
            .collect();
        assert!(
            scoped.len() >= 45,
            "采集面只剩 {} 个 service 文件（b130 实测 51）—— 目录改名让扫描器扫不到东西了",
            scoped.len()
        );

        // 反脆弱：采集面里必须真的能数到这些判定点（否则"零违规"是空转）
        let hits: usize = scoped
            .iter()
            .map(|(_, t)| {
                t.matches("existing.len() != ").count() + t.matches("models.len() != ").count()
            })
            .sum();
        assert!(
            hits >= 8,
            "采集面里只数到 {hits} 处长度判定（实测 9 处）——判据输入坏了，不是通过"
        );

        let violations = dedupe_violations(&scoped);
        assert!(
            violations.is_empty(),
            "批量删除必须先去重再判缺失（b130）：\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn shape_lock_catches_both_directions() {
        let bad = [(
            "src/service/demo.rs".to_string(),
            "impl S {\n    pub async fn del(&self, ids: Vec<i64>) {\n        let existing = r.find(&ids).await?;\n        if existing.len() != ids.len() {\n            return Err(404);\n        }\n    }\n}\n"
                .to_string(),
        )];
        let v = dedupe_violations(&bad);
        assert_eq!(v.len(), 1, "没有去重的坏形状必须被抓到：{v:?}");
        assert!(v[0].contains("demo.rs:4"), "违规要指到行号：{}", v[0]);
        assert!(v[0].contains("del"), "违规要指到函数名：{}", v[0]);

        // 方向一：去重写在长度比较**之后**，等价于没做
        let late = [(
            "src/service/demo.rs".to_string(),
            "impl S {\n    pub async fn del(&self, ids: Vec<i64>) {\n        let existing = r.find(&ids).await?;\n        if existing.len() != ids.len() {\n            return Err(404);\n        }\n        let ids = dedupe_preserving_order(&ids);\n    }\n}\n"
                .to_string(),
        )];
        assert_eq!(
            dedupe_violations(&late).len(),
            1,
            "去重晚于判定必须照常判红（顺序是判据的一部分）"
        );

        // 方向二：合规形状不得误报
        let good = [(
            "src/service/demo.rs".to_string(),
            "impl S {\n    pub async fn del(&self, ids: Vec<i64>) {\n        let ids = dedupe_preserving_order(&ids);\n        let existing = r.find(&ids).await?;\n        if existing.len() != ids.len() {\n            return Err(404);\n        }\n    }\n}\n"
                .to_string(),
        )];
        assert!(
            dedupe_violations(&good).is_empty(),
            "合规形状不得误报：{:?}",
            dedupe_violations(&good)
        );

        // 方向三：调用在前、结果却没遮蔽原名 —— 去重对判据毫无影响，
        // 但只判"有没有调用过"的锁会把它放过去（本锁第一版正是如此）。
        let alias = [(
            "src/service/demo.rs".to_string(),
            "impl S {\n    pub async fn del(&self, ids: Vec<i64>) {\n        let seen = dedupe_preserving_order(&ids);\n        let existing = r.find(&seen).await?;\n        if existing.len() != ids.len() {\n            return Err(404);\n        }\n    }\n}\n"
                .to_string(),
        )];
        let v = dedupe_violations(&alias);
        assert_eq!(v.len(), 1, "去重未遮蔽原名必须被抓到：{v:?}");
        assert!(v[0].contains("遮蔽"), "违规要说明是哪种坏法：{}", v[0]);
    }

    /// b131：批量**写**入口的 id 列表归一（表 = 相对路径 / 函数名 / 消费点标记）。
    ///
    /// 消费点标记取该函数里第一次真正使用这批 id 的位置（循环头 / 插入构造 / 删除调用）：
    /// 去重必须出现在它之前，否则"重复 id 已经被写进去一遍"。
    /// 新增批量写入口时在这里登记一行——漏登记不会有人提醒，但新入口的重复 id 判据
    /// （`integration_tests::batch_ids`）会红。
    const DEDUPE_USAGE_SITES: &[(&str, &str, &str)] = &[
        (
            "src/service/sys_user_service.rs",
            "delete_users",
            "for user_id in user_ids",
        ),
        (
            "src/service/sys_user_service.rs",
            "validate_delete_targets",
            "for target_user_id in &user_ids",
        ),
        (
            "src/service/sys_user_service.rs",
            "add_user",
            "let models: Vec<SysUserPostActiveModel>",
        ),
        (
            "src/service/sys_user_service.rs",
            "edit_user",
            "let models: Vec<SysUserPostActiveModel>",
        ),
        (
            "src/service/sys_role_service.rs",
            "delete_roles",
            "for role_id in role_ids",
        ),
        (
            "src/service/sys_role_service.rs",
            "select_all_auth_users",
            "let to_insert: Vec<i64> =",
        ),
        (
            "src/service/sys_role_service.rs",
            "cancel_all_auth_users",
            // b473：批量取消改成「逐用户留痕 + 单条事务内删除」，消费点随之从
            // `delete_by_role_and_users(` 换成同语义的 `_conn` 版本（事务内共用连接）。
            "delete_by_role_and_users_conn(",
        ),
        (
            "src/service/sys_role_service.rs",
            "update_data_scope",
            "let models: Vec<SysRoleDeptActiveModel> =",
        ),
        (
            "src/service/data_rule_service.rs",
            "set_role_bindings",
            "for rid in role_ids {",
        ),
        (
            "src/service/sys_post_service.rs",
            "delete_posts",
            "for post_id in &post_ids_inner",
        ),
        (
            "src/service/sys_config_service.rs",
            "delete_configs",
            "for m in &models",
        ),
        (
            "src/repository/sys_user_role.rs",
            "upsert_admin_grants_conn",
            "SysUserRole::insert_many",
        ),
        (
            "src/repository/sys_user_dept.rs",
            "upsert_admin_depts_conn",
            "SysUserDept::insert_many",
        ),
    ];

    fn load_scan_files() -> Vec<(String, String)> {
        let all = prod_files(&Scan::default());
        require_volume(&all, 350, 40_000, "批量写入口去重形状锁");
        all.iter().map(|f| (f.rel.clone(), f.text())).collect()
    }

    /// 返回违规描述；空集 = 通过。
    fn usage_violations(files: &[(String, String)], sites: &[(&str, &str, &str)]) -> Vec<String> {
        let mut out = Vec::new();
        for (rel, fname, marker) in sites {
            let Some((_, text)) = files.iter().find(|(r, _)| r == rel) else {
                out.push(format!(
                    "{rel}: 采集面里找不到该文件（判据输入坏了，不是通过）"
                ));
                continue;
            };
            let mut found = false;
            let mut from = 0usize;
            while let Some(pos) = text[from..].find(marker).map(|p| from + p) {
                from = pos + marker.len();
                let Some(body_start) = enclosing_fn_start(text, pos) else {
                    continue;
                };
                if fn_name_at(text, body_start) != *fname {
                    continue;
                }
                found = true;
                let body = &text[body_start..pos];
                let line = text[..pos].matches('\n').count() + 1;
                if !body.contains("dedupe_preserving_order(") {
                    out.push(format!(
                        "{rel}:{line} 函数 {fname} 在 {marker:?} 之前没有调用 dedupe_preserving_order(（重复 id 会撞唯一约束或把整批判成不存在）"
                    ));
                    continue;
                }
                if let Some(bad) = dedupe_shadow_violation(body) {
                    out.push(format!(
                        "{rel}:{line} 函数 {fname} 去重后没有遮蔽原名（{bad}），后续仍可能使用未去重的列表"
                    ));
                    continue;
                }
            }
            if !found {
                out.push(format!(
                    "{rel}: 在函数 {fname} 里找不到消费点 {marker:?}——函数改名/重构后本锁的输入形状变了，必须同步登记表"
                ));
            }
        }
        out
    }

    #[test]
    fn batch_write_entries_dedupe_before_use() {
        let files = load_scan_files();
        let v = usage_violations(&files, DEDUPE_USAGE_SITES);
        assert!(
            v.is_empty(),
            "批量写入口必须先去重再消费（b131）：\n{}",
            v.join("\n")
        );
        // 反脆弱：登记表本身必须仍指向真实存在的函数与消费点（上面已逐个核过），
        // 且条数不低于登记表——防止"表被清空 ⇒ 零违规"这种空转。
        assert_eq!(
            DEDUPE_USAGE_SITES.len(),
            13,
            "登记表被改动却没有同步判据口径"
        );
    }

    #[test]
    fn batch_write_lock_catches_missing_and_late_dedupe() {
        let sites: [(&str, &str, &str); 1] = [("src/service/demo.rs", "del", "for id in ids")];
        let mk = |body: &str| {
            vec![(
                "src/service/demo.rs".to_string(),
                format!(
                    "impl S {{\n    pub async fn del(&self, ids: Vec<i64>) {{\n{body}    }}\n}}\n"
                ),
            )]
        };

        let missing = mk("        for id in ids {\n            r.delete(id).await?;\n        }\n");
        let v = usage_violations(&missing, &sites);
        assert_eq!(v.len(), 1, "没有去重的坏形状必须被抓到：{v:?}");
        assert!(v[0].contains("demo.rs:3"), "违规要指到行号：{}", v[0]);
        assert!(v[0].contains("del"), "违规要指到函数名：{}", v[0]);

        let late = mk(
            "        for id in ids {\n            r.delete(id).await?;\n        }\n        let ids = dedupe_preserving_order(&ids);\n",
        );
        assert_eq!(
            usage_violations(&late, &sites).len(),
            1,
            "去重晚于消费点必须照常判红（顺序是判据的一部分）"
        );

        let alias = mk(
            "        let seen = dedupe_preserving_order(&ids);\n        for id in ids {\n            r.delete(id).await?;\n        }\n",
        );
        let v = usage_violations(&alias, &sites);
        assert_eq!(v.len(), 1, "去重未遮蔽原名必须被抓到：{v:?}");
        assert!(v[0].contains("遮蔽"), "违规要说明是哪种坏法：{}", v[0]);

        let good = mk(
            "        let ids = dedupe_preserving_order(&ids);\n        for id in ids {\n            r.delete(id).await?;\n        }\n",
        );
        assert!(
            usage_violations(&good, &sites).is_empty(),
            "合规形状不得误报：{:?}",
            usage_violations(&good, &sites)
        );

        // 消费点标记消失（函数被重构）不得当成通过
        let reshaped = mk(
            "        let ids = dedupe_preserving_order(&ids);\n        r.delete_all(&ids).await?;\n",
        );
        let v = usage_violations(&reshaped, &sites);
        assert_eq!(v.len(), 1, "消费点找不到必须响亮失败：{v:?}");
        assert!(
            v[0].contains("找不到消费点"),
            "要说清是输入形状变了：{}",
            v[0]
        );
    }

    /// 采集面自证：本锁读的是真实文件，不是自造字符串。
    #[test]
    fn lock_reads_real_repository_files() {
        assert!(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/service")
                .is_dir()
        );
    }

    /// b284 形状锁：从属 id 的**存在性判据必须比资源 id**，不得比 tenant_id。
    ///
    /// 立的案：`tenant_ids_by_ids` 只回 `tenant_id` 列表（丢配对），调用方若拿它当
    /// "已解析 id 集合"去比 `unresolved_ids`，就是把资源 id 和租户 id 混为一谈——
    /// `role_id=2 / tenant_id=0` ⇒ 2 不在 {0} 里 ⇒ **正常分配全量 400**
    /// （本轮实测：三条负例集成测试全绿、正例根本不存在，假绿得毫无征兆）。
    ///
    /// 判据三条：
    /// ① 生产码里不得再出现旧方法的**调用**（`.tenant_ids_by_ids(`）——它已被
    ///    `active_id_tenant_pairs` 取代，留着就还能被下一个人误用；
    /// ② 每处 `unresolved_ids(` 的调用文件必须同时出现 `resolved` 变量（存在性判定
    ///    只用解析结果，不用租户集合）；
    /// ③ 配对查询与存在性判定的文件集合必须重合（谁查谁判，不允许"查了却没人判"）。
    #[test]
    fn existence_checks_compare_resource_ids_not_tenant_ids() {
        let all = prod_files(&Scan::default());
        require_volume(&all, 350, 40_000, "从属 id 存在性形状锁");
        let scoped: Vec<(String, String)> = all
            .iter()
            .filter(|f| f.rel.starts_with("src/service/") || f.rel.starts_with("src/repository/"))
            .map(|f| (f.rel.clone(), f.text()))
            .collect();

        let stale: Vec<&str> = scoped
            .iter()
            .filter(|(_, text)| text.contains(".tenant_ids_by_ids("))
            .map(|(rel, _)| rel.as_str())
            .collect();
        assert!(
            stale.is_empty(),
            "仍在调用只回 tenant_id 的旧方法（无法支撑存在性判定）：{stale:?}"
        );

        let judges: Vec<&str> = scoped
            .iter()
            .filter(|(_, text)| text.contains("unresolved_ids("))
            .map(|(rel, _)| rel.as_str())
            .collect();
        assert!(
            !judges.is_empty(),
            "采集面里一处存在性判定都没有 ⇒ 判据空转（不是通过）"
        );
        let fetchers: Vec<&str> = scoped
            .iter()
            .filter(|(_, text)| text.contains(".active_id_tenant_pairs("))
            .map(|(rel, _)| rel.as_str())
            .collect();
        assert!(
            !fetchers.is_empty(),
            "采集面里一处配对查询都没有 ⇒ 判据空转（不是通过）"
        );
        for rel in &judges {
            assert!(
                fetchers.contains(rel),
                "{rel} 判存在性却没有配对查询——第二个实参可能是租户集合（b284 实测过这个错）"
            );
            let text = &scoped.iter().find(|(r, _)| r == rel).expect("已筛过").1;
            assert!(
                text.contains("resolved"),
                "{rel} 的 `unresolved_ids` 实参必须来自解析后的资源 id 集合（变量名含 resolved）"
            );
        }
    }
}
