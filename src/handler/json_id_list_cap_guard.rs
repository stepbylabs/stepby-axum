//! JSON 数组 id 入口的**上限对等**锁（b366）。
//!
//! ## 立案
//!
//! 同一个"绑定 id 列表"语义在两条入口上有两条边界：
//!
//! ```text
//! DELETE /system/msg/channel?ids=1,2,…        → parse_id_list 在**解析期**就拒绝 >1000 项
//! PUT    /system/user  {"roleIds": [1,2,…]}   → JSON 数组绕过解析器，直通 Column::is_in(vec)
//! ```
//!
//! 后者的失败形态是**方言相关**的：SQLite 超过 `SQLITE_MAX_VARIABLE_NUMBER` 时直接报
//! "too many SQL variables"，客户端拿到 500（"服务器错误"）而不是可判定的 400（"你的列表太长"）；
//! 而在到达 SQL 之前，构造成千上万个绑定参数本身就是一次可被放大的资源消耗。
//! 这不是"理论上可能"——`Column::is_in(ids.to_vec())` 的每一处入参都来自请求体。
//!
//! ## 为什么要有这把锁
//!
//! b339 已经为 `DataRuleDto.role_ids` 单独设过界（`MAX_BATCH_DELETE_SIZE`），但同一形状
//! 另外 10 个字段（用户三组绑定 × 新增/编辑、角色菜单、自定义数据权限、SCIM 绑定目标）
//! 一个界都没有——说明"某处加过界"既不能推广、也不会被记住。所以判据不是"有没有界"，
//! 而是**采集面内的每个 JSON id 数组字段都必须登记，且其消费入口必须调用上限判据**：
//! 新增字段 ⇒ 集合不等 ⇒ 立红（逼作者决定"这个列表要不要界"），而不是等人想起来。
//!
//! ## 两腿判据
//!
//! ① **字段面**：全仓生产码里所有 `#[derive(…Deserialize…)]` 结构体的 `Vec<i64>` 字段
//!    （= JSON 数组 id 入口）集合必须**等于** `JSON_ID_ARRAY_FIELDS`；
//! ② **接线面**：登记表 `CAP_WIRING` 里的每个消费入口，函数体必须出现指定次数的上限判据
//!    （`ensure_id_list_len` 或该入口既有的等价上限）。
//!
//! 两条腿都配**合成控制组**：证明扫描器真的能抓到"漏登记"与"登记了但没接线"，
//! 而不是一直返回 0。口径与同目录 `dead_face_guard` / `fail_closed_guard` 一致。

#[cfg(test)]
mod json_id_list_cap_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/json_id_list_cap_guard.rs";

    /// 采集口径：只看生产码（测试里的 DTO 不是入口），注释置空保行号
    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 登记表①：JSON 数组 id 字段 = `(文件, 结构体, 字段)`
    ///
    /// 新增任何一个 `#[derive(Deserialize)]` 结构的 `Vec<i64>` 字段都会让集合不等而红——
    /// 这是**有意的**：要么给它上限（并登记接线），要么在本表写清"为什么这个列表不需要界"。
    const JSON_ID_ARRAY_FIELDS: &[(&str, &str, &str)] = &[
        (
            "src/handler/sys_scim_group_handler.rs",
            "ScimGroupAdminUpsertDto",
            "binding_target_ids",
        ),
        (
            "src/service/data_rule_service.rs",
            "DataRuleDto",
            "role_ids",
        ),
        ("src/service/sys_role_service.rs", "RoleAddDto", "menu_ids"),
        ("src/service/sys_role_service.rs", "RoleEditDto", "menu_ids"),
        (
            "src/service/sys_role_service.rs",
            "DataScopeDto",
            "dept_ids",
        ),
        ("src/service/sys_user_service.rs", "UserAddDto", "role_ids"),
        ("src/service/sys_user_service.rs", "UserAddDto", "post_ids"),
        ("src/service/sys_user_service.rs", "UserAddDto", "dept_ids"),
        ("src/service/sys_user_service.rs", "UserEditDto", "role_ids"),
        ("src/service/sys_user_service.rs", "UserEditDto", "post_ids"),
        ("src/service/sys_user_service.rs", "UserEditDto", "dept_ids"),
        // b433：回收站批量恢复/彻底删除。**必须**登记——否则这条 `Vec<i64>` 是唯一没有
        // 上限判据盯着的 id 数组入口（PG 参数上限 65535 / SQLite 默认 999，超了是驱动层
        // 报错，用户只会看到一句看不懂的 500）。
        ("src/handler/recycle_handler.rs", "RecycleIdBody", "ids"),
        // b672：SIEM 配置的租户过滤列表（服务器 config.toml，非请求体）。上限
        // SIEM_MAX_TENANT_FILTER_IDS = 64 在 SiemConfig::resolved 启动期强制（见 CAP_WIRING）。
        ("src/config/settings.rs", "SiemConfig", "tenant_ids"),
        // b647 横排补齐：导出模板/订阅与筛选方案的「自定义共享 ACL」目标（用户/角色）同为
        // `Vec<i64>` JSON 数组，均经 `SysUserPrefService::finalize_share_state` 做归属校验、
        // 去重并卡 `MAX_FILTER_SCHEME_SHARE_TARGETS`（50）；这里登记保证新增共享入口不会绕过上限。
        (
            "src/service/export_preset_service.rs",
            "ExportSubscription",
            "shared_role_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportSubscription",
            "shared_user_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportSubscriptionSaveDto",
            "shared_role_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportSubscriptionSaveDto",
            "shared_user_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportTemplate",
            "shared_role_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportTemplate",
            "shared_user_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportTemplateSaveDto",
            "shared_role_ids",
        ),
        (
            "src/service/export_preset_service.rs",
            "ExportTemplateSaveDto",
            "shared_user_ids",
        ),
        (
            "src/service/sys_user_pref_service.rs",
            "FilterSchemeSaveDto",
            "shared_role_ids",
        ),
        (
            "src/service/sys_user_pref_service.rs",
            "FilterSchemeSaveDto",
            "shared_user_ids",
        ),
        (
            "src/service/sys_user_pref_service.rs",
            "SavedFilterScheme",
            "shared_role_ids",
        ),
        (
            "src/service/sys_user_pref_service.rs",
            "SavedFilterScheme",
            "shared_user_ids",
        ),
        // b694：MQ 死信人工重放请求体（b684 新增漏登记）。上限双保险：handler 的
        // garde(length(min=1,max=100)) + 服务层 ensure_id_list_len / MQ_OUTBOX_MAX_REPLAY_BATCH。
        ("src/handler/monitor_mq_handler.rs", "MqReplayBody", "ids"),
    ];

    /// 登记表②：消费入口必须自带上限判据 = `(文件, 函数签名片段, 判据字面, 期望次数)`
    ///
    /// 次数写死是为了抓"删掉一处、只留另一处"：`add_user` 有三组绑定，只判 ≥1 会让
    /// `dept_ids` 那一行被静默删掉而锁仍然绿。
    const CAP_WIRING: &[(&str, &str, &str, usize)] = &[
        (
            "src/service/sys_user_service.rs",
            "pub async fn add_user(",
            "ensure_id_list_len(",
            3,
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn edit_user(",
            "ensure_id_list_len(",
            3,
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn add_role(",
            "ensure_id_list_len(",
            1,
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn edit_role(",
            "ensure_id_list_len(",
            1,
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn update_data_scope(",
            "ensure_id_list_len(",
            1,
        ),
        (
            "src/service/scim_group_service.rs",
            "pub async fn admin_update(",
            "ensure_id_list_len(",
            1,
        ),
        // b339 既有界：数据规则绑定角色走批量写上限（比通用 id 列表更紧），刻意不复用
        // `ensure_id_list_len`——放宽它会让一次请求给规则绑定上千角色。
        // 次数为 2：比较处一处 + 错误文案 `max = …` 一处（两处都引用同一常量，少一处就是口径漂移）。
        (
            "src/service/data_rule_service.rs",
            "fn validate_dto(",
            "MAX_BATCH_DELETE_SIZE",
            2,
        ),
        // b647：共享 ACL 目标（用户列表 + 角色列表）在唯一咽喉 `finalize_share_state` 校验并卡上限，
        // 导出模板/订阅与筛选方案共用这一处；比较两处（users / roles）共享同一常量。
        (
            "src/service/sys_user_pref_service.rs",
            "async fn finalize_share_state(",
            "MAX_FILTER_SCHEME_SHARE_TARGETS",
            2,
        ),
        // b433：回收站的两个写入口各自在**进入服务层之前**过单源上限判据。
        // 次数 1 = 每个 handler 函数体里恰好一处（写成 2 会掩盖"某处被删掉"）。
        (
            "src/handler/recycle_handler.rs",
            "pub async fn restore(",
            "ensure_ids_within_limit(",
            1,
        ),
        (
            "src/handler/recycle_handler.rs",
            "pub async fn purge(",
            "ensure_ids_within_limit(",
            1,
        ),
        // 上限判据本身的单源落点（`ensure_id_list_len` 只在 utils 定义一次）。
        (
            "src/handler/recycle_handler.rs",
            "fn ensure_ids_within_limit(",
            "ensure_id_list_len(",
            1,
        ),
        // 同一个 helper 的**第二层**上限（业务口径 `MAX_BATCH_DELETE_SIZE`）：
        // 比较处一处 + 错误文案 `max = …` 一处 ⇒ 次数 2，少一处就是口径漂移。
        (
            "src/handler/recycle_handler.rs",
            "fn ensure_ids_within_limit(",
            "MAX_BATCH_DELETE_SIZE",
            2,
        ),
        // b672：SIEM 租户过滤列表不是 HTTP 请求体，上限在配置解析期强制；
        // 常量出现 2 次 = 比较处 1 + 错误文案 1，删除任一处都会让上限/文案漂移。
        (
            "src/config/settings.rs",
            "pub fn resolved(",
            "SIEM_MAX_TENANT_FILTER_IDS",
            2,
        ),
        // b694：MQ 重放 ids 上限（b684 新增入口漏登记）——服务层通用上限 + 业务批量上限。
        (
            "src/service/mq_admin_service.rs",
            "pub async fn replay_outbox(",
            "ensure_id_list_len(",
            1,
        ),
        (
            "src/service/mq_admin_service.rs",
            "pub async fn replay_outbox(",
            "MQ_OUTBOX_MAX_REPLAY_BATCH",
            2,
        ),
    ];

    fn prod_text(rel: &str) -> String {
        let file = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !file.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        file.text()
    }

    /// 从一段源码里抽出 `(结构体名, 字段名)`：只认**带 Deserialize**的结构体。
    ///
    /// 为什么必须按 derive 过滤：响应结构体同样有 `Vec<i64>`（如 `checkedKeys`），
    /// 它们是输出不是入口；把输出混进采集面会让登记表变成"抄全仓 Vec<i64>"，
    /// 而这把锁想钉的是"**请求体**里的 id 数组"。
    fn json_id_fields_of(src: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut rest = src;
        while let Some(at) = rest.find("pub struct ") {
            let head = &rest[..at];
            let after = &rest[at + "pub struct ".len()..];
            let Some(brace) = after.find('{') else {
                break;
            };
            let name: String = after[..brace]
                .trim()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let body_end = after[brace..]
                .find("\n}")
                .map(|i| brace + i)
                .unwrap_or(after.len());
            let body = &after[brace..body_end];
            // derive 属性在结构体之前：取本结构体之前最近的一段属性区（到上一个 `\n\n` 或 `}` 为止）
            let attr_start = head.rfind("\n\n").map(|i| i + 2).unwrap_or(0);
            let attrs = &head[attr_start..];
            let derives_deserialize = attrs.contains("Deserialize");
            if derives_deserialize {
                for line in body.lines() {
                    let t = line.trim();
                    if t.starts_with("pub ")
                        && (t.contains("Option<Vec<i64>>") || t.contains(": Vec<i64>"))
                        && let Some(colon) = t.find(':')
                    {
                        let field: String = t["pub ".len()..colon].trim().to_string();
                        out.push((name.clone(), field));
                    }
                }
            }
            rest = &after[brace..];
        }
        out.sort();
        out.dedup();
        out
    }

    /// 全仓采集：`(rel, struct, field)`
    fn repo_json_id_fields() -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for rel in prod_scan::rel_paths("src") {
            if rel == SELF || rel.starts_with("src/integration_tests/") {
                continue;
            }
            for (name, field) in json_id_fields_of(&prod_text(&rel)) {
                out.push((rel.clone(), name, field));
            }
        }
        out.sort();
        assert!(!out.is_empty(), "采集面塌了：全仓 0 个 JSON id 数组字段");
        out
    }

    fn registered() -> Vec<(String, String, String)> {
        let mut v: Vec<(String, String, String)> = JSON_ID_ARRAY_FIELDS
            .iter()
            .map(|(f, s, fld)| (f.to_string(), s.to_string(), fld.to_string()))
            .collect();
        v.sort();
        v
    }

    /// 判据①：采集面内的 JSON id 数组字段集合 == 登记表。
    #[test]
    fn every_json_id_array_field_is_registered() {
        let found = repo_json_id_fields();
        let want = registered();
        let missing: Vec<_> = found.iter().filter(|x| !want.contains(x)).collect();
        let stale: Vec<_> = want.iter().filter(|x| !found.contains(x)).collect();
        assert!(
            missing.is_empty(),
            "以下 JSON id 数组字段未登记（新增入口？给它上限并登记接线，或写明为何不需要界）: {missing:?}"
        );
        assert!(
            stale.is_empty(),
            "登记表条目已腐化（结构体/字段改名或删除）: {stale:?}"
        );
        assert_eq!(found.len(), want.len());
    }

    /// 判据②：每个登记入口的函数体都必须出现指定次数的上限判据。
    #[test]
    fn every_cap_site_is_wired() {
        for (rel, signature, needle, expected) in CAP_WIRING {
            let text = prod_text(rel);
            let body = prod_scan::fn_body(&text, signature).unwrap_or_else(|| {
                panic!("{rel} 找不到入口 {signature}（改名了？改签名了？登记表要同步）")
            });
            let actual = body.matches(needle).count();
            assert_eq!(
                actual, *expected,
                "{rel} {signature} 的上限判据 {needle} 出现 {actual} 次，期望 {expected} 次"
            );
        }
    }

    /// 判据③：`ensure_id_list_len` 只允许住在 `utils`（单源），别处只能是**调用**。
    ///
    /// 这条腿防的是"复制一份到本地"，那会让上限在两处漂——b89/b202 的老故事。
    #[test]
    fn the_cap_helper_has_exactly_one_definition() {
        let mut defs = Vec::new();
        for rel in prod_scan::rel_paths("src") {
            if rel.starts_with("src/integration_tests/") {
                continue;
            }
            let text = prod_text(&rel);
            if text.contains("pub fn ensure_id_list_len(") {
                defs.push(rel);
            }
        }
        assert_eq!(
            defs,
            vec!["src/utils/mod.rs".to_string()],
            "上限判据必须单源在 utils，实际定义于: {defs:?}"
        );
    }

    // ==================== 合成控制组 ====================

    /// 控制组：抽取器真能抓到"带 Deserialize 的 Vec<i64> 字段"，且**不**把响应结构体算进来。
    #[test]
    fn extractor_sees_request_arrays_and_ignores_response_arrays() {
        let src = "\
#[derive(Debug, Deserialize)]
pub struct InputDto {
    #[garde(skip)]
    pub role_ids: Option<Vec<i64>>,
    pub dept_ids: Vec<i64>,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct OutputVo {
    pub checked_keys: Vec<i64>,
}
";
        let got = json_id_fields_of(src);
        assert_eq!(
            got,
            vec![
                ("InputDto".to_string(), "dept_ids".to_string()),
                ("InputDto".to_string(), "role_ids".to_string()),
            ],
            "只认请求体结构体；响应结构体的 Vec<i64> 不得混入采集面"
        );
    }

    /// 控制组：漏登记与登记腐化两个方向都必须能被判据①抓到。
    #[test]
    fn registry_leg_reports_both_directions() {
        // 用数组而不是 Vec：这里只比内容，没有"可增长"的语义（clippy::useless_vec）
        let found = [
            ("a.rs".to_string(), "A".to_string(), "x".to_string()),
            ("b.rs".to_string(), "B".to_string(), "y".to_string()),
        ];
        let want = [
            ("a.rs".to_string(), "A".to_string(), "x".to_string()),
            ("c.rs".to_string(), "C".to_string(), "z".to_string()),
        ];
        assert!(
            found.iter().any(|x| !want.contains(x)),
            "漏登记方向必须可判"
        );
        assert!(want.iter().any(|x| !found.contains(x)), "腐化方向必须可判");
    }

    /// 控制组：接线腿能区分"调了 1 次"与"调了 3 次"，不是只判存在。
    #[test]
    fn wiring_leg_counts_calls_not_presence() {
        let src = "\
pub async fn add_user(&self) {
    crate::utils::ensure_id_list_len(1)?;
}
";
        let body = prod_scan::fn_body(src, "pub async fn add_user(").expect("能找到函数体");
        assert_eq!(body.matches("ensure_id_list_len(").count(), 1);
        assert_ne!(
            body.matches("ensure_id_list_len(").count(),
            3,
            "次数判据必须能抓出\"少接了两处\""
        );
    }
}
