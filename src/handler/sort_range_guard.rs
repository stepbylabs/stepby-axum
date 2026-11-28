//! 排序号边界单源锁（b374）。
//!
//! ## 立案
//!
//! b373 把"排序号 ≤ 999"收口成 `common::order_num::ORDER_NUM_MAX` 单源，但它的
//! 横向检索按"**已有** `range(0..=999)` 判据"找同类——同语义却**判据更弱或缺失**
//! 的通道全部漏网。b374 逐字段盘点后实际形状是五条通道三种形态：
//!
//! | 通道 | b374 前的判据 | 矛盾 |
//! | --- | --- | --- |
//! | `dict_sort` / `post_sort` | `range(min = 0)` 无上界 | UI 能存 20 亿 |
//! | OAuth `display_order` | `garde(skip)` | 前端 `:max="9999"`，后端无界 |
//! | 租户 `order_num`（add/edit） | **整个 DTO 无 garde derive** | 前端已被 b373 守卫钉 `:max="999"`，API 却无界——前端承诺了后端不 enforce 的契约 |
//! | 租户导航 `order_num`（add/edit） | 同上 | 前端 `:model-value` + `:max="9999"`（绕开只扫 `v-model` 的守卫——采集面盲区），后端无界 |
//! | dept/menu/role | b373 已收口 | — |
//!
//! 同语义的字段判据五处四个样，"保存成功但另一入口拒绝"的矛盾在这些表上会
//! 一字不差地重演 b373 的立案。
//!
//! ## 判据
//!
//! ① **字段判据盘点闭合**：全仓生产码里"排序号家族"字段（`order_num` /
//!    `display_order` / `*_sort`）逐一登记——带 canonical `garde(range(min = 0,
//!    max = 999))` 的出现次数、无判据（VO 响应字段 / 未接 garde 的 DTO）出现
//!    次数，都必须与登记值一致；**登记表之外的排序号家族字段出现即红**（新增
//!    排序号字段必须先回答"边界是哪个数"）。语义确实不同的（gen_table 的
//!    `sort` 镜像 information_schema 序数，宽表可 >999；recording 的 `sort` 是
//!    无 UI 入口的内部优先级）在登记表里带理由留档。
//! ② **手动校验接线**：未接 garde 的写入口必须显式调 `ensure_order_num_in_range`
//!    （tenant add/edit、nav add/edit）或 `ensure_order_nums_in_range`（dept/menu
//!    批量排序，b373）——按函数体内出现次数钉住，少则有人删了校验、多则新入口
//!    没回来登记。
//!
//! garde 字面量无法引用常量（属性宏只收字面量），所以"字面量 == 常量"这一层
//! 由行为测试钉（999 过 / 1000 拒，见 `integration_tests` 的排序号用例），
//! 本锁管的是"**每个入口都被同一口径覆盖**"这一层接线。

#[cfg(test)]
mod sort_range_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/sort_range_guard.rs";

    /// canonical 判据的字面（garde 属性宏只收字面量，与 `ORDER_NUM_MAX` 的等值
    /// 由行为测试钉）
    const CANONICAL: &str = "#[garde(range(min = 0, max = 999))]";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 排序号家族：字段名等于这四个之一，或以 `_sort` 结尾
    fn is_sort_family(field: &str) -> bool {
        field == "sort"
            || field == "order_num"
            || field == "display_order"
            || field.ends_with("_sort")
    }

    /// 登记表：`(文件, 字段名, canonical 次数, 无判据次数)`
    ///
    /// 无判据 = 字段声明前 4 行内没有 canonical 属性。**VO 响应字段**与
    /// **未接 garde 的 DTO** 都计入无判据——后者必须同时出现在判据②的
    /// 手动校验登记里，两表互为闭合（VO 则不需要）。
    const SORT_FIELD_INVENTORY: &[(&str, &str, usize, usize)] = &[
        // ---- b373 已收口的通道（canonical ×2 = add/edit 两条入口）----
        ("src/service/sys_dept_service.rs", "order_num", 2, 0),
        ("src/service/sys_menu_service.rs", "order_num", 2, 0),
        ("src/service/sys_role_service.rs", "role_sort", 2, 0),
        // ---- b374 收口（判据原为只有下界 / skip）----
        ("src/service/sys_dict_service.rs", "dict_sort", 2, 0),
        ("src/service/sys_post_service.rs", "post_sort", 2, 0),
        // ProviderUpsertDto（canonical）+ ProviderVo 响应字段（无需判据）
        ("src/service/sys_oauth_service.rs", "display_order", 1, 1),
        // ---- 未接 garde derive 的 DTO ⇒ 判据②的手动校验接管 ----
        // TenantVo + TenantAddDto + TenantEditDto（值实际落根部门 sys_dept.order_num）
        ("src/service/sys_tenant_service.rs", "order_num", 0, 3),
        // SysTenantMenuVo + TenantNavAddDto + TenantNavEditDto（落 sys_tenant_menu）
        ("src/service/sys_tenant_nav_service.rs", "order_num", 0, 3),
        // ---- 语义不同（带理由留档，禁止无脑收口）----
        // 镜像 information_schema 的序数位置，宽表（>999 列）合法超界
        ("src/service/gen_table_service.rs", "sort", 0, 1),
        // 命令面板内部优先级，无 UI 输入入口；数值由注册时的相对顺序决定
        ("src/service/recording_command_service.rs", "sort", 0, 2),
    ];

    /// 判据②：手动校验接线登记 `(文件, 函数签名, needle, 期望次数)`
    const MANUAL_CHECK_ENTRIES: &[(&str, &str, &str, usize)] = &[
        // 未接 garde 的 DTO：服务层入口显式校验
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn add(",
            "ensure_order_num_in_range",
            1,
        ),
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn edit(",
            "ensure_order_num_in_range",
            1,
        ),
        (
            "src/service/sys_tenant_nav_service.rs",
            "pub async fn add(",
            "ensure_order_num_in_range",
            1,
        ),
        (
            "src/service/sys_tenant_nav_service.rs",
            "pub async fn edit(",
            "ensure_order_num_in_range",
            1,
        ),
        // b373 的批量排序入口（逗号串解析后逐项校验）
        (
            "src/service/sys_dept_service.rs",
            "pub async fn update_dept_sort(",
            "ensure_order_nums_in_range",
            1,
        ),
        (
            "src/service/sys_menu_service.rs",
            "pub async fn update_menu_sort(",
            "ensure_order_nums_in_range",
            1,
        ),
    ];

    // ==================== 判据实现（纯函数，可被控制组真喂） ====================

    /// 一个字段声明的形状：`(字段名, 前 4 行内是否含 canonical)`
    /// 返回 None = 该行不是排序号家族字段声明。
    fn sort_field_decl(line: &str, prev3: &[&str]) -> Option<bool> {
        let line = line.trim_start();
        let rest = line.strip_prefix("pub ")?;
        let (name, ty) = rest.split_once(':')?;
        let name = name.trim();
        if !is_sort_family(name) {
            return None;
        }
        // 类型必须是 i32 家族（Option<i32> / i32）；`order_nums: String` 这类同名前缀不算
        let ty = ty.trim().trim_end_matches(',');
        let is_i32 = ty == "i32" || ty == "Option<i32>";
        if !is_i32 {
            return None;
        }
        let canonical = prev3.iter().any(|p| p.trim() == CANONICAL);
        Some(canonical)
    }

    /// 一个文件里的 `(canonical 次数, 无判据次数)`
    fn sort_fields_in(text: &str) -> (usize, usize) {
        let mut canonical = 0;
        let mut unguarded = 0;
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let prev: Vec<&str> = lines[i.saturating_sub(4)..i].to_vec();
            if let Some(has_canonical) = sort_field_decl(line, &prev) {
                if has_canonical {
                    canonical += 1;
                } else {
                    unguarded += 1;
                }
            }
        }
        (canonical, unguarded)
    }

    /// 函数体内的 needle 出现次数
    fn needle_calls_in_fn(text: &str, signature: &str, needle: &str) -> Option<usize> {
        let body = prod_scan::fn_body(text, signature)?;
        Some(body.matches(needle).count())
    }

    // ==================== 采集面 ====================

    fn prod_text(rel: &str) -> String {
        let f = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !f.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        f.text()
    }

    // ==================== 判据①：字段判据盘点闭合 ====================

    #[test]
    fn sort_field_inventory_is_closed_and_exact() {
        let mut problems = Vec::new();
        for (rel, field, want_canonical, want_unguarded) in SORT_FIELD_INVENTORY {
            let text = prod_text(rel);
            // 逐字段精扫：该字段每一处声明的判据档位必须与登记一致
            let lines: Vec<&str> = text.lines().collect();
            let mut got_canonical = 0;
            let mut got_unguarded = 0;
            for (i, line) in lines.iter().enumerate() {
                let prev: Vec<&str> = lines[i.saturating_sub(4)..i].to_vec();
                let name = line
                    .trim_start()
                    .strip_prefix("pub ")
                    .and_then(|rest| rest.split_once(':'))
                    .map(|(n, _)| n.trim());
                if name != Some(field) {
                    continue;
                }
                if sort_field_decl(line, &prev) == Some(true) {
                    got_canonical += 1;
                } else if sort_field_decl(line, &prev) == Some(false) {
                    got_unguarded += 1;
                }
            }
            if got_canonical != *want_canonical || got_unguarded != *want_unguarded {
                problems.push(format!(
                    "{rel} `{field}`: canonical {got_canonical}/{want_canonical}，\
                     无判据 {got_unguarded}/{want_unguarded} —— \
                     声明总数不符 = 新增/删除入口没回来登记；canonical 少 = 有人删了/改弱了判据；\
                     无判据多 = 新 DTO 没接校验也没登记"
                ));
            }
        }

        // 闭合腿：登记表之外出现排序号家族字段 = 新通道没回答"边界是哪个数"。
        // `src/entity/` 豁免：实体是列镜像，没有校验语义——写边界一律在 service 层
        // DTO 上（新表新列也要回到 service 层登记）。
        let registered: std::collections::BTreeSet<(String, String)> = SORT_FIELD_INVENTORY
            .iter()
            .map(|(f, n, _, _)| ((*f).to_string(), (*n).to_string()))
            .collect();
        for rel in prod_scan::rel_paths("src") {
            if rel.contains("integration_tests") || rel.starts_with("src/entity/") {
                continue;
            }
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            let text = f.text();
            let lines: Vec<&str> = text.lines().collect();
            for line in lines.iter() {
                let line = line.trim_start();
                let Some(rest) = line.strip_prefix("pub ") else {
                    continue;
                };
                let Some((name, _)) = rest.split_once(':') else {
                    continue;
                };
                let name = name.trim();
                if !is_sort_family(name) {
                    continue;
                }
                let ty = line
                    .split_once(':')
                    .map(|(_, t)| t.trim().trim_end_matches(','))
                    .unwrap_or("");
                if ty != "i32" && ty != "Option<i32>" {
                    continue;
                }
                let key = (rel.clone(), name.to_string());
                if !registered.contains(&key) {
                    problems.push(format!(
                        "{rel}: 排序号家族字段 `{name}` 未登记（新增排序字段必须先回答\
                         \"边界是哪个数、语义是否与排序号一致\"，再更新登记表）"
                    ));
                }
            }
        }

        assert!(
            problems.is_empty(),
            "排序号字段判据盘点未闭合：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 判据②：手动校验接线 ====================

    #[test]
    fn manual_checks_are_wired_per_entry() {
        let mut problems = Vec::new();
        for (rel, sig, needle, want) in MANUAL_CHECK_ENTRIES {
            let text = prod_text(rel);
            match needle_calls_in_fn(&text, sig, needle) {
                None => problems.push(format!("{rel}: 找不到函数 `{sig}`（签名改了？锁要同步）")),
                Some(got) if got != *want => problems.push(format!(
                    "{rel} `{sig}`: `{needle}` {got} 次，登记 {want} 次\
                     —— 少则有人删了校验，多则新入口没回来登记"
                )),
                Some(_) => {}
            }
        }
        assert!(
            problems.is_empty(),
            "排序号手动校验接线缺口：\n{}",
            problems.join("\n")
        );

        // 闭合腿：登记表之外的调用点 = 新写入口没登记。
        // needle 带 `::` 前缀：定义行（`pub fn ensure_order_num_in_range(`）不得计入
        for needle in [
            "::ensure_order_num_in_range(",
            "::ensure_order_nums_in_range(",
        ] {
            for rel in prod_scan::rel_paths("src") {
                if rel.contains("integration_tests") {
                    continue;
                }
                let f = prod_scan::prod_file(&rel, &scan_cfg());
                if f.lines.is_empty() {
                    continue;
                }
                let text = f.text();
                let n = text.matches(needle).count();
                if n == 0 {
                    continue;
                }
                let registered = MANUAL_CHECK_ENTRIES.iter().any(|(r, _, nd, _)| {
                    // 两侧统一去掉 `::` 前缀与括号再比对（登记表用裸名、闭合腿用 `::` 前缀）
                    let nd = nd.trim_end_matches('(').trim_start_matches(':');
                    let target = needle.trim_end_matches('(').trim_start_matches(':');
                    r == &rel && nd == target
                });
                assert!(
                    registered,
                    "{rel}: 调用了 `{needle}` {n} 次但未登记——新增写入口必须先确定\
                     排序号边界策略，再更新 MANUAL_CHECK_ENTRIES"
                );
            }
        }
    }

    // ==================== 控制组（证明判据能分辨正反） ====================

    #[test]
    fn control_group_classifies_decl_shapes() {
        // canonical 属性在前 4 行内 → 计 canonical
        let good = "#[garde(range(min = 0, max = 999))]\npub dict_sort: Option<i32>,\n";
        assert_eq!(sort_fields_in(good), (1, 0));
        // 属性隔了 4 行以上 → 不计（结构上不可能：属性紧贴字段）
        let far = "#[garde(range(min = 0, max = 999))]\n/// doc\n/// doc2\n/// doc3\n/// doc4\n/// doc5\npub x_sort: Option<i32>,\n";
        assert_eq!(sort_fields_in(far), (0, 1), "脱离属性的判据必须算无判据");
        // 无属性 → 无判据
        assert_eq!(sort_fields_in("pub order_num: Option<i32>,\n"), (0, 1));
        // 弱判据（只有下界）→ 无判据档（= 违规档）
        let weak = "#[garde(range(min = 0))]\npub post_sort: Option<i32>,\n";
        assert_eq!(sort_fields_in(weak), (0, 1), "弱判据不算 canonical");
        // 非排序家族 / 非数字类型不进采集面
        assert_eq!(sort_fields_in("pub order_nums: String,\n"), (0, 0));
        assert_eq!(sort_fields_in("pub sort_name: String,\n"), (0, 0));
        assert_eq!(sort_fields_in("pub display_order: Option<i32>,\n"), (0, 1));
    }

    #[test]
    fn control_group_counts_needle_inside_the_named_function() {
        let text = "pub async fn add(dto: D) {\n    ensure_order_num_in_range(dto.n)?;\n}\n\
                    pub async fn edit(dto: D) {\n}\n";
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn add(", "ensure_order_num_in_range"),
            Some(1)
        );
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn edit(", "ensure_order_num_in_range"),
            Some(0),
            "函数体内 0 次也要能判出来（不是\"找不到 = 通过\"）"
        );
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn missing(", "ensure_order_num_in_range"),
            None
        );
    }
}
