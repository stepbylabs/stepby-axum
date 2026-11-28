//! yn 状态（"0"=正常 / "1"=停用）取值闸接线锁（b377）。
//!
//! ## 立案
//!
//! yn 语义的写侧判据各家自建（alert/config/user/oauth/notice 有内联校验，
//! sso `normalize_flag` 归一化即闸），而 menu/msg/post/report/role/dept/dict/
//! data_rule/report_dataset 九个服务的 status 字段 **裸放行**（`garde(skip)` 或
//! 仅 `length(1,1)`——`"a"` 也能过）。前端全部是 radio 0/1 / switch→'0'|'1'
//! 承诺，API 任意串落库后，精确匹配消费点全部静默失真：
//! `Status.eq("0")` 列表过滤 ⇒ 行**隐身**；`!= "0"` 运行闸 ⇒ 永远报已停用；
//! 调度器 `find_by_status("0")` ⇒ 作业事实停摆（job 的 b144 A4 已修，本锁是
//! 该教训的全族推广）。修法：[`crate::common::yn_status::ensure_yn_status`]
//! 单值判据，**27 个写入口**统一接线（None=不改 放行语义不变）。
//!
//! ## 判据
//!
//! ① **定义唯一住所**：`fn ensure_yn_status` 只住 `common/yn_status.rs`。
//! ② **写入口接线**：下表逐入口钉 needle 次数（fn_body 切片法）——少则有人
//!    删了闸，多则新入口没回来登记。
//! ③ **闭合腿**：凡 service 文件含 `Set(dto.status` / `Set(dto.enabled`
//!    （DTO 直写形态 = 缺陷形状），文件必须含 `ensure_yn_status` 或在
//!    豁免登记表（自有校验 / bool 类型闸 / 归一化即闸）。

#[cfg(test)]
mod status_enum_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/status_enum_guard.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 判据②：写入口接线登记——`(文件, 函数签名, needle, 期望次数)`
    #[rustfmt::skip]
    const WIRING_ENTRIES: &[(&str, &str, &str, usize)] = &[
        // data_rule：save 是 create/edit 共用入口
        ("src/service/data_rule_service.rs", "pub async fn save(", "ensure_yn_status", 1),
        // report_dataset：dataset add/edit + dashboard add/edit 共用 save_dashboard
        ("src/service/report_dataset_service.rs", "pub async fn add_dataset(", "ensure_yn_status", 1),
        ("src/service/report_dataset_service.rs", "pub async fn edit_dataset(", "ensure_yn_status", 1),
        ("src/service/report_dataset_service.rs", "pub async fn save_dashboard(", "ensure_yn_status", 1),
        // menu：add + edit（edit_menu 委派 edit_menu_locked，闸在后者）
        ("src/service/sys_menu_service.rs", "async fn add_menu_locked(", "ensure_yn", 2),
        ("src/service/sys_menu_service.rs", "async fn add_menu_locked(", "menu_type_invalid", 1),
        ("src/service/sys_menu_service.rs", "async fn edit_menu_locked(", "ensure_yn", 2),
        ("src/service/sys_menu_service.rs", "async fn edit_menu_locked(", "menu_type_invalid", 1),
        // msg：channel/template 各 add/edit
        ("src/service/sys_msg_service.rs", "pub async fn add_channel(", "ensure_yn_status", 1),
        ("src/service/sys_msg_service.rs", "pub async fn edit_channel(", "ensure_yn_status", 1),
        ("src/service/sys_msg_service.rs", "pub async fn add_template(", "ensure_yn_status", 1),
        ("src/service/sys_msg_service.rs", "pub async fn edit_template(", "ensure_yn_status", 1),
        // post：add/edit
        ("src/service/sys_post_service.rs", "pub async fn add_post(", "ensure_yn_status", 1),
        ("src/service/sys_post_service.rs", "pub async fn edit_post(", "ensure_yn_status", 1),
        // report：report add/edit + subscription add/edit + 两个专用状态端点
        ("src/service/sys_report_service.rs", "pub async fn add_report(", "ensure_yn_status", 1),
        ("src/service/sys_report_service.rs", "pub async fn edit_report(", "ensure_yn_status", 1),
        ("src/service/sys_report_service.rs", "pub async fn add_sub(", "ensure_yn_status", 1),
        ("src/service/sys_report_service.rs", "pub async fn edit_sub(", "ensure_yn_status", 1),
        ("src/service/sys_report_service.rs", "pub async fn change_report_status(", "ensure_yn_status", 1),
        ("src/service/sys_report_service.rs", "pub async fn change_sub_status(", "ensure_yn_status", 1),
        // role：add/edit + 专用状态端点（&str 形参）
        // oauth provider：enabled add/edit（toggle 端点自有校验）
        ("src/service/sys_oauth_service.rs", "pub async fn add_provider(", "ensure_yn", 2),
        ("src/service/sys_oauth_service.rs", "pub async fn edit_provider(", "ensure_yn", 2),
        ("src/service/sys_role_service.rs", "pub async fn add_role(", "ensure_yn_status", 1),
        ("src/service/sys_role_service.rs", "pub async fn edit_role(", "ensure_yn_status", 1),
        ("src/service/sys_role_service.rs", "pub async fn update_role_status(", "ensure_yn_status", 1),
        // dept：add/edit
        ("src/service/sys_dept_service.rs", "async fn add_dept_locked(", "ensure_yn_status", 1),
        ("src/service/sys_dept_service.rs", "async fn edit_dept_locked(", "ensure_yn_status", 1),
        // dict：type add/edit + data add/edit
        ("src/service/sys_dict_service.rs", "pub async fn add_dict_type(", "ensure_yn_status", 1),
        ("src/service/sys_dict_service.rs", "pub async fn edit_dict_type(", "ensure_yn_status", 1),
        ("src/service/sys_dict_service.rs", "pub async fn add_dict_data(", "ensure_yn_status", 1),
        ("src/service/sys_dict_service.rs", "pub async fn edit_dict_data(", "ensure_yn_status", 1),
    ];

    /// 判据③：`Set(dto.status/enabled`（DTO 直写）出现文件的登记表。
    /// wired = 本轮闸文件（needle ensure_yn_status）；其余为豁免（理由入档）。
    #[rustfmt::skip]
    const WRITE_SHAPE_INVENTORY: &[(&str, &str)] = &[
        ("src/service/data_rule_service.rs", "needle:ensure_yn_status"),
        ("src/service/report_dataset_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_dept_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_dict_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_menu_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_msg_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_post_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_report_service.rs", "needle:ensure_yn_status"),
        ("src/service/sys_role_service.rs", "needle:ensure_yn_status"),
        // notice：自有枚举校验（NOTICE_STATUS_VALUES，error.notice.status_invalid）
        ("src/service/sys_notice_service.rs", "needle:NOTICE_STATUS_VALUES"),
        // oauth：enabled 经 normalize_flag 归一化即闸（任意输入强制收敛 0/1）
        ("src/service/sys_oauth_service.rs", "needle:ensure_yn_status"),
        // rate_limit：enabled 是 bool 字段——serde 类型闸（只收 true/false），
        // 不存在字符串越界形态，非 yn 语义
        (
            "src/service/sys_rate_limit_service.rs",
            "exempt:enabled 为 bool 类型闸（serde 只收 true/false）",
        ),
    ];

    fn prod_text(rel: &str) -> String {
        let f = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !f.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        f.text()
    }

    // ==================== 判据①：定义单源 ====================

    #[test]
    fn yn_status_definition_lives_in_exactly_one_home() {
        for rel in prod_scan::rel_paths("src") {
            if rel.contains("integration_tests") {
                continue;
            }
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            let n = f.text().matches("fn ensure_yn_status").count()
                + f.text().matches("fn ensure_yn_flags").count();
            if rel == "src/common/yn_status.rs" {
                assert_eq!(n, 2, "判据本体（单值+组合）应各恰一份定义，实际 {n}");
            } else {
                assert_eq!(
                    n, 0,
                    "{rel}: 出现 `fn ensure_yn_status` 定义 {n} 次——yn 判据的第二份实现；\
                     语义相同请复用单源，语义不同请改名消歧"
                );
            }
        }
    }

    // ==================== 判据②：写入口接线 ====================

    #[test]
    fn wiring_is_pinned_per_entry() {
        let mut problems = Vec::new();
        for (rel, sig, needle, want) in WIRING_ENTRIES {
            let text = prod_text(rel);
            match prod_scan::fn_body(&text, sig) {
                None => problems.push(format!("{rel}: 找不到函数 `{sig}`（签名改了？锁要同步）")),
                Some(body) => {
                    let got = body.matches(needle).count();
                    if got != *want {
                        problems.push(format!(
                            "{rel} `{sig}`: `{needle}` {got} 次，登记 {want} 次\
                             —— 少则有人删了闸，多则新入口没回来登记"
                        ));
                    }
                }
            }
        }
        assert!(
            problems.is_empty(),
            "yn 状态闸接线缺口：\n{}",
            problems.join("\n")
        );
    }

    /// 判据本体存活锁：判据关键字样（0/1 白名单 + 点名字段）仍在函数体内。
    #[test]
    fn yn_status_gate_definition_is_alive() {
        let text = prod_text("src/common/yn_status.rs");
        let body = prod_scan::fn_body(&text, "pub fn ensure_yn_status")
            .expect("ensure_yn_status 必须存在");
        for marker in [
            "Some(v) = status", // None 放行语义
            "\"0\"",
            "\"1\"",             // 白名单本体
            "yn_status_invalid", // i18n 点名字段
        ] {
            assert!(
                body.contains(marker),
                "ensure_yn_status 函数体丢失判据 `{marker}`——闸被改弱"
            );
        }
        // 组合闸（b378）：委托到单值判据 + 遍历点名（独立函数体，单独验活）
        let flags_body =
            prod_scan::fn_body(&text, "pub fn ensure_yn_flags").expect("ensure_yn_flags 必须存在");
        assert!(
            flags_body.contains("ensure_yn_status("),
            "ensure_yn_flags 必须委托 ensure_yn_status（复制判据=第二份实现）"
        );
    }

    // ==================== 判据③：闭合腿 ====================

    #[test]
    fn every_dto_write_shape_file_is_inventoried() {
        let needle_a = "Set(dto.status";
        let needle_b = "Set(dto.enabled";
        // b378：yn 旗标族（visible/is_frame/is_cache/auto_create_user）——同一直写形态
        let needle_c = "Set(dto.visible";
        let needle_d = "Set(dto.is_frame";
        let needle_e = "Set(dto.is_cache";
        let needle_f = "Set(dto.auto_create_user";
        let mut hit = 0usize;
        let mut problems = Vec::new();
        for rel in prod_scan::rel_paths("src/service") {
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            let text = f.text();
            let n = text.matches(needle_a).count()
                + text.matches(needle_b).count()
                + text.matches(needle_c).count()
                + text.matches(needle_d).count()
                + text.matches(needle_e).count()
                + text.matches(needle_f).count();
            if n == 0 {
                continue;
            }
            hit += 1;
            let Some((_, outlet)) = WRITE_SHAPE_INVENTORY.iter().find(|(r, _)| *r == rel) else {
                problems.push(format!(
                    "{rel}: 含 DTO 直写 status/enabled 形态 {n} 处但未登记——\
                     新 yn 写入口必须接 ensure_yn_status 并登记 needle；\
                     已有自有校验/类型闸/归一化闸 ⇒ 登记 needle 或 exempt + 理由"
                ));
                continue;
            };
            if let Some(needle) = outlet.strip_prefix("needle:") {
                assert!(
                    text.contains(needle),
                    "{rel}: 登记了 needle `{needle}` 但文件里没有——校验被删/改名，锁要同步"
                );
            }
        }
        // 采集面自证
        for (rel, _) in WRITE_SHAPE_INVENTORY {
            let f = prod_scan::prod_file(rel, &scan_cfg());
            assert!(!f.lines.is_empty(), "登记表里的 {rel} 扫不到——采集面塌了");
        }
        assert!(
            hit >= 11,
            "DTO 直写采集面异常收缩（命中 {hit} 文件，登记 ≥11）——扫描判据被改坏"
        );
        assert!(
            problems.is_empty(),
            "yn 状态写入口登记缺口：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 控制组（证明判据能分辨正反） ====================

    #[test]
    fn control_group_write_shape_detection() {
        let hit = "status: Set(dto.status.unwrap_or_else(|| \"0\".to_string())),\n\
                   am.enabled = Set(dto.enabled.clone());\n";
        let miss = "status: Set(\"0\".to_string()),\n\
                    am.enabled = Set(normalize_flag(dto.enabled.as_deref(), \"1\")),\n\
                    enabled: Set(Some(dto.enabled)), // bool 直传\n";
        assert_eq!(hit.matches("Set(dto.status").count(), 1);
        assert_eq!(hit.matches("Set(dto.enabled").count(), 1);
        assert_eq!(
            miss.matches("Set(dto.status").count() + miss.matches("Set(dto.enabled").count(),
            0,
            "字面量/归一化后的写不该命中（DTO 直写形态才是缺陷标记）"
        );
    }
}
