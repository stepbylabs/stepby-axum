//! URL 出口字段格式闸接线锁（b376）。
//!
//! ## 立案
//!
//! b374 方法论施加到 **URL 语义**：盘点全仓 service 层 `pub *_url/*uri` 写侧字段，
//! 发现 oauth provider 的 `authorize_url`/`token_url`/`user_info_url`/`redirect_uri`
//! 是**全仓最后一个无格式闸的 URL 出口**——webhook/im/sms/http_debug 走
//! `common::ssrf` 双层校验（静态 + DNS），SSO 客户端走 scheme+host 校验，唯独
//! oauth provider 只有 garde 长度 ⇒ `javascript:alert(1)`、`ftp://x`、纯文本都能存，
//! 直到登录时浏览器重定向（`begin_oauth` 原样拼接 `authorize_url`）或服务端外呼
//! （`token_url`/`user_info_url`）才炸。修法：`SysOauthService::validate_provider_urls`
//! （trim 归一化 + `common::url_check::is_http_url` 统一 HTTP(S) 语法判据，redirect_uri
//! 可空=自动解析路径），add/edit 两入口接线；**刻意不做 SSRF 主机限制**（自托管内网 IdP
//! 是合法能力，b375 教训）。b524 起 scheme/host 判据收口到 `url_check` 单一事实源，
//! 本锁同步钉新形态并反查旧手写 `starts_with` 判据不得回潮。
//!
//! ## 判据
//!
//! ① **写入口接线**：oauth add/edit 函数体各含 1 次 `Self::validate_provider_urls`
//!    ——少则有人删了闸，多则新入口没回来登记。
//! ② **闭合腿**：凡 `src/service` 内声明 `pub [a-z_]*(_url|_uri)s?:` 字段的文件，
//!    必须在 [`URL_FILE_INVENTORY`] 登记——要么含校验 needle（写侧有闸），
//!    要么带豁免理由（VO 展示字段/入站上报，非出口配置）。
//!    采集面限 `src/service`（本仓 DTO 全部住服务层；handler 不定义 DTO）。

#[cfg(test)]
mod url_format_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/url_format_guard.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 判据①：oauth provider 写入口接线登记——`(文件, 函数签名, needle, 期望次数)`
    const OAUTH_WIRING: &[(&str, &str, &str, usize)] = &[
        (
            "src/service/sys_oauth_service.rs",
            "pub async fn add_provider(",
            "Self::validate_provider_urls",
            1,
        ),
        (
            "src/service/sys_oauth_service.rs",
            "pub async fn edit_provider(",
            "Self::validate_provider_urls",
            1,
        ),
    ];

    /// 判据②：URL 字段文件登记表——`(文件, 出口)`；出口 = 校验 needle 或豁免理由。
    /// 豁免必须是**非出口配置**：VO 展示字段 / 前端入站上报。
    const URL_FILE_INVENTORY: &[(&str, &str)] = &[
        // oauth provider：本轮补闸（scheme+host，非 SSRF——自托管内网 IdP 合法）
        (
            "src/service/sys_oauth_service.rs",
            "needle:Self::validate_provider_urls",
        ),
        // webhook 目标地址：SSRF 双层（写侧 validate_target_url + 动态 DNS）
        (
            "src/service/sys_web_hook_service.rs",
            "needle:validate_target_url",
        ),
        // IM 机器人 webhook：SSRF 静态（配置时）+ 动态（发送时）
        (
            "src/service/im_robot_provider.rs",
            "needle:validate_gateway_url_static",
        ),
        // 短信网关：同上双层
        (
            "src/service/sms_provider.rs",
            "needle:validate_gateway_url_static",
        ),
        // HTTP 调试工具：完整 SSRF 双层（目标 URL + 重定向链逐跳）
        (
            "src/service/sys_http_debug_service.rs",
            "needle:ssrf::validate_url",
        ),
        // SSO 客户端：redirect_uris/logo_uri/sector_identifier_uri 全部 scheme+host
        (
            "src/service/sso_service.rs",
            "needle:validate_redirect_uris",
        ),
        // 全局搜索 `url`：前端路由路径（VO 展示字段，供跳转），非出口配置
        (
            "src/service/global_search_service.rs",
            "exempt:VO 展示字段（前端路由路径）",
        ),
        // 回放预览 `url`：StepPreview 展示字段，非出口配置
        (
            "src/service/op_recording_replay.rs",
            "exempt:回放预览 VO 展示字段",
        ),
        // 前端错误上报 `page_url`：入站展示字段（Vue 转义渲染），非出口配置
        (
            "src/service/sys_frontend_error_service.rs",
            "exempt:前端上报展示字段（入站，非出口配置）",
        ),
        // 审计日志 `oper_url`（VO 展示 + 查询过滤两处）：记录**被请求的**路径
        // （入站事实，如 `/system/user/list`），不是任何出口的配置值
        (
            "src/service/sys_oper_log_service.rs",
            "exempt:审计记录的入站请求路径（展示/过滤字段，非出口配置）",
        ),
        // Alertmanager 入站 webhook payload（b662）：external_url / generator_url 是
        // 告警源携带并原样展示/透传到通知参数的外来 URL，不是本服务发起出站的配置值。
        (
            "src/service/alertmanager_service.rs",
            "exempt:Alertmanager 入站告警载荷展示字段（外来 URL，非本服务出站配置）",
        ),
    ];

    /// URL 家族字段声明形态：`pub xxx_url:` / `pub xxx_uris:` / `pub url:`
    /// （含 `pub base_url: url::Url` 这类类型含 url 的写法）
    fn url_field_decls(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for line in text.lines() {
            let t = line.trim_start();
            if !t.starts_with("pub ") {
                continue;
            }
            let Some((name, _)) = t[4..].split_once(':') else {
                continue;
            };
            let name = name.trim();
            if (name.contains("_url") || name.contains("_uri") || name == "url")
                && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            {
                out.push(name.to_string());
            }
        }
        out
    }

    fn prod_text(rel: &str) -> String {
        let f = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !f.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        f.text()
    }

    // ==================== 判据①：oauth 写入口接线 ====================

    #[test]
    fn oauth_provider_url_gate_is_wired_in_both_entries() {
        let mut problems = Vec::new();
        for (rel, sig, needle, want) in OAUTH_WIRING {
            let text = prod_text(rel);
            match prod_scan::fn_body(&text, sig) {
                None => problems.push(format!("{rel}: 找不到函数 `{sig}`（签名改了？锁要同步）")),
                Some(body) => {
                    let got = body.matches(needle).count();
                    if got != *want {
                        problems.push(format!(
                            "{rel} `{sig}`: `{needle}` {got} 次，登记 {want} 次\
                             —— 少则有人删了 URL 格式闸，多则新入口没回来登记"
                        ));
                    }
                }
            }
        }
        assert!(
            problems.is_empty(),
            "oauth provider URL 闸接线缺口：\n{}",
            problems.join("\n")
        );
    }

    /// 闸本体必须活着（改名/删除 = 判据①全空转）：定义恰一次 + 归一化与
    /// scheme/host 判据的关键字样仍在函数体内。
    #[test]
    fn url_gate_definition_is_alive_with_its_criteria() {
        let text = prod_text("src/service/sys_oauth_service.rs");
        let n = text.matches("fn validate_provider_urls").count();
        assert_eq!(
            n, 1,
            "`fn validate_provider_urls` 应恰一份定义（多份副本会漂移）"
        );
        let body = prod_scan::fn_body(&text, "fn validate_provider_urls")
            .expect("validate_provider_urls 必须存在");
        for marker in [
            // 归一化 trim 回写（begin_oauth 拼接取原值，带空白存储值会产出垃圾地址）
            ".trim().to_string()",
            // scheme/host/空白/端口统一走 common::url_check 单一事实源（b524）
            "crate::common::url_check::is_http_url(value)",
            // redirect_uri 可空语义（自动解析路径）
            "redirect_uri",
        ] {
            assert!(
                body.contains(marker),
                "validate_provider_urls 函数体丢失判据 `{marker}`——闸被改弱"
            );
        }
        assert!(
            !body.contains("starts_with(\"http://\")")
                && !body.contains("starts_with(\"https://\")")
                && !body.contains("Url::parse"),
            "validate_provider_urls 不得回潮为手写 scheme/Url::parse 第二套判据"
        );
    }

    // ==================== 判据②：闭合腿 ====================

    #[test]
    fn every_url_field_file_is_inventoried() {
        let mut problems = Vec::new();
        let mut hit_files = 0usize;
        for rel in prod_scan::rel_paths("src/service") {
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            let text = f.text();
            let decls = url_field_decls(&text);
            if decls.is_empty() {
                continue;
            }
            hit_files += 1;
            let Some((_, outlet)) = URL_FILE_INVENTORY.iter().find(|(r, _)| *r == rel) else {
                problems.push(format!(
                    "{rel}: 声明 URL 家族字段 {decls:?} 但未登记——新出口必须先回答\
                     \"写侧有没有闸\"（出口配置 ⇒ 加校验并登记 needle；VO 展示/入站上报 ⇒ \
                     登记 exempt + 理由），再更新 URL_FILE_INVENTORY"
                ));
                continue;
            };
            if let Some(needle) = outlet.strip_prefix("needle:") {
                assert!(
                    text.contains(needle),
                    "{rel}: 登记了 needle `{needle}` 但文件里没有——校验被删/改名，锁要同步"
                );
            }
            // exempt 分支只要求登记在案（理由已写在常量表注释与出口字符串里）
        }
        // 采集面自证：登记表里的文件必须都能被扫到（防面塌）
        for (rel, _) in URL_FILE_INVENTORY {
            let f = prod_scan::prod_file(rel, &scan_cfg());
            assert!(!f.lines.is_empty(), "登记表里的 {rel} 扫不到——采集面塌了");
        }
        assert!(
            hit_files >= 6,
            "URL 家族采集面异常收缩（现命中 {hit_files} 文件，历史上 ≥6）——扫描判据被改坏"
        );
        assert!(
            problems.is_empty(),
            "URL 出口登记缺口：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 控制组（证明判据能分辨正反） ====================

    #[test]
    fn control_group_url_decl_detection() {
        // 命中形态
        let hit = url_field_decls(
            "    pub authorize_url: String,\n    pub url: i64,\n    pub redirect_uris: Vec<String>,\n    pub base_url: url::Url,",
        );
        assert_eq!(
            hit,
            vec!["authorize_url", "url", "redirect_uris", "base_url"]
        );
        // 不命中形态：非 pub / 大写 / 非 url 语义
        let miss = url_field_decls(
            "    url: String,\n    pub Url: String,\n    pub urlfield: String,\n    pub url_count: usize,",
        );
        assert!(
            miss.is_empty(),
            "这些形态不该命中（url_count 是计数器不是地址），实际: {miss:?}"
        );
    }

    #[test]
    fn control_group_fn_body_wiring_counts() {
        let text = "pub async fn add_provider(mut dto: D) {\n    Self::validate_provider_urls(&mut dto)?;\n}\n\
                    pub async fn edit_provider(mut dto: D) {\n}\n";
        let body = prod_scan::fn_body(text, "pub async fn add_provider(").unwrap();
        assert_eq!(body.matches("Self::validate_provider_urls").count(), 1);
        let body = prod_scan::fn_body(text, "pub async fn edit_provider(").unwrap();
        assert_eq!(
            body.matches("Self::validate_provider_urls").count(),
            0,
            "函数体内 0 次也要能判出来（不是\"找不到 = 通过\"）"
        );
        assert_eq!(prod_scan::fn_body(text, "pub async fn missing("), None);
    }
}
