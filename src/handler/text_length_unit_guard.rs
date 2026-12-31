//! 「长度上限按什么单位算」的**手写校验**锁（b369）。
//!
//! ## 立案
//!
//! b368 把 222 处 `garde` 长度上限从**字节**改成**字符**（列宽 / 前端 `maxlength` /
//! 错误文案三处都是字符）。但 garde 只覆盖 DTO 字段——**服务层手写**的长度判据不在那次
//! 采集面内，于是同一族缺陷继续留在非 garde 路径上：
//!
//! ```text
//! sys_scim_group.display_name VARCHAR(255)   ← 列按字符收 255 个
//! if display_name.len() > 255                ← 按字节判 ⇒ 中文只剩 85 个
//! ```
//!
//! 最刺眼的是**文案与判据互相矛盾**：`common::flow_graph::validate` 判 `n.id.len() > 64`，
//! 报错却写「节点 id 非法（1-64 字符）」——22 个汉字（66 字节）被拒，用户数了 22 个字。
//! 同一形状另有 `op_recording::validate_step_path`（「上限 512 字符」）。
//!
//! ## 判据
//!
//! ① **文案与判据同单位**：生产码里某函数体既有「字符」字样的错误文案、又有 `str::len()`
//!    比较 ⇒ 立红。这一腿抓的是"说谎"，与控制组一起把语法形态钉死。
//! ② **文本字段名的列举闭合**：全仓生产码里，接收者名字像文本（`*_name` / `*_title` /
//!    `remark` / `display_name` / `domain` / `secret` / `password` …）且用 `.len()` 与
//!    上界比较的**每一行**都必须在 `TEXT_BOUNDS` 登记；登记为 `Chars` 的行，实际形态必须
//!    是 `chars().count()`（否则红）。新增一处文本字节判据 ⇒ 未登记 ⇒ 立红，
//!    逼作者在"改成字符"与"写明为什么按字节"之间做选择。
//!
//! 已知局限（按实登记，改这里之前先读）：② 的采集面是**名字**启发式，接收者叫 `p` / `s`
//! 这类短名时进不了面（`validate_step_path` 的 `p` 就是这种）；该案由 ① 兜住——它的文案
//! 声称字符。若将来出现"短名 + 字节判据 + 文案不提字符"，两腿都看不见，需要类型信息，
//! 属另一种影响面（要引入 AST 级扫描），不在本锁的承诺内。
//!
//! 反例对照（同样按字节，但**是刻意的**，登记为 `Bytes` 并给出理由）：
//! DNS label 63 **字节**（RFC 1035 明文是 octets）、HTTP 头名/值字节预算、密钥强度下限
//!（按字节才反映熵）、生成的 id / 表名 / 列名（ASCII 标识符）。

#[cfg(test)]
mod text_length_unit_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串
    const SELF: &str = "src/handler/text_length_unit_guard.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 判定：这条长度上限该按字符还是字节
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Unit {
        /// 用户可编辑文本，列宽/前端计数器/文案都是字符 ⇒ 必须 `chars().count()`
        Chars,
        /// 字节预算（DNS/HTTP/熵/ASCII 标识符）⇒ 允许 `str::len()`
        Bytes,
    }

    /// 登记表：`(文件, 接收者, 期望行数, 单位, 理由)`
    ///
    /// 「期望行数」写死是为了抓"删掉一处只留另一处"——同一个文件里 `display_name`
    /// 有两条（create / put），只判 ≥1 会让其中一条被静默改回字节。
    const TEXT_BOUNDS: &[(&str, &str, usize, Unit, &str)] = &[
        // —— 已按字符（b369 修）——
        (
            "src/common/flow_graph.rs",
            "id",
            1,
            Unit::Chars,
            "流程节点 id 由设计器填写，文案写的就是「1-64 字符」",
        ),
        (
            "src/service/op_recording.rs",
            "p",
            1,
            Unit::Chars,
            "录制步骤路径，文案写「上限 512 字符」（短名，靠腿①兜底）",
        ),
        (
            "src/service/scim_group_service.rs",
            "display_name",
            2,
            Unit::Chars,
            "sys_scim_group.display_name VARCHAR(255) 按字符收",
        ),
        (
            "src/service/scim_group_service.rs",
            "ext",
            2,
            Unit::Chars,
            "external_id VARCHAR(255)，IdP 可下发中文组标识",
        ),
        (
            "src/service/scim_group_service.rs",
            "dn",
            2,
            Unit::Chars,
            "PATCH 的 displayName 与 create/put 同一列",
        ),
        (
            "src/service/scim_service.rs",
            "user_name",
            1,
            Unit::Chars,
            "sys_user.user_name VARCHAR(30)，SCIM 下发的中文账号按字符",
        ),
        (
            "src/service/scim_service.rs",
            "ext",
            2,
            Unit::Chars,
            "sys_user.external_id VARCHAR(255)",
        ),
        // —— 刻意按字节 ——
        (
            "src/common/upload.rs",
            "file_name",
            1,
            Unit::Bytes,
            "UTF-8 最坏 4 字节/字符的 O(1) 快速拒绝，真正上限仍由紧随其后的 chars().count() <= 255 判定",
        ),
        (
            "src/common/flow_graph.rs",
            "key",
            1,
            Unit::Bytes,
            "审批人 `role:<roleKey>` 的 roleKey：字符集限定 ASCII，字节 == 字符",
        ),
        (
            "src/common/flow_graph.rs",
            "field",
            1,
            Unit::Bytes,
            "条件字段是数据库列名（ASCII 标识符）",
        ),
        (
            "src/config/settings.rs",
            "secret",
            2,
            Unit::Bytes,
            "密钥强度下限按字节才反映熵；ASCII 下与字符数相等",
        ),
        (
            "src/config/settings.rs",
            "config_enc_key",
            1,
            Unit::Bytes,
            "配置加密主密钥，熵按字节",
        ),
        (
            "src/config/settings.rs",
            "config_enc_key_previous",
            1,
            Unit::Bytes,
            "轮换期旧主密钥，同上",
        ),
        (
            "src/config/settings.rs",
            "bt",
            2,
            Unit::Bytes,
            "SCIM 与 Alertmanager 入站 bearer token（随机 ASCII 令牌），熵按字节",
        ),
        (
            "src/config/settings.rs",
            "token",
            1,
            Unit::Bytes,
            "RFC5424 APP-NAME/HOSTNAME 头 token 限定 ASCII 字母数字与 `.` `-` `_`（防头注入/空白），协议字节上限且 ASCII 下字节==字符",
        ),
        (
            "src/config/settings.rs",
            "key",
            1,
            Unit::Bytes,
            "备份 at-rest 加密主密钥（b395；b400 补登记）：密钥强度下限按字节才反映熵，与 secret / config_enc_key / bt 同档",
        ),
        (
            "src/handler/tool_gen_handler.rs",
            "table_name",
            1,
            Unit::Bytes,
            "数据库表名（ASCII 标识符），列宽 64 字符",
        ),
        (
            "src/service/gen_table_service.rs",
            "name",
            1,
            Unit::Bytes,
            "代码生成的表/列名，ASCII 标识符",
        ),
        (
            "src/service/op_recording.rs",
            "text",
            1,
            Unit::Bytes,
            "脱敏后的日志截断预算（按字节，且截断点已按字符边界）",
        ),
        (
            "src/service/sys_http_debug_service.rs",
            "name",
            1,
            Unit::Bytes,
            "HTTP 头名，协议预算是字节",
        ),
        (
            "src/service/sys_http_debug_service.rs",
            "value",
            1,
            Unit::Bytes,
            "HTTP 头值，协议预算是字节",
        ),
        (
            "src/service/sys_report_board_service.rs",
            "id",
            1,
            Unit::Bytes,
            "看板卡片 id（生成的 ASCII 标识符）",
        ),
        (
            "src/service/sys_tenant_domain_service.rs",
            "domain",
            1,
            Unit::Bytes,
            "DNS 全名 253 **字节**（RFC 1035 明文 octets）",
        ),
        (
            "src/service/sys_tenant_domain_service.rs",
            "label",
            1,
            Unit::Bytes,
            "DNS label 63 **字节**（同上）",
        ),
        (
            "src/service/sys_pat_service.rs",
            "s",
            1,
            Unit::Bytes,
            "perm key：字符集被限定为 ASCII，字节 == 字符",
        ),
        (
            "src/middleware/idempotency.rs",
            "idempotency_key",
            1,
            Unit::Bytes,
            "幂等键：字符集被限定为 ASCII，字节 == 字符",
        ),
        (
            "src/utils/password.rs",
            "password",
            2,
            Unit::Bytes,
            "口令强度评分按字节（安全侧不收紧，见 constants 注释）",
        ),
        // b647 横排补齐：以下四处协议/结构标识由 ASCII 字符集或 XML 字节名构成，字节 == 字符，
        // 且比较的是协议原始长度而非用户可见文本字数。
        (
            "src/common/office_preview.rs",
            "key",
            1,
            Unit::Bytes,
            "XML QName 原始字节比较：带命名空间前缀 `r:id` 必须比本地名 `id` 字节更长（同 XML 字节名）",
        ),
        (
            "src/observability/trace.rs",
            "value",
            1,
            Unit::Bytes,
            "W3C traceparent ASCII 头值上限 256 字节（字符集限定为 ASCII，字节 == 字符）",
        ),
        (
            "src/service/download_share_service.rs",
            "token",
            1,
            Unit::Bytes,
            "签名下载令牌仅含 ASCII（前缀/数字/hex/base64url/点），96 字节上限（字节 == 字符）",
        ),
        (
            "src/service/download_share_service.rs",
            "share_id",
            1,
            Unit::Bytes,
            "下载分享 id 仅含 ASCII（字母数字），64 字节上限（字节 == 字符）",
        ),
        // b694：MQ Kafka SASL 凭据配置校验（b689 新增，漏登记）。authcid / password
        // 是 SASL 线协议字段，上限按 UTF-8 字节计（与 broker 侧长度口径一致）。
        (
            "src/config/settings.rs",
            "username",
            1,
            Unit::Bytes,
            "Kafka SASL authcid 按 UTF-8 字节上线，256 字节上限防止超长认证字段",
        ),
        (
            "src/config/settings.rs",
            "sasl_password",
            1,
            Unit::Bytes,
            "Kafka SASL password 按 UTF-8 字节上线，4096 字节封顶防超长凭据",
        ),
    ];

    fn is_text_receiver(recv: &str) -> bool {
        // 手写后缀匹配（无 regex 依赖）：逐个候选后缀比对
        let lower = recv.to_ascii_lowercase();
        let suffixes = [
            "name",
            "title",
            "remark",
            "content",
            "desc",
            "description",
            "path",
            "url",
            "nick",
            "username",
            "dn",
            "ext",
            "label",
            "message",
            "field",
            "code",
            "value",
            "reason",
            "addr",
            "email",
            "phone",
            "icon",
            "secret",
            "password",
            "prefix",
            "suffix",
            "domain",
            "id",
            "key",
            "token",
            "prev",
            "bt",
        ];
        suffixes.iter().any(|s| lower.ends_with(s))
    }

    /// 一行里所有 `.len()` 比较的接收者最后一段（同一行可能有多个，如
    /// `h.name.len() > A || h.value.len() > B`——只取第一个会让第二个整条漏出采集面）
    fn byte_cmp_receivers(line: &str) -> Vec<String> {
        let mut out = Vec::new();
        if line.contains("chars()") {
            return out;
        }
        let bytes = line.as_bytes();
        let mut from = 0usize;
        while let Some(pos) = line[from..].find(".len()") {
            let at = from + pos;
            let r = line[at + 6..].trim_start();
            if r.starts_with('>') || r.starts_with('<') {
                let mut start = at;
                while start > 0 {
                    let c = bytes[start - 1] as char;
                    if c.is_ascii_alphanumeric() || c == '_' {
                        start -= 1;
                    } else {
                        break;
                    }
                }
                if start < at {
                    out.push(line[start..at].to_string());
                }
            }
            from = at + 6;
        }
        out
    }

    /// 一条文本里「数字 + 字符」的单位声明：`"上限 512 字符"` / `"1-64 字符"` 命中，
    /// `"≥32 随机字符"`（形容词，不是单位）不命中。
    ///
    /// 为什么要卡"数字紧邻"：`CONFIG_ENC_KEY … 请使用 ≥32 随机字符` 这类**建议**文案里
    /// 也有"字符"二字，按裸词匹配会让整条腿变成噪声（第一版就是这么红的）。
    fn claims_chars_unit(line: &str) -> bool {
        let mut rest = line;
        while let Some(pos) = rest.find("字符") {
            // 跳过空白后看前一个字符是不是 ASCII 数字
            let head = rest[..pos].trim_end();
            if head.chars().next_back().is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
            rest = &rest[pos + "字符".len()..];
        }
        false
    }

    /// 腿①：`.len()` 比较 + 紧邻文案声称「N 字符」⇒ 红
    ///
    /// 窗口取比较行 + 后 3 行：本仓的形态是 `if x.len() > N {` 紧跟 `return Err("… N 字符")`。
    /// 只在**向后**开窗（消息总在判据之后），不向前——避免把上一个分支的建议文案算进来。
    fn units_disagree(text: &str) -> Vec<(usize, String)> {
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let recvs = byte_cmp_receivers(line);
            if recvs.is_empty() {
                continue;
            }
            let window = &lines[i..lines.len().min(i + 4)];
            if !window.iter().any(|l| claims_chars_unit(l)) {
                continue;
            }
            for recv in recvs {
                out.push((i + 1, recv));
            }
        }
        out
    }

    /// 腿②：接收者像文本的 `.len()` 比较必须登记；Chars 条目必须是 chars().count()
    fn audit(rel: &str, text: &str) -> Vec<String> {
        let mut problems = Vec::new();
        for (i, line) in text.lines().enumerate() {
            for recv in byte_cmp_receivers(line) {
                if !is_text_receiver(&recv) {
                    continue;
                }
                let entry = TEXT_BOUNDS
                    .iter()
                    .find(|(f, r, _, _, _)| *f == rel && *r == recv);
                match entry {
                    None => problems.push(format!(
                        "{rel}:{} `{recv}` 的长度上限未登记——用户文本请改 `chars().count()`，\
                         确属字节预算请进 TEXT_BOUNDS 写清理由",
                        i + 1
                    )),
                    Some((_, _, _, Unit::Chars, _)) => problems.push(format!(
                        "{rel}:{} `{recv}` 登记为「按字符」，实际仍是 `str::len()`（字节）",
                        i + 1
                    )),
                    Some(_) => {}
                }
            }
        }
        problems
    }

    #[test]
    fn text_length_bounds_use_characters_or_are_registered() {
        let files = prod_scan::prod_files(&scan_cfg());
        prod_scan::require_volume(&files, 120, 20_000, "text_length_unit_guard");

        let mut problems: Vec<String> = Vec::new();
        // 腿①（全仓）
        for f in &files {
            if f.rel.starts_with("src/integration_tests/") {
                continue;
            }
            for (ln, recv) in units_disagree(&f.text()) {
                problems.push(format!(
                    "{}:{ln} 文案声称「字符」但 `{recv}.len()` 按字节判",
                    f.rel
                ));
            }
        }
        // 腿②（全仓）
        for f in &files {
            if f.rel.starts_with("src/integration_tests/") {
                continue;
            }
            problems.extend(audit(&f.rel, &f.text()));
        }
        assert!(
            problems.is_empty(),
            "长度上限的单位必须与语义一致（列宽/前端计数器/文案都是字符）：\n{}",
            problems.join("\n")
        );

        // 登记表闭合：每条登记的 (file, recv) 都必须真的出现在采集面里，且条数相符
        let mut stale: Vec<String> = Vec::new();
        for (file, recv, expected, unit, _) in TEXT_BOUNDS {
            let f = files.iter().find(|f| f.rel == *file);
            let Some(f) = f else {
                stale.push(format!("{file}: 文件不存在于采集面"));
                continue;
            };
            let text = f.text();
            let actual = text
                .lines()
                .flat_map(byte_cmp_receivers)
                .filter(|r| r == recv)
                .count();
            // Chars 条目已被改成 chars().count() ⇒ 字节形态计数为 0 是**期望**的
            let expect_byte = if *unit == Unit::Chars { 0 } else { *expected };
            if actual != expect_byte {
                stale.push(format!(
                    "{file} `{recv}`: 期望 {expect_byte} 条字节形态，实得 {actual}"
                ));
            }
            // Chars 条目反过来要真的存在 chars().count() 形态
            if *unit == Unit::Chars {
                let needle = format!("{recv}.chars()");
                if !text.contains(&needle) {
                    stale.push(format!(
                        "{file} `{recv}`: 登记为按字符，但全文找不到 `{needle}`"
                    ));
                }
            }
        }
        assert!(
            stale.is_empty(),
            "登记表与代码不一致：\n{}",
            stale.join("\n")
        );
    }

    // ==================== 控制组 ====================

    #[test]
    fn control_group_catches_claim_without_chars() {
        let src = "fn f(\n    p: &str,\n) -> Result<(), &'static str> {\n    if p.len() > 512 {\n        return Err(\"路径过长（上限 512 字符）\");\n    }\n    Ok(())\n}\n";
        let hits = units_disagree(src);
        assert_eq!(hits.len(), 1, "文案说字符 + 按字节必须被抓，实际: {hits:?}");
        assert_eq!(hits[0].1, "p");
    }

    #[test]
    fn control_group_accepts_chars() {
        let src = "fn f(p: &str) -> Result<(), &'static str> {\n    if p.chars().count() > 512 {\n        return Err(\"路径过长（上限 512 字符）\");\n    }\n    Ok(())\n}\n";
        assert!(units_disagree(src).is_empty(), "chars().count() 不得误报");
    }

    #[test]
    fn control_group_registry_rejects_unregistered_text_field() {
        let bad = "if remark.len() > 500 {\n";
        let problems = audit("src/demo.rs", bad);
        assert_eq!(problems.len(), 1, "未登记的文本字段必须判红");
        assert!(problems[0].contains("未登记"), "{}", problems[0]);
    }

    #[test]
    fn control_group_registry_accepts_bytes_verdict() {
        // 已登记为 Bytes 的接收者不判红（这里用 settings.rs 的真实登记项）
        let ok = "if self.jwt.secret.len() < 32 {\n";
        assert!(
            audit("src/config/settings.rs", ok).is_empty(),
            "登记为字节的项不得误报"
        );
    }

    #[test]
    fn control_group_ignores_collection_length() {
        let ok = "if ids.len() > MAX_BATCH_DELETE_SIZE {\n";
        assert!(
            audit("src/demo.rs", ok).is_empty(),
            "集合长度不在采集面（接收者不像文本）"
        );
    }
}
