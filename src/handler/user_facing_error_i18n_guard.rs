// stepby-axum/src/handler/user_facing_error_i18n_guard.rs
//! 用户可见 4xx 文案必须本地化（形状锁，b359）。
//!
//! ## 为什么要有这一把
//!
//! `ServiceError::bad_request / not_found / forbidden / conflict / unauthorized` 的 message
//! 会**原样进 HTTP 响应体**，前端拦截器把它当 toast 直接展示给用户。这类文案是"用户可操作
//! 的反馈"（"命令不存在"、"最多步数必须在 1~200 之间"），必须随 `Accept-Language` 变化。
//!
//! b359 实测：录制命令/录制采集两个较新模块写了 26 处裸中文字面量，`Content-Type` 是英文
//! 的浏览器里照样弹中文——它们绕开了 `tr!` 单一事实源，而当时**没有任何判据会红**。
//!
//! ## 采集面与判据
//!
//! - 采集面：`src/**/*.rs` 的生产码视图（`#[cfg(test)]` 之前、注释置空、排除本文件）。
//! - 命中形态：`<ctor>(` 之后（允许跨行空白）直接是 `"…"` 字面量，或 `&format!("…")`，
//!   且该字面量含 CJK。
//! - 合规形态：`ctor(pick("中文", "English"))` / `ctor(&pick_owned(format!(…), format!(…)))`
//!   —— 参数位置不是字面量，天然不命中；`tr!("error.xxx")` 同理。
//!
//! ## 刻意不采集的形态（写在这里以免下一个人以为是漏网）
//!
//! `internal("…中文…")` **不在**判据内：500 的 message 是运维诊断上下文（配套 `with_source`，
//! 且被 `/health` 探针等诊断面消费），b351/b352 的方向是"根因进日志、通用文案进响应"，
//! 那些中文是"操作名"而非根因，英文化不改变可诊断性。4xx 才是用户正常流程里的反馈。
//!
//! ## 判据活性
//!
//! `detector_flags_bare_literal_but_not_bilingual_helpers` 用两段**手写样本**双向验证：
//! 裸字面量必须被抓到（否则本锁恒绿），`pick`/`pick_owned`/`tr!` 形态必须不误伤。

#[cfg(test)]
mod tests {
    use crate::common::prod_scan::{Comments, Scan, prod_files, require_volume};

    /// 采集面自证的下限：`src` 下 `.rs` 文件数 / 有效行数（本仓当前量级远高于此）。
    const MIN_FILES: usize = 200;
    const MIN_LINES: usize = 20_000;

    /// 本文件含"被禁形态"的示例串，必须自豁免（否则锁扫到自己恒红）。
    const SELF: &str = "src/handler/user_facing_error_i18n_guard.rs";

    /// 会原样进响应体的 4xx 构造器。
    const USER_FACING_CTORS: [&str; 5] = [
        "bad_request",
        "not_found",
        "forbidden",
        "conflict",
        "unauthorized",
    ];

    fn has_cjk(s: &str) -> bool {
        s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
    }

    /// 从 `start` 处的 `"` 起读一个字符串字面量（简单跳过转义），返回 (内容, 用到的字节数)。
    fn read_literal(text: &str, start: usize) -> Option<(String, usize)> {
        let bytes = text.as_bytes();
        if bytes.get(start) != Some(&b'"') {
            return None;
        }
        let mut out = String::new();
        let mut i = start + 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    // 转义字符原样吞掉两字节（`\"` 不会提前结束字面量）
                    if let Some(next) = text[i + 1..].chars().next() {
                        out.push(next);
                        i += 1 + next.len_utf8();
                        continue;
                    }
                    break;
                }
                b'"' => return Some((out, i + 1 - start)),
                _ => {
                    let ch = text[i..].chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        None
    }

    /// 在给定源文本里找"裸中文 4xx 文案"，返回 `(行号, 片段)`。
    ///
    /// 只认**参数位置就是字面量**的形态；`pick(…)` / `&pick_owned(…)` / `tr!(…)` 的参数
    /// 不是字面量，因此不会被误报（这是本判据"不误伤合规写法"的关键）。
    fn violations_in(text: &str) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        for ctor in USER_FACING_CTORS {
            let needle = format!("{ctor}(");
            let mut from = 0usize;
            while let Some(pos) = text[from..].find(&needle) {
                let at = from + pos;
                from = at + needle.len();
                // 防止 `my_bad_request(` 之类的子串：前一个字符必须是标识符边界
                if at > 0 {
                    let prev = text[..at].chars().next_back().unwrap_or(' ');
                    if prev.is_alphanumeric() || prev == '_' {
                        continue;
                    }
                }
                let mut i = at + needle.len();
                // 跳过空白（含换行）
                while i < text.len() && text[i..].chars().next().is_some_and(|c| c.is_whitespace())
                {
                    i += text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                }
                // 形态 A：直接字面量
                let mut literal_start = None;
                if text[i..].starts_with('"') {
                    literal_start = Some(i);
                } else if text[i..].starts_with("&format!(") {
                    // 形态 B：`&format!("…")`
                    i += "&format!(".len();
                    while i < text.len()
                        && text[i..].chars().next().is_some_and(|c| c.is_whitespace())
                    {
                        i += text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                    }
                    if text[i..].starts_with('"') {
                        literal_start = Some(i);
                    }
                }
                let Some(ls) = literal_start else { continue };
                let Some((content, _)) = read_literal(text, ls) else {
                    continue;
                };
                if !has_cjk(&content) {
                    continue;
                }
                let line = text[..at].matches('\n').count() + 1;
                out.push((line, format!("{ctor}(\"{content}\")")));
            }
        }
        out
    }

    /// 判据活性双向验证：裸字面量必抓，双语/键化写法不得误伤。
    #[test]
    fn detector_flags_bare_literal_but_not_bilingual_helpers() {
        let bad = r#"
            fn a() { return Err(ServiceError::bad_request("命令不存在")); }
            fn b() { return Err(ServiceError::bad_request(
                &format!("命令名称长度必须在 1~60 之间"),
            )); }
        "#;
        let hits = violations_in(bad);
        assert_eq!(
            hits.len(),
            2,
            "裸字面量与 &format! 两种形态都必须被抓到：{hits:?}"
        );

        let good = r#"
            fn a() { return Err(ServiceError::bad_request(pick("命令不存在", "Command not found"))); }
            fn b() {
                return Err(ServiceError::bad_request(&pick_owned(
                    format!("连通失败: {e}"),
                    format!("Connectivity failed: {e}"),
                )));
            }
            fn c() { return Err(ServiceError::bad_request(&crate::tr!("error.job.busy"))); }
            fn d() { return Err(ServiceError::internal("开启事务失败")); }
        "#;
        let hits = violations_in(good);
        assert!(
            hits.is_empty(),
            "pick / pick_owned / tr! / internal 都不是 4xx 裸字面量，不得误伤：{hits:?}"
        );

        // 英文文案同样不命中（判据只看 CJK，不看"是否有引号"）
        let english = r#"fn a() { return Err(ServiceError::bad_request("Command not found")); }"#;
        assert!(violations_in(english).is_empty());
    }

    /// 主判据：全仓生产码不得再有裸中文 4xx 文案。
    #[test]
    fn user_facing_4xx_messages_are_localized() {
        let files = prod_files(&Scan {
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        });
        require_volume(&files, MIN_FILES, MIN_LINES, "用户可见 4xx 文案 i18n 锁");

        let mut report = Vec::new();
        for f in &files {
            for (line, snippet) in violations_in(&f.text()) {
                report.push(format!("{}:{}  {}", f.rel, line, snippet));
            }
        }
        assert!(
            report.is_empty(),
            "用户可见的 4xx 文案必须走 i18n（pick / pick_owned / tr!），不得写裸中文\n\
             （英文界面会把它们原样弹给用户；采集面 {} 个文件 / {} 行）：\n{}",
            files.len(),
            files.iter().map(|f| f.nonempty_lines()).sum::<usize>(),
            report.join("\n")
        );
    }
}
