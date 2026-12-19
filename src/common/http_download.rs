// stepby-axum/src/common/http_download.rs
//! 文件下载的 `Content-Disposition` 响应头**单一实现**（b139）。
//!
//! ## 立项：同一件事写五遍，就有五个严格度
//!
//! b139 勘察实测本仓曾有 5 处各自拼 `attachment; filename="…"`：
//!
//! | 站点 | 非 ASCII 文件名时的实际结局 |
//! | --- | --- |
//! | `common/excel.rs` | 唯一正确：清洗 + RFC 5987 `filename*=UTF-8''` |
//! | `audit/handler.rs` | `&str` 直接进响应头元组（axum 内部转换失败即 500） |
//! | `sys_backup_handler.rs` | `HeaderValue::from_str` 失败回落固定名 `backup` |
//! | `sys_oper_log_handler.rs` | 失败回落固定名 `oper-log-archive.jsonl` |
//! | `tool_gen_handler.rs` | `if let Ok(..)` **静默不设头**（浏览器按 URL 末段猜名） |
//!
//! 三条不同的降级路径里,只有第一条是"设计",后四条都是"没想到"。用户侧统一表现为
//! **下载名不对**（拿到 `backup` / 一串乱码 / URL 末段）,而服务端没有任何信号。
//!
//! ## 口径
//!
//! - 先清洗再编码:移除 CRLF / NUL / 引号 / 反斜杠(防头注入与破坏引号结构),
//!   其余控制字符替换为 `_`,消除首尾空白;
//! - ASCII 文件名直接 `filename="…"`(带引号,允许空格);
//! - 含非 ASCII 时给 ASCII 兜底 `filename="<fallback>"` + `filename*=UTF-8''<RFC5987>`,
//!   浏览器优先使用 `filename*`;
//! - 兜底名本身也必须是 ASCII 可见字符(否则退化为 `download`),保证一定能构造出
//!   合法的 `HeaderValue`——这一步是"失败静默不设头"的对立面:**必有头**。

use axum::http::HeaderValue;

/// 极端兜底名（`build_content_disposition` 的输出已保证 ASCII 可见字符，
/// 因此 `HeaderValue::from_str` 理论上不会失败；这个常量是类型要求的收尾）。
const LAST_RESORT: &str = "attachment; filename=\"download\"";

/// 清洗文件名，防止响应头注入。
///
/// 移除 CRLF、NUL 与控制字符（防头注入），移除引号/反斜杠（防破坏 Content-Disposition
/// 引号结构），消除首尾空白。清洗后仍为空时调用方应提供 ASCII 兜底名。
pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0' | '"' | '\\'))
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    cleaned.trim().to_string()
}

/// RFC 5987 百分号编码（UTF-8 字节）。
///
/// 仅保留 attr-char 字符集（ALPHA / DIGIT / `!#$&+-.^_\`|~`），其余字节按 UTF-8
/// 逐字节 `%XX` 编码，使非 ASCII 文件名可在 `filename*` 中安全传输。
pub fn rfc5987_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'!'
            | b'#'
            | b'$'
            | b'&'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// 兜底名的统一口径（两个响应头共用）：清洗后为空或含非 ASCII 时退化为 `download`，
/// 保证 ASCII 头值合法，也保证 `Content-Disposition` 与 `download-filename` 不各说各话。
fn effective_fallback(fallback: &str) -> String {
    let safe_fallback = sanitize_filename(fallback);
    if safe_fallback.is_empty() || !safe_fallback.is_ascii() {
        "download".to_string()
    } else {
        safe_fallback
    }
}

/// 构造 `Content-Disposition` 的值（纯字符串，可单测）。
///
/// `fallback` 是含非 ASCII 文件名时给旧客户端的 ASCII 兜底名（不含扩展名的语义由
/// 调用方决定，例如 `export.xlsx` / `backup.sql`）；它本身非 ASCII 或清洗后为空时
/// 退化为 `download`。
pub fn build_content_disposition(filename: &str, fallback: &str) -> String {
    let safe = sanitize_filename(filename);
    let fallback = effective_fallback(fallback);
    if safe.is_empty() {
        return format!("attachment; filename=\"{fallback}\"");
    }
    if safe.is_ascii() {
        format!("attachment; filename=\"{safe}\"")
    } else {
        format!(
            "attachment; filename=\"{fallback}\"; filename*=UTF-8''{}",
            rfc5987_encode(&safe)
        )
    }
}

/// 唯一入口：把文件名直接变成可插入响应头的 `HeaderValue`。
///
/// 与"各处自己 `HeaderValue::from_str` 再各自写一个回落字面量"相反，这里**必有头**：
/// 兜底名经过同一套清洗与 ASCII 校验，因此非 ASCII 文件名不会导致"响应里没有这个头"
/// （b139 之前 `tool_gen_handler` 就是那样）。
pub fn content_disposition_header(filename: &str, fallback: &str) -> HeaderValue {
    HeaderValue::from_str(&build_content_disposition(filename, fallback))
        .unwrap_or_else(|_| HeaderValue::from_static(LAST_RESORT))
}

/// `download-filename` 响应头的值：`filename` 经**百分号编码**（前端
/// `decodeURIComponent` 解码后即原始文件名）。
///
/// 立案（b365）：SPA 的下载通道（`plugins/download.ts` / `utils/request.download()`）
/// 只读这个自定义头决定保存名，`Content-Disposition` 它**不解析**。而 b363 已把它列入
/// CORS `expose_headers`（跨域部署下浏览器才肯给 JS 看）——后端却只有 `/common/download`
/// 一处设置它，其余 8 个下载构造点（16 条 xlsx 导出 / CSV / 归档 JSONL / 备份 / 代码包 /
/// 录制脚本）都没有 ⇒ 前端永远落到 `${url末段}_${Date.now()}` 兜底名：服务端精心构造的
/// 本地化文件名（`用户列表_2026…xlsx`）从未到达用户，**静默降级**。
///
/// 与 `content_disposition_header` 同一口径：清洗在前、必有头（百分号编码输出恒为
/// ASCII，`HeaderValue::from_str` 不会失败）。
pub fn download_filename_header(filename: &str, fallback: &str) -> HeaderValue {
    let safe = sanitize_filename(filename);
    let value = if safe.is_empty() {
        // 与 Content-Disposition 同一兜底口径：清洗/ASCII 校验后编码，避免两头条名不一致
        url_encode(&effective_fallback(fallback))
    } else {
        url_encode(&safe)
    };
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("download"))
}

/// 把"下载响应头对"（`Content-Disposition` + `download-filename`）写入响应头。
///
/// 8 个下载构造点的**单一接线**（b365 立案）：此前只有 `/common/download` 设置
/// `download-filename`，其余站点只写 `Content-Disposition`——SPA 不解析它，
/// 保存名全部落到前端兜底。新增下载端点一律走本函数，不得只插一半。
pub fn apply_download_headers(headers: &mut axum::http::HeaderMap, filename: &str, fallback: &str) {
    // b533：先清洗再继承扩展名。此前清洗发生在 ensure_extension 之后，只剩引号/控制字符/
    // 首尾空白的文件名（如 `"` + CRLF 或 `"   "`）在补扩展名时被视为非空基名，补出
    // `"<脏串>.xlsx"`，随后清洗成隐藏文件 `.xlsx`，而不是回落到调用方的 `export.xlsx`；
    // 尾随空格的基名也会变成 `report .xlsx`。fallback 同样先清洗，避免其尾随空白被
    // 继承进扩展名（`export.xlsx ` → `.xlsx `）。两个响应头仍共用同一个最终名。
    let safe_name = sanitize_filename(filename);
    let safe_fallback = sanitize_filename(fallback);
    let name = ensure_extension(&safe_name, &safe_fallback);
    headers.insert(
        axum::http::header::CONTENT_DISPOSITION,
        content_disposition_header(&name, &safe_fallback),
    );
    headers.insert(
        axum::http::HeaderName::from_static("download-filename"),
        download_filename_header(&name, &safe_fallback),
    );
}

/// 只给了"基名"时，从 `fallback` 继承扩展名。
///
/// 立案（b421 真机）：`POST /system/flow/export` 回
/// `Content-Disposition: attachment; filename="flow_doc"` —— **没有 `.xlsx`**。
/// 16 条 xlsx 导出全部走 `common::excel::export_to_excel_with_fields`，而调用方传的是
/// 基名（`oper_log` / `flow_doc` / `ai_chat_history`），扩展名从来没人补：SPA 侧因
/// `useCrudTable` 自己拼了 `_时间戳.xlsx` 而看不出问题，但任何按 `Content-Disposition`
/// 落盘或只读 `download-filename` 的客户端（curl、第三方集成、fork 出去的后台）拿到的都是
/// **无扩展名文件**——Windows 上双击打不开、Excel 不认。
///
/// 口径刻意取窄：仅当 `filename` **确实没有扩展名**（`Path::extension()` 为 `None`）
/// 且 `fallback` 带扩展名时才补。因此已带扩展名的调用点（备份 `.sql`、代码包 `.zip`、
/// 变更留痕 `.csv`、导入模板 `.xlsx`）**零行为变化**。
fn ensure_extension(filename: &str, fallback: &str) -> String {
    let has_ext = std::path::Path::new(filename)
        .extension()
        .is_some_and(|e| !e.is_empty());
    if has_ext {
        return filename.to_string();
    }
    // 空基名/仅点号没有可继承扩展名的载体：拼出 `.xlsx` 会变成隐藏文件，
    // 应原样保留，让后续清洗走统一的兜底名（fallback / download）。
    let stem = filename.trim_end_matches('.');
    if stem.is_empty() {
        return filename.to_string();
    }
    match std::path::Path::new(fallback).extension() {
        Some(ext) if !ext.is_empty() => format!("{}.{}", stem, ext.to_string_lossy()),
        _ => filename.to_string(),
    }
}

/// 百分号编码（对齐 `handler/common_handler.rs` 的同名实现——b365 收编为单一实现：
/// 两份"保留字符集"必然漂移，漂了前端解码就出乱码）。
///
/// 保留 ASCII 字母数字与 `-_.~` 等安全字符，其余字节 `%XX`。
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    //! 覆盖意图：清洗（注入面）、RFC 5987 编码（非 ASCII 可传输）、
    //! 兜底名的三条降级（空 / 非 ASCII / 正常），以及"任何输入都必有一个头"。

    use super::*;

    /// b365：`download_filename_header` 必须给出前端 `decodeURIComponent` 后可还原的
    /// 百分号编码名——中文文件名此前从未到达用户（保存名恒为 `${url末段}_${时间戳}`）。
    #[test]
    fn download_filename_header_is_percent_encoded_and_ascii_safe() {
        let v = download_filename_header("用户列表_2026.xlsx", "export.xlsx");
        let v = v
            .to_str()
            .expect("download-filename 必须是合法 HeaderValue（纯 ASCII）");
        assert_eq!(v, "%E7%94%A8%E6%88%B7%E5%88%97%E8%A1%A8_2026.xlsx");
        // ASCII 原样保留（安全字符集内）
        assert_eq!(
            download_filename_header("report-2026.xlsx", "export.xlsx")
                .to_str()
                .unwrap(),
            "report-2026.xlsx"
        );
        // 清洗后为空 ⇒ 兜底名编码，必有头
        assert_eq!(
            download_filename_header("\"\r\n", "export.xlsx")
                .to_str()
                .unwrap(),
            "export.xlsx"
        );
    }

    #[test]
    fn download_filename_header_shares_sanitized_fallback_with_content_disposition() {
        // 兜底名同样要清洗，且两个头必须落到同一个最终名
        assert_eq!(
            download_filename_header("\"\r\n", "bad\r\n.xlsx")
                .to_str()
                .unwrap(),
            "bad.xlsx"
        );
        let mut headers = axum::http::HeaderMap::new();
        apply_download_headers(&mut headers, "\"\r\n", "备份");
        assert_eq!(
            headers
                .get("content-disposition")
                .unwrap()
                .to_str()
                .unwrap(),
            "attachment; filename=\"download\""
        );
        assert_eq!(
            headers.get("download-filename").unwrap().to_str().unwrap(),
            "download"
        );
        // 空基名不得拼成 `.xlsx` 隐藏文件，应落到与 Content-Disposition 相同的兜底名
        let mut ascii = axum::http::HeaderMap::new();
        apply_download_headers(&mut ascii, "", "export.xlsx");
        assert_eq!(
            ascii.get("content-disposition").unwrap().to_str().unwrap(),
            "attachment; filename=\"export.xlsx\""
        );
        assert_eq!(
            ascii.get("download-filename").unwrap().to_str().unwrap(),
            "export.xlsx"
        );
        assert_eq!(ensure_extension("", "export.xlsx"), "");
    }

    /// b365：`apply_download_headers` 是 8 个下载构造点的单一接线——
    /// Content-Disposition 与 download-filename 必须成对出现，缺一即"静默降级"复现。
    #[test]
    fn apply_download_headers_sets_both_headers() {
        use axum::http::HeaderMap;
        let mut headers = HeaderMap::new();
        apply_download_headers(&mut headers, "用户列表.xlsx", "export.xlsx");
        let cd = headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .expect("Content-Disposition 必须存在");
        assert!(cd.contains("filename*=UTF-8''"), "实际: {cd}");
        let name = headers
            .get("download-filename")
            .and_then(|v| v.to_str().ok())
            .expect("download-filename 必须存在（SPA 据此决定保存名）");
        assert_eq!(name, "%E7%94%A8%E6%88%B7%E5%88%97%E8%A1%A8.xlsx");
        // 与既有实现的双向闭环：url_encode ↔ 前端 decodeURIComponent
        assert_eq!(url_encode("a b/c"), "a%20b%2Fc");
    }

    /// b421：基名必须从兜底名继承扩展名（且两个头用同一个最终名）。
    ///
    /// 立案：`/system/flow/export` 回 `filename="flow_doc"`——无 `.xlsx`。16 条 xlsx
    /// 导出的调用方传的都是基名，扩展名从来没人补；SPA 因自己拼了 `.xlsx` 看不出问题，
    /// 但按 `Content-Disposition` 落盘的客户端会得到无扩展名文件。
    #[test]
    fn apply_download_headers_inherits_extension_from_fallback() {
        use axum::http::HeaderMap;
        // ① 基名 → 补 .xlsx，且两个头一致
        let mut h = HeaderMap::new();
        apply_download_headers(&mut h, "flow_doc", "export.xlsx");
        let cd = h.get("content-disposition").unwrap().to_str().unwrap();
        assert!(
            cd.contains("filename=\"flow_doc.xlsx\""),
            "基名必须补扩展名（否则 Windows 双击打不开）：{cd}"
        );
        assert_eq!(
            h.get("download-filename").unwrap().to_str().unwrap(),
            "flow_doc.xlsx",
            "两个头必须用同一个最终名，否则 SPA 保存名与 Content-Disposition 自相矛盾"
        );
        // ② 幂等：已带扩展名不得变成 x.xlsx.xlsx
        assert_eq!(
            ensure_extension("flow_doc.xlsx", "export.xlsx"),
            "flow_doc.xlsx"
        );
        assert_eq!(ensure_extension("backup.sql", "backup.sql"), "backup.sql");
        // ③ 多段基名（真实文件名里带点）不被误判成"已有扩展名"以外的形态：
        //    `Path::extension` 取最后一段，故 `2026.12` 视作已有扩展名（不补），
        //    这与"调用方明确给了后缀"的意图一致，且不会拼出双后缀。
        assert_eq!(ensure_extension("2026.12", "export.xlsx"), "2026.12");
        // ④ 兜底名没有扩展名 ⇒ 不动（没有可继承的东西，不臆造）
        assert_eq!(ensure_extension("plain", "download"), "plain");
        // ⑤ 尾部点号的基名不拼出 `x..xlsx`
        assert_eq!(ensure_extension("x.", "export.xlsx"), "x.xlsx");
        // ⑥ 空基名/纯点号不生成隐藏文件 `.xlsx`
        assert_eq!(ensure_extension("", "export.xlsx"), "");
        assert_eq!(ensure_extension("...", "export.xlsx"), "...");
    }

    /// b533：清洗必须先于扩展名继承——脏基名清洗后为空/带尾随空白时不得生成隐藏文件
    /// `.xlsx` 或 `report .xlsx`，两个响应头仍要落到同一个最终名。
    #[test]
    fn apply_download_headers_sanitizes_before_inheriting_extension() {
        use axum::http::HeaderMap;

        let mut quote_only = HeaderMap::new();
        apply_download_headers(&mut quote_only, "\"\r\n", "export.xlsx");
        assert_eq!(
            quote_only
                .get("content-disposition")
                .unwrap()
                .to_str()
                .unwrap(),
            "attachment; filename=\"export.xlsx\"",
            "清洗后为空的基名必须回落 fallback，而不是拼成隐藏文件 .xlsx"
        );
        assert_eq!(
            quote_only
                .get("download-filename")
                .unwrap()
                .to_str()
                .unwrap(),
            "export.xlsx"
        );

        let mut spaces_only = HeaderMap::new();
        apply_download_headers(&mut spaces_only, "   ", "export.xlsx");
        assert_eq!(
            spaces_only
                .get("download-filename")
                .unwrap()
                .to_str()
                .unwrap(),
            "export.xlsx",
            "仅空白的基名不得生成 `.xlsx`"
        );

        let mut trailing_space = HeaderMap::new();
        apply_download_headers(&mut trailing_space, "report ", "export.xlsx");
        assert_eq!(
            trailing_space
                .get("download-filename")
                .unwrap()
                .to_str()
                .unwrap(),
            "report.xlsx",
            "尾随空白应在补扩展名前去掉（旧实现得到 `report .xlsx`）"
        );
        assert_eq!(
            trailing_space
                .get("content-disposition")
                .unwrap()
                .to_str()
                .unwrap(),
            "attachment; filename=\"report.xlsx\""
        );

        let mut dirty_fallback = HeaderMap::new();
        apply_download_headers(&mut dirty_fallback, "flow_doc", " export.xlsx ");
        assert_eq!(
            dirty_fallback
                .get("download-filename")
                .unwrap()
                .to_str()
                .unwrap(),
            "flow_doc.xlsx",
            "fallback 的尾随空白不得被继承进扩展名"
        );
    }

    #[test]
    fn sanitize_filename_removes_crlf_quotes_and_controls() {
        // CRLF / NUL / 引号 / 反斜杠全部移除，控制字符替换为 _
        assert_eq!(sanitize_filename("a\r\nb"), "ab");
        assert_eq!(sanitize_filename("evil\"; rm -rf /"), "evil; rm -rf /");
        assert_eq!(sanitize_filename("back\\slash"), "backslash");
        assert_eq!(sanitize_filename("nul\0byte"), "nulbyte");
        assert_eq!(sanitize_filename(" tab\x01ctl "), "tab_ctl");
        // 清洗后为空 → 空串（调用方需兜底）
        assert_eq!(sanitize_filename("\"\r\n"), "");
    }

    #[test]
    fn rfc5987_encode_keeps_attr_chars_and_encodes_rest() {
        // attr-char 保留
        assert_eq!(rfc5987_encode("abcXYZ09!$&+-.^_`|~"), "abcXYZ09!$&+-.^_`|~");
        // 空格 / 中文 / 不可打印字符按 UTF-8 逐字节大写 %XX
        assert_eq!(rfc5987_encode("a b"), "a%20b");
        assert_eq!(rfc5987_encode("中"), "%E4%B8%AD");
        assert_eq!(rfc5987_encode("="), "%3D");
        assert_eq!(rfc5987_encode("%"), "%25");
    }

    #[test]
    fn build_content_disposition_handles_ascii_non_ascii_and_empty() {
        // ASCII → 直接带引号
        assert_eq!(
            build_content_disposition("report.xlsx", "export.xlsx"),
            "attachment; filename=\"report.xlsx\""
        );
        // 含空格
        assert_eq!(
            build_content_disposition("my report.xlsx", "export.xlsx"),
            "attachment; filename=\"my report.xlsx\""
        );
        // 非 ASCII → ASCII 兜底 + filename* RFC5987
        let cd = build_content_disposition("用户报表.xlsx", "export.xlsx");
        assert!(cd.starts_with("attachment; filename=\"export.xlsx\"; filename*=UTF-8''"));
        assert!(cd.contains("%E7%94%A8%E6%88%B7")); // 用户
        // 清洗后为空 → 兜底名
        assert_eq!(
            build_content_disposition("\"\r\n", "export.xlsx"),
            "attachment; filename=\"export.xlsx\""
        );
    }

    #[test]
    fn fallback_name_is_validated_too() {
        // 兜底名非 ASCII ⇒ 退化为 download（否则 header 仍会构造失败）
        let cd = build_content_disposition("用户报表.csv", "备份.sql");
        assert!(
            cd.starts_with("attachment; filename=\"download\"; filename*=UTF-8''"),
            "实际: {cd}"
        );
        // 兜底名清洗后为空 ⇒ 同样退化
        assert_eq!(
            build_content_disposition("用户报表.csv", "\"\r\n"),
            format!(
                "attachment; filename=\"download\"; filename*=UTF-8''{}",
                rfc5987_encode("用户报表.csv")
            )
        );
    }

    #[test]
    fn header_always_exists_even_for_hostile_input() {
        // 注入串：清洗后仍是 ASCII 名，头能构造且不含 CRLF
        let head = content_disposition_header("a\r\nSet-Cookie: x=1", "f.bin");
        assert_eq!(head, "attachment; filename=\"aSet-Cookie: x=1\"");
        // 非 ASCII：头仍存在，且带 filename*
        let head = content_disposition_header("归档.jsonl", "archive.jsonl");
        let text = head.to_str().expect("必须是合法 HeaderValue");
        assert!(text.contains("filename*=UTF-8''"), "实际: {text}");
    }

    /// 形状锁：`attachment; filename=` 只能由本模块拼。
    ///
    /// 立项就是本模块文档那张表——5 处各自拼、3 条不同的降级路径。把它收进单一实现之后，
    /// 更需要一条判据挡住"下一个下载端点又手拼一遍"：只靠代码评审，第六处一定会来
    /// （b139 施工中 `batch_gen_code` 就是漏掉的第六处）。
    #[test]
    fn content_disposition_is_built_only_by_this_module() {
        use crate::common::prod_scan::{Scan, normalize, prod_files, require_volume};

        // 本文件必然含被禁形态（`LAST_RESORT` 与文档示例），按扫描器口径豁免自己
        const SELF: &str = "src/common/http_download.rs";
        let files = prod_files(&Scan {
            exclude: &[SELF],
            ..Scan::default()
        });
        require_volume(&files, 300, 20_000, "Content-Disposition 形状锁");

        let mut hits = Vec::new();
        for f in &files {
            for (i, line) in f.lines.iter().enumerate() {
                if line.contains("attachment;") && line.contains("filename=") {
                    hits.push(format!("{}:{} {}", f.rel, i + 1, line.trim()));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "Content-Disposition 必须经 common::http_download 构造，实际发现裸拼:\n{}",
            hits.join("\n")
        );

        // 采集面活性正控：已知下载站点必须仍在面里，且都走单一实现
        // （只判"违规 0 处"时，采集面塌成空集也是绿的）
        //
        // b423 增补 `handler/common_handler.rs`：它是 `GET /common/download` 与
        // `/common/download/resource` 的**唯一**响应构造点，此前因为只写
        // `download-filename`（没有裸拼 `attachment; filename=`）而从这把锁的视野里漏过，
        // 也正是它漏掉 `Content-Disposition` 长期无人发现的原因。
        //
        // b644/b645 后 `handler/sys_user_handler.rs` 的导入模板下载已统一委托
        // `async_import_service::build_xlsx_download_response`，本文件不再直接构造下载响应，
        // 活性正控改钉委托后的唯一响应构造点 `async_import_service.rs`。
        for rel in [
            "src/common/excel.rs",
            "src/audit/handler.rs",
            "src/handler/common_handler.rs",
            "src/handler/sys_backup_handler.rs",
            "src/handler/sys_oper_log_handler.rs",
            "src/handler/tool_gen_handler.rs",
            "src/service/async_import_service.rs",
        ] {
            let f = files
                .iter()
                .find(|f| f.rel == rel)
                .unwrap_or_else(|| panic!("采集面缺 {rel}（不是通过）"));
            assert!(
                f.text().contains("http_download::"),
                "{rel} 未接线到 common::http_download"
            );
        }

        // 合成双向：缺陷形状必须被抓，合规写法不得误报
        let bad = normalize(
            "let cd = format!(\"attachment; filename=\\\"{}\\\"\", name);",
            &Scan::default(),
        );
        assert!(
            bad.iter()
                .any(|l| l.contains("attachment;") && l.contains("filename=")),
            "合成违规必须被抓"
        );
        let good = normalize(
            "headers.insert(CONTENT_DISPOSITION, content_disposition_header(&n, \"f.bin\"));",
            &Scan::default(),
        );
        assert!(
            !good
                .iter()
                .any(|l| l.contains("attachment;") && l.contains("filename=")),
            "合规写法不得误报"
        );
    }

    /// 形状锁：`download-filename` 必须与 `Content-Disposition` **成对**、且只经
    /// [`apply_download_headers`] 构造。
    ///
    /// ## 立案（b423 真机）
    ///
    /// `handler::common_handler::build_download_response` 是 `GET /common/download` 与
    /// `GET /common/download/resource` 的**唯一**响应构造点，它只插 `download-filename`、
    /// 从来不插 `Content-Disposition`。b365 立的规矩是"下载响应头必须成对、一律走
    /// `apply_download_headers`"，但 b365 当时只把**编码**收编到单一实现（`url_encode`），
    /// 没把**响应头对**收编到单一构造点 ⇒ 这条规矩漏了它自己点名的第一个站点。
    ///
    /// 后果不是"少一个头"：`Content-Disposition` 是文件名的标准载体，`download-filename`
    /// 是本仓 SPA 的自定义头。只发自定义头 ⇒ `wget -OJ` / `curl -OJ` / 任何
    /// `requests.get(...).headers` 的集成拿不到文件名，只能从 URL 猜；而
    /// `/common/download?delete=true` 是**边下边删**，猜错就再也取不回来。
    ///
    /// ## 判据（两条都跑生产面）
    ///
    /// 1. **裸插点**：任何生产文件出现 `from_static("download-filename")` 时必须同时出现
    ///    `apply_download_headers(`（成对构造）**或** `.expose_headers(`（CORS 暴露清单：
    ///    `router/mod.rs` 必须列出该头，否则跨域部署下 SPA 读不到它——那是相反方向的
    ///    必需项，不是响应写入）。两者都不是 ⇒ 红并点名文件。
    /// 2. **活性正控**：生产面里出现该头的文件集合必须**恰好**是 `src/router/mod.rs`
    ///    （本文件已豁免）。集合塌成空集（扫描面坏了）或冒出第二处（新站点手插）都判红——
    ///    只判"违规 0 处"时，采集面塌陷也是绿的。
    #[test]
    fn download_filename_header_is_paired_with_content_disposition() {
        use crate::common::prod_scan::{Scan, prod_files, require_volume};

        const SELF: &str = "src/common/http_download.rs";
        const HEADER: &str = r#"from_static("download-filename")"#;
        let files = prod_files(&Scan {
            exclude: &[SELF],
            ..Scan::default()
        });
        require_volume(&files, 300, 20_000, "download-filename 成对形状锁");

        let mut holders: Vec<String> = Vec::new();
        let mut naked: Vec<String> = Vec::new();
        for f in &files {
            let text = f.text();
            if !text.contains(HEADER) {
                continue;
            }
            holders.push(f.rel.clone());
            let paired = text.contains("apply_download_headers(");
            let exposed = text.contains(".expose_headers(");
            if !paired && !exposed {
                naked.push(f.rel.clone());
            }
        }

        assert!(
            naked.is_empty(),
            "download-filename 必须经 common::http_download::apply_download_headers 与 \
             Content-Disposition 成对构造（裸插点）:\n{}",
            naked.join("\n")
        );
        // 活性正控：集合必须恰好是 CORS 暴露清单那一处
        assert_eq!(
            holders,
            vec!["src/router/mod.rs".to_string()],
            "采集面异常：生产面里手写该头的文件应只有 CORS 暴露清单（本文件已豁免），实际 {holders:?}"
        );

        // 合成双向：裸插必须被抓、合规写法不得误报（防止判据退化成恒绿/恒红）
        let check = |text: &str| -> bool {
            text.contains(HEADER)
                && !text.contains("apply_download_headers(")
                && !text.contains(".expose_headers(")
        };
        assert!(
            check("headers.insert(HeaderName::from_static(\"download-filename\"), v);"),
            "合成违规（裸插）必须被抓"
        );
        assert!(
            !check("apply_download_headers(&mut headers, name, \"download\");"),
            "合规写法（走单一构造点）不得误报"
        );
        assert!(
            !check(".expose_headers([HeaderName::from_static(\"download-filename\")])"),
            "CORS 暴露清单不得误报"
        );
    }
}
