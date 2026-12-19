// stepby-axum/src/service/import_parse.rs
//! 通用异步导入解析/校验工具（b637）。
//!
//! 用户、岗位、字典类型、字典数据、部门、角色六个导入模块共用同一套导入结果 DTO 与
//! 单元格校验口径：
//! - 表头按**列名**映射，不绑定列位置（与用户导入 b283 同源纪律）；
//! - 状态/是否默认支持中英文模板与数字码归一，无法识别一律报错，不静默落默认值；
//! - 字段长度按**字符数**校验，与 garde 写侧约束同口径（避免 SQLite 通过、MySQL/PG 500）。

use serde::Serialize;
use std::collections::HashMap;
use utoipa::ToSchema;

/// 导入结果项（回显前端：行号 + 错误信息）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportErrorItem {
    pub row_num: u32,
    pub error: String,
}

/// 导入结果 VO
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportResultVo {
    /// 本次导入新增/更新的记录数
    pub success: u32,
    /// 校验失败、被跳过的行
    pub error_list: Vec<ImportErrorItem>,
}

/// 异步导入提交前的结构预检结果（b636）。
///
/// 预检只做文件解析 + 纯行级校验 + 批内重复，不触库、不落任何数据；
/// 数据库冲突（唯一键占用、引用不存在、越权等）在真正导入时由同一套导入逻辑校验
/// 并以失败行报告呈现。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportPrecheckVo {
    /// 文件内的数据行数（不含表头与空行）
    pub total_rows: u32,
    /// 结构校验通过、可进入导入阶段的行数
    pub valid_rows: u32,
    /// 结构校验失败的行数
    pub invalid_rows: u32,
    /// 失败行明细（按物理行号升序）
    pub error_list: Vec<ImportErrorItem>,
}

/// 按当前界面语言取字段显示名（用于逐行错误点名）。
pub fn field_label(zh: &'static str, en: &'static str) -> String {
    if crate::common::i18n::is_zh() {
        zh.to_string()
    } else {
        en.to_string()
    }
}

/// 读取并归一化一个单元格：保留首尾空白剥离后的非空值；空白返回 `None`。
pub fn cell(row: &[String], idx: Option<usize>) -> Option<String> {
    let raw = idx.and_then(|i| row.get(i))?;
    let trimmed = crate::utils::text_norm::trim_identity(raw);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// 按表头名映射列下标（重复表头取首个，未知列忽略）。
///
/// `required` 每项为 `(规范 key, 中文列名, 英文列名)`；缺任一必需列返回带缺失列名的错误。
pub fn resolve_headers(
    rows: &[Vec<String>],
    resolver: fn(&str) -> Option<&'static str>,
    required: &[(&'static str, &'static str, &'static str)],
) -> Result<HashMap<&'static str, usize>, String> {
    let mut map: HashMap<&'static str, usize> = HashMap::new();
    if let Some(header_row) = rows.first() {
        for (i, raw) in header_row.iter().enumerate() {
            let cleaned = crate::utils::text_norm::trim_identity(raw);
            if let Some(key) = resolver(cleaned) {
                map.entry(key).or_insert(i);
            }
        }
    }
    let missing: Vec<String> = required
        .iter()
        .filter(|(key, _, _)| !map.contains_key(key))
        .map(|(_, zh, en)| field_label(zh, en))
        .collect();
    if !missing.is_empty() {
        return Err(crate::tr!(
            "error.task.import_header_invalid",
            headers = missing.join(", ")
        )
        .to_string());
    }
    Ok(map)
}

/// 必填文本字段：空白或缺失返回点名字段的错误。
pub fn required_text(
    raw: Option<String>,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<String, String> {
    match raw {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(crate::tr!(
            "error.task.import_field_required",
            field = field_label(field_zh, field_en)
        )
        .to_string()),
    }
}

/// 可选文本字段：空白归 `None`（整行替换语义下表示清空该列）。
pub fn optional_text(raw: Option<String>) -> Option<String> {
    raw
}

/// 字符数上限校验（与 garde `length(chars, max = ...)` 同口径）。
pub fn ensure_max_chars(
    value: &str,
    max: usize,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<(), String> {
    let len = value.chars().count();
    if len > max {
        return Err(crate::tr!(
            "error.task.import_field_too_long",
            field = field_label(field_zh, field_en),
            max = max
        )
        .to_string());
    }
    Ok(())
}

/// 字符数区间校验（与 garde `length(chars, min = ..., max = ...)` 同口径）。
pub fn ensure_chars_range(
    value: &str,
    min: usize,
    max: usize,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<(), String> {
    let len = value.chars().count();
    if len < min || len > max {
        return Err(crate::tr!(
            "error.task.import_field_length",
            field = field_label(field_zh, field_en),
            min = min,
            max = max
        )
        .to_string());
    }
    Ok(())
}

/// 状态归一：中/英/数字三种写法；无法识别返回 `None`。
pub fn normalize_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "正常" | "启用" | "enabled" | "active" => Some("0"),
        "1" | "停用" | "禁用" | "disabled" | "inactive" => Some("1"),
        _ => None,
    }
}

/// 是否默认归一：`Y`=是 / `N`=否；无法识别返回 `None`。
pub fn normalize_yes_no(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "是" | "yes" | "y" | "true" | "1" => Some("Y"),
        "否" | "no" | "n" | "false" | "0" => Some("N"),
        _ => None,
    }
}

/// 解析显示顺序：留空默认 0；非整数或越界（0..=999）报错。
pub fn parse_sort(
    raw: Option<String>,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<i32, String> {
    let Some(v) = raw else {
        return Ok(0);
    };
    match v.parse::<i64>() {
        Ok(n) if (0..=999).contains(&n) => Ok(n as i32),
        _ => Err(crate::tr!(
            "error.task.import_invalid_number",
            field = field_label(field_zh, field_en),
            min = 0,
            max = 999
        )
        .to_string()),
    }
}

/// 解析状态：留空默认启用 `0`；非空但无法识别报错（不得静默落默认值）。
pub fn parse_status(
    raw: Option<String>,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<String, String> {
    let Some(v) = raw else {
        return Ok("0".to_string());
    };
    normalize_status(&v).map(str::to_string).ok_or_else(|| {
        crate::tr!(
            "error.task.import_invalid_status",
            field = field_label(field_zh, field_en)
        )
        .to_string()
    })
}

/// 解析是否默认：留空默认 `N`；非空但无法识别报错。
pub fn parse_yes_no(
    raw: Option<String>,
    field_zh: &'static str,
    field_en: &'static str,
) -> Result<String, String> {
    let Some(v) = raw else {
        return Ok("N".to_string());
    };
    normalize_yes_no(&v).map(str::to_string).ok_or_else(|| {
        crate::tr!(
            "error.task.import_invalid_flag",
            field = field_label(field_zh, field_en)
        )
        .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_yes_no_accept_bilingual_and_digits() {
        for raw in ["0", "正常", "启用", "Enabled", " active "] {
            assert_eq!(normalize_status(raw), Some("0"), "raw={raw:?}");
        }
        for raw in ["1", "停用", "禁用", "Disabled", "Inactive"] {
            assert_eq!(normalize_status(raw), Some("1"), "raw={raw:?}");
        }
        for raw in ["??", "2", "enable-ish", ""] {
            assert_eq!(normalize_status(raw), None, "raw={raw:?}");
        }
        for raw in ["Y", "是", "Yes", "true", "1"] {
            assert_eq!(normalize_yes_no(raw), Some("Y"), "raw={raw:?}");
        }
        for raw in ["N", "否", "No", "false", "0"] {
            assert_eq!(normalize_yes_no(raw), Some("N"), "raw={raw:?}");
        }
        assert_eq!(normalize_yes_no("maybe"), None);
    }

    #[test]
    fn sort_and_required_validation_boundaries() {
        assert_eq!(parse_sort(None, "显示顺序", "Sort").unwrap(), 0);
        assert_eq!(
            parse_sort(Some("999".to_string()), "显示顺序", "Sort").unwrap(),
            999
        );
        for bad in ["1000", "-1", "1.5", "abc"] {
            assert!(
                parse_sort(Some(bad.to_string()), "显示顺序", "Sort").is_err(),
                "bad={bad}"
            );
        }
        let err = required_text(None, "岗位编码", "Post Code").unwrap_err();
        assert!(
            err.contains("岗位编码") || err.contains("Post Code"),
            "{err}"
        );
        assert!(ensure_max_chars(&"中".repeat(3), 3, "名称", "Name").is_ok());
        assert!(ensure_max_chars(&"中".repeat(4), 3, "名称", "Name").is_err());
        assert!(ensure_chars_range("ab", 2, 3, "名称", "Name").is_ok());
        assert!(ensure_chars_range("a", 2, 3, "名称", "Name").is_err());
        assert!(ensure_chars_range("abcd", 2, 3, "名称", "Name").is_err());
    }

    #[test]
    fn header_mapping_is_name_based_and_reports_missing() {
        fn resolver(h: &str) -> Option<&'static str> {
            match h.to_ascii_lowercase().as_str() {
                "岗位编码" | "post code" => Some("post_code"),
                "岗位名称" | "post name" => Some("post_name"),
                _ => None,
            }
        }
        let rows = vec![
            vec!["Post Name".to_string(), "Post Code".to_string()],
            vec!["经理".to_string(), "PM".to_string()],
        ];
        let map = resolve_headers(
            &rows,
            resolver,
            &[
                ("post_code", "岗位编码", "Post Code"),
                ("post_name", "岗位名称", "Post Name"),
            ],
        )
        .unwrap();
        assert_eq!(map.get("post_code"), Some(&1));
        assert_eq!(map.get("post_name"), Some(&0));
        let err = resolve_headers(
            &rows,
            resolver,
            &[
                ("post_code", "岗位编码", "Post Code"),
                ("post_name", "岗位名称", "Post Name"),
                ("post_sort", "显示顺序", "Sort"),
            ],
        )
        .unwrap_err();
        assert!(err.contains("显示顺序") || err.contains("Sort"), "{err}");
    }
}
