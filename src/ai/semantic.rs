// stepby-axum/src/ai/semantic.rs
//! R6-U：NL2SQL 语义层配置与纯函数约束。
//!
//! 配置来自独立表 `ai_semantic_config` 固定 `id = 1` 单行（管理端 `/system/aiConfig`
//! 读写、保存即热生效；四列均空串默认 = 关闭零行为变化；使用 TEXT 列承载长文本，
//! 不占用 `sys_config.config_value` 的 `varchar(255)`）：
//! - `semantic_notes`：业务术语、指标口径、跨表关系等自由文本说明（最多 4000 字）；
//! - `few_shot_examples`：示例问法与 SQL（最多 8000 字）；
//! - `prompt_template`：服务端下发的可配置提示词补充模板（最多 3000 字；
//!   **只能追加在强制安全规则之后**，不得覆盖租户/白名单/只读约束）；
//! - `dict_mappings`：列 → 字典类型映射，每行 `table.column=dict_type`
//!   （如 `sys_user.status=sys_normal_disable`），运行时从 `sys_dict_data` 自动取标签。
//!
//! 所有自由文本只进入 LLM 提示词，不参与 SQL 拼接/执行；字典映射只接受合法标识符，
//! 且只对实际出现在当前可见 schema 里的列生效（隐藏列/敏感列不会因映射重新暴露）。

use std::collections::BTreeMap;

/// 语义说明最大字符数。
pub const MAX_SEMANTIC_NOTES_CHARS: usize = 4000;
/// few-shot 示例最大字符数。
pub const MAX_FEW_SHOT_CHARS: usize = 8000;
/// 可配置提示词模板最大字符数。
pub const MAX_PROMPT_TEMPLATE_CHARS: usize = 3000;
/// 单次生效的字典映射最大条数。
pub const MAX_DICT_MAPPINGS: usize = 50;
/// 字典映射原始配置最大字符数（50 条映射的合理上限，防超长配置无界解析）。
pub const MAX_DICT_MAPPINGS_RAW_CHARS: usize = 8000;
/// 单个列渲染的最大字典值条数（防止大字典把提示词撑爆）。
pub const MAX_DICT_VALUES_PER_COLUMN: usize = 60;
/// 语义层补充块总长度上限（术语 + 示例 + 模板 + 字典全部合计，防止超长字典/配置
/// 把系统提示词撑到模型上下文之外；超出时按字符边界截断并保留开头的强制规则）。
pub const MAX_SEMANTIC_CONTEXT_CHARS: usize = 24_000;

/// AI 语义层配置（由 `AiConfigService::semantic_config` 读取并截断）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiSemanticConfig {
    pub semantic_notes: String,
    pub few_shot_examples: String,
    pub prompt_template: String,
    pub dict_mappings_raw: String,
}

impl AiSemanticConfig {
    /// 从原始配置构造并按字符数上限截断（字符边界安全；配置层已读一次，
    /// 这里仍自防御，`AiService` 在 crate 内可被任意构造）。
    pub fn bounded(
        semantic_notes: impl Into<String>,
        few_shot_examples: impl Into<String>,
        prompt_template: impl Into<String>,
        dict_mappings_raw: impl Into<String>,
    ) -> Self {
        Self {
            semantic_notes: truncate_chars(&semantic_notes.into(), MAX_SEMANTIC_NOTES_CHARS),
            few_shot_examples: truncate_chars(&few_shot_examples.into(), MAX_FEW_SHOT_CHARS),
            prompt_template: truncate_chars(&prompt_template.into(), MAX_PROMPT_TEMPLATE_CHARS),
            dict_mappings_raw: truncate_chars(
                &dict_mappings_raw.into(),
                MAX_DICT_MAPPINGS_RAW_CHARS,
            ),
        }
    }

    /// 四个配置项全空 = 零增强（保持未配置时的提示词逐字不变）。
    pub fn is_empty(&self) -> bool {
        self.semantic_notes.trim().is_empty()
            && self.few_shot_examples.trim().is_empty()
            && self.prompt_template.trim().is_empty()
            && self.dict_mappings_raw.trim().is_empty()
    }
}

/// 列 → 字典类型映射。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DictMapping {
    pub table: String,
    pub column: String,
    pub dict_type: String,
}

/// 解析 `table.column=dict_type` 行；非法行不生效并返回给调用方告警（不阻断 AI）。
pub fn parse_dict_mappings(raw: &str) -> (Vec<DictMapping>, Vec<String>) {
    let mut out = Vec::new();
    let mut invalid = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((left, right)) = line.split_once('=') else {
            invalid.push(line.to_string());
            continue;
        };
        let Some((table, column)) = left.trim().split_once('.') else {
            invalid.push(line.to_string());
            continue;
        };
        let (table, column, dict_type) = (table.trim(), column.trim(), right.trim());
        let valid = crate::common::sql_dialect::is_valid_identifier(table)
            && crate::common::sql_dialect::is_valid_identifier(column)
            && crate::common::sql_dialect::is_valid_identifier(dict_type);
        if !valid {
            invalid.push(line.to_string());
            continue;
        }
        let mapping = DictMapping {
            table: table.to_ascii_lowercase(),
            column: column.to_ascii_lowercase(),
            dict_type: dict_type.to_string(),
        };
        out.push(mapping);
    }
    out.sort();
    out.dedup();
    out.truncate(MAX_DICT_MAPPINGS);
    (out, invalid)
}

/// 规范化 schema 注释：折叠空白、去首尾、截断到 200 字符（注释会进提示词）。
pub fn sanitize_comment(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, 200)
}

/// 字符边界安全的截断（超限时补省略号，不按字节切）。
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// 从字典行生成 `值=标签` 展示（按 `dict_sort, dict_value` 排序，上限 60 条）。
///
/// 输入：`(dict_sort, dict_value, dict_label)`；空值/空标签跳过，去重保留先出现项。
pub fn render_dict_values(mut rows: Vec<(i32, String, String)>) -> String {
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut seen = std::collections::HashSet::new();
    let mut rendered = Vec::new();
    for (_, value, label) in rows {
        let value = sanitize_comment(value.trim());
        let label = sanitize_comment(label.trim());
        if value.is_empty() || label.is_empty() || !seen.insert(value.clone()) {
            continue;
        }
        rendered.push(format!("{value}={label}"));
        if rendered.len() >= MAX_DICT_VALUES_PER_COLUMN {
            break;
        }
    }
    rendered.join("，")
}

/// 字典类型分组（便于查询去重）。
pub fn dict_types_of(mappings: &[DictMapping]) -> BTreeMap<String, Vec<(String, String)>> {
    let mut grouped: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for m in mappings {
        grouped
            .entry(m.dict_type.clone())
            .or_default()
            .push((m.table.clone(), m.column.clone()));
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dict_mappings_accepts_valid_lines_and_rejects_illegal_identifiers() {
        let raw = "# comment\nsys_user.status = sys_normal_disable\n\nbad-line\nsys_user.status;drop=dict\nsys_user.*=d\nsys_user.status=sys_normal_disable\n";
        let (mappings, invalid) = parse_dict_mappings(raw);
        assert_eq!(
            mappings,
            vec![DictMapping {
                table: "sys_user".into(),
                column: "status".into(),
                dict_type: "sys_normal_disable".into(),
            }],
            "合法行去重后保留一条，大小写归一为小写"
        );
        assert_eq!(invalid.len(), 3, "缺等号/非法标识符/星号三条必须被拒绝");
        let grouped = dict_types_of(&mappings);
        assert_eq!(
            grouped.get("sys_normal_disable"),
            Some(&vec![("sys_user".to_string(), "status".to_string())])
        );
    }

    #[test]
    fn truncate_chars_is_multibyte_safe_and_bounded() {
        let s = "订单金额指标口径".repeat(1000);
        let cut = truncate_chars(&s, 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with('…'));
        assert_eq!(truncate_chars("短文本", 10), "短文本");
        assert_eq!(sanitize_comment("  多行\n注释\t内容  "), "多行 注释 内容");
    }

    #[test]
    fn render_dict_values_sorts_dedupes_and_caps_entries() {
        let rows = vec![
            (2, "1".to_string(), "停用".to_string()),
            (1, "0".to_string(), "正常".to_string()),
            (1, "0".to_string(), "重复值忽略".to_string()),
            (1, "".to_string(), "空值跳过".to_string()),
        ];
        assert_eq!(render_dict_values(rows), "0=正常，1=停用");
        let many: Vec<(i32, String, String)> = (0..80)
            .map(|i| (i, i.to_string(), format!("标签{i}")))
            .collect();
        let out = render_dict_values(many);
        assert_eq!(out.split('，').count(), MAX_DICT_VALUES_PER_COLUMN);
    }

    #[test]
    fn bounded_config_caps_each_free_text_field() {
        let cfg = AiSemanticConfig::bounded(
            "术".repeat(MAX_SEMANTIC_NOTES_CHARS + 50),
            "例".repeat(MAX_FEW_SHOT_CHARS + 50),
            "模".repeat(MAX_PROMPT_TEMPLATE_CHARS + 50),
            "",
        );
        assert_eq!(cfg.semantic_notes.chars().count(), MAX_SEMANTIC_NOTES_CHARS);
        assert_eq!(cfg.few_shot_examples.chars().count(), MAX_FEW_SHOT_CHARS);
        assert_eq!(
            cfg.prompt_template.chars().count(),
            MAX_PROMPT_TEMPLATE_CHARS
        );
        assert!(!cfg.is_empty());
        assert!(AiSemanticConfig::default().is_empty());
        let huge = AiSemanticConfig::bounded(
            "术".repeat(MAX_SEMANTIC_NOTES_CHARS),
            "例".repeat(MAX_FEW_SHOT_CHARS),
            "模".repeat(MAX_PROMPT_TEMPLATE_CHARS),
            "x".repeat(MAX_DICT_MAPPINGS_RAW_CHARS),
        );
        let total = huge.semantic_notes.chars().count()
            + huge.few_shot_examples.chars().count()
            + huge.prompt_template.chars().count()
            + huge.dict_mappings_raw.chars().count();
        assert!(
            total <= MAX_SEMANTIC_CONTEXT_CHARS,
            "四字段各自上限之和应被补充块总上限兜住"
        );
        assert_eq!(
            truncate_chars(
                &"长".repeat(MAX_SEMANTIC_CONTEXT_CHARS + 10),
                MAX_SEMANTIC_CONTEXT_CHARS
            )
            .chars()
            .count(),
            MAX_SEMANTIC_CONTEXT_CHARS
        );
    }
}
