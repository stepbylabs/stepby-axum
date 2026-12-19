// stepby-axum/src/service/import_template.rs
//! 导入模板字段单一事实源与失败报告脱敏（b641）。
//!
//! 背景：七个异步导入模块的模板列定义原先散落在各 service 内，模板端点固定下发全部列，
//! 无法按场景只保留需要的可选列；同时失败行报告原样复制上传单元格，手机号/邮箱/参数键值
//! 会明文落入可下载的 `report-{taskId}.xlsx`。
//!
//! 本模块集中提供：
//! - 每个模块的模板字段元数据（key / 双语表头 / 示例 / 列宽 / 必填 / 敏感类型）；
//! - 按用户选择的字段子集与顺序生成模板（必填列必须保留，未知字段 400）；
//! - 失败报告单元格按模块+表头（含解析器既有别名）自动脱敏。
//!
//! 各 service 既有的 `build_*_import_template` 仍保留为薄包装，保证同步模板端点与
//! 异步模板端点共用同一份列定义，避免两份清单漂移。

use serde::Serialize;
use utoipa::ToSchema;

use crate::common::AppError;
use crate::common::excel::{ImportColumn, build_import_template_bytes};
use crate::service::async_import_service::AsyncImportModule;

/// 失败报告脱敏类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMaskKind {
    None,
    Phone,
    Email,
    /// 参数键值等凭证性配置，整值替换为 `***`。
    Secret,
}

/// 模板字段定义（单一事实源条目）。
#[derive(Debug, Clone, Copy)]
pub struct ImportFieldSpec {
    pub key: &'static str,
    pub zh: &'static str,
    pub en: &'static str,
    pub sample_zh: &'static str,
    pub sample_en: &'static str,
    pub width: f64,
    pub required: bool,
    pub mask: ImportMaskKind,
}

impl ImportFieldSpec {
    fn header(&self, locale_zh: bool) -> &'static str {
        if locale_zh { self.zh } else { self.en }
    }

    fn sample(&self, locale_zh: bool) -> &'static str {
        if locale_zh {
            self.sample_zh
        } else {
            self.sample_en
        }
    }
}

/// 模板字段元数据（供前端自定义勾选/排序展示）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportTemplateFieldVo {
    pub key: String,
    pub label_zh: String,
    pub label_en: String,
    pub required: bool,
    pub sensitive: bool,
}

/// 模块模板字段元数据响应。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportTemplateFieldsVo {
    pub module: String,
    pub fields: Vec<ImportTemplateFieldVo>,
}

/// 七个模块的模板字段定义（顺序 = 默认模板列顺序）。
pub fn field_specs(module: AsyncImportModule) -> &'static [ImportFieldSpec] {
    const USER: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "loginName",
            zh: "登录名称",
            en: "Login Name",
            sample_zh: "zhangsan",
            sample_en: "zhangsan",
            width: 18.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "nickName",
            zh: "用户姓名",
            en: "Nickname",
            sample_zh: "张三",
            sample_en: "Zhang San",
            width: 14.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "deptName",
            zh: "部门名称",
            en: "Department",
            sample_zh: "研发部",
            sample_en: "R&D",
            width: 16.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "phonenumber",
            zh: "手机号码",
            en: "Phone",
            sample_zh: "13800138000",
            sample_en: "13800138000",
            width: 18.0,
            required: false,
            mask: ImportMaskKind::Phone,
        },
        ImportFieldSpec {
            key: "email",
            zh: "邮箱",
            en: "Email",
            sample_zh: "zhangsan@example.com",
            sample_en: "zhangsan@example.com",
            width: 26.0,
            required: false,
            mask: ImportMaskKind::Email,
        },
        ImportFieldSpec {
            key: "sex",
            zh: "性别",
            en: "Gender",
            sample_zh: "男",
            sample_en: "Male",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const POST: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "postCode",
            zh: "岗位编码",
            en: "Post Code",
            sample_zh: "PM",
            sample_en: "PM",
            width: 18.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "postName",
            zh: "岗位名称",
            en: "Post Name",
            sample_zh: "项目经理",
            sample_en: "Project Manager",
            width: 20.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "postSort",
            zh: "显示顺序",
            en: "Sort",
            sample_zh: "1",
            sample_en: "1",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "remark",
            zh: "备注",
            en: "Remark",
            sample_zh: "示例岗位",
            sample_en: "Sample post",
            width: 28.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const DICT_TYPE: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "dictName",
            zh: "字典名称",
            en: "Dict Name",
            sample_zh: "用户性别",
            sample_en: "User Gender",
            width: 20.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dictType",
            zh: "字典类型",
            en: "Dict Type",
            sample_zh: "user_gender",
            sample_en: "user_gender",
            width: 24.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "remark",
            zh: "备注",
            en: "Remark",
            sample_zh: "示例字典",
            sample_en: "Sample dictionary",
            width: 28.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const DICT_DATA: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "dictType",
            zh: "字典类型",
            en: "Dict Type",
            sample_zh: "user_gender",
            sample_en: "user_gender",
            width: 22.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dictLabel",
            zh: "字典标签",
            en: "Dict Label",
            sample_zh: "男",
            sample_en: "Male",
            width: 18.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dictLabelEn",
            zh: "英文标签",
            en: "Label (EN)",
            sample_zh: "Male",
            sample_en: "Male",
            width: 18.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dictValue",
            zh: "字典键值",
            en: "Dict Value",
            sample_zh: "0",
            sample_en: "0",
            width: 14.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dictSort",
            zh: "显示顺序",
            en: "Sort",
            sample_zh: "1",
            sample_en: "1",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "isDefault",
            zh: "是否默认",
            en: "Default",
            sample_zh: "N",
            sample_en: "N",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "cssClass",
            zh: "样式类",
            en: "CSS Class",
            sample_zh: "",
            sample_en: "",
            width: 14.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "listClass",
            zh: "列表类",
            en: "List Class",
            sample_zh: "default",
            sample_en: "default",
            width: 14.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "remark",
            zh: "备注",
            en: "Remark",
            sample_zh: "",
            sample_en: "",
            width: 24.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const DEPT: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "deptName",
            zh: "部门名称",
            en: "Dept Name",
            sample_zh: "示例部门",
            sample_en: "Sample Dept",
            width: 22.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "parentPath",
            zh: "上级部门路径",
            en: "Parent Dept Path",
            sample_zh: "总部/研发部",
            sample_en: "Headquarters/R&D",
            width: 28.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "orderNum",
            zh: "显示顺序",
            en: "Sort",
            sample_zh: "1",
            sample_en: "1",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "leader",
            zh: "负责人",
            en: "Leader",
            sample_zh: "张三",
            sample_en: "Alice",
            width: 16.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "phone",
            zh: "联系电话",
            en: "Phone",
            sample_zh: "13800138000",
            sample_en: "13800138000",
            width: 16.0,
            required: false,
            mask: ImportMaskKind::Phone,
        },
        ImportFieldSpec {
            key: "email",
            zh: "邮箱",
            en: "Email",
            sample_zh: "dept@example.com",
            sample_en: "dept@example.com",
            width: 24.0,
            required: false,
            mask: ImportMaskKind::Email,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const ROLE: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "roleName",
            zh: "角色名称",
            en: "Role Name",
            sample_zh: "示例角色",
            sample_en: "Sample Role",
            width: 20.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "roleKey",
            zh: "角色权限字符",
            en: "Role Key",
            sample_zh: "sample_role",
            sample_en: "sample_role",
            width: 20.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "roleSort",
            zh: "显示顺序",
            en: "Sort",
            sample_zh: "1",
            sample_en: "1",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "dataScope",
            zh: "数据范围",
            en: "Data Scope",
            sample_zh: "1",
            sample_en: "1",
            width: 12.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "status",
            zh: "状态",
            en: "Status",
            sample_zh: "正常",
            sample_en: "Enabled",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "remark",
            zh: "备注",
            en: "Remark",
            sample_zh: "示例角色",
            sample_en: "Sample role",
            width: 28.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];
    const CONFIG: &[ImportFieldSpec] = &[
        ImportFieldSpec {
            key: "configName",
            zh: "参数名称",
            en: "Config Name",
            sample_zh: "示例参数",
            sample_en: "Sample Config",
            width: 22.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "configKey",
            zh: "参数键名",
            en: "Config Key",
            sample_zh: "b639.sample.key",
            sample_en: "b639.sample.key",
            width: 26.0,
            required: true,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "configValue",
            zh: "参数键值",
            en: "Config Value",
            sample_zh: "sample-value",
            sample_en: "sample-value",
            width: 24.0,
            required: true,
            mask: ImportMaskKind::Secret,
        },
        ImportFieldSpec {
            key: "configType",
            zh: "系统内置",
            en: "Built-in",
            sample_zh: "否",
            sample_en: "N",
            width: 10.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "scope",
            zh: "作用域",
            en: "Scope",
            sample_zh: "platform_only",
            sample_en: "platform_only",
            width: 18.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "visibleToTenant",
            zh: "租户可见",
            en: "Tenant Visible",
            sample_zh: "否",
            sample_en: "N",
            width: 12.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "tenantEditable",
            zh: "租户可改",
            en: "Tenant Editable",
            sample_zh: "否",
            sample_en: "N",
            width: 12.0,
            required: false,
            mask: ImportMaskKind::None,
        },
        ImportFieldSpec {
            key: "remark",
            zh: "备注",
            en: "Remark",
            sample_zh: "示例参数",
            sample_en: "Sample config",
            width: 28.0,
            required: false,
            mask: ImportMaskKind::None,
        },
    ];

    match module {
        AsyncImportModule::User => USER,
        AsyncImportModule::Post => POST,
        AsyncImportModule::DictType => DICT_TYPE,
        AsyncImportModule::DictData => DICT_DATA,
        AsyncImportModule::Dept => DEPT,
        AsyncImportModule::Role => ROLE,
        AsyncImportModule::Config => CONFIG,
    }
}

/// 字段元数据（供前端展示与本地校验）。
pub fn template_fields(module: AsyncImportModule) -> ImportTemplateFieldsVo {
    ImportTemplateFieldsVo {
        module: module.code().to_string(),
        fields: field_specs(module)
            .iter()
            .map(|f| ImportTemplateFieldVo {
                key: f.key.to_string(),
                label_zh: f.zh.to_string(),
                label_en: f.en.to_string(),
                required: f.required,
                sensitive: f.mask != ImportMaskKind::None,
            })
            .collect(),
    }
}

/// 校验并规范化用户选中的字段列表：去空白、去重、保留用户顺序；未知字段或缺失必填列返回
/// 面向当前语言环境的可读错误信息（调用方按 400 返回）。
pub fn normalize_selected_fields(
    module: AsyncImportModule,
    input: &[String],
) -> Result<Vec<String>, String> {
    let specs = field_specs(module);
    let mut cleaned: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for raw in input {
        let key = raw.trim();
        if key.is_empty() {
            continue;
        }
        if !specs.iter().any(|s| s.key == key) {
            if !unknown.iter().any(|u| u == key) {
                unknown.push(key.to_string());
            }
            continue;
        }
        if !cleaned.iter().any(|k| k == key) {
            cleaned.push(key.to_string());
        }
    }
    if !unknown.is_empty() {
        return Err(crate::tr!(
            "error.task.import_template_fields_unknown",
            fields = unknown.join(", ")
        )
        .to_string());
    }
    if cleaned.is_empty() {
        return Err(crate::tr!("error.task.import_template_fields_empty").to_string());
    }
    let missing: Vec<&str> = specs
        .iter()
        .filter(|s| s.required && !cleaned.iter().any(|k| k == s.key))
        .map(|s| s.key)
        .collect();
    if !missing.is_empty() {
        return Err(crate::tr!(
            "error.task.import_template_fields_required",
            fields = missing.join(", ")
        )
        .to_string());
    }
    Ok(cleaned)
}

/// 生成模板 xlsx 字节：`fields = None` 使用全部字段（默认顺序）；`Some` 时按用户字段子集与顺序，
/// 空列表/空白列表视作未指定（回落到全部字段），非空列表必须通过 [`normalize_selected_fields`]。
pub fn build_template(
    module: AsyncImportModule,
    locale_zh: bool,
    fields: Option<&[String]>,
) -> Result<Vec<u8>, AppError> {
    let specs = field_specs(module);
    let selected: Vec<String> = match fields {
        Some(raw) if raw.iter().any(|s| !s.trim().is_empty()) => {
            normalize_selected_fields(module, raw).map_err(|msg| AppError::bad_request(&msg))?
        }
        _ => specs.iter().map(|s| s.key.to_string()).collect(),
    };
    let columns: Vec<ImportColumn> = selected
        .iter()
        .filter_map(|key| specs.iter().find(|s| s.key == key))
        .map(|s| ImportColumn {
            header: (s.header(true), s.header(false)),
            sample: s.sample(locale_zh),
            width: s.width,
        })
        .collect();
    let sheet_name = match module {
        AsyncImportModule::User => crate::tr!("excel.sheet.user_import"),
        AsyncImportModule::Post => crate::tr!("excel.sheet.post_import"),
        AsyncImportModule::DictType => crate::tr!("excel.sheet.dict_type_import"),
        AsyncImportModule::DictData => crate::tr!("excel.sheet.dict_data_import"),
        AsyncImportModule::Dept => crate::tr!("excel.sheet.dept_import"),
        AsyncImportModule::Role => crate::tr!("excel.sheet.role_import"),
        AsyncImportModule::Config => crate::tr!("excel.sheet.config_import"),
    };
    build_import_template_bytes(&sheet_name, &columns, locale_zh)
}

/// 按模块 + 上传表头判定脱敏类型（覆盖解析器支持的中英文别名；未知表头不脱敏）。
pub fn mask_kind_for_header(module: AsyncImportModule, header: &str) -> ImportMaskKind {
    let trimmed = header.trim().trim_start_matches('\u{feff}');
    let lower = trimmed.to_lowercase();
    match module {
        AsyncImportModule::User => match trimmed {
            "手机号码" | "手机号" | "手机" => ImportMaskKind::Phone,
            "邮箱" | "电子邮箱" => ImportMaskKind::Email,
            _ => match lower.as_str() {
                "phone" | "phonenumber" | "mobile" => ImportMaskKind::Phone,
                "email" | "e-mail" => ImportMaskKind::Email,
                _ => ImportMaskKind::None,
            },
        },
        AsyncImportModule::Dept => match trimmed {
            "联系电话" | "电话" | "手机号" => ImportMaskKind::Phone,
            "邮箱" | "电子邮箱" => ImportMaskKind::Email,
            _ => match lower.as_str() {
                "phone" | "phone number" | "phonenumber" | "mobile" => ImportMaskKind::Phone,
                "email" | "e-mail" => ImportMaskKind::Email,
                _ => ImportMaskKind::None,
            },
        },
        AsyncImportModule::Config => match trimmed {
            "参数键值" | "键值" | "参数值" => ImportMaskKind::Secret,
            _ => match lower.as_str() {
                "config value" | "config_value" | "configvalue" | "parameter value"
                | "parameter_value" | "value" => ImportMaskKind::Secret,
                _ => ImportMaskKind::None,
            },
        },
        AsyncImportModule::Post
        | AsyncImportModule::DictType
        | AsyncImportModule::DictData
        | AsyncImportModule::Role => ImportMaskKind::None,
    }
}

/// 对失败报告单元格做脱敏：空白原样保留；手机号/邮箱走统一脱敏工具；参数键值整值 `***`。
pub fn mask_report_cell(module: AsyncImportModule, header: &str, value: &str) -> String {
    if value.trim().is_empty() {
        return value.to_string();
    }
    match mask_kind_for_header(module, header) {
        ImportMaskKind::None => value.to_string(),
        ImportMaskKind::Phone => crate::utils::masking::mask_phone(value),
        ImportMaskKind::Email => crate::utils::masking::mask_email(value),
        ImportMaskKind::Secret => "***".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::excel::read_xlsx_rows_limited;

    fn all_modules() -> [AsyncImportModule; 7] {
        [
            AsyncImportModule::User,
            AsyncImportModule::Post,
            AsyncImportModule::DictType,
            AsyncImportModule::DictData,
            AsyncImportModule::Dept,
            AsyncImportModule::Role,
            AsyncImportModule::Config,
        ]
    }

    #[test]
    fn every_module_has_unique_keys_and_required_fields() {
        for module in all_modules() {
            let specs = field_specs(module);
            assert!(!specs.is_empty(), "{} 模板字段不能为空", module.code());
            let mut keys: Vec<&str> = specs.iter().map(|s| s.key).collect();
            let before = keys.len();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), before, "{} 存在重复字段 key", module.code());
            assert!(
                specs.iter().any(|s| s.required),
                "{} 至少应有一个必填字段",
                module.code()
            );
            let meta = template_fields(module);
            assert_eq!(meta.module, module.code());
            assert_eq!(meta.fields.len(), specs.len());
            assert_eq!(
                meta.fields.iter().filter(|f| f.sensitive).count(),
                specs
                    .iter()
                    .filter(|s| s.mask != ImportMaskKind::None)
                    .count()
            );
        }
    }

    #[test]
    fn build_template_respects_selected_subset_and_order() {
        let fields = vec![
            "email".to_string(),
            "loginName".to_string(),
            "nickName".to_string(),
        ];
        let bytes = build_template(AsyncImportModule::User, true, Some(&fields)).expect("模板生成");
        let rows = read_xlsx_rows_limited(&bytes, 10).expect("读取模板");
        let headers = rows.first().expect("表头行");
        assert_eq!(
            headers,
            &vec![
                "邮箱".to_string(),
                "登录名称".to_string(),
                "用户姓名".to_string()
            ]
        );
        assert!(rows.get(1).is_some(), "应包含示例行");
    }

    #[test]
    fn build_template_rejects_unknown_and_missing_required_fields() {
        let unknown = build_template(
            AsyncImportModule::Post,
            true,
            Some(&["postCode".to_string(), "noSuchField".to_string()]),
        );
        let err = unknown.expect_err("未知字段应报错");
        assert!(
            err.message.contains("noSuchField")
                || err.message.contains("not supported")
                || err.message.contains("不支持")
        );

        let missing = build_template(
            AsyncImportModule::Post,
            true,
            Some(&["postCode".to_string(), "remark".to_string()]),
        );
        let err = missing.expect_err("缺少必填列应报错");
        assert!(err.message.contains("postName"));
    }

    #[test]
    fn normalize_dedupes_and_ignores_blank_items() {
        let out = normalize_selected_fields(
            AsyncImportModule::Config,
            &[
                " configKey ".to_string(),
                "".to_string(),
                "configKey".to_string(),
                "configName".to_string(),
                "configValue".to_string(),
            ],
        )
        .expect("规范字段");
        assert_eq!(out, vec!["configKey", "configName", "configValue"]);
    }

    #[test]
    fn build_template_none_keeps_all_fields_in_default_order() {
        for module in all_modules() {
            let bytes = build_template(module, true, None).expect("默认模板生成");
            let rows = read_xlsx_rows_limited(&bytes, 5).expect("读取模板");
            let headers = rows.first().expect("表头行");
            let expected: Vec<String> = field_specs(module)
                .iter()
                .map(|s| s.zh.to_string())
                .collect();
            assert_eq!(headers, &expected, "{} 默认模板列序变化", module.code());
        }
    }

    #[test]
    fn failure_report_masks_sensitive_columns_and_aliases() {
        let cases = [
            (
                AsyncImportModule::User,
                "手机号码",
                "13800138000",
                "138****8000",
            ),
            (
                AsyncImportModule::User,
                "Phone",
                "13800138000",
                "138****8000",
            ),
            (
                AsyncImportModule::User,
                "邮箱",
                "alice@example.com",
                "a****@example.com",
            ),
            (
                AsyncImportModule::Dept,
                "联系电话",
                "13800138000",
                "138****8000",
            ),
            (
                AsyncImportModule::Dept,
                "phone number",
                "13800138000",
                "138****8000",
            ),
            (
                AsyncImportModule::Dept,
                "email",
                "ops@example.com",
                "o****@example.com",
            ),
            (
                AsyncImportModule::Config,
                "参数键值",
                "super-secret-token",
                "***",
            ),
            (
                AsyncImportModule::Config,
                "Config Value",
                "another-secret",
                "***",
            ),
        ];
        for (module, header, value, expected) in cases {
            assert_eq!(
                mask_report_cell(module, header, value),
                expected,
                "{} / {} 脱敏结果不符",
                module.code(),
                header
            );
        }
        assert_eq!(
            mask_report_cell(AsyncImportModule::Config, "备注", "普通备注"),
            "普通备注"
        );
        assert_eq!(
            mask_report_cell(AsyncImportModule::User, "邮箱", "  "),
            "  "
        );
    }
}
