// stepby-axum/src/service/op_recording.rs
//! 操作录制与回放的 **采集 / 存储 / 导出** 半边（回放执行见 [`super::op_recording_replay`]）。
//!
//! ## 为什么采集放在 HTTP 边界，而不是前端埋点
//!
//! 前端埋点要"每个页面记得调用录制 SDK"——新页面、新弹窗、绕过前端的脚本调用都会漏，
//! 而漏掉的那一步在回放时表现为"后续步骤全失败"却查不出原因。HTTP 边界是**唯一所有
//! 操作都必经**的位置：一次请求的方法/路径/查询串/请求体就是这一步的全部输入。
//!
//! 代价与对策（三条，都是本模块的硬约束）：
//! 1. **请求体是流**：中间件必须在交给 handler 之前把 body 读出来再放回去，否则
//!    `Json<T>` 提取器会看到空 body。读取上限 [`MAX_CAPTURED_BODY_BYTES`]，
//!    超限只记长度不记内容（**宁可少记，不可把内存交给客户端**）。
//! 2. **凭据不得入库**：`Authorization` / `Cookie` / `X-Token` 一律不采集；回放时由
//!    执行者自己的令牌重新注入（见回放服务）。录制库里出现别人的令牌 = 一次库导出
//!    就是一次凭据泄露。
//! 3. **敏感字段必须脱敏**：密码类字段按字段名折叠成 `***`（[`redact_json_like`]）。
//!
//! ## 采集开关
//!
//! 请求头 `X-Record-Into: <recordingId>` + 权限 `tool:recording:record`。**默认关**：
//! 没有这个头时中间件只做一次 header 查找就返回，不进 body 读取路径。
//!
//! ## 回放目标不可由录制内容决定
//!
//! 步骤只存 `path`（必须以单个 `/` 开头）。绝对 URL、协议相对 URL（`//host/x`）、
//! 含 `..` 的路径**在写入侧就拒绝**，在回放侧再校验一次——两处都查的理由是：写入侧
//! 可能被历史数据或直接改库绕过，而回放侧是真正出网的那一刻（AGENTS ㉔「判据要问
//! 这一刻谁在做那件事」）。

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use chrono::NaiveDateTime;
use sea_orm::{Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::common::i18n::pick;
use crate::common::page::PageDomain;
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_op_recording::{
    ActiveModel as RecordingActiveModel, Column as RecordingColumn, Model as RecordingModel,
};
use crate::entity::sys_op_recording_step::Model as StepModel;
use crate::repository::op_recording::{OpRecordingRepository, StepSeed};
// 上限判据的单一事实源在 repository 层（写入侧事务内条件更新用同一常量）。
// service 层 re-export 仅供文案/预检引用，避免两处各持一份 200 而漂移。
pub use crate::repository::op_recording::MAX_STEPS_PER_RECORDING;
use crate::service::sys_task_service::SysTaskService;

// ==================== 硬上限 ====================

/// 单步请求体采集上限（64 KiB）。
///
/// 超限只记录长度与截断标记：把上限设成 1 MiB 会让 200 步的录制最坏占 200 MiB 库容量，
/// 而真实业务请求体（表单/JSON）绝大多数小于 8 KiB。上传类请求另有 `is_capturable`
/// 直接排除（二进制内容存进文本列既无意义也不可回放）。
pub const MAX_CAPTURED_BODY_BYTES: usize = 64 * 1024;

/// 查询串采集上限（2 KiB）——与实体列宽一致。
pub const MAX_CAPTURED_QUERY_BYTES: usize = 2048;

/// 允许回放的请求头白名单。
///
/// 只保留"影响请求语义但不承载身份"的头。`Authorization` / `Cookie` / `X-Token` /
/// `X-Api-Key` 等一律不采集：回放用的是执行者自己的令牌，录制内容不得携带任何凭据。
pub const REPLAYABLE_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "accept-language",
    "x-request-id",
    "if-match",
];

/// 采集排除的路径前缀（**都是精确前缀，不用通配**，防误伤业务写接口）。
///
/// - `/auth/`：登录/登出/刷新/验证码——含口令与一次性凭据，且回放登录没有意义。
/// - `/tool/recording`：录制自身的控制面，采集它会自我递归。
/// - `/common/upload`、`/file/`、`/system/file`：二进制上传，不可用文本回放。
/// - `/monitor/frontendError`：机器遥测通道，高频且非用户操作。
/// - `/ai/`：推理请求昂贵且不确定（同一 prompt 两次结果不同），回放不能作为回归判据。
pub const CAPTURE_EXCLUDED_PREFIXES: &[&str] = &[
    "/auth/",
    "/tool/recording",
    "/common/upload",
    "/file/",
    "/system/file",
    "/monitor/frontendError",
    "/ai/",
];

/// 敏感字段名（小写比对，全部折叠成 `***`）。
pub const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "password",
    "oldpassword",
    "newpassword",
    "confirmpassword",
    "passwd",
    "pwd",
    "secret",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "clientsecret",
    "client_secret",
    "idcard",
    "id_card",
    "bankcard",
    "bank_card",
];

// ==================== DTO ====================

/// 分页查询 DTO
#[derive(Debug, Clone, Deserialize, utoipa::IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordingQueryDto {
    #[serde(default = "crate::common::page::default_page_num")]
    pub page_num: u64,
    #[serde(default = "crate::common::page::default_page_size")]
    pub page_size: u64,
    #[serde(default)]
    pub order_by_column: Option<String>,
    #[serde(default)]
    pub is_asc: Option<String>,
    /// 名称模糊
    #[serde(default)]
    pub name: Option<String>,
    /// 状态（draft/ready/archived）
    #[serde(default)]
    pub status: Option<String>,
    /// 来源（ui/api/import）
    #[serde(default)]
    pub source: Option<String>,
}

impl From<&RecordingQueryDto> for PageDomain {
    fn from(dto: &RecordingQueryDto) -> Self {
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 新建录制 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordingCreateDto {
    /// 名称（1..=120）
    pub name: String,
    /// 说明
    #[serde(default)]
    pub description: Option<String>,
    /// 来源（缺省 ui）
    #[serde(default)]
    pub source: Option<String>,
}

/// 编辑录制 DTO
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordingUpdateDto {
    pub recording_id: i64,
    pub name: String,
    /// 说明（未传/null 保留现值；显式空串清空）
    #[serde(default)]
    pub description: Option<String>,
    /// ready / draft / archived（未传/null 保留现值）
    #[serde(default)]
    pub status: Option<String>,
}

/// 追加/修改单步 DTO（API 方式写入录制的入口）
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StepWriteDto {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query_string: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub expect_status: Option<i32>,
    /// 返回值抽取规则（`{"deptId":"data.deptId"}`），供后续步骤以 `{{deptId}}` 引用
    #[serde(default)]
    pub extract_json: Option<String>,
}

/// 录制详情（抬头 + 步骤）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordingDetailVo {
    #[serde(flatten)]
    pub recording: RecordingModel,
    pub steps: Vec<StepModel>,
}

/// 导入请求：**与 `/export?format=json` 的输出同一形状**（可直接把导出的文件喂回来）。
///
/// 导入端的字段全部可选：导出的 JSON 里 `name`/`description` 可能是 null，`headers` /
/// `extractJson` 可能缺席（b147 的导出就没写这两个字段，历史导出件仍应能导入）。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordingImportDto {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub steps: Vec<ImportStepDto>,
}

/// 导入的一步（字段名与导出 JSON 逐字对齐）。
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportStepDto {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub query_string: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    /// 允许回放的请求头子集（凭据类会在归一化时被白名单滤掉）
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    /// 返回值抽取规则：导出件是 JSON 对象（`{"deptId":"data.deptId"}`），
    /// 也接受字符串形态（手写脚本 / 老数据里常见），两种都在归一化时收敛成同一份文本。
    #[serde(default)]
    pub extract_json: Option<serde_json::Value>,
    #[serde(default)]
    pub expect_status: Option<i32>,
    #[serde(default)]
    pub note: Option<String>,
}

/// 导出格式
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptFormat {
    /// bash + curl，可直接 `sh run.sh`
    Curl,
    /// `.http`（VS Code REST Client / JetBrains HTTP Client）
    Http,
    /// 结构化 JSON（本服务 `/tool/recording/{id}/replay` 可直接吃）
    Json,
}

impl ScriptFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "curl" | "bash" | "sh" => Some(Self::Curl),
            "http" => Some(Self::Http),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Curl => "sh",
            Self::Http => "http",
            Self::Json => "json",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Curl => "text/x-shellscript; charset=utf-8",
            Self::Http => "text/plain; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
        }
    }
}

/// 采集判定（**三态**，不是布尔）。
///
/// 布尔会强迫调用方把"不是写操作"与"这个路径被排除"折成同一个 false，于是
/// `/metrics` 上只有一个 `skipped` 数字，排查时无法回答"我这次操作为什么没被录进去"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureDecision {
    /// 采集
    Capture,
    /// 不采集：非写方法（GET/HEAD/OPTIONS）
    NotMutating,
    /// 不采集：路径在排除清单内（登录/上传/遥测/录制自身…）
    Excluded(&'static str),
    /// 不采集：路径形状非法（空/不以单斜杠开头/含 `..`/绝对 URL）
    BadPath,
    /// 不采集：该录制已达步数上限
    Full,
}

impl CaptureDecision {
    /// 指标标签值（与 `/metrics` 的 outcome 口径一一对应）
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Capture => "recorded",
            Self::NotMutating => "not_mutating",
            Self::Excluded(_) => "excluded",
            Self::BadPath => "bad_path",
            Self::Full => "full",
        }
    }
}

// ==================== 纯函数（可证伪判据的落点）====================

/// 路径形状校验：**只接受单斜杠开头的站内路径**。
///
/// 拒绝的形态各自对应一种真实风险：
/// - 绝对 URL（`http://…`）⇒ 回放变成 SSRF；
/// - 协议相对（`//host/x`）⇒ 浏览器语义里就是跨站，出网目标随之可控；
/// - `..` 段 ⇒ 规范化后可能逃出预期前缀。
pub fn validate_step_path(path: &str) -> Result<(), &'static str> {
    let p = path.trim();
    if p.is_empty() {
        return Err("路径不能为空");
    }
    if p.chars().count() > 512 {
        return Err("路径过长（上限 512 字符）");
    }
    if !p.starts_with('/') {
        return Err("路径必须以 / 开头（只接受站内相对路径）");
    }
    if p.starts_with("//") {
        return Err("路径不得以 // 开头（协议相对 URL 会把回放变成出站请求）");
    }
    if p.split('/').any(|seg| seg == "..") {
        return Err("路径不得包含 .. 段");
    }
    if p.contains('\\') {
        return Err("路径不得包含反斜杠");
    }
    Ok(())
}

/// 采集判定（纯函数）。
pub fn decide_capture(method: &str, path: &str, current_steps: i32) -> CaptureDecision {
    let m = method.trim().to_ascii_uppercase();
    if !matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        return CaptureDecision::NotMutating;
    }
    if validate_step_path(path).is_err() {
        return CaptureDecision::BadPath;
    }
    // 查询串不参与排除判定：按 path 比前缀（`/auth/login?x=1` 的 path 是 `/auth/login`）
    for prefix in CAPTURE_EXCLUDED_PREFIXES {
        if path.starts_with(prefix) {
            return CaptureDecision::Excluded(prefix);
        }
    }
    if current_steps >= MAX_STEPS_PER_RECORDING {
        return CaptureDecision::Full;
    }
    CaptureDecision::Capture
}

/// 请求头筛选：只留白名单，且同名只留第一条（大小写无关）。
///
/// 返回 `BTreeMap` 的理由是**输出稳定**：同样的请求两次采集必须得到逐字节相同的
/// `headers_json`，否则"这段录制改过没有"这个问题在 diff 里永远为真。
pub fn filter_headers(headers: impl Iterator<Item = (String, String)>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let lower = k.trim().to_ascii_lowercase();
        if !REPLAYABLE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        // 只保留第一条：多值头（如重复的 Accept）在回放侧没有语义收益
        out.entry(lower).or_insert_with(|| v);
    }
    out
}

/// 字段名是否敏感（大小写无关，忽略 `_` 与 `-`）。
pub fn is_sensitive_field(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    let matched = |candidate: &str| {
        SENSITIVE_FIELD_NAMES
            .iter()
            .any(|s| s.replace(['_', '-'], "") == candidate)
    };
    if matched(&normalized) {
        return true;
    }
    // 自定义头形态：`X-API-KEY` / `X-Token` 归一后是 `xapikey` / `xtoken`，
    // 与登记名差一个 `x` 前缀。只在这一种形态上放宽（剥掉 `x` 后仍需**完全相等**），
    // 不能改成 `contains`——那会把 `tokenCount`、`passwordHint` 这类业务字段一起折叠，
    // 变成"脱敏把正常数据吃了"的反向故障。
    normalized
        .strip_prefix('x')
        .is_some_and(|rest| !rest.is_empty() && matched(rest))
}

/// JSON 风格请求体的敏感字段折叠。
///
/// 实现成**字符级扫描**而不是先 `serde_json::from_str` 再序列化，理由有三：
/// 1. 请求体可能不是合法 JSON（表单、混合内容），解析失败就整段不脱敏 = 密码入库；
/// 2. 反序列化再序列化会改变字段顺序与数字格式，"录制内容是否变化"失去可比性；
/// 3. 本函数是纯字符串变换，可被单测逐形态钉住。
///
/// 覆盖三种常见形态：`"password":"x"`、`password=x`、`"password": 123`。
pub fn redact_json_like(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let bytes: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        // 只在"键的起始位置"尝试匹配：前一个非空白字符是 { , 或行首，或 & 分隔
        let at_key_start = {
            let mut j = i;
            while j > 0 && bytes[j - 1].is_whitespace() {
                j -= 1;
            }
            j == 0 || matches!(bytes[j - 1], '{' | ',' | '&' | ';')
        };
        if at_key_start && (c == '"' || c.is_ascii_alphabetic() || c == '_') {
            // 取键名
            let quote = c == '"';
            let mut k = if quote { i + 1 } else { i };
            let key_start = k;
            while k < bytes.len()
                && (bytes[k].is_alphanumeric() || bytes[k] == '_' || bytes[k] == '-')
            {
                k += 1;
            }
            let key: String = bytes[key_start..k].iter().collect();
            // 找键后的分隔符（: 或 =）
            let mut s = k;
            if quote && s < bytes.len() && bytes[s] == '"' {
                s += 1;
            }
            while s < bytes.len() && bytes[s].is_whitespace() {
                s += 1;
            }
            let sep = if s < bytes.len() && (bytes[s] == ':' || bytes[s] == '=') {
                Some(bytes[s])
            } else {
                None
            };
            // 只有"敏感键 + 后面真有分隔符"才需要吞掉值：其它情形按键原文复制
            if let Some(sep) = sep.filter(|_| is_sensitive_field(&key)) {
                // 复制 "key" + sep + 空白
                out.extend(bytes[i..=s].iter());
                let mut v = s + 1;
                while v < bytes.len() && bytes[v].is_whitespace() {
                    out.push(bytes[v]);
                    v += 1;
                }
                // 吃掉值（字符串到闭合引号；裸值到分隔符）
                if v < bytes.len() && bytes[v] == '"' {
                    v += 1;
                    while v < bytes.len() && bytes[v] != '"' {
                        if bytes[v] == '\\' {
                            v += 1;
                        }
                        v += 1;
                    }
                    v = (v + 1).min(bytes.len());
                } else {
                    while v < bytes.len() && !matches!(bytes[v], ',' | '}' | '&' | ';') {
                        v += 1;
                    }
                }
                out.push_str("\"***\"");
                let _ = sep;
                i = v;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// 查询串脱敏：`a=1&password=x` → `a=1&password=***`。
pub fn redact_query(query: &str) -> String {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_sensitive_field(k) => format!("{k}=***"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// 按字节上限截断（**按字符边界**，不切坏 UTF-8）。
///
/// 返回 `(截断后文本, 是否截断)`。调用方必须把"截断了"记进正文（[`truncate_body`]），
/// 否则回放时发出去的是半截 JSON——比不录更坏，因为它看起来是完整的一步。
pub fn truncate_bytes(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

/// 截断请求体并追加显式标记。
pub fn truncate_body(text: &str) -> (String, bool) {
    let (cut, truncated) = truncate_bytes(text, MAX_CAPTURED_BODY_BYTES);
    if truncated {
        (
            format!(
                "{cut}\n/* [stepby] 请求体超过 {MAX_CAPTURED_BODY_BYTES} 字节已截断，回放时该步不可直接使用 */"
            ),
            true,
        )
    } else {
        (cut, false)
    }
}

/// `{{name}}` 变量替换。
///
/// 缺变量时返回**具体是哪个变量**的错误：回放的失败原因必须能指到"哪一步缺哪个值"，
/// 否则使用者只能拿到一句"回放失败"。
pub fn substitute_vars(template: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            // 未闭合：原样保留（不制造新的失败模式）
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = after[..end].trim();
        match vars.get(name) {
            Some(v) => out.push_str(v),
            None => return Err(format!("缺少变量 {{{{{name}}}}}")),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// 从响应体里按点路径取值（用于把上一步的返回值喂给下一步）。
///
/// 支持 `data.rows.0.id` 这种形态。**只支持对象键与数组下标**，不实现完整 JSONPath：
/// 一个能被三条断言钉住的最小实现，好过一个"看起来支持一切"却没人能验证的解析器。
pub fn extract_json_path(body: &str, path: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut cur = &value;
    for seg in path.split('.') {
        if seg.is_empty() {
            return None;
        }
        if let Ok(idx) = seg.parse::<usize>() {
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(seg)?;
        }
    }
    Some(match cur {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

/// 归一化"返回值抽取规则"：`{"变量名":"点路径"}`。
///
/// 校验三条（都是回放期**无法补救**的形态，只能在写入侧挡）：
/// 1. 必须是 JSON 对象，值必须是字符串；
/// 2. 变量名只能由字母/数字/下划线组成（它要能出现在 `{{name}}` 里）；
/// 3. 点路径的每一段只能是非空字母/数字/下划线（不允许 `$`、`[]`、`..`）。
///
/// 输出按变量名排序：同样的规则两次保存必须得到逐字节相同的字符串，
/// 否则"这段录制改过没有"在 diff 里永远为真。
pub fn normalize_extract_rules(raw: &str) -> Result<String, ServiceError> {
    let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        ServiceError::bad_request(&format!(
            "{}: {e}",
            pick("抽取规则不是合法 JSON", "Extract rules must be valid JSON")
        ))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        ServiceError::bad_request(pick(
            "抽取规则必须是 {\"变量名\":\"点路径\"} 形态的对象",
            "Extract rules must be an object of {\"var\":\"dot.path\"}",
        ))
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let key = k.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ServiceError::bad_request(&format!(
                "{}: {k}",
                pick(
                    "变量名只能包含字母/数字/下划线",
                    "Variable names may only contain letters, digits and underscores"
                )
            )));
        }
        let Some(path) = v.as_str() else {
            return Err(ServiceError::bad_request(pick(
                "抽取路径必须是字符串",
                "Extract paths must be strings",
            )));
        };
        let path = path.trim();
        if path.is_empty()
            || !path.split('.').all(|seg| {
                !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        {
            return Err(ServiceError::bad_request(&format!(
                "{}: {path}",
                pick(
                    "点路径的每一段只能是非空字母/数字/下划线（如 data.rows.0.id）",
                    "Each dot-path segment must be non-empty alphanumerics (e.g. data.rows.0.id)"
                )
            )));
        }
        out.insert(key.to_string(), path.to_string());
    }
    serde_json::to_string(&out).map_err(|e| ServiceError::internal(&e.to_string()))
}

/// 解析抽取规则（回放侧调用，输入已由 [`normalize_extract_rules`] 归一）。
pub fn parse_extract_rules(raw: &str) -> BTreeMap<String, String> {
    serde_json::from_str::<BTreeMap<String, String>>(raw).unwrap_or_default()
}

/// 单步写入的**归一化输入**：追加 / 就地改 / 导入三条路径共用同一份。
///
/// 为什么要有这一层：三条路径各写一遍校验，必然出现"界面上能存、导入存不进"或
/// "导入存进了但回放时才报路径非法"这类分歧（AGENTS ㉘「同一件事只写一次」）。
/// 差别只在**继承什么**：追加没有可继承的 `content_type`，就地改要继承原值（否则
/// 把表单体的 `application/x-www-form-urlencoded` 静默改写成 JSON），导入则显式携带。
pub struct StepInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query_string: Option<&'a str>,
    pub body: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub headers: Option<&'a BTreeMap<String, String>>,
    pub extract_json: Option<&'a str>,
    pub expect_status: Option<i32>,
    pub note: Option<&'a str>,
}

/// 归一化一步：校验 + 脱敏 + 截断，产出可入库的 [`StepSeed`]。
pub fn normalize_step(input: StepInput<'_>) -> Result<StepSeed, ServiceError> {
    let method = input.method.trim().to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) {
        return Err(ServiceError::bad_request(pick(
            "不支持的 HTTP 方法",
            "Unsupported HTTP method",
        )));
    }
    validate_step_path(input.path).map_err(ServiceError::bad_request)?;

    let query_string = input
        .query_string
        .map(|q| redact_query(q.trim_start_matches('?')))
        .filter(|q| !q.is_empty())
        .map(|q| truncate_bytes(&q, MAX_CAPTURED_QUERY_BYTES).0);
    let body = input.body.filter(|b| !b.is_empty()).map(|b| {
        let redacted = redact_json_like(b);
        truncate_body(&redacted).0
    });

    // 期望状态码：None = 只要求 2xx/3xx；填了就必须是合法 HTTP 状态码区间。
    // 不校验的后果是"期望 999"永远对不上，回放每一步都判失败却看不出原因。
    if let Some(code) = input.expect_status
        && !(100..=599).contains(&code)
    {
        return Err(ServiceError::bad_request(pick(
            "期望状态码必须在 100~599 之间",
            "Expected status code must be within 100..=599",
        )));
    }

    let content_type = input
        .content_type
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| truncate_bytes(c, 200).0)
        .or_else(|| body.as_ref().map(|_| "application/json".to_string()));

    // 请求头走可回放白名单：凭据类（Authorization/Cookie/…）与临时头（Content-Length/…）
    // 在采集侧本就不收，这里再过滤一次——导入的是**外部快照**，不能假定它守规矩。
    let headers_json = input.headers.and_then(|h| {
        let filtered = filter_headers(h.iter().map(|(k, v)| (k.clone(), v.clone())));
        if filtered.is_empty() {
            None
        } else {
            crate::common::json_text::to_json_text_opt(&filtered, "recording_header_import")
        }
    });

    let extract_json = match input.extract_json.filter(|e| !e.trim().is_empty()) {
        Some(raw) => Some(normalize_extract_rules(raw)?),
        None => None,
    };

    Ok(StepSeed {
        method,
        path: input.path.trim().to_string(),
        query_string,
        content_type,
        body,
        headers_json,
        extract_json,
        expect_status: input.expect_status,
        note: input.note.map(|n| truncate_bytes(n.trim(), 200).0),
    })
}

/// 生成可执行脚本。
///
/// 三种格式共用一个**单一事实源**（同一份 `steps`），差别只在序列化外壳：
/// 各自写一遍循环必然漂（AGENTS ㉘）。
pub fn build_script(
    format: ScriptFormat,
    recording: &RecordingModel,
    steps: &[StepModel],
    base_url: &str,
) -> Result<String, ServiceError> {
    let base = base_url.trim_end_matches('/');
    match format {
        ScriptFormat::Curl => {
            let mut s = String::new();
            s.push_str("#!/usr/bin/env bash\n");
            s.push_str("# 由 Stepby 操作录制导出——按录制顺序重放这段业务流程\n");
            s.push_str(&format!(
                "# 录制：{}（{} 步）\n",
                strip_control(&recording.name),
                steps.len()
            ));
            s.push_str("# 用法：STEPBY_TOKEN=<你的令牌> [STEPBY_BASE=...] sh this.sh\n");
            s.push_str("set -euo pipefail\n");
            // 默认值用单引号包裹：环境变量仍可覆盖，但 base 本身不再参与展开
            // （配置里的地址带 `$`/`"` 时旧写法会把脚本拼坏）。
            s.push_str("BASE=${STEPBY_BASE:-");
            s.push_str(&shell_single_quote(base));
            s.push_str("}\n");
            s.push_str("TOKEN=\"${STEPBY_TOKEN:?请先设置 STEPBY_TOKEN}\"\n");
            s.push_str("AUTH=(-H \"Authorization: Bearer $TOKEN\")\n\n");
            for st in steps {
                let url = step_url(base, st);
                s.push_str(&format!(
                    "# ---- 第 {} 步{} ----\n",
                    st.seq,
                    st.note
                        .as_ref()
                        .map(|n| format!("：{}", strip_control(n)))
                        .unwrap_or_default()
                ));
                s.push_str("curl -sS -X ");
                s.push_str(&st.method);
                // 路径与查询串是**数据**，必须整段落在单引号里。
                //
                // 旧实现写成 `"$BASE{path}?{query}"`：双引号内 `$(...)` 与反引号会被展开，
                // 而 `validate_step_path` 并不拒绝 `$` / 反引号 / `"`（它只管空、超长、`..`、
                // 反斜杠、协议相对 URL），查询串更是原样入库的红脱敏结果。于是一份导入的
                // 快照（或采集到的一条带 `$(...)` 的 URL）就能让运维执行导出脚本时跑任意命令。
                // 改成 `"$BASE"'<literal>'`：BASE 仍然展开变量，路径部分是纯字面量。
                s.push_str(" \"$BASE\"");
                s.push_str(&shell_single_quote(url.trim_start_matches(base)));
                s.push_str(" \"${AUTH[@]}\"");
                if let Some(ct) = st.content_type.as_deref().filter(|c| !c.is_empty()) {
                    // 头值同样走单引号：旧实现把它塞进手写的 `'...'` 里，值里一个 `'` 就击穿。
                    s.push_str(" -H ");
                    s.push_str(&shell_single_quote(&format!(
                        "Content-Type: {}",
                        strip_control(ct)
                    )));
                }
                s.push_str(&expect_suffix(st));
                if let Some(body) = st.body.as_deref().filter(|b| !b.is_empty()) {
                    s.push_str(&format!(" --data-binary {}", shell_single_quote(body)));
                }
                s.push('\n');
            }
            Ok(s)
        }
        ScriptFormat::Http => {
            let mut s = String::new();
            s.push_str(&format!("# 录制：{}\n", strip_control(&recording.name)));
            // .http 变量引用语法是 {{name}}，定义语法是 @name = value
            // （JetBrains HTTP Client 与 VS Code REST Client 一致）；写成 {name} 不会被解析。
            s.push_str("# 变量：把 @token 换成你自己的访问令牌，脚本不内联任何真实凭据\n");
            s.push_str(&format!("@base = {base}\n"));
            s.push_str("@token = <在此粘贴你的访问令牌>\n\n");
            for st in steps {
                s.push_str("###\n");
                s.push_str(&format!(
                    "### 第 {} 步{}\n",
                    st.seq,
                    st.note
                        .as_ref()
                        .map(|n| format!("：{}", strip_control(n)))
                        .unwrap_or_default()
                ));
                s.push_str(&format!(
                    "{} {{{{base}}}}{}\n",
                    st.method,
                    step_path_with_query(st)
                ));
                s.push_str("Authorization: Bearer {{token}}\n");
                if let Some(ct) = st.content_type.as_deref().filter(|c| !c.is_empty()) {
                    s.push_str(&format!("Content-Type: {}\n", strip_control(ct)));
                }
                if let Some(body) = st.body.as_deref().filter(|b| !b.is_empty()) {
                    s.push('\n');
                    s.push_str(body);
                    s.push('\n');
                }
                s.push('\n');
            }
            Ok(s)
        }
        ScriptFormat::Json => {
            let steps_json: Vec<serde_json::Value> = steps
                .iter()
                .map(|st| {
                    serde_json::json!({
                        "seq": st.seq,
                        "method": st.method,
                        "path": st.path,
                        "queryString": st.query_string,
                        "contentType": st.content_type,
                        "body": st.body,
                        // 导出必须是**完整快照**：漏掉 headers / extractJson 时"导出→导入"
                        // 会在变量链上断掉——第二步引用的 {{var}} 没有抽取来源，回放必失败，
                        // 而文件本身看起来是完整的（b148 实测的缺口）。
                        // 两者都以 JSON 对象导出（人可读），导入侧同时接受对象与字符串两种形态。
                        "headers": st.headers_json.as_deref()
                            .and_then(|h| serde_json::from_str::<serde_json::Value>(h).ok()),
                        "extractJson": st.extract_json.as_deref()
                            .and_then(|e| serde_json::from_str::<serde_json::Value>(e).ok()),
                        "expectStatus": st.expect_status,
                        "note": st.note,
                    })
                })
                .collect();
            // 导出件是"导出 → 导入 → 真跑"这条链的**输入**：交 `{}` 会被导入侧读成"这份
            // 快照本来就没有步骤"，于是文件看起来完整、重放零步骤，而界面写着导出成功
            // （b148 实测过的同一族）。这一支不降级。
            let snapshot = serde_json::json!({
                "name": recording.name,
                "description": recording.description,
                "baseUrl": base,
                "steps": steps_json,
            });
            crate::common::json_text::to_pretty_json_text_opt(&snapshot, "recording_export_json")
                .map_or_else(
                    // 留痕由通道做（站点 `recording_export_json`），这里只决定"对外说什么话"：
                    // 没有这份导出件，比交一份空的导出件诚实。
                    || {
                        Err(ServiceError::internal(&crate::tr!(
                            "error.common.process_failed"
                        )))
                    },
                    Ok,
                )
        }
    }
}

fn step_url(base: &str, st: &StepModel) -> String {
    let mut u = format!("{base}{}", st.path);
    if let Some(q) = st.query_string.as_deref().filter(|q| !q.is_empty()) {
        u.push('?');
        u.push_str(q);
    }
    u
}

fn step_path_with_query(st: &StepModel) -> String {
    match st.query_string.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => format!("{}?{}", st.path, q),
        None => st.path.clone(),
    }
}

fn expect_suffix(st: &StepModel) -> String {
    match st.expect_status {
        Some(code) => format!(" \\\n  -w '\\n[stepby] 期望状态码 {code}，实际 %{{http_code}}\\n'",),
        None => String::new(),
    }
}

/// POSIX shell 单引号转义（`'` → `'\''`）。
fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// 把控制字符（尤其 `\r` / `\n`）折成空格，供**注释行**与单行头值使用。
///
/// 为什么必须有：导出件是给运维 `sh this.sh` 直接跑的。`# 录制：{name}` 里若 name 带换行，
/// 注释到换行处就结束了，**后面那段用户输入变成一条真的 shell 语句**；同理 step.note。
/// 这不是假设——录制名与备注都是自由文本，导入的快照更是外部文件。
fn strip_control(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

// ==================== Service ====================

pub struct OpRecordingService {
    repo: OpRecordingRepository,
    task_service: SysTaskService,
}

impl OpRecordingService {
    pub fn new(db: sea_orm::DatabaseConnection) -> Self {
        Self {
            repo: OpRecordingRepository::new(db.clone()),
            task_service: SysTaskService::new(db),
        }
    }

    pub fn repo(&self) -> &OpRecordingRepository {
        &self.repo
    }

    pub fn task_service(&self) -> &SysTaskService {
        &self.task_service
    }

    // ---------- 抬头 ----------

    pub async fn page(
        &self,
        dto: RecordingQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<RecordingModel>, u64), ServiceError> {
        let page: PageDomain = (&dto).into();
        let sort = match page.order_by_column.as_deref() {
            Some(col) => {
                let column = match sort::camel_to_snake(col).as_str() {
                    "recording_id" => Some(RecordingColumn::RecordingId),
                    "name" => Some(RecordingColumn::Name),
                    "status" => Some(RecordingColumn::Status),
                    "source" => Some(RecordingColumn::Source),
                    "step_count" => Some(RecordingColumn::StepCount),
                    "last_run_time" => Some(RecordingColumn::LastRunTime),
                    "create_time" => Some(RecordingColumn::CreateTime),
                    "update_time" => Some(RecordingColumn::UpdateTime),
                    _ => None,
                };
                column.map(|c| SortOrder::new(c, sort::parse_direction(page.is_asc.as_deref())))
            }
            None => None,
        };
        Ok(self
            .repo
            .find_page_filtered(
                page.offset(),
                page.limit(),
                dto.name.as_deref().filter(|s| !s.is_empty()),
                dto.status.as_deref().filter(|s| !s.is_empty()),
                dto.source.as_deref().filter(|s| !s.is_empty()),
                tenant_scope,
                sort,
            )
            .await?)
    }

    /// 详情：抬头 + 步骤（**两条查询都按租户收敛**，不是只查抬头再无条件取步）。
    pub async fn detail(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<RecordingDetailVo, ServiceError> {
        let recording = self
            .repo
            .find_by_id(recording_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t))
            .ok_or_else(|| ServiceError::not_found(pick("录制不存在", "Recording not found")))?;
        let steps = self.repo.steps_of(recording_id).await?;
        // 步骤表自带 tenant_id：逐行再收敛一次（防历史数据跨租户串号）
        let steps = steps
            .into_iter()
            .filter(|s| tenant_scope.is_none_or(|t| s.tenant_id == t))
            .collect();
        Ok(RecordingDetailVo { recording, steps })
    }

    pub async fn create(
        &self,
        dto: RecordingCreateDto,
        tenant_id: i64,
        owner_id: Option<i64>,
        owner_name: &str,
    ) -> Result<RecordingModel, ServiceError> {
        let name = dto.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(ServiceError::bad_request(pick(
                "录制名称长度必须在 1~120 之间",
                "Recording name length must be 1..=120",
            )));
        }
        validate_description(dto.description.as_ref())?;
        let source = match dto.source.as_deref().unwrap_or("ui") {
            s @ ("ui" | "api" | "import") => s.to_string(),
            other => {
                return Err(ServiceError::bad_request(&format!(
                    "{}: {other}",
                    pick("不支持的来源", "Unsupported source")
                )));
            }
        };
        let now = crate::common::datetime::now_naive();
        // b469：录制脚本抬头是**治理面**——它会被"录制命令"拿去驱动真实 UI 操作，
        // 改一行等于换掉一段能被重放的自动化能力。但与 `mark_run`（回放结论）
        // 必须按通道分开：那条每次回放都写，留痕只会用流水淹没真实信号。
        let txn = self.repo.db().begin().await?;
        let model = self
            .repo
            .insert_conn(
                &txn,
                RecordingActiveModel {
                    tenant_id: Set(tenant_id),
                    name: Set(name.to_string()),
                    description: Set(dto
                        .description
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty())),
                    source: Set(source),
                    status: Set("ready".to_string()),
                    step_count: Set(0),
                    last_run_status: Set(None),
                    last_run_time: Set(None),
                    owner_id: Set(owner_id),
                    owner_name: Set(Some(owner_name.to_string())),
                    create_time: Set(Some(now)),
                    update_time: Set(Some(now)),
                    ..Default::default()
                },
            )
            .await?;
        crate::service::sys_audit_change_service::audit_insert(
            &txn,
            "sys_op_recording",
            &model.recording_id.to_string(),
            &model,
            owner_id,
            Some(owner_name),
        )
        .await?;
        txn.commit().await?;
        Ok(model)
    }

    /// b474：`operator_user_id` / `operator_name` 为真实操作人。此前该入口传 `None/None`，
    /// 而同文件 `create` 用 `Some(owner_id), Some(owner_name)` —— 口径自相矛盾：
    /// 录制改名/改状态是人工治理动作，留痕必须答得出"谁改的"。
    pub async fn update(
        &self,
        dto: RecordingUpdateDto,
        tenant_scope: Option<i64>,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<u64, ServiceError> {
        let name = dto.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(ServiceError::bad_request(pick(
                "录制名称长度必须在 1~120 之间",
                "Recording name length must be 1..=120",
            )));
        }
        validate_description(dto.description.as_ref())?;
        let requested_status = match dto.status.as_deref() {
            Some(s @ ("draft" | "ready" | "archived")) => Some(s.to_string()),
            Some(other) => {
                return Err(ServiceError::bad_request(&format!(
                    "{}: {other}",
                    pick("不支持的状态", "Unsupported status")
                )));
            }
            None => None,
        };
        let now = crate::common::datetime::now_naive();
        // b469：before 必须在事务内重读——事务外读到的行与将要改到的行可能不同版本。
        let txn = self.repo.db().begin().await?;
        let before = self
            .repo
            .find_by_id_conn(&txn, dto.recording_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t));
        let Some(before) = before else {
            txn.rollback().await?;
            return Err(ServiceError::not_found(pick(
                "录制不存在或无权修改",
                "Recording not found or not editable",
            )));
        };
        // b561：编辑是部分更新——未传 status 必须保留原状态（否则改名会把已归档录制
        // 静默重置为 ready）；未传 description 保留原说明，显式空串才清空。
        let status = requested_status.unwrap_or_else(|| before.status.clone());
        let description = match dto.description.as_ref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => before.description.clone(),
        };
        let affected = self
            .repo
            .touch_meta_conn(
                &txn,
                dto.recording_id,
                tenant_scope,
                name.to_string(),
                description,
                status,
                now,
            )
            .await?;
        if affected == 0 {
            txn.rollback().await?;
            // 0 行 = 不存在或无权限 ⇒ 什么都没改，不产生审计记录
            return Err(ServiceError::not_found(pick(
                "录制不存在或无权修改",
                "Recording not found or not editable",
            )));
        }
        // b474：**不得用 before 冒充 after**。
        //
        // 原实现 `.unwrap_or_else(|| before.clone())`：`touch_meta_conn` 已 affected==1
        // 的前提下重读为空（并发删除 / 可见性变化），会落一条 "before == after" 的审计，
        // 等于告诉取证者"这次改了什么都没变"——比缺记录更难排查。
        // 与同文件"before 必须在事务内重读"同一条纪律：after 必须来自真实重读。
        //
        // 重读为空 ⇒ 行在本事务提交前就被删掉（同一事务内不会，故只可能是隔离级/驱动
        // 异常）。此时**不写 UPDATE 审计**（写一条假 after 比不写更坏），留 WARN 点名。
        match self.repo.find_by_id_conn(&txn, dto.recording_id).await? {
            Some(after) => {
                crate::service::sys_audit_change_service::audit_update(
                    &txn,
                    "sys_op_recording",
                    &dto.recording_id.to_string(),
                    &before,
                    &after,
                    operator_user_id,
                    Some(operator_name),
                )
                .await?;
            }
            None => {
                tracing::warn!(
                    recording_id = dto.recording_id,
                    "录制元信息更新后重读为空（affected==1 但读不到行）：不写 UPDATE 审计，避免 before==after 的假留痕"
                );
            }
        }
        txn.commit().await?;
        Ok(affected)
    }

    /// 批量删除。
    ///
    /// **先把请求集收敛成授权集再删子表**：直接 `purge_children(请求 ids)` 会让一次越权
    /// 删除把他租户的步骤/运行记录清掉（b74 B5 实证的同族形态）。
    /// b474：`operator_user_id` / `operator_name` 为真实操作人（此前传 `None/None`）。
    pub async fn delete(
        &self,
        ids: &[i64],
        tenant_scope: Option<i64>,
        operator_user_id: Option<i64>,
        operator_name: &str,
    ) -> Result<u64, ServiceError> {
        let authorized = self.repo.existing_ids(ids, tenant_scope).await?;
        if authorized.is_empty() {
            return Ok(0);
        }
        let authorized: Vec<i64> = authorized.into_iter().collect();
        // b284：步骤 / 运行记录 / 抬头三条 DELETE 同一事务。原实现各自 autocommit，
        // 中途失败留下"抬头还在、步骤与运行记录已删"的空心录制：列表显示 step_count
        // 步、详情 0 步、导出与回放 400，派生列与新事实不一致；重试才能收敛。
        let txn = self.repo.db().begin().await?;
        // b469：删之前的行是 before 快照的唯一来源——删完再查查不到。
        // 只对**授权集**（= 真的要删的那些）留痕：越权 id 被 `existing_ids` 过滤掉了，
        // 它们既没被删、也不该出现在审计里（否则审计会谎报"删过这行"）。
        let mut befores = Vec::with_capacity(authorized.len());
        for id in &authorized {
            if let Some(row) = self.repo.find_by_id_conn(&txn, *id).await? {
                befores.push(row);
            }
        }
        self.repo.purge_children_conn(&txn, &authorized).await?;
        let removed = self
            .repo
            .delete_by_ids_conn(&txn, &authorized, tenant_scope)
            .await?;
        for row in &befores {
            crate::service::sys_audit_change_service::audit_delete(
                &txn,
                "sys_op_recording",
                &row.recording_id.to_string(),
                row,
                operator_user_id,
                Some(operator_name),
            )
            .await?;
        }
        txn.commit().await?;
        Ok(removed)
    }

    // ---------- 步骤 ----------

    pub async fn append_step(
        &self,
        recording_id: i64,
        tenant_id: i64,
        tenant_scope: Option<i64>,
        dto: StepWriteDto,
        now: NaiveDateTime,
    ) -> Result<StepModel, ServiceError> {
        let recording = self
            .repo
            .find_by_id(recording_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t))
            .ok_or_else(|| ServiceError::not_found(pick("录制不存在", "Recording not found")))?;
        if recording.status == "archived" {
            return Err(ServiceError::bad_request(pick(
                "已归档的录制不可再追加步骤",
                "Archived recordings cannot accept new steps",
            )));
        }
        if recording.step_count >= MAX_STEPS_PER_RECORDING {
            return Err(ServiceError::bad_request(&format!(
                "{} ({MAX_STEPS_PER_RECORDING})",
                pick("该录制步骤数已达上限", "Recording reached the step limit")
            )));
        }
        let seed = normalize_step(StepInput {
            method: &dto.method,
            path: &dto.path,
            query_string: dto.query_string.as_deref(),
            body: dto.body.as_deref(),
            content_type: None,
            headers: None,
            extract_json: dto.extract_json.as_deref(),
            expect_status: dto.expect_status,
            note: dto.note.as_deref(),
        })?;
        // repo 事务内的条件更新是上限/归档的权威判据（覆盖并发旧快照）。
        // 这里把它的标记错误翻成 400；前置 `step_count >= MAX` 仅是 UX 快速失败。
        let (model, _seq) = self
            .repo
            .append_step(recording_id, tenant_id, seed, now)
            .await
            .map_err(|e| {
                if crate::repository::op_recording::is_step_limit_error(&e) {
                    ServiceError::bad_request(&format!(
                        "{} ({MAX_STEPS_PER_RECORDING})",
                        pick("该录制步骤数已达上限", "Recording reached the step limit")
                    ))
                } else {
                    e.into()
                }
            })?;
        Ok(model)
    }

    /// 就地改一步（`seq` / `headers_json` 不变，理由见仓储层同名方法文档）。
    ///
    /// `content_type` 继承原值：界面能改的只有"方法/路径/查询串/请求体/抽取规则/期望码/备注"，
    /// 表单体的 `x-www-form-urlencoded` 不能被一次编辑静默改写成 JSON。
    pub async fn update_step(
        &self,
        recording_id: i64,
        step_id: i64,
        tenant_scope: Option<i64>,
        dto: StepWriteDto,
        now: NaiveDateTime,
    ) -> Result<StepModel, ServiceError> {
        let recording = self
            .repo
            .find_by_id(recording_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t))
            .ok_or_else(|| ServiceError::not_found(pick("录制不存在", "Recording not found")))?;
        if recording.status == "archived" {
            return Err(ServiceError::bad_request(pick(
                "已归档的录制不可修改步骤",
                "Archived recordings cannot be edited",
            )));
        }
        let existing = self
            .repo
            .find_step(step_id)
            .await?
            .filter(|s| s.recording_id == recording_id)
            .filter(|s| tenant_scope.is_none_or(|t| s.tenant_id == t))
            .ok_or_else(|| ServiceError::not_found(pick("步骤不存在", "Step not found")))?;

        let seed = normalize_step(StepInput {
            method: &dto.method,
            path: &dto.path,
            query_string: dto.query_string.as_deref(),
            body: dto.body.as_deref(),
            content_type: existing.content_type.as_deref(),
            headers: None,
            extract_json: dto.extract_json.as_deref(),
            expect_status: dto.expect_status,
            note: dto.note.as_deref(),
        })?;
        self.repo
            .update_step_fields(recording_id, step_id, tenant_scope, &seed, now)
            .await
            .map_err(|e| {
                if crate::repository::op_recording::is_recording_archived_error(&e) {
                    ServiceError::bad_request(pick(
                        "已归档的录制不可修改步骤",
                        "Archived recordings cannot be edited",
                    ))
                } else {
                    e.into()
                }
            })?
            .ok_or_else(|| ServiceError::not_found(pick("步骤不存在", "Step not found")))
    }

    /// 导入：把一份**外部快照**（导出的 JSON）变成一条可回放的本地录制。
    ///
    /// 语义三条：
    /// 1. 来源固定 `import`——它说明"这条录制不是在本机边干边录出来的"，排查时这一位很关键；
    /// 2. 状态固定 `ready`：导入即被视为可回放（草稿态没有意义，因为步骤已经齐了）；
    /// 3. **整条事务**（抬头 + 步骤要么全成、要么全不成），失败时点名是第几步。
    ///
    /// 与 `append_step` 共用 [`normalize_step`]：导入的每一步都和界面录入受同一套校验
    /// （方法白名单 / 路径必须是站内相对路径 / 敏感字段脱敏 / 抽取规则形态 / 状态码区间）。
    pub async fn import_recording(
        &self,
        dto: RecordingImportDto,
        tenant_id: i64,
        owner_id: Option<i64>,
        owner_name: &str,
        now: NaiveDateTime,
    ) -> Result<RecordingDetailVo, ServiceError> {
        if dto.steps.is_empty() {
            return Err(ServiceError::bad_request(pick(
                "导入内容里没有任何步骤",
                "The imported script contains no steps",
            )));
        }
        if dto.steps.len() > MAX_STEPS_PER_RECORDING as usize {
            return Err(ServiceError::bad_request(&format!(
                "{} ({MAX_STEPS_PER_RECORDING})",
                pick("导入的步骤数超过上限", "Imported steps exceed the limit")
            )));
        }
        let name = dto
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| pick("导入的录制", "imported recording"));
        if name.chars().count() > 120 {
            return Err(ServiceError::bad_request(pick(
                "录制名称长度必须在 1~120 之间",
                "Recording name length must be 1..=120",
            )));
        }
        validate_description(dto.description.as_ref())?;

        let mut seeds = Vec::with_capacity(dto.steps.len());
        for (idx, st) in dto.steps.iter().enumerate() {
            // 对象形态（导出件）与字符串形态（手写/旧数据）收敛成同一份 JSON 文本
            let extract_raw = st.extract_json.as_ref().map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            });
            let seed = normalize_step(StepInput {
                method: &st.method,
                path: &st.path,
                query_string: st.query_string.as_deref(),
                body: st.body.as_deref(),
                content_type: st.content_type.as_deref(),
                headers: st.headers.as_ref(),
                extract_json: extract_raw.as_deref(),
                expect_status: st.expect_status,
                note: st.note.as_deref(),
            })
            .map_err(|e| {
                ServiceError::bad_request(&format!(
                    "{} #{}: {}",
                    pick("这一步不合法", "invalid step"),
                    idx + 1,
                    e.message
                ))
            })?;
            seeds.push(seed);
        }

        let (head, steps) = self
            .repo
            .insert_with_steps(
                RecordingActiveModel {
                    tenant_id: Set(tenant_id),
                    name: Set(name.to_string()),
                    description: Set(dto
                        .description
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty())),
                    source: Set("import".to_string()),
                    status: Set("ready".to_string()),
                    step_count: Set(seeds.len() as i32),
                    last_run_status: Set(None),
                    last_run_time: Set(None),
                    owner_id: Set(owner_id),
                    owner_name: Set(Some(owner_name.to_string())),
                    create_time: Set(Some(now)),
                    update_time: Set(Some(now)),
                    ..Default::default()
                },
                tenant_id,
                &seeds,
                now,
            )
            .await?;
        Ok(RecordingDetailVo {
            recording: head,
            steps,
        })
    }

    /// 中间件采集入口（内部调用，已由中间件完成权限与租户判定）。
    pub async fn capture_step(
        &self,
        recording_id: i64,
        tenant_id: i64,
        method: &str,
        path: &str,
        query_string: Option<String>,
        content_type: Option<String>,
        body: Option<String>,
        headers_json: Option<String>,
        now: NaiveDateTime,
    ) -> Result<StepModel, ServiceError> {
        let (model, _seq) = self
            .repo
            .append_step(
                recording_id,
                tenant_id,
                StepSeed {
                    method: method.to_ascii_uppercase(),
                    path: path.to_string(),
                    query_string,
                    content_type,
                    body,
                    headers_json,
                    extract_json: None,
                    expect_status: None,
                    note: None,
                },
                now,
            )
            .await
            .map_err(|e| {
                // 采集路径的"已满/归档"是达到上限的确定性结果，不是数据库故障——
                // 翻成 400 让中间件记 error 归因清晰，不误报 500。
                if crate::repository::op_recording::is_step_limit_error(&e) {
                    ServiceError::bad_request("recording step limit reached")
                } else {
                    e.into()
                }
            })?;
        Ok(model)
    }

    pub async fn delete_step(
        &self,
        recording_id: i64,
        step_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<i32, ServiceError> {
        let now = crate::common::datetime::now_naive();
        // b585：删步、后续 seq 前移与抬头 step_count/update_time 在同一事务内完成；
        // 归档写闸也在同一事务内，避免"先查未归档 → 并发归档 → 仍删步"的窗口。
        match self
            .repo
            .delete_step(recording_id, step_id, tenant_scope, now)
            .await
        {
            Ok(Some(actual)) => Ok(actual),
            Ok(None) => Err(ServiceError::not_found(pick(
                "步骤不存在或无权删除",
                "Step not found or not deletable",
            ))),
            Err(e) if crate::repository::op_recording::is_recording_archived_error(&e) => {
                Err(ServiceError::bad_request(pick(
                    "已归档的录制不可删除步骤",
                    "Archived recordings cannot delete steps",
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub async fn clear_steps(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<i32, ServiceError> {
        let now = crate::common::datetime::now_naive();
        // b585：清空步骤与抬头 step_count/update_time 同事务，且受统一归档写闸约束；
        // 旧实现先自动提交 DELETE 再单独 recount，中途失败会留下步数漂移且可清空已归档录制。
        match self.repo.clear_steps(recording_id, tenant_scope, now).await {
            Ok(Some(actual)) => Ok(actual),
            Ok(None) => Err(ServiceError::not_found(pick(
                "录制不存在",
                "Recording not found",
            ))),
            Err(e) if crate::repository::op_recording::is_recording_archived_error(&e) => {
                Err(ServiceError::bad_request(pick(
                    "已归档的录制不可清空步骤",
                    "Archived recordings cannot clear steps",
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    // ---------- 导出 ----------

    pub async fn export_script(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
        format: ScriptFormat,
        base_url: &str,
    ) -> Result<(String, String, String), ServiceError> {
        let detail = self.detail(recording_id, tenant_scope).await?;
        if detail.steps.is_empty() {
            return Err(ServiceError::bad_request(pick(
                "该录制还没有任何步骤，无法导出",
                "This recording has no steps to export",
            )));
        }
        let content = build_script(format, &detail.recording, &detail.steps, base_url)?;
        let filename = format!(
            "recording-{}-{}.{}",
            detail.recording.recording_id,
            sanitize_filename(&detail.recording.name),
            format.extension()
        );
        Ok((filename, format.content_type().to_string(), content))
    }
}

/// 文件名安全化（保留字母/数字/中日韩字符，其余折叠成 `-`）。
///
/// 折叠后先 trim 首尾 `-`，按 60 UTF-8 字节截断后再 trim 一次尾部 `-`：
/// 截断可能恰好落在分隔符上（如 59 个 `a` + ` b` 折叠为 61 字节），
/// 不二次 trim 会留下尾部 `-`，与前端 `slugifyFilename` 的“首尾 - 去掉”契约不一致。
pub fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for c in raw.chars() {
        if c.is_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        return "recording".to_string();
    }
    let truncated = truncate_bytes(trimmed, 60).0;
    let trimmed = truncated.trim_end_matches('-');
    if trimmed.is_empty() {
        "recording".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 收集一组录制 ID 的授权子集（供 handler 侧删除前调用）。
pub async fn authorized_ids(
    repo: &OpRecordingRepository,
    ids: &[i64],
    tenant_scope: Option<i64>,
) -> Result<BTreeSet<i64>, ServiceError> {
    Ok(repo.existing_ids(ids, tenant_scope).await?)
}

/// b351：录制说明列宽护栏（description VARCHAR(500)，三表同宽）。
/// 超长此前直达 MySQL STRICT → 500；入库前折成 400 可归因。
fn validate_description(description: Option<&String>) -> Result<(), ServiceError> {
    if let Some(d) = description.map(|s| s.trim()).filter(|s| !s.is_empty())
        && d.chars().count() > 500
    {
        return Err(ServiceError::bad_request(pick(
            "录制说明长度不能超过 500 字符",
            "Recording description length must be <=500",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn input<'a>(method: &'a str, path: &'a str) -> StepInput<'a> {
        StepInput {
            method,
            path,
            query_string: None,
            body: None,
            content_type: None,
            headers: None,
            extract_json: None,
            expect_status: None,
            note: None,
        }
    }

    fn recording(name: &str) -> RecordingModel {
        RecordingModel {
            tenant_id: 0,
            recording_id: 1,
            name: name.to_string(),
            description: None,
            source: "api".to_string(),
            status: "ready".to_string(),
            step_count: 1,
            last_run_status: None,
            last_run_time: None,
            owner_id: None,
            owner_name: None,
            create_time: None,
            update_time: None,
        }
    }

    fn step(seq: i32, method: &str, path: &str) -> StepModel {
        StepModel {
            tenant_id: 0,
            step_id: i64::from(seq),
            recording_id: 1,
            seq,
            method: method.to_string(),
            path: path.to_string(),
            query_string: None,
            content_type: None,
            body: None,
            headers_json: None,
            extract_json: None,
            expect_status: None,
            note: None,
            create_time: None,
        }
    }

    /// 截断落在分隔符上时去掉尾部 `-`，与前端 `slugifyFilename` 保持逐输入一致。
    #[test]
    fn sanitize_filename_trims_trailing_dash_after_byte_truncation() {
        let ascii = format!("{} b", "a".repeat(59));
        assert_eq!(sanitize_filename(&ascii), "a".repeat(59));
        let exact = format!("{} b", "a".repeat(58));
        assert_eq!(sanitize_filename(&exact), format!("{}-b", "a".repeat(58)));

        let zh = "清".repeat(19);
        assert_eq!(sanitize_filename(&format!("{zh} 测")), zh);

        assert_eq!(sanitize_filename("***"), "recording");
        assert_eq!(
            sanitize_filename("recording-7-清理测试数据.sh"),
            "recording-7-清理测试数据-sh"
        );
    }

    /// 导出的 curl 脚本是**给运维直接 `sh` 执行的**，所以路径 / 查询串 / 内容类型 /
    /// 备注都不得成为可执行的 shell 片段。
    ///
    /// 旧实现有三个真实注入面（三处都不需要伪造请求，只要一段导入的快照）：
    /// ① 路径与查询串写在 `"$BASE{path}?{q}"` 双引号里 ⇒ `$(...)`、反引号会被展开；
    /// ② Content-Type 手写单引号包裹 ⇒ 值里一个 `'` 就击穿引号；
    /// ③ 录制名 / 备注原样进注释行 ⇒ 换行让注释提前结束，后续文本变成真语句。
    #[test]
    fn curl_export_never_emits_executable_injection_from_step_data() {
        let mut st = step(1, "POST", "/a/$(touch /tmp/pwned)");
        st.query_string = Some("q=`id`".to_string());
        st.content_type = Some("x'; rm -rf / #".to_string());
        st.note = Some("正常备注\nrm -rf /".to_string());

        let script = build_script(
            ScriptFormat::Curl,
            &recording("demo\nrm -rf /"),
            &[st],
            "http://127.0.0.1:8080",
        )
        .expect("脚本生成不得失败");

        // ① 路径/查询串整段落在单引号字面量里（紧跟在 "$BASE" 之后）
        assert!(
            script.contains("\"$BASE\"'/a/$(touch /tmp/pwned)?q=`id`'"),
            "路径与查询串必须作为单引号字面量拼接，实际：\n{script}"
        );
        // ② 内容类型经 POSIX 单引号转义（`'` → `'\''`）
        assert!(
            script.contains("'Content-Type: x'\\''; rm -rf / #'"),
            "Content-Type 必须整体走 shell_single_quote，实际：\n{script}"
        );
        // ③ 注释行不得被换行截断出独立可执行语句
        assert!(
            !script.lines().any(|line| line.trim() == "rm -rf /"),
            "备注/录制名的换行不得把后续文本变成可执行语句，实际：\n{script}"
        );
        // 变量默认值本身也不参与展开
        assert!(
            script.contains("BASE=${STEPBY_BASE:-'http://127.0.0.1:8080'}"),
            "base 必须作为单引号字面量出现在默认值位，实际：\n{script}"
        );
    }

    /// 正常数据不得被上面那套引号规则改坏（防"为了安全把脚本拼成跑不通的样子"）。
    #[test]
    fn curl_export_keeps_plain_steps_verbatim() {
        let mut st = step(1, "GET", "/system/user/list");
        st.query_string = Some("pageNum=1&pageSize=10".to_string());
        st.content_type = Some("application/json".to_string());
        st.body = Some(r#"{"a":1}"#.to_string());
        st.note = Some("查询用户".to_string());

        let script = build_script(
            ScriptFormat::Curl,
            &recording("正常录制"),
            &[st],
            "http://127.0.0.1:8080/",
        )
        .expect("脚本生成不得失败");

        assert!(script.starts_with("#!/usr/bin/env bash\n"));
        assert!(script.contains("set -euo pipefail"));
        assert!(
            script.contains("\"$BASE\"'/system/user/list?pageNum=1&pageSize=10'"),
            "正常路径必须逐字保留，实际：\n{script}"
        );
        assert!(script.contains("-H 'Content-Type: application/json'"));
        assert!(script.contains(r#"--data-binary '{"a":1}'"#));
        assert!(script.contains("# ---- 第 1 步：查询用户 ----"));
        // 尾部斜杠归一：不得出现 `//system/...`
        assert!(!script.contains("//system/user/list"));
    }

    /// 三条写入路径（追加 / 就地改 / 导入）共用同一份校验：方法白名单与站内相对路径。
    #[test]
    fn normalize_step_rejects_bad_method_and_path() {
        assert!(
            normalize_step(input("FETCH", "/a")).is_err(),
            "非 HTTP 方法必须拒绝"
        );
        for bad_path in ["http://evil/x", "//evil/x", "relative", "/a/../b"] {
            assert!(
                normalize_step(input("POST", bad_path)).is_err(),
                "路径 {bad_path} 必须拒绝（回放目标不得由录制内容决定）"
            );
        }
    }

    /// 期望状态码越界必须当场拒：否则「期望 999」永远对不上，回放每步都失败却看不出原因。
    #[test]
    fn normalize_step_bounds_expected_status() {
        for code in [99, 600, -1] {
            let r = normalize_step(StepInput {
                expect_status: Some(code),
                ..input("GET", "/a")
            });
            assert!(r.is_err(), "状态码 {code} 必须拒绝");
        }
        let ok = normalize_step(StepInput {
            expect_status: Some(204),
            ..input("GET", "/a")
        })
        .expect("204 合法");
        assert_eq!(ok.expect_status, Some(204));
    }

    /// 请求头只留可回放子集：凭据类必须被滤掉（导入的是外部快照，不能假定它守规矩）。
    #[test]
    fn normalize_step_keeps_only_replayable_headers() {
        let h = headers(&[
            ("Authorization", "Bearer secret-token"),
            ("Cookie", "sid=abc"),
            ("Accept", "application/json"),
            ("X-Request-Id", "trace-1"),
            ("Content-Length", "42"),
        ]);
        let seed = normalize_step(StepInput {
            headers: Some(&h),
            ..input("GET", "/a")
        })
        .expect("应成功");
        let json = seed.headers_json.expect("应有头");
        assert!(json.contains("accept"), "Accept 必须保留：{json}");
        assert!(json.contains("x-request-id"), "追踪号必须保留：{json}");
        let lower = json.to_ascii_lowercase();
        assert!(!lower.contains("authorization"), "凭据头不得入库：{json}");
        assert!(!lower.contains("cookie"), "Cookie 不得入库：{json}");
        assert!(
            !lower.contains("content-length"),
            "传输层重算的头不入库：{json}"
        );
    }

    /// 就地改一步要**继承**原 content_type：表单体不能被一次编辑静默改写成 JSON。
    #[test]
    fn normalize_step_inherits_content_type_instead_of_guessing() {
        let form = normalize_step(StepInput {
            body: Some("a=1&b=2"),
            content_type: Some("application/x-www-form-urlencoded"),
            ..input("POST", "/a")
        })
        .expect("应成功");
        assert_eq!(
            form.content_type.as_deref(),
            Some("application/x-www-form-urlencoded"),
            "继承来的表单类型不得被改写成 JSON"
        );
        // 追加路径（没有可继承的值）才回落到 JSON 默认
        let fresh = normalize_step(StepInput {
            body: Some(r#"{"a":1}"#),
            ..input("POST", "/a")
        })
        .expect("应成功");
        assert_eq!(fresh.content_type.as_deref(), Some("application/json"));
    }

    /// 敏感字段脱敏 + 查询串只留键 + 备注截断：归一化是「入库前最后一次把关」。
    #[test]
    fn normalize_step_redacts_and_bounds_fields() {
        let long_note = "n".repeat(300);
        let seed = normalize_step(StepInput {
            query_string: Some("?token=secret&page=1"),
            body: Some(r#"{"password":"p@ss","name":"n"}"#),
            extract_json: Some(r#"{"id":"data.id"}"#),
            note: Some(&long_note),
            ..input("POST", "/a")
        })
        .expect("应成功");
        let q = seed.query_string.expect("应有查询串");
        assert!(!q.contains("secret"), "查询串里的敏感值必须折叠：{q}");
        assert!(q.contains("page=1"), "非敏感值保留：{q}");
        let body = seed.body.expect("应有体");
        assert!(!body.contains("p@ss"), "敏感字段值必须折叠：{body}");
        assert!(body.contains("\"n\""), "非敏感字段照常保留：{body}");
        assert_eq!(seed.extract_json.as_deref(), Some(r#"{"id":"data.id"}"#));
        assert!(
            seed.note.expect("应有备注").chars().count() <= 200,
            "备注必须截断到 200 字符"
        );
    }

    /// 导入 DTO 同时接受「对象形态」（导出件）与「字符串形态」（手写/旧数据）。
    /// b284 形状锁：删除录制必须是**单事务**（三条 DELETE 同生共死）
    ///
    /// 行为级注入"第二条删除失败"要造 DB 故障，成本高且不稳；这里锁结构本身：
    /// 开事务 + 两个 `_conn` 变体各一次 + 提交，且**不得**残留非事务版调用
    /// （两套实现 = 迟早有一处走回旧路径）。
    #[test]
    fn delete_recording_is_one_transaction() {
        let src = include_str!("op_recording.rs");
        let start = src
            .find("pub async fn delete(")
            .expect("delete 方法应存在（锁的定位点）");
        let rest = &src[start..];
        let end = rest.find("\n    }\n").expect("delete 方法应闭合") + 6;
        let body = &rest[..end];
        assert!(body.contains("begin()"), "删除必须显式开事务：{body}");
        assert!(body.contains("commit()"), "删除必须提交事务：{body}");
        assert_eq!(
            body.matches("purge_children_conn(&txn").count(),
            1,
            "子行清理必须走事务连接（一次且仅一次）：{body}"
        );
        assert_eq!(
            body.matches("delete_by_ids_conn(&txn").count(),
            1,
            "抬头删除必须走事务连接（一次且仅一次）：{body}"
        );
        assert!(
            !body.contains("purge_children(&authorized)"),
            "非事务版调用不得残留（两套实现）：{body}"
        );
        assert!(
            !body.contains("delete_by_ids(&authorized"),
            "非事务版调用不得残留（两套实现）：{body}"
        );
    }

    #[test]
    fn import_dto_accepts_both_extract_shapes() {
        let obj: RecordingImportDto = serde_json::from_str(
            r#"{"steps":[{"method":"GET","path":"/a","extractJson":{"id":"data.id"}}]}"#,
        )
        .expect("对象形态应能解析");
        assert_eq!(
            obj.steps[0].extract_json.as_ref().map(|v| v.to_string()),
            Some(r#"{"id":"data.id"}"#.to_string())
        );
        let text: RecordingImportDto = serde_json::from_str(
            r#"{"steps":[{"method":"GET","path":"/a","extractJson":"{\"id\":\"data.id\"}"}]}"#,
        )
        .expect("字符串形态应能解析");
        assert_eq!(
            text.steps[0].extract_json.as_ref().map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            }),
            Some(r#"{"id":"data.id"}"#.to_string())
        );
        // 缺席（b147 历史导出件）也必须能解析
        let legacy: RecordingImportDto =
            serde_json::from_str(r#"{"steps":[{"method":"GET","path":"/a"}]}"#).expect("历史件");
        assert!(legacy.steps[0].extract_json.is_none());
    }

    /// b369：步骤路径上限 512 是**字符**（文案就这么写的）。
    ///
    /// 修前 `p.len() > 512` 按字节判：含中文的站内路径（`/部门/报表`）170 个字就被拒，
    /// 而文案说的是 512 字——用户怎么数都对不上。
    #[test]
    fn step_path_bound_counts_characters_not_bytes() {
        let ok = format!("/{}", "华".repeat(511));
        assert!(
            validate_step_path(&ok).is_ok(),
            "512 个字符（含前导 /）必须通过：{} 字节",
            ok.len()
        );
        let too_long = format!("/{}", "华".repeat(512));
        assert!(
            validate_step_path(&too_long).is_err(),
            "513 个字符必须超限（修前 171 个汉字就红）"
        );
        // 对照组：纯 ASCII 的边界行为不变（字节 == 字符）
        let ascii = format!("/{}", "a".repeat(511));
        assert!(validate_step_path(&ascii).is_ok());
        let ascii_over = format!("/{}", "a".repeat(512));
        assert!(validate_step_path(&ascii_over).is_err());
    }

    /// b561：编辑录制是部分更新——未传 status/description 时保留现值（改名不得把
    /// archived 静默恢复为 ready 或清空说明）；显式空串说明才清空，显式 status 才改状态。
    #[tokio::test]
    async fn update_preserves_omitted_status_and_description() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = OpRecordingService::new(db.clone());
        let created = svc
            .create(
                RecordingCreateDto {
                    name: "b561录制".into(),
                    description: Some("原始说明".into()),
                    source: Some("api".into()),
                },
                1,
                Some(561001),
                "b561_tester",
            )
            .await
            .expect("新建录制");
        let id = created.recording_id;
        svc.update(
            RecordingUpdateDto {
                recording_id: id,
                name: "b561录制".into(),
                description: Some("原始说明".into()),
                status: Some("archived".into()),
            },
            Some(1),
            Some(561001),
            "b561_tester",
        )
        .await
        .expect("置为归档");

        svc.update(
            RecordingUpdateDto {
                recording_id: id,
                name: "b561改名".into(),
                description: None,
                status: None,
            },
            Some(1),
            Some(561001),
            "b561_tester",
        )
        .await
        .expect("未传可选字段的部分编辑");
        let row = svc.detail(id, Some(1)).await.expect("详情").recording;
        assert_eq!(row.name, "b561改名");
        assert_eq!(
            row.status, "archived",
            "未传 status 不得把归档录制重置为 ready"
        );
        assert_eq!(
            row.description.as_deref(),
            Some("原始说明"),
            "未传 description 不得清空原说明"
        );

        svc.update(
            RecordingUpdateDto {
                recording_id: id,
                name: "b561再改".into(),
                description: Some("   ".into()),
                status: Some("draft".into()),
            },
            Some(1),
            Some(561001),
            "b561_tester",
        )
        .await
        .expect("清空说明并改状态");
        let row = svc.detail(id, Some(1)).await.expect("详情").recording;
        assert_eq!(row.status, "draft");
        assert_eq!(row.description, None, "显式空白说明应清空");

        let err = svc
            .update(
                RecordingUpdateDto {
                    recording_id: id,
                    name: "越权改名".into(),
                    description: None,
                    status: None,
                },
                Some(2),
                Some(561001),
                "b561_tester",
            )
            .await
            .expect_err("跨租户编辑必须拒绝");
        assert_eq!(err.code, 404);
        let row = svc.detail(id, Some(1)).await.expect("详情").recording;
        assert_eq!(row.name, "b561再改", "越权请求不得改动原行");
    }

    /// b585 形状锁：service 三个步骤写方法都必须识别仓储归档标记并折成 400，
    /// 且不得再调用已移除的拆段仓储方法（compact_seq/recount_steps/delete_steps_of）。
    #[test]
    fn b585_service_step_writes_map_archived_error_and_use_atomic_repo_methods() {
        let src = include_str!("op_recording.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        for sig in [
            "pub async fn update_step",
            "pub async fn delete_step",
            "pub async fn clear_steps",
        ] {
            let body = crate::common::prod_scan::fn_body(prod, sig)
                .unwrap_or_else(|| panic!("{sig} 函数体采集失败"));
            assert!(
                body.contains("is_recording_archived_error"),
                "{sig} 必须把仓储归档标记折成 400"
            );
        }
        for removed in ["compact_seq", "recount_steps", "delete_steps_of"] {
            assert!(
                !prod.contains(removed),
                "生产面不得再引用拆段旧方法: {removed}"
            );
        }
    }

    /// b585 服务链路回归：归档录制拒绝改步/删步/清空（400），恢复后改步保留 content_type、
    /// 删步返回重算后的步数、清空归零；跨租户清空 404 且不破坏步骤。
    #[tokio::test]
    async fn b585_step_write_flows_reject_archived_and_keep_count_in_sync() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let svc = OpRecordingService::new(db.clone());
        let created = svc
            .create(
                RecordingCreateDto {
                    name: "b585录制".into(),
                    description: None,
                    source: Some("api".into()),
                },
                1,
                Some(585001),
                "b585_tester",
            )
            .await
            .expect("新建录制");
        let id = created.recording_id;
        let now = crate::common::datetime::now_naive();
        let dto = |path: &str| StepWriteDto {
            method: "POST".into(),
            path: path.into(),
            query_string: None,
            body: Some("{}".into()),
            note: None,
            expect_status: Some(200),
            extract_json: None,
        };
        let s1 = svc
            .append_step(id, 1, Some(1), dto("/a"), now)
            .await
            .expect("追加步骤 1");
        svc.append_step(id, 1, Some(1), dto("/b"), now)
            .await
            .expect("追加步骤 2");

        svc.update(
            RecordingUpdateDto {
                recording_id: id,
                name: "b585录制".into(),
                description: None,
                status: Some("archived".into()),
            },
            Some(1),
            Some(585001),
            "b585_tester",
        )
        .await
        .expect("归档录制");

        let edit_err = svc
            .update_step(id, s1.step_id, Some(1), dto("/changed"), now)
            .await
            .expect_err("归档录制不可改步");
        assert_eq!(edit_err.code, 400);
        let del_err = svc
            .delete_step(id, s1.step_id, Some(1))
            .await
            .expect_err("归档录制不可删步");
        assert_eq!(del_err.code, 400);
        let clear_err = svc
            .clear_steps(id, Some(1))
            .await
            .expect_err("归档录制不可清空步骤");
        assert_eq!(clear_err.code, 400);
        let detail = svc.detail(id, Some(1)).await.expect("归档后详情");
        assert_eq!(detail.steps.len(), 2, "归档拒绝不得删除任何步骤");
        assert_eq!(detail.recording.step_count, 2);

        svc.update(
            RecordingUpdateDto {
                recording_id: id,
                name: "b585录制".into(),
                description: None,
                status: Some("ready".into()),
            },
            Some(1),
            Some(585001),
            "b585_tester",
        )
        .await
        .expect("恢复 ready");
        let before_ct = svc
            .detail(id, Some(1))
            .await
            .expect("恢复后详情")
            .steps
            .into_iter()
            .find(|s| s.step_id == s1.step_id)
            .expect("步骤 1 存在")
            .content_type;
        let edited = svc
            .update_step(id, s1.step_id, Some(1), dto("/changed"), now)
            .await
            .expect("非归档录制可改步");
        assert_eq!(edited.path, "/changed");
        assert_eq!(
            edited.content_type, before_ct,
            "编辑步骤必须继承原 content_type"
        );
        let remaining = svc
            .delete_step(id, s1.step_id, Some(1))
            .await
            .expect("删步成功");
        assert_eq!(remaining, 1);
        let detail = svc.detail(id, Some(1)).await.expect("删步后详情");
        assert_eq!(detail.steps.len(), 1);
        assert_eq!(detail.steps[0].seq, 1, "删步后 seq 必须收敛");
        assert_eq!(detail.recording.step_count, 1);

        let cross_err = svc
            .clear_steps(id, Some(2))
            .await
            .expect_err("跨租户清空必须 404");
        assert_eq!(cross_err.code, 404);
        assert_eq!(
            svc.detail(id, Some(1))
                .await
                .expect("越权后详情")
                .steps
                .len(),
            1,
            "越权清空不得删除步骤"
        );
        let cleared = svc.clear_steps(id, Some(1)).await.expect("清空成功");
        assert_eq!(cleared, 0);
        let detail = svc.detail(id, Some(1)).await.expect("清空后详情");
        assert!(detail.steps.is_empty());
        assert_eq!(detail.recording.step_count, 0);
    }
}
