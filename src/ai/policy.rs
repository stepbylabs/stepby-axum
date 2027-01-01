//! NL2SQL 数据面安全策略（单一事实源）
//!
//! 本模块只放**纯判定**，供三处共同消费，避免"schema 剔除一份、守卫拒绝一份、
//! 结果脱敏一份"各自维护清单而漂移：
//!
//! 1. [`crate::ai::service::AiService::build_schema`]：构建喂给 LLM 的 schema 时剔除敏感列；
//! 2. [`crate::ai::sql_guard::guard`]：拒绝显式引用敏感列、以及在含敏感列的表上使用
//!    `SELECT *` / `alias.*`；
//! 3. [`crate::ai::service::AiService::execute_rows`]：返回前按结果列名做兜底剔除
//!    （即使前两道被新语法绕过，凭据类列也不会落进响应体/历史记录列清单）。
//!
//! 判定方向：**宁严勿松**。清单按列名（库列名与序列化列名同形，均为 snake_case）
//! 归一化后匹配；新增凭据类字段时只需在这里补一条，三处同时生效。

/// 归一化列名：去首尾空白、去掉标识符引号并转小写（与 `sql_guard::lex` 口径一致）。
fn normalize_column_name(name: &str) -> String {
    name.trim()
        .trim_matches('"')
        .trim_matches('`')
        .trim_matches('\'')
        .to_ascii_lowercase()
}

/// 精确匹配的敏感列名（不靠子串，避免误伤 `must_change_pwd` 之类非凭据列）
const SENSITIVE_COLUMN_EXACT: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "salt",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "encryption_key",
    "sign_key",
    "signing_key",
    "session_key",
    "access_token",
    "refresh_token",
    "id_token",
    "token_hash",
    "token_prefix",
    "verify_token",
    "lock_token",
    "totp_secret",
    "two_factor_secret",
    "recovery_codes",
    "credential",
    "credentials",
    // sys_config.config_value 可能保存明文配置/密钥；sys_oper_log 的请求/响应载荷
    // 即使经过审计脱敏也保留为敏感面，NL2SQL 只允许查元数据列。
    "config_value",
    "oper_param",
    "oper_before",
    "oper_diff",
    "json_result",
];

/// 包含即命中的敏感列名片段（覆盖 `user_password`、`password_hash`、`api_key_enc`
/// 这类前缀/后缀变体）。刻意不纳入裸 `pwd`（会误伤 `must_change_pwd`）与裸 `key`
/// （`config_key` 是配置键名而非凭据）。
const SENSITIVE_COLUMN_MARKS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "access_token",
    "refresh_token",
    "token_hash",
    "credential",
];

/// 是否是敏感列（凭据、密钥、配置明文值、审计载荷列）。
pub fn is_sensitive_column_name(name: &str) -> bool {
    let normalized = normalize_column_name(name);
    if normalized.is_empty() {
        return false;
    }
    SENSITIVE_COLUMN_EXACT.contains(&normalized.as_str())
        || SENSITIVE_COLUMN_MARKS
            .iter()
            .any(|mark| normalized.contains(mark))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_and_config_values_are_sensitive() {
        for col in [
            "password",
            "PASSWORD",
            "`password`",
            "\"password\"",
            "user_password",
            "password_hash",
            "passwd",
            "pwd",
            "salt",
            "client_secret",
            "api_key",
            "apiKey",
            "access_token",
            "refresh_token",
            "token_hash",
            "token_prefix",
            "verify_token",
            "lock_token",
            "credential",
            "config_value",
            "oper_param",
            "oper_before",
            "oper_diff",
            "json_result",
        ] {
            assert!(is_sensitive_column_name(col), "敏感列 `{col}` 必须被识别");
        }
    }

    #[test]
    fn ordinary_columns_are_not_sensitive() {
        for col in [
            "user_id",
            "user_name",
            "nick_name",
            "dept_id",
            "status",
            "del_flag",
            "tenant_id",
            "create_time",
            "must_change_pwd",
            "pwd_update_time",
            "config_key",
            "config_name",
            "oper_time",
            "login_time",
            "id_token_alg",
            "token_url",
            "public_key",
            "key_id",
        ] {
            assert!(!is_sensitive_column_name(col), "普通列 `{col}` 不应被误伤");
        }
    }
}
