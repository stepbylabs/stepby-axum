//! yn 状态字段的取值枚举闸（b377）。
//!
//! ## 立案
//!
//! 「`"0"`=正常 / `"1"`=停用」是本仓的经典状态语义（若依血统），但**写侧判据
//! 各家自建**：alert/config/user/oauth 都有自己的内联 match，而 report_dataset
//! （3 个写 DTO `#[garde(skip)]`）与 data_rule（Upsert DTO 无判据）**裸放行**——
//! 前端只发 `radio 0/1` / `switch→'0'|'1'`，API 却可存任意字符串。
//! 后果：精确匹配消费点全部静默失真——数据集/仪表盘 `m.status != "0"` ⇒ 永远
//! 报"已停用"（b377 前 647/1261）、列表过滤 `Status.eq("0")` ⇒ 行**隐身**
//! （存了 `status:"启用"` 的行在任何过滤视图里都看不到，用户以为删了）。
//!
//! ## 判据
//!
//! [`ensure_yn_status`]：`None` 放行（写侧 `unwrap_or("0")` 默认值语义不变）；
//! `Some("0"|"1")` 放行；其余 400 点名字段。
//!
//! 值必须**逐字节**等于 `"0"` / `"1"`，不做 trim 后放行：本函数只借用 DTO，
//! 若放行 `" 0 "` 调用方仍会把原始带空白值写库，随后 `status = '0'` 的精确过滤
//! 会把该行藏掉（正是本模块要消除的“写入合法、消费隐身”）。宁可 400 拒绝。
//!
//! ## 豁免（同语义不同判据的既有通道，盘点见台账 b377）
//!
//! - `sys_user` status：0/1/2 三态 + 独立 i18n 键（用户删除态），自有校验；
//! - `sys_alert` enabled：`length(1,1)` + 内联 `"0"|"1"`；`sys_config`
//!   visible_to_tenant：内联校验；
//! - `sso` client enabled：`normalize_flag` **归一化即闸**（任意输入强制收敛 0/1）；
//! - `op_recording` status：`draft|ready|archived` 枚举族（非 yn 语义），写侧
//!   自有 match；`scim` ScimError.status = HTTP 状态码字符串（RFC 7644）；
//! - `flow_definition`/`dashboard RecentOperLog`/`report_dataset VO`：
//!   VO 展示字段，非写入口。

use crate::common::error::ServiceError;

/// yn 状态取值闸：`field` 用 **serde/列名**（如 `"status"`）以便前端定位。
///
/// - `None` ⇒ 放行（调用点 `unwrap_or("0")` 的默认语义保持不变）；
/// - `Some(v)` ⇒ 必须**逐字节**等于 `"0"` 或 `"1"`；带空白的 `"0 "` / `" 1 "`
///   一律 400（借用作参数无法回写归一值，放行只会把带空白值落库并让精确匹配失真）；
/// - 越界 ⇒ 400 点名字段。
pub fn ensure_yn_status(field: &str, status: Option<&String>) -> Result<(), ServiceError> {
    let Some(v) = status else {
        return Ok(());
    };
    if v == "0" || v == "1" {
        return Ok(());
    }
    Err(ServiceError::bad_request(&crate::tr!(
        "error.common.yn_status_invalid",
        field = field
    )))
}

/// 组合闸（b378）：一次校验同函数内的多个 yn 字段，逐个点名。
/// 用于 menu 的 visible/is_frame/is_cache 这类"同一 DTO 多枚 yn 旗标"——
/// 各自调用 [`ensure_yn_status`] 与组合版判据完全等价，只是少几行样板。
pub fn ensure_yn_flags(fields: &[(&str, Option<&String>)]) -> Result<(), ServiceError> {
    for (field, value) in fields {
        ensure_yn_status(field, *value)?;
    }
    Ok(())
}

/// Y/N 旗标取值闸（b555）：用于 `is_default` 这类 `char(1)` 的「Y=是 / N=否」列。
///
/// 与 [`ensure_yn_status`] 同款纪律：`None` 放行（调用点补默认值），`Some("Y"|"N")`
/// 逐字节放行，其余 400 点名字段。此前字典数据写侧 `garde(skip)` 裸放行，
/// 超长值在 SQLite 上照存、在 MySQL/PG 严格方言上 INSERT 直接 500。
pub fn ensure_yes_no_flag(field: &str, flag: Option<&String>) -> Result<(), ServiceError> {
    let Some(v) = flag else {
        return Ok(());
    };
    if v == "Y" || v == "N" {
        return Ok(());
    }
    Err(ServiceError::bad_request(&crate::tr!(
        "error.common.yes_no_invalid",
        field = field
    )))
}

#[cfg(test)]
mod tests {
    use super::{ensure_yes_no_flag, ensure_yn_status};

    /// b377 用例表：None 放行（默认值语义在 Set 处）、0/1 精确放行、
    /// 带空白形态与任意字符串/空串/中文点名拒绝。
    #[test]
    fn yn_status_boundary_table() {
        assert!(
            ensure_yn_status("status", None).is_ok(),
            "未提供 = Set 处默认，放行"
        );
        assert!(ensure_yn_status("status", Some(&"0".to_string())).is_ok());
        assert!(ensure_yn_status("status", Some(&"1".to_string())).is_ok());

        for bad in [
            "2", "abc", "启用", "", " ", "00", "false", "true", " 1 ", "0 ", " 0", "\t1",
        ] {
            let err = ensure_yn_status("status", Some(&bad.to_string()))
                .expect_err(&format!("status={bad:?} 必须 400"));
            assert!(
                err.to_string().contains("status"),
                "错误必须点名字段，实际: {err}"
            );
        }

        // 字段名透传（dataset/dashboard/dataRule 各自点名）
        let err =
            ensure_yn_status("dashboardStatus", Some(&"x".to_string())).expect_err("越界必须拒");
        assert!(err.to_string().contains("dashboardStatus"));
    }

    /// b378 用例：组合闸逐字段点名、全部合法放行、None 放行
    #[test]
    fn yn_flags_combo_table() {
        use super::ensure_yn_flags;
        let vis = "0".to_string();
        let frame = "1".to_string();
        assert!(
            ensure_yn_flags(&[
                ("visible", Some(&vis)),
                ("is_frame", Some(&frame)),
                ("is_cache", None)
            ])
            .is_ok()
        );
        let bad = "yes".to_string();
        let err = ensure_yn_flags(&[("visible", Some(&vis)), ("is_frame", Some(&bad))])
            .expect_err("越界必须拒");
        assert!(
            err.to_string().contains("is_frame"),
            "要点名 is_frame，实际: {err}"
        );
    }

    /// b555：Y/N 旗标边界表——None 放行、Y/N 精确放行、其余（含小写 y/n 与
    /// 多字符串）400 并且点名字段。
    #[test]
    fn yes_no_flag_boundary_table() {
        assert!(ensure_yes_no_flag("is_default", None).is_ok());
        assert!(ensure_yes_no_flag("is_default", Some(&"Y".to_string())).is_ok());
        assert!(ensure_yes_no_flag("is_default", Some(&"N".to_string())).is_ok());

        for bad in ["y", "n", "YES", "0", "1", "", " ", " Y ", "true"] {
            let err = ensure_yes_no_flag("is_default", Some(&bad.to_string()))
                .expect_err(&format!("is_default={bad:?} 必须 400"));
            assert!(
                err.to_string().contains("is_default"),
                "错误必须点名字段，实际: {err}"
            );
            assert_eq!(err.code, 400, "越界必须是 400，实际: {err}");
        }
    }
}
