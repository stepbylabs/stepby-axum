// stepby-axum/src/common/soft_delete_key.rs
//! 软删释放唯一键的**唯一实现**。
//!
//! 背景：本仓多张表的唯一索引**不含 `del_flag`**（如 `uk_sys_dict_type_tenant`、
//! `uk_sys_user_name`、`uq_report_dataset_code`）——软删行仍占着键值，于是"删掉再建同名"
//! 会撞唯一约束。既有做法是删除时把键值改成 `{原名}_deleted_{主键}` 让位（REGRESS-003 起
//! 在各表各写了一遍 `format!`：改前实测 7 处调用点 —— dict / job / post / role×2 / user×2，
//! 只有 dict 一处按列宽截断；另有租户私有的 `_del_{id}` 格式），
//! 且**都没有按列宽截断**：`sys_user.user_name` 是 `varchar(30)`，21 字符以上的用户名删除后
//! 必然溢出，MySQL 严格模式（默认 `STRICT_TRANS_TABLES`）会直接 1406 报错——SQLite 不校验
//! 长度，所以本机测试恒绿而生产删除失败。
//!
//! 口径：
//! - 后缀固定 `_deleted_{id}`（与既有写法一致，改名后的行仍可读、可审计）；
//! - **总长度不超过列宽**：超出部分从原值尾部截断（不截后缀，主键必须完整可回查）；
//! - 多字节按**字符**截断而非字节（`VARCHAR(n)` 在 MySQL 计字符）；
//! - `max_len` 小于后缀长度时仍返回完整后缀（宁可超宽也不丢主键），但这类表应当在
//!   策略锁 `soft_delete_policy` 里被判红——那是列宽设计错误，不是本函数的职责。
//!
//! 反向语义（从改名值还原原名）由各表自己的恢复路径负责：本函数只保证"唯一键被释放"
//! 与"主键仍可从值里读出"。

/// `{original}_deleted_{id}`，按 `max_len` 截断原值以保证总长不超列宽。
///
/// ```
/// # use stepby_axum::common::soft_delete_key::freed_key;
/// assert_eq!(freed_key("dict_type", 7, 100), "dict_type_deleted_7");
/// // varchar(30)：21 字符的名字 + 后缀会溢出 ⇒ 原值被截到 30 - len("_deleted_9") = 20
/// let long = "a".repeat(30);
/// let freed = freed_key(&long, 9, 30);
/// assert_eq!(freed.chars().count(), 30);
/// assert!(freed.ends_with("_deleted_9"));
/// ```
pub fn freed_key(original: &str, id: i64, max_len: usize) -> String {
    // **幂等**：`恢复 → 再删除` 会把本行再次改名。若当前值已经是本行的改名产物
    // （`{x}_deleted_{同一主键}`），先剥掉它再拼一次，而不是在尾巴上再叠一层。
    let base_str = original_key(original, id).unwrap_or(original);
    let tail = format!("_deleted_{id}");
    let keep = max_len.saturating_sub(tail.chars().count());
    let base: String = base_str.chars().take(keep).collect();
    format!("{base}{tail}")
}

/// 把本行的改名值还原成原名（可连续剥离**同一主键**的多层后缀）。
///
/// 返回 `None` 表示这个值不是本行的改名产物（形状不符，或后缀里的主键不是本行）。
///
/// 为什么允许连续剥离：`恢复 → 再删除` 在 b437 之前会写出
/// `u_deleted_5428_deleted_5428` 这种双层值（b435 登记为已知限制）。只剥一层的话，
/// 恢复出来的名字里仍带着上一轮的后缀——使用者看到的还是删除时造出来的内部值。
/// **每一层都要求主键相等**，所以「本来就叫 `x_deleted_7` 的真实名字」不会被误改
/// （主键不等直接停）。这同时让存量双层行在下一次恢复时自愈。
pub fn original_key(value: &str, id: i64) -> Option<&str> {
    let mut base = value;
    let mut stripped = false;
    while let Some((inner, prev_id)) = split_freed_key(base) {
        if prev_id != id {
            break;
        }
        base = inner;
        stripped = true;
    }
    if stripped { Some(base) } else { None }
}

/// 改名值的后缀解析：`Some(原始值)` 仅当形如 `{original}_deleted_{id}` 且 `id` 可解析。
///
/// 供"恢复/复活"路径使用（如租户编码的 `restore_tenant_code` 同族逻辑）；解析不出来
/// 一律返回 `None` 而不是猜——猜错会把别人的键值当成本行的原名。
pub fn split_freed_key(value: &str) -> Option<(&str, i64)> {
    let (base, tail) = value.rsplit_once("_deleted_")?;
    let id: i64 = tail.parse().ok()?;
    Some((base, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_value_is_kept_verbatim() {
        assert_eq!(freed_key("dict_type", 7, 100), "dict_type_deleted_7");
    }

    #[test]
    fn long_value_is_truncated_to_column_width() {
        let long = "a".repeat(100);
        let freed = freed_key(&long, 123, 64);
        assert_eq!(freed.chars().count(), 64);
        assert!(freed.ends_with("_deleted_123"));
        // 截断发生在原值尾部，后缀完整
        assert_eq!(
            split_freed_key(&freed),
            Some(("a".repeat(64 - 12).as_str(), 123))
        );
    }

    #[test]
    fn multibyte_truncates_by_chars_not_bytes() {
        let long = "汉".repeat(40);
        let freed = freed_key(&long, 5, 30);
        assert_eq!(freed.chars().count(), 30);
        assert!(freed.ends_with("_deleted_5"));
        // 30 - len("_deleted_5"=10) = 20 个汉字
        assert!(freed.starts_with(&"汉".repeat(20)));
    }

    #[test]
    fn wide_id_still_fits() {
        let freed = freed_key("name", i64::MAX, 30);
        assert_eq!(freed.chars().count(), 30);
        assert!(freed.ends_with(&format!("_deleted_{}", i64::MAX)));
    }

    #[test]
    fn tiny_column_keeps_the_primary_key_and_overflows_loudly() {
        // 列宽小于后缀：不丢主键（宁可超宽），这类表由策略锁判红，而不是悄悄丢 id
        let freed = freed_key("abc", 42, 4);
        assert_eq!(freed, "_deleted_42");
    }

    #[test]
    fn split_round_trips_and_rejects_other_shapes() {
        assert_eq!(split_freed_key("alice_deleted_12"), Some(("alice", 12)));
        assert_eq!(split_freed_key("alice"), None);
        assert_eq!(split_freed_key("alice_deleted_x"), None);
        assert_eq!(split_freed_key("_deleted_12"), Some(("", 12)));
    }

    /// b437：`恢复 → 再删除` 不得把后缀叠起来。
    ///
    /// 这条判据盯的是**写入侧幂等**：读侧只剥一层，写入侧一叠就再也回不到原名。
    #[test]
    fn freed_key_is_idempotent_for_the_same_primary_key() {
        let once = freed_key("alice", 5428, 30);
        assert_eq!(once, "alice_deleted_5428");
        // 同一个主键再删除一次（恢复之后又删）⇒ 输出与上一次逐字相同
        assert_eq!(freed_key(&once, 5428, 30), once);
        // 已经叠了两层的存量行也必须自愈回"一层"
        assert_eq!(
            freed_key(&format!("{once}_deleted_5428"), 5428, 30),
            once,
            "存量双层行应自愈成单层（否则回收站永远显示删除时的内部值）"
        );
    }

    /// 对照组：**别的**主键的后缀不得被剥掉——那可能是真实名字。
    #[test]
    fn freed_key_keeps_suffixes_of_other_primary_keys() {
        // 主键 7 的行，名字本来就（或历史上）叫 `alice_deleted_5`
        assert_eq!(
            freed_key("alice_deleted_5", 7, 100),
            "alice_deleted_5_deleted_7"
        );
        // 剥错方向的反例：只看形状不比对主键的实现会输出 `alice_deleted_7`
        assert_ne!(freed_key("alice_deleted_5", 7, 100), "alice_deleted_7");
    }

    /// 列宽仍然生效：剥离与截断同时发生时也不得超宽。
    #[test]
    fn freed_key_truncates_even_after_stripping() {
        let long = "汉".repeat(40);
        let once = freed_key(&long, 9, 30);
        assert_eq!(once.chars().count(), 30);
        let twice = freed_key(&once, 9, 30);
        assert_eq!(twice.chars().count(), 30);
        assert_eq!(twice, once);
    }
}
