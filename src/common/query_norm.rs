// stepby-axum/src/common/query_norm.rs
//! 查询串 / 表单体「空值归一」的**单一事实源**（b431）。
//!
//! ## 立的案（真机取证，未做假设）
//!
//! 同一个"用户把筛选条件清空"的动作，在本仓落成**三种互不相同的服务端结论**：
//!
//! | 形态 | 实测响应 | 用户看到 |
//! |---|---|---|
//! | `?status=`（`Option<String>` + `eq`） | `200 {total:0, rows:[]}` | **空列表**（以为"没数据"） |
//! | `?deptId=` / `?tenantId=`（`Option<i64>`） | `400 请求参数解析失败` | 一条**不点名字段**的报错 |
//! | `?pageSize=`（`u64` + `default`） | `400 请求参数解析失败` | 同上（分页控件永远不该让用户看到这句） |
//!
//! 根因不是某处写错，而是**没有任何一层定义"参数值为空"的语义**：`serde_urlencoded`
//! 把 `""` 当成合法值交给 DTO，DTO 再把它当成"用户真的要按空串过滤"。
//! 三条不同的下游各有各的后果，其中第二条最坏——**静默 0 行**比报错更难排查。
//!
//! 仓内已有两处**手工**补丁证明这个洞不是理论问题：`sys_web_hook_handler` 的导出入口
//! 注释写着"把'未选状态'折成 Some("") ⇒ repository 加 `status = ''` 过滤 ⇒ 导出恒空"
//! （b228 修过一次），另一处是列表入口。补丁只覆盖那两个调用点，**同类点在其余
//! 二十多个查询 DTO 上依旧存在**——正是"修一处不是修一类"。
//!
//! ## 口径（本模块即契约）
//!
//! - **值为空 ⇒ 该参数视同未提交**。空 = 零长度，或仅由空白构成（`+` / `%20` /
//!   `%09` / `%0A` / `%0D` / `%0B` / `%0C` 的任意组合）。空白对任何筛选都无意义：
//!   `?userName=%20` 实测 `like('% %')` 恒空，`?status=%20` 实测 `eq(' ')` 恒空。
//! - **键保留原样**（含百分号编码，如 `params%5BbeginTime%5D`）——只判断值，不解释键。
//! - **顺序保留**：只做过滤不做重排，重复键（`?a=1&a=2`）的相对次序不变。
//! - **键无值对（`?flag`）同样视为空值**。理由：`serde_urlencoded` 对裸键给的是
//!   `""`，与 `?flag=` 不可区分；而本仓没有任何端点用"裸键即真"的协议
//!   （所有布尔都是显式 `=true`）。
//!
//! ## 为什么在**编码前**判断而不是先解码
//!
//! 先解码会破坏重写后的查询串：`+` 解码成空格后再编码会变 `%20`，`%2B`（字面加号）
//! 解码成 `+` 后再编码会变空格——同一份参数在归一前后**语义漂移**。本模块只识别
//! 空白编码序列并整段跳过，其余字节原样透传，故重写对非空白参数**零改动**。
//! 这也是 `?phone=%2B8613800138000`（字面加号）不会被误伤的原因：`%2B` 不是空白，
//! 只有裸 `+` 才是。

/// 判断**原始（未解码）**参数值是否等价于空白。
///
/// 真 = 零长度，或整体由空白编码序列构成。任何非空白字节（含 `%2B` 这种
/// "解码后是加号"的序列）都返回 `false`——本函数**不**解码。
pub fn raw_value_is_blank(raw: &str) -> bool {
    let mut rest = raw;
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix('+') {
            rest = next;
            continue;
        }
        // ASCII 空白全集：`%20`(空格) / `%09`(TAB) / `%0A`(LF) / `%0D`(CR) /
        // `%0B`(VT) / `%0C`(FF)，十六进制大小写不敏感。
        // 其余 `%XX`（如 `%2B` = '+', `%00`）一律视为"有内容"。
        let taken = rest
            .get(..3)
            .filter(|p| {
                p.eq_ignore_ascii_case("%20")
                    || p.eq_ignore_ascii_case("%09")
                    || p.eq_ignore_ascii_case("%0A")
                    || p.eq_ignore_ascii_case("%0D")
                    || p.eq_ignore_ascii_case("%0B")
                    || p.eq_ignore_ascii_case("%0C")
            })
            .map(|_| 3usize);
        match taken {
            Some(n) => rest = &rest[n..],
            None => return false,
        }
    }
    true
}

/// 归一化一段 `x-www-form-urlencoded` 形式的参数序列（查询串或表单体）。
///
/// 输入与输出都是**原始编码形态**（不解码、不重编码）。空值对整段丢弃；
/// 全为空值时返回空串（调用方据此决定"保留 `?` 占位"还是"不挂查询串"）。
pub fn normalize_query_pairs(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for pair in raw.split('&') {
        if pair.is_empty() {
            // `?a=1&&b=2` / 末尾 `&`：空段不是参数，丢弃
            continue;
        }
        let value = match pair.split_once('=') {
            Some((_, v)) => v,
            // 裸键：值视为空（见模块文档「键无值对」）
            None => "",
        };
        if raw_value_is_blank(value) {
            continue;
        }
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(pair);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_values_are_recognized() {
        for raw in [
            "", "+", "%20", "%20%20", "%09", "%0A", "%0D", "%0B", "%0C", "%20+%09",
        ] {
            assert!(raw_value_is_blank(raw), "{raw:?} 应判为空白");
        }
        // 十六进制字母大小写不敏感（`%0a` 与 `%0A` 同义）
        assert!(raw_value_is_blank("%0a"));
        assert!(raw_value_is_blank("%0b"));
        assert!(raw_value_is_blank("%0c"));
        assert!(!raw_value_is_blank("%2O"), "%2O 不是合法码位 ⇒ 有内容");
    }

    #[test]
    fn non_blank_values_are_kept() {
        for raw in [
            "0", " ", "abc", "%2B", "%2B86", "0+0", "+1", "%00", "%%20", "%25",
        ] {
            assert!(!raw_value_is_blank(raw), "{raw:?} 不得判为空白");
        }
        // `%2B` 是字面加号（解码后为 '+'），不是空白——手机号筛选依赖这条
        assert!(!raw_value_is_blank("%2B8613800138000"));
        // 裸 `+` 才是空格；`a+b` 有内容
        assert!(!raw_value_is_blank("a+b"));
    }

    #[test]
    fn normalization_drops_blank_pairs_and_keeps_order() {
        assert_eq!(normalize_query_pairs("a=&b=1"), "b=1");
        assert_eq!(normalize_query_pairs("a=1&b="), "a=1");
        assert_eq!(normalize_query_pairs("a=1&b=&c=2"), "a=1&c=2");
        assert_eq!(normalize_query_pairs("pageNum=&pageSize="), "");
        assert_eq!(normalize_query_pairs("status=%20&deptId="), "");
        // 顺序与重复键不变
        assert_eq!(normalize_query_pairs("z=1&a=2&z=3"), "z=1&a=2&z=3");
        // 空段（连续 &）不是参数
        assert_eq!(normalize_query_pairs("a=1&&b=2"), "a=1&b=2");
        assert_eq!(normalize_query_pairs("a=1&"), "a=1");
        // 裸键：值视为空 ⇒ 丢弃
        assert_eq!(normalize_query_pairs("flag&a=1"), "a=1");
    }

    /// 键必须原样保留（含百分号编码的 `params[beginTime]`）——只判断值。
    #[test]
    fn keys_are_never_decoded_or_rewritten() {
        assert_eq!(
            normalize_query_pairs("params%5BbeginTime%5D=2026-01-01&params%5BendTime%5D="),
            "params%5BbeginTime%5D=2026-01-01"
        );
        assert_eq!(
            normalize_query_pairs("a%20b=1&c=%20"),
            "a%20b=1",
            "键里的 %20 属于键，不受值判据影响"
        );
    }

    /// 非空白参数必须逐字节原样透传（不得重编码）。
    #[test]
    fn non_blank_pairs_pass_through_byte_for_byte() {
        let raw = "userName=%E5%BC%A0%E4%B8%89&phone=%2B8613800138000&x=a+b&y=%25";
        assert_eq!(normalize_query_pairs(raw), raw);
    }

    /// 反例活性：如果判据退化成"见 '=' 后的空串就丢"，`%20` 会漏网；
    /// 如果判据退化成"含空格就丢"，`%2B` 与 `a+b` 会被误伤。
    #[test]
    fn guard_would_catch_regressions() {
        // 退化实现 A：只认零长度
        fn naive_a(raw: &str) -> bool {
            raw.split_once('=')
                .map(|(_, v)| v.is_empty())
                .unwrap_or(true)
        }
        assert!(naive_a("status="), "退化 A 本身能处理空串");
        assert!(
            !naive_a("status=%20"),
            "退化 A 漏掉空白编码值 —— 本模块必须覆盖它"
        );
        assert!(raw_value_is_blank("%20"), "本模块覆盖退化 A 的漏项");

        // 退化实现 B：把 `+` 一律当空白（不推进游标就无法区分 `a+b`）
        assert!(!raw_value_is_blank("a+b"), "`a+b` 有内容，不得被判空白");
    }
}
