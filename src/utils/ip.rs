// stepby-axum/src/utils/ip.rs
//! 客户端 IP 提取工具
//!
//! 从请求头提取客户端真实 IP，基于可信代理白名单校验 X-Forwarded-For 链。
//! 原 P1-17：从 handler/auth_handler.rs 迁移至 utils/ip.rs，消除 middleware → handler 的反向依赖。

use axum::http::HeaderMap;

/// IPv4 映射的 IPv6（`::ffff:a.b.c.d`）归一为 IPv4 语义（b520）。
///
/// 双栈监听时 IPv4 对端会被内核表示为映射地址；不归一的话
/// `trusted_proxies = ["10.0.0.0/8"]` / 登录黑名单 `"203.0.113.5"` 都匹配不到
/// `::ffff:10.0.0.1` / `::ffff:203.0.113.5`，导致转发头被忽略或封禁失效。
pub(crate) fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// 从请求头提取客户端 IP
///
/// 安全策略（基于可信代理白名单）：
/// 1. 无可信代理时直接使用 TCP 对端 IP（不信任任何转发头）
/// 2. 直连客户端不在白名单内时，不信任 XFF 头
/// 3. 对提取的字符串做 IP 格式校验，非法则回退到对端 IP
///
/// 注意：trusted_proxies 支持精确 IP（如 "127.0.0.1"）和 CIDR（如 "10.0.0.0/8"）。
/// 生产环境应配置为反向代理的真实 IP，防止客户端伪造 X-Forwarded-For。
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: std::net::IpAddr,
    trusted_proxies: &[String],
) -> String {
    let peer_ip = canonical_ip(peer_ip);
    // 无可信代理时，直接使用 TCP 对端 IP（最安全，不信任任何转发头）
    if trusted_proxies.is_empty() {
        return peer_ip.to_string();
    }

    // 直连客户端不在可信代理白名单内时，不信任 XFF 头
    if !is_trusted_proxy(&peer_ip, trusted_proxies) {
        return peer_ip.to_string();
    }

    // 直连客户端是可信代理：从 X-Forwarded-For 链中提取真实客户端 IP。
    // 同名头可有多行（HTTP 语义等价于按出现顺序逗号拼接）：只读第一行会忽略可信代理
    // 后续追加的真实客户端/代理链，从而采信第一行里客户端伪造的地址；任一行非 UTF-8 或
    // 任一 token 非法都整链 fail-closed。
    let mut xff_lines: Vec<&str> = Vec::new();
    let mut xff_has_invalid_utf8 = false;
    for value in headers.get_all("x-forwarded-for") {
        match value.to_str() {
            Ok(line) => xff_lines.push(line),
            Err(_) => {
                xff_has_invalid_utf8 = true;
                break;
            }
        }
    }
    if !xff_has_invalid_utf8 && !xff_lines.is_empty() {
        let xff = xff_lines.join(",");
        // XFF 格式: "client, proxy1, proxy2" — 从右向左跳过可信代理，取第一个不可信 IP。
        // 任一 token 非法（解析失败/空串）则整条链不可信：不能静默跳过坏 token 继续向左取，
        // 否则畸形链（如 "spoof, garbage"）会被当成合法代理链而采信最左侧可伪造地址。
        let parsed: Option<Vec<std::net::IpAddr>> = xff
            .split(',')
            .map(|s| s.trim().parse::<std::net::IpAddr>().ok().map(canonical_ip))
            .collect();
        if let Some(ips) = parsed {
            for ip in ips.iter().rev() {
                if !is_trusted_proxy(ip, trusted_proxies) {
                    return ip.to_string();
                }
            }
            // 全部是可信代理（罕见），取最左侧
            if let Some(first) = ips.first() {
                return first.to_string();
            }
        }
    }

    // 回退到 X-Real-IP
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
    {
        return canonical_ip(ip).to_string();
    }

    peer_ip.to_string()
}

/// 解析可信代理链路下外部访问协议（`X-Forwarded-Proto`）。
///
/// 仅当 TCP 对端位于 `trusted_proxies` 白名单时才采信该头（与 `extract_client_ip`
/// 共用同一个代理信任边界）；多段逗号链取**末段**（紧邻后端、由最近一跳可信代理
/// 追加的协议值，避免客户端伪造首段 `https` 被链路尾部 `http` 追加后误放行），
/// 大小写归一且只接受 `http` / `https`，空值、未知协议或不可信来源一律回退 `http`，
/// 避免将畸形值拼进回调/Issuer URL。
pub(crate) fn trusted_forwarded_proto(
    headers: &HeaderMap,
    peer_ip: std::net::IpAddr,
    trusted_proxies: &[String],
) -> &'static str {
    if trusted_proxies.is_empty() || !is_trusted_proxy(&peer_ip, trusted_proxies) {
        return "http";
    }
    let mut proto_lines: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-proto") {
        match value.to_str() {
            Ok(line) => proto_lines.push(line),
            // 任一同名头非 UTF-8：整链不可信，避免忽略后续由代理追加的值
            Err(_) => return "http",
        }
    }
    let joined = proto_lines.join(",");
    joined
        .split(',')
        .next_back()
        .map(str::trim)
        .and_then(|s| {
            if s.eq_ignore_ascii_case("https") {
                Some("https")
            } else if s.eq_ignore_ascii_case("http") {
                Some("http")
            } else {
                None
            }
        })
        .unwrap_or("http")
}

/// 判断 IP 是否在可信代理白名单内
///
/// 支持格式：
/// - 精确 IP：如 "127.0.0.1"、"::1"
/// - CIDR：如 "10.0.0.0/8"、"192.168.0.0/16"
pub(crate) fn is_trusted_proxy(ip: &std::net::IpAddr, trusted: &[String]) -> bool {
    let ip = canonical_ip(*ip);
    for entry in trusted {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        // 精确匹配
        if let Ok(trusted_ip) = entry.parse::<std::net::IpAddr>() {
            if ip == canonical_ip(trusted_ip) {
                return true;
            }
            continue;
        }
        // CIDR 匹配
        if let Some((cidr_ip_str, prefix_len_str)) = entry.split_once('/')
            && let (Ok(cidr_ip), Ok(prefix_len)) = (
                cidr_ip_str.parse::<std::net::IpAddr>(),
                prefix_len_str.parse::<u32>(),
            )
            && ip_in_cidr(&ip, &cidr_ip, prefix_len)
        {
            return true;
        }
    }
    false
}

/// b349：单条 IP/CIDR 混合匹配——`is_trusted_proxy` 的逐条内联判定提炼为
/// 通用助手。登录黑名单（`sys.login.blackIPList`）此前只做**精确字符串比对**，
/// 运维按网段拉黑（`203.0.113.0/24`）时每个 IP 照常登录（字面量不等），
/// 黑名单页显示"已生效"实则零拦截；本仓 CIDR 能力现成，复用即可。
pub(crate) fn ip_matches_entry(ip: &std::net::IpAddr, entry: &str) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    let ip = canonical_ip(*ip);
    if let Ok(exact) = entry.parse::<std::net::IpAddr>() {
        return ip == canonical_ip(exact);
    }
    if let Some((cidr_ip_str, prefix_len_str)) = entry.split_once('/')
        && let (Ok(cidr_ip), Ok(prefix_len)) = (
            cidr_ip_str.parse::<std::net::IpAddr>(),
            prefix_len_str.parse::<u32>(),
        )
        && ip_in_cidr(&ip, &cidr_ip, prefix_len)
    {
        return true;
    }
    false
}

/// 把 CIDR 侧归一成 IPv4 `(网络地址, 前缀长度)`。
///
/// IPv4 映射的 IPv6 网段（如 `::ffff:10.0.0.0/104`）前 96 位固定是映射前缀，
/// 其 IPv4 语义前缀要减去 96；前缀 `< 96` 时该网段覆盖非映射 IPv6 区域，不能折成 IPv4。
fn cidr_as_ipv4(cidr_ip: &std::net::IpAddr, prefix_len: u32) -> Option<(std::net::Ipv4Addr, u32)> {
    match cidr_ip {
        std::net::IpAddr::V4(v4) => Some((*v4, prefix_len)),
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .and_then(|v4| prefix_len.checked_sub(96).map(|prefix| (v4, prefix))),
    }
}

/// 判断 IP 是否在 CIDR 范围内
fn ip_in_cidr(ip: &std::net::IpAddr, cidr_ip: &std::net::IpAddr, prefix_len: u32) -> bool {
    let ip = canonical_ip(*ip);
    match (&ip, cidr_ip) {
        (std::net::IpAddr::V4(addr), _) => {
            let Some((cidr, prefix_len)) = cidr_as_ipv4(cidr_ip, prefix_len) else {
                return false;
            };
            if prefix_len > 32 {
                return false;
            }
            let mask: u32 = if prefix_len == 0 {
                0
            } else {
                (!0u32) << (32 - prefix_len)
            };
            (u32::from(*addr) & mask) == (u32::from(cidr) & mask)
        }
        (std::net::IpAddr::V6(addr), std::net::IpAddr::V6(cidr)) => {
            if prefix_len > 128 {
                return false;
            }
            let addr_bytes = addr.octets();
            let cidr_bytes = cidr.octets();
            let full_bytes = (prefix_len / 8) as usize;
            let remainder_bits = prefix_len % 8;
            // 完整字节比较
            if addr_bytes[..full_bytes] != cidr_bytes[..full_bytes] {
                return false;
            }
            // 剩余位比较
            if remainder_bits > 0 && full_bytes < 16 {
                let mask = (!0u8) << (8 - remainder_bits);
                if (addr_bytes[full_bytes] & mask) != (cidr_bytes[full_bytes] & mask) {
                    return false;
                }
            }
            true
        }
        // IPv4 与 IPv6 不可比
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_headers() -> HeaderMap {
        HeaderMap::new()
    }

    #[test]
    fn test_no_trusted_proxies_returns_peer_ip() {
        let headers = make_headers();
        let peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let result = extract_client_ip(&headers, peer, &[]);
        assert_eq!(result, "127.0.0.1");
    }

    #[test]
    fn test_trusted_proxy_xff_extraction() {
        let mut headers = make_headers();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, 10.0.0.1"),
        );
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let trusted = vec!["10.0.0.0/8".to_string()];
        let result = extract_client_ip(&headers, peer, &trusted);
        assert_eq!(result, "203.0.113.5");
    }

    #[test]
    fn test_untrusted_peer_ignored_xff() {
        let mut headers = make_headers();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let trusted = vec!["10.0.0.0/8".to_string()];
        // peer 不在可信代理白名单，直接返回 peer_ip
        let result = extract_client_ip(&headers, peer, &trusted);
        assert_eq!(result, "192.168.1.1");
    }

    #[test]
    fn test_malformed_xff_chain_is_rejected_as_a_whole() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let trusted = vec!["10.0.0.0/8".to_string()];
        for xff in [
            "203.0.113.5, not-an-ip",
            "203.0.113.5, garbage, 10.0.0.1",
            "203.0.113.5, ",
            "",
        ] {
            let mut headers = make_headers();
            headers.insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
            assert_eq!(
                extract_client_ip(&headers, peer, &trusted),
                "10.0.0.1",
                "非法 XFF 链 {xff:?} 不得被部分采信"
            );
        }
    }

    #[test]
    fn trusted_forwarded_proto_respects_trusted_proxies_and_validates_values() {
        let trusted = vec!["10.0.0.0/8".to_string()];
        let trusted_peer: IpAddr = "10.0.0.5".parse().unwrap();
        let untrusted_peer: IpAddr = "192.168.1.1".parse().unwrap();

        let mut headers = make_headers();
        headers.insert("x-forwarded-proto", HeaderValue::from_static("HTTPS, http"));
        assert_eq!(
            trusted_forwarded_proto(&headers, untrusted_peer, &trusted),
            "http",
            "不可信直连来源伪造协议头必须被忽略"
        );
        assert_eq!(
            trusted_forwarded_proto(&headers, trusted_peer, &[]),
            "http",
            "未配置可信代理时不采信转发头"
        );
        assert_eq!(
            trusted_forwarded_proto(&headers, trusted_peer, &trusted),
            "http",
            "多段链末段为 http 时必须拒绝（客户端伪造首段 https 不得绕过）"
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("http, HTTPS"));
        assert_eq!(
            trusted_forwarded_proto(&headers, trusted_peer, &trusted),
            "https",
            "可信代理在链末追加的 HTTPS 应归一为小写并采信"
        );

        headers.insert("x-forwarded-proto", HeaderValue::from_static("ftp"));
        assert_eq!(
            trusted_forwarded_proto(&headers, trusted_peer, &trusted),
            "http",
            "未知协议不得拼进生成 URL"
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("   "));
        assert_eq!(
            trusted_forwarded_proto(&headers, trusted_peer, &trusted),
            "http"
        );

        // 同名多行：第一行合法但后续行不可解析为文本时必须整链 fail-closed，
        // 不能像旧实现那样只读第一行而忽略代理追加的后续值。
        let mut multi = HeaderMap::new();
        multi.append("x-forwarded-proto", HeaderValue::from_static("https"));
        multi.append(
            "x-forwarded-proto",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert_eq!(
            trusted_forwarded_proto(&multi, trusted_peer, &trusted),
            "http"
        );
    }

    /// b554：同名 X-Forwarded-For 多行（RFC 语义等价逗号拼接）——旧实现只看第一行，
    /// 客户端伪造的第一行会绕过可信代理追加在第二行的真实客户端地址。
    #[test]
    fn test_multi_header_xff_is_combined_and_validated_as_a_whole() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let trusted = vec!["10.0.0.0/8".to_string()];

        // 客户端伪造第一行，可信代理把真实客户端与自身追加在第二行
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, 10.0.0.2"),
        );
        assert_eq!(
            extract_client_ip(&headers, peer, &trusted),
            "203.0.113.5",
            "必须合并所有同名头并从右向左跳过可信代理，不得采信第一行伪造值"
        );

        // 第二行含畸形 token：整条链拒绝，回退 peer（不得只解析第一行合理链）
        let mut malformed = HeaderMap::new();
        malformed.append("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
        malformed.append("x-forwarded-for", HeaderValue::from_static("garbage"));
        assert_eq!(extract_client_ip(&malformed, peer, &trusted), "10.0.0.1");

        // 第二行非 UTF-8：整链拒绝，回退 peer
        let mut non_utf8 = HeaderMap::new();
        non_utf8.append("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
        non_utf8.append("x-forwarded-for", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(extract_client_ip(&non_utf8, peer, &trusted), "10.0.0.1");
    }

    #[test]
    fn test_cidr_matching_v4() {
        let ip = "10.0.5.100".parse().unwrap();
        assert!(is_trusted_proxy(&ip, &["10.0.0.0/8".to_string()]));
        assert!(!is_trusted_proxy(&ip, &["192.168.0.0/16".to_string()]));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_matches_ipv4_proxy_rules() {
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(is_trusted_proxy(&mapped, &["10.0.0.0/8".to_string()]));
        assert!(is_trusted_proxy(&mapped, &["10.0.0.1".to_string()]));
        assert!(!is_trusted_proxy(&mapped, &["192.168.0.0/16".to_string()]));
        // 映射网段的前缀要扣掉固定 96 位映射前缀，否则 /104 被当成 IPv4 非法前缀恒 false
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(is_trusted_proxy(&v4, &["::ffff:10.0.0.0/104".to_string()]));
        assert!(is_trusted_proxy(
            &mapped,
            &["::ffff:10.0.0.0/120".to_string()]
        ));
        assert!(!is_trusted_proxy(
            &mapped,
            &["::ffff:10.0.1.0/120".to_string()]
        ));

        let mut headers = make_headers();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.5, 10.0.0.1"),
        );
        let trusted = vec!["10.0.0.0/8".to_string()];
        assert_eq!(extract_client_ip(&headers, mapped, &trusted), "203.0.113.5");
        assert_eq!(
            extract_client_ip(&make_headers(), mapped, &trusted),
            "10.0.0.1"
        );
    }
}
#[cfg(test)]
mod ip_matches_entry_tests {
    use super::*;
    use std::net::IpAddr;

    /// b349：黑名单 CIDR 双匹配——原实现只做精确字符串比对，运维按网段拉黑
    /// （203.0.113.0/24）时该网段每个 IP 照常登录（字面量不等），黑名单页
    /// 显示"已生效"实则零拦截。判据：精确 IP 命中、CIDR 网段命中、跨族不命中、
    /// 非法条目不命中（fail-open 只对无法解析的条目，合法 CIDR 必须生效）。
    #[test]
    fn ip_matches_entry_covers_exact_cidr_and_cross_family() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        // 精确 IP
        assert!(ip_matches_entry(&v4, "203.0.113.5"));
        assert!(ip_matches_entry(&v4, " 203.0.113.5 ")); // trim 容忍
        assert!(!ip_matches_entry(&v4, "203.0.113.6"));
        // CIDR 网段（修复前恒 false —— 字面量 "203.0.113.5" != "203.0.113.0/24"）
        assert!(
            ip_matches_entry(&v4, "203.0.113.0/24"),
            "网段条目必须命中网段内 IP（黑名单 CIDR 修复判据）"
        );
        assert!(!ip_matches_entry(&v4, "203.0.114.0/24"));
        // 短前缀
        assert!(ip_matches_entry(&v4, "203.0.0.0/16"));
        // 跨族（V4 IP vs V6 CIDR）不命中
        assert!(!ip_matches_entry(&v4, "2001:db8::/32"));
        // 非法条目不命中（fail-open 但不会 panic）
        assert!(!ip_matches_entry(&v4, "not-an-ip"));
        assert!(!ip_matches_entry(&v4, ""));
        // IPv6 精确
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(ip_matches_entry(&v6, "2001:db8::1"));
        assert!(ip_matches_entry(&v6, "2001:db8::/32"));
        // IPv4 映射地址与 IPv4 条目互相匹配（b520）
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        assert!(ip_matches_entry(&mapped, "203.0.113.5"));
        assert!(ip_matches_entry(&mapped, "203.0.113.0/24"));
        assert!(ip_matches_entry(&mapped, "::ffff:203.0.113.0/120"));
        assert!(!ip_matches_entry(&mapped, "::ffff:203.0.114.0/120"));
        assert!(ip_matches_entry(&v4, "::ffff:203.0.113.5"));
    }
}
