// stepby-axum/src/common/net_addr.rs
//! `host:port` 文本拼接的单一事实源（b538）。
//!
//! 背景：裸 IPv6 字面量必须先用方括号包住才能与端口拼接
//! （`::1` + 8080 → `[::1]:8080`）。此前 `main.rs` 直接
//! `format!("{host}:{port}")`，配置 `[server].host = "::"` / `"::1"` 时拼出
//! `:::8080` / `::1:8080`，`TcpListener::bind` 解析失败导致服务无法启动；
//! `utils/dns_txt.rs::normalize_resolver` 同样把裸 IPv6 拼成 `::1:53`，
//! 使 `/etc/resolv.conf` 中的 IPv6 `nameserver` 或 `TENANT_DNS_RESOLVERS=::1`
//! 无法被 `lookup_host` 当作带端口的地址解析。
//!
//! 统一口径：输入若为 IPv6 字面量（允许已带方括号）则输出 `[v6]:port`；
//! IPv4 与普通主机名保持 `host:port`。含冒号的未解析字面量（如带 zone id
//! 的 `fe80::1%eth0`）也按 IPv6 加方括号，避免生成歧义地址。

use std::net::Ipv6Addr;

/// 把 host 与 port 拼成可交给 socket / URL / `lookup_host` 解析的地址文本。
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    if bare.parse::<Ipv6Addr>().is_ok() || bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_hostname_without_brackets() {
        assert_eq!(format_host_port("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_host_port(" localhost ", 3000), "localhost:3000");
    }

    #[test]
    fn brackets_bare_and_bracketed_ipv6_literals() {
        assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
        assert_eq!(format_host_port("::", 0), "[::]:0");
        assert_eq!(format_host_port("[::1]", 8080), "[::1]:8080");
        assert_eq!(
            format_host_port("2001:db8::10", 5353),
            "[2001:db8::10]:5353"
        );
        // zone id 不是 std Ipv6Addr 可解析形态，但仍含冒号，必须加方括号避免歧义
        assert_eq!(format_host_port("fe80::1%eth0", 53), "[fe80::1%eth0]:53");
    }
}
