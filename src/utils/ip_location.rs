//! IP 归属地查询工具（基于 MaxMindDB 离线数据库 + ip2region 双库混合）
//!
//! 使用 maxminddb Reader 加载 GeoLite2-City.mmdb 文件，
//! 根据 IP 查询国家/省份/城市信息，拼接为 "国家 省份 城市" 格式。
//!
//! 设计要点：
//! - mmdb 文件不存在时所有查询返回空字符串（graceful 降级）
//! - 内网 IP（10.x / 172.16-31.x / 192.168.x / 127.x）直接返回 "内网IP"
//! - 查询失败或字段缺失时返回空字符串，不抛错
//! - Reader 通过 ArcSwap 持有，支持热加载（不重启服务即可更新 mmdb 文件）
//! - 双库混合模式：ip2region xdb 优先（国内精度更高），未命中再查 mmdb

use arc_swap::ArcSwapOption;
use maxminddb::Reader;
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;

use crate::utils::ip::canonical_ip;
use crate::utils::xdb_reader::XdbReader;

/// 错误文案/日志里只暴露文件名：绝对路径属 AGENTS C.9 的敏感字段。
/// 服务层、Handler 与读库器共用同一口径，避免各处各写一份（b588）。
pub(crate) fn file_label(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("<unreadable>")
        .to_string()
}

/// mmdb 数据库中城市记录的最小化反序列化结构
///
/// 仅提取 names.zh-CN 字段用于拼接中文归属地
#[derive(Debug, Deserialize)]
struct CityRecord {
    #[serde(default)]
    country: Option<CountryRecord>,
    #[serde(default)]
    subdivisions: Option<SubdivisionsRecord>,
    #[serde(default)]
    city: Option<CityNameRecord>,
}

#[derive(Debug, Deserialize)]
struct CountryRecord {
    #[serde(default)]
    names: Option<Names>,
}

#[derive(Debug, Deserialize)]
struct SubdivisionsRecord {
    #[serde(default)]
    names: Option<Names>,
}

#[derive(Debug, Deserialize)]
struct CityNameRecord {
    #[serde(default)]
    names: Option<Names>,
}

#[derive(Debug, Deserialize)]
struct Names {
    #[serde(rename = "zh-CN", default)]
    zh_cn: Option<String>,
}

/// IP 归属地查询器
///
/// 持有 maxminddb Reader（已读取到内存），线程安全，支持热加载。
/// 若 mmdb 文件不存在则 reader 为 None，所有查询返回空字符串。
///
/// 热加载实现：reader 字段使用 `ArcSwapOption<Arc<Reader<Vec<u8>>>>`
/// - 查询时通过 load() 获取当前 `Arc<Reader>`（无锁读）
/// - reload() 时通过 store() 原子替换为新 `Arc<Reader>`
/// - 多线程并发查询与热加载互不阻塞
///
/// 双库混合模式：
/// - xdb_reader 字段使用 `ArcSwapOption<XdbReader>`
/// - 查询时优先查 xdb（国内 IP 精度更高），未命中再查 mmdb
/// - xdb 文件不存在或格式错误时 xdb_reader 为 None，自动降级为 mmdb-only
pub struct IpLocator {
    reader: ArcSwapOption<Reader<Vec<u8>>>,
    xdb_reader: ArcSwapOption<XdbReader>,
}

impl IpLocator {
    /// 创建 IpLocator，若 mmdb 文件不存在则返回 None（所有查询返回空字符串）
    pub fn new(mmdb_path: &str) -> Self {
        let reader = match Reader::open_readfile(mmdb_path) {
            Ok(r) => Some(Arc::new(r)),
            Err(_) => {
                tracing::warn!(
                    file = %file_label(mmdb_path),
                    "加载 mmdb 文件失败，IP 归属地查询将返回空"
                );
                None
            }
        };
        Self {
            reader: ArcSwapOption::new(reader),
            xdb_reader: ArcSwapOption::new(None),
        }
    }

    /// 创建 IpLocator 并尝试加载 mmdb + xdb（双库模式）
    ///
    /// - mmdb 必须可加载（否则查询返回空）
    /// - xdb 加载失败时降级为 mmdb-only（xdb_enabled 为 false 时也不加载）
    pub fn new_with_xdb(mmdb_path: &str, xdb_path: &str, xdb_enabled: bool) -> Self {
        let locator = Self::new(mmdb_path);
        if xdb_enabled {
            // 失败必须留痕：降级为 mmdb-only 会让国内 IP 精度下降，只在 /health 里
            // 看到一个 SKIPPED 不足以定位（原实现 .ok() 把原因整个丢掉）
            if let Err(e) = locator.reload_xdb(xdb_path) {
                tracing::warn!(
                    file = %file_label(xdb_path),
                    reason = %e,
                    "xdb 加载失败，已降级为 mmdb-only（国内 IP 精度下降）"
                );
            }
        }
        locator
    }

    /// 热加载 mmdb 文件（不重启服务即可更新 IP 库）
    ///
    /// 流程：
    /// 1. 读取新 mmdb 文件到内存
    /// 2. 通过 ArcSwap 原子替换旧 Reader
    /// 3. 旧 Reader 由 Arc 引用计数自动回收
    ///
    /// # 参数
    /// - `mmdb_path`：mmdb 文件路径
    ///
    /// # 返回
    /// 成功返回 Ok(())，失败返回 anyhow::Error
    pub fn reload(&self, mmdb_path: &str) -> anyhow::Result<()> {
        let label = file_label(mmdb_path);
        let new_reader = Self::load_reader(mmdb_path)?;
        self.replace_reader(new_reader);
        tracing::info!(file = %label, "mmdb 文件热加载成功");
        Ok(())
    }

    /// 读取并解析 mmdb 文件，返回已装载到内存的 Reader（同步阻塞 IO）。
    ///
    /// b588：更新链路先在阻塞线程池里调用它完成「校验 + 装载」一次读取，随后把同一个
    /// Reader 交给 [`Self::replace_reader`] 原子替换，不再在 rename 之后第二次同步读盘
    /// 并把热加载失败吞成 `success=true`。错误文案只带文件名标签（C.9）。
    pub(crate) fn load_reader(mmdb_path: &str) -> anyhow::Result<Reader<Vec<u8>>> {
        let label = file_label(mmdb_path);
        Reader::open_readfile(mmdb_path).map_err(|e| {
            anyhow::anyhow!(
                "加载 mmdb 文件 {} 失败: {}",
                label,
                crate::common::redact::fold_abs_paths(&e.to_string())
            )
        })
    }

    /// 原子替换当前 mmdb Reader（不触碰文件系统，因而不会失败）。
    ///
    /// 调用方必须先把新库校验/装载成功（[`Self::load_reader`]）再调用本方法，
    /// 这样「磁盘已换新但运行态仍是旧库」在结构上不可达。
    pub(crate) fn replace_reader(&self, new_reader: Reader<Vec<u8>>) {
        self.reader.store(Some(Arc::new(new_reader)));
    }

    /// 热加载 xdb 文件（不重启服务即可更新 ip2region 数据库）
    ///
    /// 流程：
    /// 1. 从文件加载 XdbReader（全文件读入内存）
    /// 2. 通过 ArcSwap 原子替换旧 XdbReader
    /// 3. 旧 XdbReader 由 Arc 引用计数自动回收
    ///
    /// 失败场景：
    /// - 文件不存在
    /// - 文件格式错误（header 指针无效、索引长度不是 12 的倍数）
    pub fn reload_xdb(&self, xdb_path: &str) -> anyhow::Result<()> {
        match XdbReader::from_file(xdb_path) {
            Some(new_reader) => {
                self.xdb_reader.store(Some(Arc::new(new_reader)));
                tracing::info!(file = %file_label(xdb_path), "xdb 文件热加载成功");
                Ok(())
            }
            None => anyhow::bail!("加载 xdb 文件失败（文件不存在或格式错误）"),
        }
    }

    /// 获取当前 mmdb reader 是否已加载（用于状态查询）
    pub fn is_loaded(&self) -> bool {
        self.reader.load().is_some()
    }

    /// 获取当前 xdb reader 是否已加载（用于状态查询）
    pub fn is_xdb_loaded(&self) -> bool {
        self.xdb_reader
            .load()
            .as_ref()
            .map(|r| r.is_loaded())
            .unwrap_or(false)
    }

    /// 查询 IP 归属地（双库混合：xdb 优先，未命中回退 mmdb）
    ///
    /// 返回格式：
    /// - "中国 北京 北京"（国家 省份 城市，空格分隔）
    /// - "内网IP"（内网 IP）
    /// - ""（查询失败或字段缺失）
    pub fn locate(&self, ip: &str) -> String {
        // 先解析并归一（IPv4 映射 IPv6 → IPv4）：非法输入直接返回空；
        // 映射地址按 IPv4 内网规则判定并走 xdb/mmdb 的 IPv4 查询路径，与 utils::ip 同口径。
        let addr = match ip.trim().parse::<IpAddr>() {
            Ok(a) => canonical_ip(a),
            Err(_) => return String::new(),
        };
        // 内网 IP 直接返回 i18n 文案
        if is_private_addr(addr) {
            return crate::tr!("error.ip_location.private_ip").to_string();
        }
        let lookup = addr.to_string();

        // 1. 优先查 xdb（国内精度更高，仅支持 IPv4）
        if let Some(xdb_guard) = self.xdb_reader.load().as_ref()
            && let Some(region) = xdb_guard.lookup_ipv4(&lookup)
        {
            let location = region.to_chinese_location();
            if !location.is_empty() {
                return location;
            }
            // xdb 未命中或解析为空，回退到 mmdb
        }

        // 2. 回退查 mmdb（支持 IPv4 + IPv6）
        let reader_guard = self.reader.load();
        let reader = match &*reader_guard {
            Some(r) => r,
            None => return String::new(),
        };

        // maxminddb 0.29 API：lookup() 返回 LookupResult（延迟解码），
        // 需通过 decode::<T>() 按 T 反序列化。未命中时 decode 返回 Ok(None)。
        let record: CityRecord = match reader.lookup(addr) {
            Ok(r) => match r.decode::<CityRecord>() {
                Ok(Some(rec)) => rec,
                _ => return String::new(),
            },
            Err(_) => return String::new(),
        };

        // 拼接中文归属地（国家 省份 城市）
        let mut parts: Vec<String> = Vec::with_capacity(3);
        if let Some(country) = &record.country
            && let Some(names) = &country.names
            && let Some(ref zh) = names.zh_cn
            && !zh.is_empty()
        {
            parts.push(zh.clone());
        }
        if let Some(subs) = &record.subdivisions
            && let Some(names) = &subs.names
            && let Some(ref zh) = names.zh_cn
            && !zh.is_empty()
        {
            parts.push(zh.clone());
        }
        if let Some(city) = &record.city
            && let Some(names) = &city.names
            && let Some(ref zh) = names.zh_cn
            && !zh.is_empty()
        {
            parts.push(zh.clone());
        }

        parts.join(" ")
    }
}

/// 判断 IP 是否为内网/保留地址（不应作为公网客户端真实 IP 处理）
///
/// 覆盖范围（RFC 1918 / RFC 6598 / RFC 4193 / 特殊用途）：
/// - 10.0.0.0/8（私有）
/// - 172.16.0.0/12（私有，172.16.x ~ 172.31.x）
/// - 192.168.0.0/16（私有）
/// - 100.64.0.0/10（CGNAT，运营商级 NAT，RFC 6598）
/// - 169.254.0.0/16（链路本地 APIPA）
/// - 127.0.0.0/8（回环）
/// - 0.0.0.0 / ::（未指定地址，保留）
/// - IPv4 映射 IPv6（::ffff:a.b.c.d）先归一再按 IPv4 规则判定（b521）
/// - IPv6 回环 ::1 / 链路本地 fe80::/10 / 唯一本地 fc00::/7（ULA, RFC 4193）
///
/// 仅供单测按文本入参断言字符串 → 归一 → 判定的完整口径；生产 `locate` 已先解析再调用
/// `is_private_addr`，因此这里加 `cfg(test)` 避免死代码警告。
#[cfg(test)]
fn is_private_ip(ip: &str) -> bool {
    match ip.trim().parse::<IpAddr>() {
        Ok(addr) => is_private_addr(canonical_ip(addr)),
        Err(_) => false,
    }
}

fn is_private_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            // 0.0.0.0（未指定）
            if v4.is_unspecified() {
                return true;
            }
            let octets = v4.octets();
            // 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // 100.64.0.0/10（CGNAT, RFC 6598）
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return true;
            }
            // 169.254.0.0/16（链路本地 APIPA）
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            // 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            // ::（未指定）与 ::1 回环
            if v6.is_unspecified() || v6.is_loopback() {
                return true;
            }
            // fe80::/10 链路本地
            let segments = v6.segments();
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // fc00::/7 唯一本地地址（ULA, RFC 4193）
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_private_ip_v4() {
        assert!(is_private_ip("10.0.0.1"));
        assert!(is_private_ip("10.255.255.255"));
        assert!(is_private_ip("172.16.0.1"));
        assert!(is_private_ip("172.31.255.255"));
        assert!(is_private_ip("192.168.1.1"));
        assert!(is_private_ip("127.0.0.1"));
        // CGNAT 100.64.0.0/10（RFC 6598）
        assert!(is_private_ip("100.64.0.1"));
        assert!(is_private_ip("100.127.255.255"));
        assert!(!is_private_ip("100.63.0.1"));
        // 链路本地 APIPA 169.254.0.0/16
        assert!(is_private_ip("169.254.0.1"));
        assert!(!is_private_ip("169.253.0.1"));
    }

    #[test]
    fn test_is_not_private_ip_v4() {
        assert!(!is_private_ip("8.8.8.8"));
        assert!(!is_private_ip("172.15.0.1"));
        assert!(!is_private_ip("172.32.0.1"));
        assert!(!is_private_ip("11.0.0.1"));
        assert!(!is_private_ip("128.0.0.1"));
    }

    #[test]
    fn test_is_private_ip_v6() {
        assert!(is_private_ip("::1"));
        assert!(is_private_ip("fe80::1"));
        // IPv6 唯一本地地址（ULA）fc00::/7
        assert!(is_private_ip("fc00::1"));
        assert!(is_private_ip("fd00::1"));
        assert!(!is_private_ip("2001:db8::1"));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_and_unspecified_follow_private_rules() {
        // 双栈监听下 IPv4 对端可能以映射形式出现：内网映射必须得到内网判定
        assert!(is_private_ip("::ffff:10.0.0.1"));
        assert!(is_private_ip("::ffff:127.0.0.1"));
        assert!(is_private_ip("::ffff:192.168.1.1"));
        assert!(is_private_ip("::ffff:100.64.0.1"));
        assert!(!is_private_ip("::ffff:8.8.8.8"));
        // 未指定地址属保留范围，不查归属地
        assert!(is_private_ip("0.0.0.0"));
        assert!(is_private_ip("::"));
        // 映射公网地址不得被误判为内网
        let locator = IpLocator::new("nonexistent.mmdb");
        assert_eq!(locator.locate("  ::ffff:10.0.0.1  "), "内网IP");
        assert_eq!(locator.locate("::ffff:8.8.8.8"), "");
    }

    #[test]
    fn test_locate_with_missing_file() {
        // 文件不存在时返回空字符串
        let locator = IpLocator::new("nonexistent.mmdb");
        assert_eq!(locator.locate("8.8.8.8"), "");
        // 内网 IP 仍返回 "内网IP"
        assert_eq!(locator.locate("127.0.0.1"), "内网IP");
        assert_eq!(locator.locate("10.0.0.1"), "内网IP");
    }

    #[test]
    fn test_locate_with_real_mmdb() {
        // 如果 data/GeoLite2-City.mmdb 存在，验证可以查询公网 IP 归属地
        let locator = IpLocator::new("data/GeoLite2-City.mmdb");
        if locator.is_loaded() {
            let result = locator.locate("8.8.8.8");
            assert!(
                !result.is_empty(),
                "Google DNS 8.8.8.8 should resolve to a location"
            );
            // 使用 dbg! 替代 println!，仅在 --nocapture 时输出
            dbg!("8.8.8.8 location:", &result);
        }
        // 内网 IP 无论文件是否存在都返回 "内网IP"
        assert_eq!(locator.locate("127.0.0.1"), "内网IP");
    }

    #[test]
    fn test_reload_function() {
        // 验证热加载 API 可用性（不依赖实际 mmdb 文件存在）
        let locator = IpLocator::new("nonexistent.mmdb");
        assert!(!locator.is_loaded());
        // reload 一个不存在的文件应失败
        let result = locator.reload("nonexistent.mmdb");
        assert!(result.is_err());

        // b554：返回给管理端/日志的 reload 错误只带文件名标签，不回显绝对目录路径（C.9）
        let err = locator
            .reload("/secret/private/dir/GeoLite2-City.mmdb")
            .unwrap_err()
            .to_string();
        assert!(
            !err.contains("/secret/private"),
            "错误文本不得泄露绝对路径: {err}"
        );
        assert!(
            err.contains("GeoLite2-City.mmdb"),
            "错误文本应保留文件名供定位: {err}"
        );
    }

    /// b588：单次装载入口 `load_reader` 对「不存在」和「非法文件」都只暴露文件名，
    /// 不把绝对目录带进 anyhow 文案（C.9）；这也让更新链路中校验失败的错误可安全落日志。
    #[test]
    fn test_load_reader_errors_are_sanitized() {
        let dir = std::env::temp_dir().join(format!(
            "stepby_b588_ip_locator_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("系统时钟")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let dir_text = dir.to_string_lossy().to_string();
        let missing = dir.join("missing-b588.mmdb");
        let err = IpLocator::load_reader(missing.to_str().expect("utf8 路径"))
            .expect_err("缺失文件必须报错")
            .to_string();
        assert!(err.contains("missing-b588.mmdb"), "应保留文件名: {err}");
        assert!(!err.contains(&dir_text), "不得泄露目录路径: {err}");

        let invalid = dir.join("broken-b588.mmdb");
        std::fs::write(&invalid, b"not-a-mmdb").expect("写入非法库");
        let err = IpLocator::load_reader(invalid.to_str().expect("utf8 路径"))
            .expect_err("非法 mmdb 必须报错")
            .to_string();
        assert!(err.contains("broken-b588.mmdb"), "应保留文件名: {err}");
        assert!(!err.contains(&dir_text), "不得泄露目录路径: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
