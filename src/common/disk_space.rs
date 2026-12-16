// stepby-axum/src/common/disk_space.rs
//! 落盘类操作的**磁盘余量**判据（单一实现）。
//!
//! 立案（b420）：备份轮转解决的是"历史文件太多"，但**当前这一次**写盘仍可能把磁盘写满——
//! 一个 3 GB 的 dump 写到只剩 500 MB 的盘上，结果是 OS 层 ENOSPC：备份失败、数据库写失败、
//! 全站 500，而运维看到的第一条错误是"备份失败"（真正的原因是它把盘写满了）。
//! 现有防抖只是"同一人 60 秒一次" + 全局许可 1，与"还剩多少空间"完全无关。
//!
//! 设计取舍（三条，缺一条就会变成"后备份不了"的新故障）：
//! 1. **fail-open**：取不到可用空间（sysinfo 无该挂载点 / canonicalize 失败）一律放行，
//!    只 WARN 一次。把"量不出来"当成"不够"会让容器化部署（bind mount / overlayfs
//!    的挂载点与 `Path::starts_with` 对不上）永远备份不了——那是比写满盘更确定的事故。
//! 2. **需要的空间取上界估计**：调用方给"最近一次成功备份的体积"，本模块乘安全系数
//!    并加保底余量；给不出估计时用 [`crate::common::disk_space::MIN_HEADROOM_BYTES`] 兜底（不因为估不出来就跳过检查）。
//! 3. **判据是纯函数**（[`crate::common::disk_space::headroom_is_sufficient`]），挂载点解析只是取数的实现细节——
//!    否则这条判据只能在"恰好磁盘快满"的机器上被验证，等于没有判据。

use std::path::{Path, PathBuf};

use sysinfo::Disks;

/// 保底余量：无论估计值多少，都要求盘上至少还剩这么多。
///
/// 为什么是 256 MB：备份产物之外，同一次操作还要临时文件（sqlite 恢复的临时明文、
/// 加密备份的 `.enc_tmp`），以及数据库自身的写入放大。低于这个量的机器本来就不该
/// 在这台盘上做备份——拒绝比"写一半 ENOSPC"更容易理解。
pub const MIN_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;

/// 体积安全系数（百分比）：估计值 × 1.25。
///
/// 备份产物会比"上一次"更大（库在增长），且 dump/加密的临时产物可能瞬时与产物等量。
/// 125% 是保守但不至于把正常备份挡掉的取值。
pub const HEADROOM_SAFETY_PCT: u64 = 125;

/// 本次产物**至少**需要的可用空间（估计值放大 + 保底余量取大者）。
///
/// 单独抽出来给错误文案用：拒绝时必须同时报"可用多少"与"需要多少"，
/// 两处各算一遍必然漂移（一处改了系数、另一处没改 ⇒ 文案与实际判定互相打脸）。
///
/// 用 `u128` 中间量：`u64::MAX * 125 / 100` 若在 u64 里算，`saturating_mul` 会先饱和到
/// `u64::MAX` 再除以 100 ⇒ **极大估计反而要求更少空间**（判定从"肯定不够"翻成"够"）。
/// 本函数必须保证"估计越大要求越大"，所以放大在 u128 里做、再钳回 u64。
pub fn required_bytes(needed_hint: u64) -> u64 {
    let scaled =
        (needed_hint as u128 * HEADROOM_SAFETY_PCT as u128 / 100).min(u64::MAX as u128) as u64;
    scaled.max(MIN_HEADROOM_BYTES)
}

/// 判定"可用空间是否够写下这次产物"。
///
/// - `free_bytes`：目标目录所在文件系统的可用字节；
/// - `needed_hint`：本次产物的**上界估计**（0 表示调用方拿不出估计）。
///
/// 口径：`free > required_bytes(needed_hint)`。
/// 用**严格大于**而不是 `>=`：恰好等于余量时，写盘过程本身的元数据/日志就会越线。
pub fn headroom_is_sufficient(free_bytes: u64, needed_hint: u64) -> bool {
    free_bytes > required_bytes(needed_hint)
}

/// 取 `path` 所在文件系统的可用字节。
///
/// 返回 `None` 的三种来路（都属"量不出来"，调用方必须 fail-open）：
/// 路径解析失败、没有任何挂载点是它前缀、sysinfo 尚未刷新出该盘。
///
/// 匹配规则取**最长前缀**：`/` 与 `/data` 同时匹配 `/data/backups` 时必须选后者，
/// 否则会把根分区的余量当成数据盘的（容器里两者常常不是同一个 fs）。
pub fn free_bytes_for(path: &Path) -> Option<u64> {
    let abs: PathBuf = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    // canonicalize 会把相对路径、`..` 统一掉；目录不存在时退化为"用它的父目录"来匹配
    // （备份目录是 mkdir -p 出来的，调用点可能在创建之前）。
    let probe = match abs.canonicalize() {
        Ok(p) => p,
        Err(_) => abs
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| abs.clone()),
    };

    let probe_key = mount_key(&probe);
    let disks = Disks::new_with_refreshed_list();
    pick_most_specific_mount(
        &probe_key,
        disks
            .list()
            .iter()
            .map(|disk| (mount_key(disk.mount_point()), disk.available_space())),
    )
}

/// 在候选挂载点中按最长前缀挑出与 `probe_key` 最匹配的可用空间。
///
/// 前缀长度用字节长度：同一 `probe_key` 的两个不同前缀长度必然不同，长度越大越具体
/// （`/data` 比 `/` 长），且不受根路径分隔符个数与根目录相同的影响；路径边界由
/// [`mount_prefix_matches`] 单点判定。
fn pick_most_specific_mount<I>(probe_key: &str, mounts: I) -> Option<u64>
where
    I: IntoIterator<Item = (String, u64)>,
{
    let mut best: Option<(usize, u64)> = None;
    for (mount_key_str, available) in mounts {
        if !mount_prefix_matches(probe_key, &mount_key_str) {
            continue;
        }
        let prefix_len = mount_key_str.len();
        if best.is_none_or(|(len, _)| prefix_len > len) {
            best = Some((prefix_len, available));
        }
    }
    best.map(|(_, free)| free)
}

/// `probe_key` 是否落在挂载点 `mount_key_str` 下（按路径段边界匹配，防止 `/data` 误吞 `/database`）。
fn mount_prefix_matches(probe_key: &str, mount_key_str: &str) -> bool {
    if mount_key_str.is_empty() || !probe_key.starts_with(mount_key_str) {
        return false;
    }
    // b532：probe 恰好等于非根挂载点本身时，旧实现只检查「前缀之后是否还有分隔符」，
    // 长度越界判 false —— /data 被漏配到 / 的余量上（两个分区容量不同时余量闸会误放行
    // 写满数据盘，或误拦本来够用的大盘）。相等即落在该挂载点内。
    if probe_key == mount_key_str {
        return true;
    }
    if mount_key_str.ends_with(['/', '\\']) {
        return true;
    }
    probe_key
        .as_bytes()
        .get(mount_key_str.len())
        .is_some_and(|b| *b == b'/' || *b == b'\\')
}

/// 挂载点比较键：统一分隔符、去掉 Windows 的 `\\?\` verbatim 前缀、Windows 下转小写。
///
/// 三条都不是洁癖，各自对应一个实测会静默失效的形态：
/// - `Path::canonicalize` 在 Windows 上返回 `\\?\D:\...`，而 sysinfo 的 mount_point 是
///   `D:\` ⇒ 直接 `starts_with` **永远为假**，余量闸会 100% fail-open（等于没做）；
/// - 盘符大小写（`d:\` vs `D:\`）在 `Path::components` 比较里是**敏感**的；
/// - 反斜杠/正斜杠混用（配置里写 `D:/backups` 时）。
fn mount_key(p: &Path) -> String {
    let s = p
        .to_string_lossy()
        .replace('/', std::path::MAIN_SEPARATOR_STR);
    // Windows verbatim UNC 前缀 `\\?\UNC\server\share` 的正文是 `\\server\share`；
    // 只剥 `\\?\` 会留下 `UNC\server\share`，与 sysinfo 的 UNC 挂载点 `\\server\share`
    // 永不前缀匹配 ⇒ 网络共享目录上的备份余量检查静默 fail-open。
    let s = if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    #[cfg(windows)]
    {
        s.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

/// 人类可读的字节数（错误文案与文件/日志列表共用的单一实现；与前端 `formatFileSize` 同口径）。
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 判据边界：恰好等于余量必须拒（`>` 不是 `>=`）；
    /// 估计值放大到 125% 之后仍有余量才放行。
    #[test]
    fn headroom_boundaries_are_strict_and_scaled() {
        // 估计 100 MB → 需要 max(125, 256) = 256 MB
        assert!(!headroom_is_sufficient(
            MIN_HEADROOM_BYTES,
            100 * 1024 * 1024
        ));
        assert!(headroom_is_sufficient(
            MIN_HEADROOM_BYTES + 1,
            100 * 1024 * 1024
        ));
        // 估计 1 GB → 需要 1.25 GB（保底余量不再是上界）
        let gb = 1024 * 1024 * 1024;
        assert!(!headroom_is_sufficient(gb, gb), "1 GB 可用写不下 1 GB 产物");
        assert!(!headroom_is_sufficient(gb + gb / 4, gb), "恰好 125% 仍不够");
        assert!(headroom_is_sufficient(gb + gb / 4 + 1, gb));
        // hint = 0（拿不出估计）⇒ 退化为保底余量，而不是"永远够"
        assert!(!headroom_is_sufficient(MIN_HEADROOM_BYTES, 0));
        assert!(headroom_is_sufficient(MIN_HEADROOM_BYTES + 1, 0));
        // 溢出防护：极大估计不得回绕成"够"
        assert!(!headroom_is_sufficient(u64::MAX / 2, u64::MAX));
    }

    /// 取数至少能返回一个确定结局（Some 或 None），不得 panic；
    /// 当前工作目录一定挂在某个盘上 ⇒ 这里断言 Some（拿不到说明平台适配坏了，
    /// 而"拿不到"的后果是 fail-open，必须能被本测试看见）。
    #[test]
    fn free_bytes_is_observable_for_cwd() {
        let cwd = std::env::current_dir().expect("cwd");
        let free = free_bytes_for(&cwd);
        assert!(
            free.is_some(),
            "当前工作目录所在盘必须能取到可用空间（取不到会让余量检查永远 fail-open）"
        );
    }

    /// 不存在的路径也要能给出结局（退化为父目录匹配），不 panic
    #[test]
    fn missing_path_falls_back_to_parent() {
        let p = std::env::current_dir()
            .expect("cwd")
            .join("__no_such_dir_b420__")
            .join("backups");
        let _ = free_bytes_for(&p); // 只为确认不 panic；值可以是 None 或父盘余量
    }

    #[test]
    fn human_bytes_is_readable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
        // 大容量监控/备份余量文案：单位表覆盖到 EB，避免在 TB 上溢出成超大数值
        assert_eq!(human_bytes(1u64 << 40), "1.0 TB");
        assert_eq!(human_bytes(1u64 << 50), "1.0 PB");
        assert_eq!(human_bytes(1u64 << 60), "1.0 EB");
        assert_eq!(human_bytes(u64::MAX), "16.0 EB");
    }

    /// b540：Windows canonicalize 返回的 verbatim UNC 前缀必须折叠回 `\\server\share`，
    /// 否则与 sysinfo 的挂载点前缀不匹配，网络共享备份余量检查静默 fail-open。
    #[cfg(windows)]
    #[test]
    fn mount_key_normalizes_windows_verbatim_unc_paths() {
        let probe = mount_key(Path::new(r"\\?\UNC\Server\Share\backups"));
        let mount = mount_key(Path::new(r"\\server\share"));
        assert_eq!(probe, r"\\server\share\backups");
        assert_eq!(mount, r"\\server\share");
        assert!(mount_prefix_matches(&probe, &mount));
        // 盘符 verbatim 与正斜杠路径继续沿用既有归一（不能因 UNC 分支回归）
        assert_eq!(
            mount_key(Path::new(r"\\?\D:\Data\Backups")),
            r"d:\data\backups"
        );
        assert_eq!(mount_key(Path::new(r"D:/Data/Backups")), r"d:\data\backups");
    }

    /// 挂载点比较键的归一（实测坑，b420 首版就踩中）
    ///
    /// `Path::canonicalize()` 在 Windows 上返回 `\\?\D:\…`，而 sysinfo 的 mount_point 是
    /// `D:\`——不归一的话 `starts_with` 永远为假，余量闸 100% fail-open（等于没做），
    /// 而失败方向恰好是"静默放行"，跑一万次测试也不会红。所以这里直接钉归一结果本身。
    #[test]
    fn mount_key_normalizes_verbatim_prefix_and_case() {
        #[cfg(windows)]
        {
            let verbatim = mount_key(Path::new(r"\\?\D:\Projects\stepby"));
            let mount = mount_key(Path::new(r"d:\"));
            assert!(
                !verbatim.starts_with(r"\\?\\"),
                "verbatim 前缀必须被剥掉：{verbatim}"
            );
            assert!(
                verbatim.starts_with(&mount),
                "盘符大小写必须归一后仍能前缀匹配：{verbatim} vs {mount}"
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(mount_key(Path::new("/data/backups")), "/data/backups");
            assert_eq!(mount_key(Path::new("/")), "/");
        }
    }

    #[test]
    fn most_specific_mount_is_selected_regardless_of_order() {
        let root_first = vec![("/".to_string(), 1), ("/data".to_string(), 2)];
        assert_eq!(
            pick_most_specific_mount("/data/backups", root_first),
            Some(2)
        );
        let data_first = vec![("/data".to_string(), 2), ("/".to_string(), 1)];
        assert_eq!(
            pick_most_specific_mount("/data/backups", data_first),
            Some(2)
        );
        // 仅前缀边界匹配：/database 不能被 /data 误匹配
        let unrelated = vec![("/".to_string(), 1), ("/data".to_string(), 2)];
        assert_eq!(pick_most_specific_mount("/database/x", unrelated), Some(1));
        assert_eq!(
            pick_most_specific_mount("/x", vec![("/data".to_string(), 2)]),
            None
        );
    }

    /// b532：目标路径恰好就是非根挂载点本身（/data，而非 /data/backups）也必须命中
    /// 该挂载点，否则会跌回根分区余量——两个分区容量不同时余量闸把"写满数据盘"误判为够。
    #[test]
    fn exact_mount_point_is_matched_and_wins_over_parent_mount() {
        assert!(mount_prefix_matches("/data", "/data"));
        assert!(mount_prefix_matches("/data", "/"));
        assert!(!mount_prefix_matches("/database", "/data"));

        let mounts = vec![("/".to_string(), 1), ("/data".to_string(), 2)];
        assert_eq!(pick_most_specific_mount("/data", mounts.clone()), Some(2));
        let reversed = vec![("/data".to_string(), 2), ("/".to_string(), 1)];
        assert_eq!(pick_most_specific_mount("/data", reversed), Some(2));
        // 嵌套挂载点本身同样按最长前缀取更具体的一层
        let nested = vec![
            ("/".to_string(), 1),
            ("/data".to_string(), 2),
            ("/data/backups".to_string(), 3),
        ];
        assert_eq!(pick_most_specific_mount("/data/backups", nested), Some(3));
    }

    /// 余量放大必须单调：估计越大，要求越大（`u64::MAX` 附近不得回绕成"更小"）
    #[test]
    fn required_bytes_is_monotonic() {
        let a = required_bytes(1_000_000_000);
        let b = required_bytes(2_000_000_000);
        assert!(b > a, "估计翻倍，要求必须变大：{a} -> {b}");
        assert_eq!(
            required_bytes(u64::MAX),
            u64::MAX,
            "极大估计必须饱和到上限（否则会把'肯定不够'判成'够'）"
        );
        assert_eq!(required_bytes(0), MIN_HEADROOM_BYTES, "无估计时走保底余量");
    }
}
