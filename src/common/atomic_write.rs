//! 原子落盘：先写同目录临时文件，`fsync` 后 `rename` 覆盖目标
//!
//! # 为什么需要
//!
//! `std::fs::write(path, bytes)` 先 `O_TRUNC` 再写：进程在写入过程中退出（OOM kill、
//! 部署重启、断电），目标路径上留下的就是**半截文件**——它不是"没有文件"，而是
//! "看起来存在但内容是残缺的"：
//!
//! - 本地存储档（`storage/local.rs::save`）与通用上传（`common/upload.rs`）都用它落最终文件，
//!   半截图片/PDF/压缩包下载时表现为"打不开"，且**没有任何信号**提示它不完整；
//! - 覆盖同名文件时窗口更长：旧文件已被截断、新内容还没写完，读到的是中间态。
//!
//! `rename` 在同一文件系统内是原子的：读者要么看到完整旧文件、要么看到完整新文件，
//! 不存在中间态。`fsync` 放在 rename 之前，避免"rename 已生效但数据还在页缓存里"时
//! 断电导致文件长度正确、内容为零（ext4 `data=writeback` 下的经典形态）。
//!
//! # 边界
//!
//! - 临时文件与目标**必须同目录**：跨挂载点 rename 会退化成"复制 + 删除"，不再原子。
//! - 失败路径清理临时文件（否则每次失败都在上传目录里留下垃圾，且 `*.tmp` 不会被
//!   任何轮转任务识别）。
//! - 不负责跨进程互斥：两个并发写同一 key 时最后一次 rename 胜出，结果仍是**完整的**
//!   某一份（这是文件存储期望的语义，不是缺陷）。

use std::io::Write;
use std::path::{Path, PathBuf};

/// 原子写入：临时文件 → fsync → rename
///
/// 目标目录不存在时自动创建（与 `std::fs::write` 不同：后者要求父目录已存在，
/// 而上传路径的租户子目录是首次上传时才建出来的）。
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "upload".to_string());
    // 临时名带 pid + 纳秒：同一目录下并发写同名文件时互不覆写对方的半成品
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp: PathBuf = dir.join(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        nanos
    ));

    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            // rename 失败（权限/目标为目录/跨挂载点）：临时文件必须清掉，
            // 否则失败会留下永久垃圾（且不受任何清理任务管辖）
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Unix 私有档位（b402）：备份产物 / 临时明文是**全库数据**，umask 022 默认 0644
/// 在多用户主机上等于把全库交给所有本地用户——落盘即收紧为 0600。Windows 无 POSIX
/// 位（ACL 由系统默认继承），此常量仅 Unix 生效。
#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// 原子写入（**私有档**，b402）：与 [`write_atomic`] 同一编排（临时文件 → fsync → rename），
/// 差异只有一处——临时文件以 `mode(0o600)` 创建。`rename` 会以源 inode 替换目标，
/// 最终文件的权限就是临时文件的权限，无需 rename 后再 chmod。
///
/// 适用面：备份 dump（明文/密文）、恢复用临时明文、本地存储档（`storage/local.rs::save`
/// ——上传件与审计归档 JSONL，b402 同批）。公有档 [`write_atomic`] 只剩"无法私有化"的
/// 既有调用方（无）——**新落盘点一律走私有档**，例外（外部进程直读的路径）必须在
/// 调用点写明部署面证据。
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir)?;
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "private".to_string());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp: PathBuf = dir.join(format!(
            ".{}.{}.{}.tmp",
            file_name,
            std::process::id(),
            nanos
        ));
        let write_result = (|| -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(PRIVATE_FILE_MODE)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Windows 无 POSIX 位；与公有档同一编排（内容正确性由本模块既有测试覆盖）
        write_atomic(path, bytes)
    }
}

/// [`write_atomic_private`] 的异步版（tokio `OpenOptions` 同样支持 Unix `mode`）。
///
/// 为什么不把 sync 版包 `spawn_blocking` 就完事：调用点（加密产物 / 恢复临时明文）
/// 已在 async 上下文里，直接给 async 原语比"先入阻塞池再同步 IO"少一次线程切换；
/// 大文件 dump（租户导出）的调用点本来就在 `spawn_blocking` 里，用 sync 版。
pub async fn write_atomic_private_async(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use tokio::fs::OpenOptions;
        use tokio::io::AsyncWriteExt;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(dir).await?;
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "private".to_string());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp: PathBuf = dir.join(format!(
            ".{}.{}.{}.tmp",
            file_name,
            std::process::id(),
            nanos
        ));
        let write_result = (|| async {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(PRIVATE_FILE_MODE)
                .open(&tmp)
                .await?;
            file.write_all(bytes).await?;
            file.sync_all().await?;
            Ok::<(), std::io::Error>(())
        })();
        if let Err(e) = write_result.await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        match tokio::fs::rename(&tmp, path).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(e)
            }
        }
    }
    #[cfg(not(unix))]
    {
        write_atomic(path, bytes)
    }
}

/// 私有目录（b402）：备份目录含全库 dump，Unix 下收紧为 0700（仅属主可列目录）。
/// `create_dir_all` 只保证"存在"；对**已存在**的目录同样 chmod——升级前按默认
/// umask 建出的 0755 目录也要被本函数收敛（幂等，重复调用无害）。
pub fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 私有档**流式写**入口（b402）：返回已按 0600 打开的文件句柄，供流式写入方使用——
/// 还原输入过滤（`write_filtered_dump`）与 sqlite3 `.dump` stdout 重定向都是
/// 逐行/直灌写，不持有整份字节，`write_atomic_private` 的 bytes 入参不适用；
/// 两处写的同样是全库数据，权限口径必须与整包写一致。
pub fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(PRIVATE_FILE_MODE)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::create(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stepby_atomic_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("建临时目录");
        dir
    }

    /// 基本写入：内容一致、无残留临时文件
    #[test]
    fn writes_content_and_leaves_no_temp_file() {
        let dir = tmp_dir("basic");
        let target = dir.join("a.bin");
        write_atomic(&target, b"hello").expect("写入应成功");
        assert_eq!(std::fs::read(&target).unwrap(), b"hello");

        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不得残留临时文件：{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 覆盖已有文件：成功后只有新内容，且不存在"旧文件被截断"的中间态可观察
    #[test]
    fn replaces_existing_file() {
        let dir = tmp_dir("replace");
        let target = dir.join("b.bin");
        std::fs::write(&target, b"old-and-longer").unwrap();
        write_atomic(&target, b"new").expect("覆盖写应成功");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 父目录不存在时自动创建（上传路径的租户子目录是首次上传才出现的）
    #[test]
    fn creates_missing_parent_dirs() {
        let dir = tmp_dir("mkdir");
        let target = dir.join("t1").join("sub").join("c.bin");
        write_atomic(&target, b"x").expect("应自动建目录");
        assert_eq!(std::fs::read(&target).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 目标是目录 ⇒ 失败且不留临时文件（失败路径的清理必须成立）
    #[test]
    fn failure_cleans_up_temp_file() {
        let dir = tmp_dir("fail");
        let target = dir.join("as_dir");
        std::fs::create_dir_all(&target).unwrap();
        assert!(write_atomic(&target, b"x").is_err(), "写目录必须失败");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "失败后不得残留临时文件：{leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// b402：私有档写入的内容正确性（两平台都跑——Windows 走 write_atomic 回退分支）
    #[test]
    fn write_atomic_private_writes_exact_bytes() {
        let dir = tmp_dir("private_content");
        let path = dir.join("dump.bin");
        let payload: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        write_atomic_private(&path, &payload).expect("私有档写入");
        let got = std::fs::read(&path).expect("回读");
        assert_eq!(got, payload, "内容必须逐字节一致");
        // 覆盖写：更短的 payload 不得残留旧尾（O_TRUNC 语义）
        write_atomic_private(&path, b"short").expect("覆盖写");
        assert_eq!(std::fs::read(&path).unwrap(), b"short");
    }

    /// b402：私有档的目录创建必须自动建父目录（与 write_atomic 同承诺）
    #[test]
    fn write_atomic_private_creates_parent_dir() {
        let dir = tmp_dir("private_mkdir");
        let path = dir.join("a").join("b").join("dump.bin");
        write_atomic_private(&path, b"x").expect("写入");
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
    }

    /// b402（仅 Unix 可断言位）：文件 0600、目录 0700、**覆盖既有 0644 文件也收敛**。
    ///
    /// rename 以源 inode 替换目标 ⇒ 最终权限 = 临时文件权限（0600），因此
    /// "升级前落下的 0644 旧 dump 被新一轮覆盖写"也会被收敛——本用例钉住这条。
    #[cfg(unix)]
    #[test]
    fn private_files_get_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("private_mode");
        // 预置一个 0644 的"旧 dump"
        let path = dir.join("old_dump.bin");
        std::fs::write(&path, b"legacy").expect("预置旧文件");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("设 0644");

        write_atomic_private(&path, b"new-bytes").expect("覆盖写");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "覆盖写后必须收敛为 0600，实际 {mode:o}");

        // 全新文件
        let fresh = dir.join("fresh.bin");
        write_atomic_private(&fresh, b"n").expect("新建写");
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "新建文件必须 0600，实际 {mode:o}");

        // 目录：预置 0755 再收敛
        let sub = dir.join("backup_dir");
        std::fs::create_dir_all(&sub).expect("预置目录");
        ensure_private_dir(&sub).expect("私有目录");
        let mode = std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "目录必须 0700，实际 {mode:o}");
    }

    /// b402：异步版内容正确性（Windows 走回退分支；Unix 走 tokio OpenOptions）
    #[tokio::test]
    async fn write_atomic_private_async_writes_exact_bytes() {
        let dir = tmp_dir("private_async");
        let path = dir.join("plain.tmp");
        write_atomic_private_async(&path, b"restore-plaintext")
            .await
            .expect("异步私有写");
        assert_eq!(std::fs::read(&path).unwrap(), b"restore-plaintext");
    }
}
