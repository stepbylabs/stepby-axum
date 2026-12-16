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
//! - Windows 上并发替换同一目标时 `MoveFileEx(REPLACE_EXISTING)` 会瞬时返回
//!   `ERROR_ACCESS_DENIED(5)` / `ERROR_SHARING_VIOLATION(32)`（b525 实测 8 线程并发
//!   写同一文件的既有用例可复现）：对这两类竞争窗口做有界重试，耗尽后仍按失败清理
//!   临时文件；目标为目录等确定性失败不重试。
//! - 临时名 = `.{目标名}.{pid}.{nanos}.{单调序号}.tmp`，并以 `create_new` 独占创建：
//!   同一进程里即使两次调用拿到同一时钟纳秒（Windows 时钟粒度/高并发）也不会打开
//!   同一个临时文件互相截断，更不会误复用崩溃遗留的旧 `.tmp`。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 进程内临时名序号：时钟纳秒可能重复，序号保证同进程内每次分配都不同。
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 并发覆盖同一目标时 rename 竞争窗口的有界重试次数（每次间隔 1ms，最坏约 64ms）。
const RENAME_RETRY_LIMIT: usize = 64;

/// rename 失败是否属于可重试的并发替换竞争（仅 Windows 的 AccessDenied/SharingViolation）。
fn is_transient_rename_conflict(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(5) | Some(32))
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

/// 生成一个候选临时路径（尚未创建）。
fn temp_path(dir: &Path, file_name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(
        ".{}.{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        nanos,
        seq
    ))
}

/// 以 `create_new` 独占创建临时文件；已存在（并发碰撞或陈旧残留）由调用方换名重试。
fn open_temp_sync(tmp: &Path, private: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        if private {
            options.mode(PRIVATE_FILE_MODE);
        }
        options.open(tmp)
    }
    #[cfg(not(unix))]
    {
        let _ = private;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)
    }
}

/// 同步原子写入的单一编排（公有档 `private=false`，Unix 私有档 `private=true`）。
fn write_atomic_sync(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| {
            if private {
                "private".to_string()
            } else {
                "upload".to_string()
            }
        });

    for _ in 0..64 {
        let tmp = temp_path(dir, &file_name);
        let mut file = match open_temp_sync(&tmp, private) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        let mut last_rename_err: Option<std::io::Error> = None;
        for attempt in 0..RENAME_RETRY_LIMIT {
            match std::fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retry = attempt + 1 < RENAME_RETRY_LIMIT
                        && is_transient_rename_conflict(&e)
                        && !path.is_dir();
                    if !retry {
                        // rename 失败（权限/目标为目录/跨挂载点）：临时文件必须清掉，
                        // 否则失败会留下永久垃圾（且不受任何清理任务管辖）
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                    last_rename_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(last_rename_err
            .unwrap_or_else(|| std::io::Error::other("原子写入 rename 重试次数耗尽")));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "无法分配唯一临时文件",
    ))
}

/// 原子写入：临时文件 → fsync → rename
///
/// 目标目录不存在时自动创建（与 `std::fs::write` 不同：后者要求父目录已存在，
/// 而上传路径的租户子目录是首次上传时才建出来的）。
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_sync(path, bytes, false)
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
        write_atomic_sync(path, bytes, true)
    }
    #[cfg(not(unix))]
    {
        // Windows 无 POSIX 位；与公有档同一编排（内容正确性由本模块既有测试覆盖）
        write_atomic_sync(path, bytes, false)
    }
}

/// [`write_atomic_private`] 的异步版（全平台 tokio 原语，Unix 同时保留 `mode(0o600)`）。
///
/// 为什么不把 sync 版包 `spawn_blocking` 就完事：调用点（加密产物 / 恢复临时明文）
/// 已在 async 上下文里，直接给 async 原语比"先入阻塞池再同步 IO"少一次线程切换；
/// 大文件 dump（租户导出）的调用点本来就在 `spawn_blocking` 里，用 sync 版。
///
/// b552：此前非 Unix 分支直接调用 `write_atomic_sync`，在 Windows 上把整份备份加密产物
/// 的写入 + `fsync` 跑在 tokio worker 线程里，会阻塞同一 runtime 的其他请求/定时任务；
/// 同时 Windows 并发替换同一目标时的 `ACCESS_DENIED/SHARING_VIOLATION` 竞争窗口也没有
/// 异步重试。现统一走 tokio 原语，并在 rename 阶段保留与同步版同口径的有界重试。
pub async fn write_atomic_private_async(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use tokio::fs::OpenOptions;
    use tokio::io::AsyncWriteExt;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(dir).await?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "private".to_string());
    for _ in 0..64 {
        let tmp = temp_path(dir, &file_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        let opened = options.mode(PRIVATE_FILE_MODE).open(&tmp).await;
        #[cfg(not(unix))]
        let opened = options.open(&tmp).await;
        let mut file = match opened {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let write_result = async {
            file.write_all(bytes).await?;
            file.sync_all().await?;
            Ok::<(), std::io::Error>(())
        }
        .await;
        drop(file);
        if let Err(e) = write_result {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        let mut last_rename_err: Option<std::io::Error> = None;
        for attempt in 0..RENAME_RETRY_LIMIT {
            match tokio::fs::rename(&tmp, path).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retry = attempt + 1 < RENAME_RETRY_LIMIT
                        && is_transient_rename_conflict(&e)
                        && !matches!(tokio::fs::metadata(path).await, Ok(m) if m.is_dir());
                    if !retry {
                        let _ = tokio::fs::remove_file(&tmp).await;
                        return Err(e);
                    }
                    last_rename_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            }
        }
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(last_rename_err
            .unwrap_or_else(|| std::io::Error::other("原子写入 rename 重试次数耗尽")));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "无法分配唯一临时文件",
    ))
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
///
/// b525：`OpenOptions::mode(0600)` **只在新建文件时生效**；若目标路径已有按旧版
/// 默认 umask 落下的 0644 文件（重试残留 / 同路径覆盖），直接 `open` 会沿用旧权限。
/// 打开后显式 `set_permissions(0600)` 收敛既有文件（与 `ensure_private_dir` 对既有
/// 目录做 chmod 的幂等口径一致）。
pub fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(PRIVATE_FILE_MODE)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
        Ok(file)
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

    /// 并发写同一目标：最终文件必须是某一份完整负载（不得互相截断/混合），且无临时文件残留。
    #[test]
    fn concurrent_writes_keep_payload_atomic_and_leak_no_temp_files() {
        use std::sync::{Arc, Barrier};

        let dir = tmp_dir("concurrent");
        let target = dir.join("shared.bin");
        let workers = 8usize;
        let payloads: Vec<Vec<u8>> = (0..workers)
            .map(|i| vec![b'a' + i as u8; 128 * 1024])
            .collect();
        let barrier = Arc::new(Barrier::new(workers));
        let handles: Vec<_> = payloads
            .iter()
            .cloned()
            .map(|payload| {
                let target = target.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..8 {
                        write_atomic(&target, &payload).expect("并发原子写应成功");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("并发写线程不得 panic");
        }

        let final_bytes = std::fs::read(&target).expect("最终目标必须存在");
        assert!(
            payloads.iter().any(|p| p == &final_bytes),
            "最终文件必须等于某一份完整负载（长度 {}, 期望 {}）",
            final_bytes.len(),
            payloads[0].len()
        );
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "并发成功后不得残留临时文件：{leftovers:?}"
        );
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

    /// b525：流式私有写入口对**既有 0644 文件**也必须收敛为 0600。
    /// （打开模式里的 `mode` 仅对新建 inode 生效，旧文件直接 open 不会改权限。）
    #[cfg(unix)]
    #[test]
    fn create_private_file_converges_existing_loose_mode() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("create_private_mode");
        let path = dir.join("legacy_stream.sql");
        std::fs::write(&path, b"legacy").expect("预置旧文件");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("设 0644");

        let mut file = create_private_file(&path).expect("打开私有流式文件");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "既有文件打开后必须收敛为 0600，实际 {mode:o}");
        file.write_all(b"fresh").expect("写流式内容");
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"fresh");

        let fresh = dir.join("fresh_stream.sql");
        let _file = create_private_file(&fresh).expect("新建私有流式文件");
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "新建文件必须 0600，实际 {mode:o}");
    }

    /// b402：异步版内容正确性（两平台统一走 tokio 原语，不再有 Windows 同步回退）
    #[tokio::test]
    async fn write_atomic_private_async_writes_exact_bytes() {
        let dir = tmp_dir("private_async");
        let path = dir.join("nested").join("plain.bin");
        write_atomic_private_async(&path, b"restore-plaintext")
            .await
            .expect("异步私有写");
        assert_eq!(std::fs::read(&path).unwrap(), b"restore-plaintext");
        // 覆盖写：更短内容不得残留旧尾部
        write_atomic_private_async(&path, b"short")
            .await
            .expect("异步覆盖写");
        assert_eq!(std::fs::read(&path).unwrap(), b"short");
        let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不得残留临时文件：{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b552：异步并发写同一目标——Windows 的瞬时 rename 竞争必须由异步重试覆盖，
    /// 最终文件为某一份完整负载且不残留临时文件。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn write_atomic_private_async_concurrent_writes_are_atomic() {
        use std::sync::Arc;
        use tokio::sync::Barrier;

        let dir = tmp_dir("private_async_concurrent");
        let target = dir.join("shared_async.bin");
        let workers = 8usize;
        let payloads: Vec<Arc<Vec<u8>>> = (0..workers)
            .map(|i| Arc::new(vec![b'a' + i as u8; 128 * 1024]))
            .collect();
        let barrier = Arc::new(Barrier::new(workers));
        let mut set = tokio::task::JoinSet::new();
        for payload in payloads.clone() {
            let target = target.clone();
            let barrier = Arc::clone(&barrier);
            set.spawn(async move {
                barrier.wait().await;
                for _ in 0..8 {
                    write_atomic_private_async(&target, payload.as_slice())
                        .await
                        .expect("并发异步原子写应成功");
                }
            });
        }
        while let Some(res) = set.join_next().await {
            res.expect("并发异步写任务不得 panic");
        }

        let final_bytes = std::fs::read(&target).expect("最终目标必须存在");
        assert!(
            payloads
                .iter()
                .any(|p| p.as_slice() == final_bytes.as_slice()),
            "最终文件必须等于某一份完整负载（长度 {}，期望 {}）",
            final_bytes.len(),
            payloads[0].len()
        );
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "并发异步成功后不得残留临时文件：{leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b552：异步版失败路径同样清理临时文件。
    #[tokio::test]
    async fn write_atomic_private_async_failure_cleans_temp_file() {
        let dir = tmp_dir("private_async_fail");
        let target = dir.join("as_dir");
        std::fs::create_dir_all(&target).unwrap();
        assert!(
            write_atomic_private_async(&target, b"x").await.is_err(),
            "写目录必须失败"
        );
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "异步失败后不得残留临时文件：{leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b552 静态守卫：异步入口不得再退回同步实现/阻塞睡眠（否则 Windows 上会阻塞 worker）。
    #[test]
    fn async_private_write_has_no_sync_fallback_or_blocking_sleep() {
        let src = include_str!("atomic_write.rs");
        let start = src
            .find("pub async fn write_atomic_private_async")
            .expect("异步入口必须存在");
        let tail = &src[start..];
        let end = tail.find("#[cfg(test)]").unwrap_or(tail.len());
        let body = &tail[..end];
        assert!(
            !body.contains("write_atomic_sync"),
            "异步私有写不得调用同步实现（Windows 上会阻塞 tokio worker）"
        );
        assert!(
            !body.contains("std::thread::sleep"),
            "异步私有写不得使用阻塞睡眠"
        );
        assert!(
            body.contains("tokio::time::sleep"),
            "异步 rename 竞争必须使用 tokio 非阻塞重试"
        );
    }
}
