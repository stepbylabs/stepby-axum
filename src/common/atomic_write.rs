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
}
