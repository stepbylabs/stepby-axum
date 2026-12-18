//! 本地文件系统存储后端（默认，F1）
//!
//! 复用既有 `common::upload` 的目录解析 / 写盘 / 删除逻辑，仅在 handler 之上
//! 增加一层统一的 `StorageBackend` 抽象，使调用方无差别使用 local/s3。

use std::io::Read;
use std::path::PathBuf;

use async_trait::async_trait;

use crate::common::error::AppError;
use crate::common::redact::file_name_of;
use crate::storage::{StorageBackend, StorageObject};

/// 本地存储有界读取的失败原因（区分"超限"与"IO 失败"，便于在异步层映射为 413/500）。
enum LocalReadLimitedError {
    TooLarge,
    Io(std::io::Error),
}

/// 本地文件系统实现：配置目录（如 `uploads/file`）下按 `{tid}/dir/key` 组织文件
pub struct LocalBackend;

/// 解析带租户维度的目录绝对路径：先按既有根目录解析逻辑定位配置目录（如 `<root>/file`），
/// 再在其末段前插入 `{tenant_id}` 段（如 `<root>/5/file`），
/// 从而与 `resolve_upload_dir` 的根目录探测保持一致，并实现租户物理隔离。
pub(crate) async fn dir_path(dir: &str, tenant_id: i64) -> PathBuf {
    let base = crate::common::resolve_upload_dir(dir).await;
    match base.file_name() {
        Some(leaf) => base.with_file_name(tenant_id.to_string()).join(leaf),
        None => base.join(tenant_id.to_string()),
    }
}

/// key 安全校验（复用既有 P0-3 规则：拒绝路径分隔符与穿越）
pub(crate) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && !key.contains('/')
        && !key.contains('\\')
        && !key.contains("..")
        && !key.contains('\0')
}

#[async_trait]
impl StorageBackend for LocalBackend {
    fn kind(&self) -> &'static str {
        "local"
    }

    fn supports_static(&self) -> bool {
        true
    }

    async fn save(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
        url_prefix: &str,
        bytes: &[u8],
    ) -> Result<String, AppError> {
        if !valid_key(key) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.invalid_name"
            )));
        }
        let upload_dir = dir_path(dir, tenant_id).await;
        // 目标目录由 `write_atomic` 按需创建（租户子目录首次上传时才存在）
        let abs_path = upload_dir.join(key);
        let bytes_vec = bytes.to_vec();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            // b310：原子落盘（临时文件 + fsync + rename）。直接 `fs::write` 在进程
            // 中途退出时会在最终 key 上留下半截文件——读者拿到的是"存在但打不开"，
            // 且没有任何信号说明它残缺；覆盖同名 key 时窗口更宽（旧文件已截断、
            //
            // b402：**私有档**（Unix 0600）——本地存储档承载用户上传（头像/附件）与
            // 审计归档 JSONL，都是鉴权路由背后的用户数据；部署面已核（helm nginx
            // `proxy_pass` 到后端、uploads 卷仅挂 backend 容器），没有旁路读取者，
            // 收紧不破坏读取而消除"同机其他账号可读"面。
            // 新内容未写完）。
            crate::common::atomic_write::write_atomic_private(&abs_path, &bytes_vec)
        })
        .await
        // b353：io 根因（磁盘满/权限/路径过长）经 with_source 进 tracing（b352 同口径）
        .map_err(|e| {
            AppError::internal(&crate::tr!("error.upload.write_task_failed")).with_source(e)
        })?
        .map_err(|e| AppError::internal(&crate::tr!("error.upload.write_failed")).with_source(e))?;

        // URL 与落盘路径同为租户维度：`{url_prefix}/{tid}/{key}`
        let prefix = crate::storage::tenant_scoped_path(url_prefix, tenant_id);
        Ok(format!("{}/{}", prefix.trim_end_matches('/'), key))
    }

    async fn read(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
    ) -> Result<Option<Vec<u8>>, AppError> {
        if !valid_key(key) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.invalid_name"
            )));
        }
        let path = dir_path(dir, tenant_id).await.join(key);
        tokio::task::spawn_blocking(move || -> std::io::Result<Option<Vec<u8>>> {
            // b589：不得先 `exists()` 再 `read()`——两次 syscall 之间文件被并发删除，
            // 会把"缺失"的幂等语义误报成 internal 500（TOCTOU）。直接按 read 的
            // NotFound 分流；权限/路径是目录等其它 IO 错误仍必须上抛，不得一并折成 None。
            match std::fs::read(&path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        })
        .await
        .map_err(|e| {
            AppError::internal(&crate::tr!("error.upload.file_read_task_failed")).with_source(e)
        })?
        .map_err(|e| {
            AppError::internal(&crate::tr!("error.upload.file_read_failed")).with_source(e)
        })
    }

    async fn read_limited(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, AppError> {
        if !valid_key(key) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.invalid_name"
            )));
        }
        let path = dir_path(dir, tenant_id).await.join(key);
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, LocalReadLimitedError> {
            let file = match std::fs::File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(LocalReadLimitedError::Io(e)),
            };
            // `take(max+1)` 保证内存分配不超过上限 + 1 字节；不依赖 metadata 预检，
            // 避免"预检后被并发追加"绕过上限（metadata 与读取分离的 TOCTOU）。
            let limit = (max_bytes as u64).saturating_add(1);
            let mut buf = Vec::new();
            file.take(limit)
                .read_to_end(&mut buf)
                .map_err(LocalReadLimitedError::Io)?;
            if buf.len() > max_bytes {
                return Err(LocalReadLimitedError::TooLarge);
            }
            Ok(Some(buf))
        })
        .await
        .map_err(|e| {
            AppError::internal(&crate::tr!("error.upload.file_read_task_failed")).with_source(e)
        })?
        .map_err(|e| match e {
            LocalReadLimitedError::TooLarge => AppError::new(
                413,
                crate::tr!(
                    "error.file.preview_too_large",
                    max = max_bytes / (1024 * 1024)
                ),
            ),
            LocalReadLimitedError::Io(err) => {
                AppError::internal(&crate::tr!("error.upload.file_read_failed")).with_source(err)
            }
        })
    }

    async fn delete(&self, dir: &str, tenant_id: i64, key: &str) -> Result<(), AppError> {
        if !valid_key(key) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.invalid_name"
            )));
        }
        let upload_dir = dir_path(dir, tenant_id).await;
        let root_str = upload_dir.to_string_lossy().to_string();
        let path_str = upload_dir.join(key).to_string_lossy().to_string();
        // 复用既有 delete_upload_file（canonicalize + 前缀边界校验，防任意删除）
        crate::common::upload::delete_upload_file(&path_str, &root_str).await
    }

    async fn list(
        &self,
        dir: &str,
        tenant_id: i64,
        url_prefix: &str,
    ) -> Result<crate::storage::StorageListing, AppError> {
        let dir = dir_path(dir, tenant_id).await;
        let (entries, truncated) = tokio::task::spawn_blocking(move || {
            collect_top_level_files(&dir, MAX_LIST_ENTRIES).inspect(|(_, truncated)| {
                if *truncated {
                    tracing::warn!(
                        dir = %file_name_of(&dir),
                        tenant_id,
                        limit = MAX_LIST_ENTRIES,
                        "文件列举达到硬顶被截断（目录长期未清理或分片上传堆积），\
                         文件管理页仅展示前 {MAX_LIST_ENTRIES} 条；截断标记随响应返回给页面"
                    );
                }
            })
        })
        .await
        .map_err(|e| AppError::internal(&crate::tr!("error.file.list_task_failed")).with_source(e))?
        .map_err(|e| AppError::internal(&crate::tr!("error.file.list_failed")).with_source(e))?;

        let prefix = crate::storage::tenant_scoped_path(url_prefix, tenant_id);
        let prefix = prefix.trim_end_matches('/');
        Ok(crate::storage::StorageListing {
            objects: entries
                .into_iter()
                .map(|(name, size, modified_secs)| StorageObject {
                    url: format!("{prefix}/{name}"),
                    name,
                    size,
                    modified_secs,
                })
                .collect(),
            truncated,
        })
    }
}

/// 文件列举硬顶（b349）：文件管理页每次分页请求都会触发**全目录枚举**，
/// 分片上传长期积累数万文件后 O(n) 退化（每开一页都全量读 + 排序）。
/// 这里只枚举到上限为止；是否真的被截断由 [`collect_top_level_files`] 判定并
/// 由 `StorageListing.truncated` 如实回传给页面（b373）。
const MAX_LIST_ENTRIES: usize = 10_000;

/// 枚举目录下的直接子文件（按文件系统顺序），最多 `cap` 条。
///
/// 返回 `(条目, 是否截断)`：**只有确实还有下一条时**才置 `truncated`——
/// 恰好 `cap` 个文件不算截断（"等于上限"与"超过上限"是两件事，
/// 与导出截断标记同一条口径）。
/// 目录条目元信息：文件名 / 字节数 / 修改时间（UNIX 秒；None = 后端不提供）
type FileEntryMeta = (String, u64, Option<i64>);

fn collect_top_level_files(
    dir: &std::path::Path,
    cap: usize,
) -> std::io::Result<(Vec<FileEntryMeta>, bool)> {
    let mut result = Vec::new();
    // b589：直接以 read_dir 的 NotFound 作为"目录不存在"判据，消除 exists→read_dir
    // 竞态（目录在间隙被删会把空列举误报成 list_failed 500）；非目录路径仍上抛。
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((result, false)),
        Err(e) => return Err(e),
    };
    let mut truncated = false;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        // 只统计文件；**判定截断必须在"确认这一条是文件"之后**——
        // 旧实现把上限检查放在循环顶部，于是"恰好 cap 个文件 + 后面跟一个子目录"
        // 会被误报为截断（测试 `collect_top_level_files_reports_truncation_without_off_by_one`
        // 正是这样红的）。截断的含义是"还有文件没返回"，不是"目录里还有条目"。
        if !meta.is_file() {
            continue;
        }
        if result.len() >= cap {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let size = meta.len();
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        result.push((name, size, modified));
    }
    Ok((result, truncated))
}

#[cfg(test)]
mod tests {
    //! 覆盖意图：本地后端的 save/read/list/delete 全流程回环、key 安全校验（穿越/分隔符/NUL
    //! 拒绝）、缺失目录 list 为空、kind/supports_static 标识，以及 `valid_key` 纯函数分支。

    use super::*;

    /// 创建一次性临时根目录（避免污染仓库 uploads/）。
    fn temp_root() -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("stepby_storage_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("创建临时目录失败");
        root
    }

    #[tokio::test]
    async fn save_read_list_delete_roundtrip() {
        let root = temp_root();
        let dir = root.join("file");
        let dir_str = dir.to_string_lossy().to_string();
        let backend = LocalBackend;

        // save：返回 {url_prefix}/{tid}/{key}
        let url = backend
            .save(&dir_str, 5, "hello.txt", "/uploads/file", b"hello world")
            .await
            .expect("save 失败");
        assert_eq!(url, "/uploads/5/file/hello.txt");

        // read：回读内容一致
        let read = backend
            .read(&dir_str, 5, "hello.txt")
            .await
            .expect("read 失败");
        assert_eq!(read, Some(b"hello world".to_vec()));

        // 跨租户读取不可见（物理隔离）
        assert_eq!(
            backend.read(&dir_str, 6, "hello.txt").await.unwrap(),
            None,
            "其它租户目录不应读到本租户文件"
        );

        // list：仅返回该目录下文件，size 与文件名正确
        let list = backend
            .list(&dir_str, 5, "/uploads/file")
            .await
            .expect("list 失败");
        assert!(!list.truncated, "单文件目录不得报截断");
        assert_eq!(list.objects.len(), 1);
        assert_eq!(list.objects[0].name, "hello.txt");
        assert_eq!(list.objects[0].size, 11);
        assert_eq!(list.objects[0].url, "/uploads/5/file/hello.txt");

        // 重复 save 覆盖
        backend
            .save(&dir_str, 5, "hello.txt", "/uploads/file", b"new")
            .await
            .expect("覆盖保存失败");
        let read2 = backend
            .read(&dir_str, 5, "hello.txt")
            .await
            .expect("read 失败");
        assert_eq!(read2, Some(b"new".to_vec()));

        // delete：删除后 read 为 None，重复 delete 幂等成功
        backend
            .delete(&dir_str, 5, "hello.txt")
            .await
            .expect("delete 失败");
        assert_eq!(backend.read(&dir_str, 5, "hello.txt").await.unwrap(), None);
        backend
            .delete(&dir_str, 5, "hello.txt")
            .await
            .expect("重复删除应幂等");

        std::fs::remove_dir_all(&root).ok();
    }

    /// b373：枚举硬顶的"截断"语义必须精确——恰好等于上限不算截断，
    /// 超过上限才算，且子目录不计入（页面只展示文件）。
    /// 这条判据同时是 `StorageListing.truncated` 的唯一来源，红即"页面又在撒谎"。
    #[test]
    fn collect_top_level_files_reports_truncation_without_off_by_one() {
        let root = temp_root();
        let dir = root.join("file");
        std::fs::create_dir_all(&dir).expect("创建目录失败");
        for i in 0..3 {
            std::fs::write(dir.join(format!("f{i}.txt")), b"x").expect("写文件失败");
        }
        // 子目录不参与文件列举
        std::fs::create_dir_all(dir.join("sub")).expect("创建子目录失败");

        let (entries, truncated) = collect_top_level_files(&dir, 2).expect("枚举失败");
        assert_eq!(entries.len(), 2);
        assert!(truncated, "3 个文件、上限 2 ⇒ 必须标记截断");

        let (entries, truncated) = collect_top_level_files(&dir, 3).expect("枚举失败");
        assert_eq!(entries.len(), 3, "子目录不得计入文件数");
        assert!(!truncated, "恰好等于上限不算截断");

        let (entries, truncated) =
            collect_top_level_files(&root.join("missing"), 2).expect("缺失目录应返回空集");
        assert!(entries.is_empty());
        assert!(!truncated);

        // b589：非目录路径（普通文件）必须上抛 IO 错误，不能被当成"目录不存在"折成空集
        let not_a_dir = root.join("not_a_dir.txt");
        std::fs::write(&not_a_dir, b"x").expect("写文件失败");
        assert!(
            collect_top_level_files(&not_a_dir, 2).is_err(),
            "普通文件路径不得按缺失目录返回空集"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// b589：read 的 NotFound 分支是幂等缺失语义；目录路径等非 NotFound 错误必须上抛，
    /// 不能被同一分支吞成 None（否则调用方会把损坏/配置错误当成"没上传过"）。
    #[tokio::test]
    async fn read_missing_is_none_and_directory_path_error_propagates() {
        let root = temp_root();
        let dir = root.join("file");
        let dir_str = dir.to_string_lossy().to_string();
        let backend = LocalBackend;

        assert_eq!(
            backend.read(&dir_str, 5, "missing.txt").await.unwrap(),
            None,
            "缺失文件必须返回 None"
        );

        // 与 dir_path 同构的租户目录下建一个名为 adir 的目录，模拟 key 指向目录的异常情形
        let tenant_file_dir = root.join("5").join("file");
        std::fs::create_dir_all(tenant_file_dir.join("adir")).expect("创建目录夹具失败");
        let err = backend
            .read(&dir_str, 5, "adir")
            .await
            .expect_err("目录路径必须报错而非返回 None");
        assert_eq!(err.code, 500);

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn rejects_traversal_keys() {
        let dir = std::env::temp_dir()
            .join("stepby_storage_noop")
            .to_string_lossy()
            .to_string();
        let backend = LocalBackend;
        assert!(
            backend
                .save(&dir, 0, "../evil.txt", "/uploads/file", b"x")
                .await
                .is_err()
        );
        assert!(
            backend
                .save(&dir, 0, "a\\b", "/uploads/file", b"x")
                .await
                .is_err()
        );
        assert!(backend.read(&dir, 0, "a/b").await.is_err());
        assert!(backend.delete(&dir, 0, "..").await.is_err());
        assert!(backend.read(&dir, 0, "a\0b").await.is_err());
    }

    #[tokio::test]
    async fn list_missing_dir_is_empty() {
        let root = temp_root();
        let dir_str = root.join("not_exist").to_string_lossy().to_string();
        let backend = LocalBackend;
        assert!(
            backend
                .list(&dir_str, 0, "/uploads/file")
                .await
                .unwrap()
                .objects
                .is_empty()
        );
        std::fs::remove_dir_all(&root).ok();
    }

    // ---------- 补充覆盖：valid_key 纯函数 / kind / supports_static ----------

    #[test]
    fn valid_key_rejects_unsafe_keys() {
        // 合法 key
        assert!(valid_key("abc.png"));
        assert!(valid_key("a-b_c.d"));
        // 空 key
        assert!(!valid_key(""));
        // 路径分隔符 / 反斜杠
        assert!(!valid_key("a/b.png"));
        assert!(!valid_key("a\\b.png"));
        // 穿越
        assert!(!valid_key(".."));
        assert!(!valid_key("../evil.png"));
        assert!(!valid_key("a/../b.png"));
        // NUL
        assert!(!valid_key("a\0b.png"));
    }

    #[test]
    fn local_backend_kind_and_static_support() {
        let backend = LocalBackend;
        assert_eq!(backend.kind(), "local");
        assert!(backend.supports_static());
    }
    /// b402：本地存储档只许走私有档写入（0600）——上传件与审计归档 JSONL 都是
    /// 鉴权路由背后的用户数据；部署面（helm nginx proxy_pass / compose 卷）已核，
    /// 无旁路读取者。公有档 `write_atomic` 在本文件生产段必须绝迹。
    #[test]
    fn storage_saves_go_through_private_writer() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let view = prod_scan::prod_file("src/storage/local.rs", &cfg).text();
        assert!(!view.is_empty(), "采集面塌了：local.rs 一行都没扫到");
        assert!(
            !view.contains("atomic_write::write_atomic("),
            "本地存储出现公有档写入——上传件/归档 JSONL 必须走 write_atomic_private"
        );
        assert!(
            view.contains("atomic_write::write_atomic_private(&abs_path"),
            "私有档接线缺失（save 必须经 write_atomic_private）"
        );
    }

    /// b589 形状锁：production 视图不得再出现 `.exists()` 前置判断（TOCTOU 温床），
    /// read/collect 两处必须有 NotFound 显式分流，截断告警不得输出完整目录路径。
    #[test]
    fn b589_local_storage_never_exists_then_io_and_logs_sanitized_dir() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let view = prod_scan::prod_file("src/storage/local.rs", &cfg).text();
        assert!(!view.is_empty(), "采集面塌了：local.rs 一行都没扫到");
        assert!(
            !view.contains(".exists()"),
            "本地存储生产段不得用 exists 前置判断（read/list 必须直接按 IO 的 NotFound 分流）"
        );
        assert!(
            view.matches("ErrorKind::NotFound").count() >= 2,
            "read 与 collect_top_level_files 都必须显式处理 NotFound"
        );
        assert!(
            view.contains("file_name_of(&dir)"),
            "截断告警必须用 file_name_of 只输出目录名"
        );
        assert!(!view.contains(".display()"), "本地存储日志不得输出完整路径");
    }
}
