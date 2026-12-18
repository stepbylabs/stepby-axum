//! 文件上传通用工具
//!
//! 提供 `write_upload_file` 公共函数，消除 handler 层多处重复的
//! `spawn_blocking + create_dir_all + write` 模板代码。

use std::path::PathBuf;

use axum::extract::multipart::Field;

use crate::common::error::AppError;
use crate::config::UploadConfig;

/// 危险扩展名黑名单（P0-3 上传安全加固）
///
/// 即使运维在 `common_allowed_exts` / `avatar_allowed_exts` 中放行，也**强制拒绝**：
/// 这些类型经 `/uploads/*` 静态托管后可能被浏览器按 HTML/SVG 执行，构成存储型 XSS
/// （SVG 可内嵌脚本，HTML 可直接渲染），或为服务端可执行脚本（php/jsp 等）。
pub(crate) const DANGEROUS_EXTS: &[&str] = &[
    "html", "htm", "shtml", "svg", "xml", "xhtml", "js", "mjs", "cjs", "php", "php3", "php4",
    "php5", "phtml", "jsp", "jspx", "asp", "aspx", "asax", "ashx", "asmx", "exe", "com", "bat",
    "cmd", "sh", "ps1", "hta", "asis", "pl", "py",
];

/// 原始文件名最大字符数（对齐常见文件系统 255 字符上限）。
///
/// 限制原因：浏览器/客户端提交的原始文件名会进入分片上传会话、完成结果与日志；
/// 不设上限时一个 10 MiB 请求体可携带近 10 MiB 文件名被反复持久化与回显，
/// 既是存储放大面，也让日志与控制字符缺少约束。
pub const MAX_ORIGINAL_FILENAME_CHARS: usize = 255;

/// 原始文件名是否满足统一边界：非空、字符数 ≤ 255、无控制字符。
///
/// 字节长度先做 O(1) 快速拒绝（UTF-8 每字符最多 4 字节），避免对超大字符串逐字符计数。
pub fn original_filename_is_acceptable(file_name: &str) -> bool {
    !file_name.is_empty()
        && file_name.len() <= MAX_ORIGINAL_FILENAME_CHARS * 4
        && file_name.chars().count() <= MAX_ORIGINAL_FILENAME_CHARS
        && !file_name.chars().any(char::is_control)
}

/// 上传类型（决定白名单/大小/目录/URL 前缀）
#[derive(Debug, Clone, Copy)]
pub enum UploadKind {
    /// 通用文件（common_dir / common_allowed_exts / common_max_size）
    Common,
    /// 头像（avatar_dir / avatar_allowed_exts / avatar_max_size）
    Avatar,
    /// 分片合并对象（批次十八：目录/白名单/URL 前缀同 Common，但大小上限用
    /// `common_chunk_max_total_size`——1GB 级合并对象若套用 common_max_size(10MB)
    /// 会被统一校验链拒绝，分片能力沦为死能力。此前 64MB 时代 >10MB 分片同样必拒）
    CommonChunked,
}

impl UploadKind {
    fn config<'a>(&self, cfg: &'a UploadConfig) -> (&'a [String], usize, &'a str, &'a str) {
        match self {
            UploadKind::Common => (
                &cfg.common_allowed_exts,
                cfg.common_max_size,
                &cfg.common_dir,
                &cfg.common_url_prefix,
            ),
            UploadKind::CommonChunked => (
                &cfg.common_allowed_exts,
                cfg.common_chunk_max_total_size,
                &cfg.common_dir,
                &cfg.common_url_prefix,
            ),
            UploadKind::Avatar => (
                &cfg.avatar_allowed_exts,
                cfg.avatar_max_size,
                &cfg.avatar_dir,
                &cfg.avatar_url_prefix,
            ),
        }
    }
}

/// 上传成功后的文件信息（统一由 `save_upload_bytes` 返回）
#[derive(Debug)]
pub struct UploadedFile {
    /// 服务端生成的唯一文件名（如 `a1b2c3d4.png`）
    pub new_filename: String,
    /// 可访问 URL 路径（前端通过 VITE_APP_BASE_API + url 访问）
    pub url: String,
    /// 文件字节数
    pub size: u64,
    /// 实际扩展名（小写）
    pub ext: String,
    /// 原始文件名（前端传入）
    pub original_filename: Option<String>,
}

/// 相对根目录的候选基准列表（按查找优先级排序）：
/// CWD + root → exe 所在目录 + root → exe 向上最多 5 级 + root。
///
/// 上传目录、分片暂存根与 `.tmp` 清扫必须共用这一份候选逻辑：
/// 任何一处另写"相对路径直接拼 CWD"都会在"exe 与 uploads 同目录但 CWD 在别处"
/// 的部署形态下指向不同磁盘（暂存写入 CWD、最终对象落 exe 侧，清扫又扫错树）。
fn upload_root_candidates(root: &std::path::Path) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(root));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.to_path_buf().join(root));
        let mut current = exe_dir.to_path_buf();
        for _ in 0..5 {
            if let Some(parent) = current.parent() {
                current = parent.to_path_buf();
                candidates.push(current.join(root));
            } else {
                break;
            }
        }
    }
    candidates
}

/// 单个上传目录配置（如 `uploads/file` 或 `/data/stepby/file`）对应的根目录。
///
/// 取父目录：`uploads/avatar` → `uploads`，`/data/file` → `/data`。
/// 单段相对路径（`Path::parent()` 返回 `Some("")`）保持空根，经候选逻辑解析为 CWD，
/// 与 [`resolve_upload_dir`] 的落盘位置一致；空配置才回落到 `"uploads"`。
fn configured_root_for_dir(dir: &str) -> PathBuf {
    let path = PathBuf::from(dir);
    path.parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("uploads"))
}

/// 从 `UploadConfig` 派生所有需要关注的根目录候选。
///
/// 顺序固定：`common_dir` 在前（分片合并最终落通用目录，暂存区也应与它同根），
/// `avatar_dir` 在后；两个配置共用同一父目录时去重。
///
/// b551：旧实现只取 `avatar_dir` 父目录。配置 `common_dir` 与 `avatar_dir` 分属不同
/// 父目录/盘符时，分片暂存区会跟着头像目录走，而 `.tmp` 清扫只扫头像根，
/// 通用文件树里的孤儿无人清理。两处必须同时进入根集合。
fn configured_upload_roots(upload_config: &crate::config::UploadConfig) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for dir in [&upload_config.common_dir, &upload_config.avatar_dir] {
        let root = configured_root_for_dir(dir);
        if !roots.iter().any(|existing| existing == &root) {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        roots.push(PathBuf::from("uploads"));
    }
    roots
}

/// 解析上传文件根目录为绝对路径
///
/// 从 `UploadConfig.avatar_dir`（如 "uploads/avatar"）取父目录（"uploads"）作为上传根：
/// - 若为绝对路径，直接使用
/// - 若为相对路径，按以下顺序查找第一个存在的目录：
///   1. 进程 CWD + root（兼容 `cargo run` 从项目根启动）
///   2. 可执行文件所在目录 + root（生产部署：exe 与 uploads 同目录）
///   3. 可执行文件所在目录向上逐级查找直到找到 root（开发模式：exe 在 target/debug/，uploads 在项目根）
///   4. 兜底：创建 CWD + root 并返回（fail-soft，不阻断启动）
///
/// 修复头像 404 问题：原 `ServeDir::new("uploads")` 依赖进程 CWD，
/// 当后端从 `target/debug/stepby-axum.exe` 启动且 CWD 不是 `stepby-axum/` 时，
/// 相对路径无法定位到实际的 `uploads/` 目录。
pub fn resolve_upload_root(upload_config: &crate::config::UploadConfig) -> PathBuf {
    resolve_upload_root_from(configured_root_for_dir(&upload_config.common_dir))
}

/// 解析 `UploadConfig` 声明的全部上传根目录（`common_dir` 在前、`avatar_dir` 在后，去重）。
///
/// 供清扫器同时覆盖通用文件树与头像树；两目录同父时只返回一项。
pub fn resolve_upload_roots(upload_config: &crate::config::UploadConfig) -> Vec<PathBuf> {
    let mut resolved: Vec<PathBuf> = Vec::new();
    for root in configured_upload_roots(upload_config) {
        let path = resolve_upload_root_from(root);
        if !resolved.iter().any(|existing| existing == &path) {
            resolved.push(path);
        }
    }
    resolved
}

fn resolve_upload_root_from(root: PathBuf) -> PathBuf {
    if root.is_absolute() {
        return root;
    }

    let candidates = upload_root_candidates(&root);

    // 返回第一个存在的候选目录
    for candidate in &candidates {
        if candidate.exists() {
            return candidate.clone();
        }
    }

    // 兜底：创建 CWD + root 并返回（确保目录存在，避免保存与服务路径不一致）
    if let Some(fallback) = candidates.first() {
        // b72：原实现 `.ok()` 把"兜底目录建不出来"折叠成"看起来已就绪"，
        // 于是真正的失败推迟到写文件时、且报错与根因无关。此处只加留痕，
        // 不改返回值（保持"返回候选路径、由写入方抛清晰错误"的既有契约）。
        if let Err(e) = std::fs::create_dir_all(fallback) {
            tracing::warn!(
                path = %crate::common::redact::fold_abs_paths(&fallback.display().to_string()),
                error = %e,
                "上传兜底目录创建失败（后续写入将以明确错误失败，不再静默）"
            );
        }
        return fallback.clone();
    }
    root
}

/// `resolve_upload_root` 的异步版本（文件系统探测走 `tokio::fs`，供 handler/scheduler 使用）。
///
/// 分片暂存区与 `.tmp` 清理都必须落在**配置派生**的上传根上，不能写死
/// `resolve_upload_dir("uploads")`：后者在 "exe 与 uploads 同目录、CWD 在别处" 或
/// `upload.avatar_dir` / `upload.common_dir` 配成自定义绝对目录时，会解析到 CWD 下的
/// 无关目录——分片暂存落到错误磁盘、最终对象目录里的 `.tmp` 孤儿无人清扫。
///
/// b551：主根改为由 `common_dir` 派生（分片合并的最终落点），与 `avatar_dir`
/// 并非同一父目录时不再被头像目录带偏。
pub async fn resolve_upload_root_async(upload_config: &crate::config::UploadConfig) -> PathBuf {
    resolve_upload_root_async_from(configured_root_for_dir(&upload_config.common_dir)).await
}

/// 异步解析全部上传根目录（`common_dir` 在前、`avatar_dir` 在后，去重）。
///
/// 清扫任务必须遍历全部根：两个配置目录分属不同父目录/盘符时，只扫一个根
/// 会让另一个树里的 `.tmp` 孤儿永久残留。
pub async fn resolve_upload_roots_async(
    upload_config: &crate::config::UploadConfig,
) -> Vec<PathBuf> {
    let mut resolved: Vec<PathBuf> = Vec::new();
    for root in configured_upload_roots(upload_config) {
        let path = resolve_upload_root_async_from(root).await;
        if !resolved.iter().any(|existing| existing == &path) {
            resolved.push(path);
        }
    }
    resolved
}

async fn resolve_upload_root_async_from(root: PathBuf) -> PathBuf {
    if root.is_absolute() {
        return root;
    }

    let candidates = upload_root_candidates(&root);
    for candidate in &candidates {
        if tokio::fs::metadata(candidate).await.is_ok() {
            return candidate.clone();
        }
    }

    if let Some(fallback) = candidates.first() {
        if let Err(err) = tokio::fs::create_dir_all(fallback).await {
            tracing::warn!(
                dir = %fallback
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                error = %err,
                "上传根目录兜底创建失败（后续写入会返回具体错误）"
            );
        }
        return fallback.clone();
    }
    root
}

/// 解析上传子目录为绝对路径
///
/// 与 `resolve_upload_root` 使用相同的解析逻辑，确保文件保存路径与
/// `ServeDir` 服务路径一致。
///
/// # 参数
/// - `dir`: 配置中的目录路径（如 "uploads/avatar" 或 "/data/stepby/uploads/file"）
///
/// # 返回
/// - 绝对路径：直接返回
/// - 相对路径：使用与 `resolve_upload_root` 相同的候选逻辑解析
///
/// 注：`std::env::current_dir` / `current_exe` 为进程级查询（无 async 等价物且极快），
/// 文件系统 IO（exists / create_dir_all）使用 `tokio::fs` 异步执行，避免阻塞 worker。
pub async fn resolve_upload_dir(dir: &str) -> PathBuf {
    let dir_path = PathBuf::from(dir);

    // 绝对路径直接返回
    if dir_path.is_absolute() {
        return dir_path;
    }

    // 相对路径：提取根目录，用相同候选逻辑解析
    let root = dir_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("uploads"));
    let subdir = dir_path
        .file_name()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(""));

    let candidates = upload_root_candidates(&root);

    // 返回第一个存在的候选目录 + 子目录（异步 exists 检查，避免阻塞 worker）
    for candidate in &candidates {
        if tokio::fs::metadata(candidate).await.is_ok() {
            return candidate.join(&subdir);
        }
    }

    // 兜底：创建 CWD + root 并返回 CWD + root + subdir
    if let Some(fallback) = candidates.first() {
        if let Err(err) = tokio::fs::create_dir_all(fallback).await {
            // 路径只打最后一段（C.9：日志不得带绝对路径）；后续写入会返回具体错误，
            // 这里补的是"为什么写不进去"的成因，而不是把失败提前吞掉。
            tracing::warn!(
                dir = %fallback
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                error = %err,
                "上传目录兜底创建失败（后续写入会返回具体错误）"
            );
        }
        return fallback.join(&subdir);
    }
    dir_path
}

/// 将上传的字节数据异步写入文件系统
///
/// - 自动创建目标目录（若不存在）
/// - 通过 `tokio::task::spawn_blocking` 在阻塞线程池中执行文件 IO，避免阻塞异步运行时
/// - 返回写入的字节数（便于上层记录日志）
///
/// # 参数
/// - `file_path`: 目标文件完整路径（如 `/data/uploads/avatar/xxx.png`）
/// - `upload_dir`: 目标目录路径（如 `/data/uploads/avatar`），仅用于错误消息
/// - `bytes`: 文件内容
///
/// # 错误
/// - `AppError::internal("文件写入任务失败: ...")`：spawn_blocking join 失败（如 panic）
/// - `AppError::internal("写入上传文件失败: ...")`：底层 IO 错误（权限、磁盘满等）
///
/// # 使用示例
/// ```ignore
/// let file_path = upload_dir.join(&new_filename);
/// crate::common::upload::write_upload_file(
///     file_path,
///     &upload_cfg.common_dir,
///     &bytes,
/// ).await?;
/// ```
pub async fn write_upload_file(
    file_path: PathBuf,
    _upload_dir: &str,
    bytes: &[u8],
) -> Result<u64, crate::common::error::AppError> {
    let file_path_clone = file_path.clone();
    let bytes_vec = bytes.to_vec();
    let size = bytes_vec.len() as u64;
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        // b310：与 storage/local.rs::save 同一条判据（原子落盘）。上传落的是**最终**
        // 文件（浏览器随后就按 URL 取），半截文件对用户就是"图片损坏/附件打不开"。
        // 父目录由 `write_atomic` 创建，`upload_dir` 参数保留是为兼容既有调用方签名。
        // b402：私有档（Unix 0600）——上传件是鉴权路由背后的用户数据
        crate::common::atomic_write::write_atomic_private(&file_path_clone, &bytes_vec)
    })
    .await
    // b353：io 根因（磁盘满/权限/路径过长）此前整族丢弃——通用文案进响应、
    // 根因经 with_source 进 tracing（AppError::with_source，R8-CONC-016 既有机制）
    .map_err(|e| {
        crate::common::error::AppError::internal(&crate::tr!("error.upload.write_task_failed"))
            .with_source(e)
    })?
    .map_err(|e| {
        crate::common::error::AppError::internal(&crate::tr!("error.upload.write_failed"))
            .with_source(e)
    })?;
    Ok(size)
}

/// 生成 UUID 文件名（防路径穿越，禁止使用前端原文件名）
///
/// # 参数
/// - `ext`: 文件扩展名（小写，不含点）
///
/// # 安全（P0-3）
/// 函数内部对 `ext` 做白名单净化：仅允许 1-10 位 ASCII 字母数字，
/// 拒绝 `/`、`\`、`..` 等任何路径字符与特殊符号，杜绝调用方传入恶意
/// 扩展名构成的路径穿越/覆盖。
pub fn gen_uuid_filename(ext: &str) -> Result<String, AppError> {
    let ext = ext.to_lowercase();
    if ext.is_empty() || ext.len() > 10 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }
    Ok(format!("{}.{}", uuid::Uuid::new_v4(), ext))
}

/// 删除上传文件（best-effort，文件不存在视为成功）
///
/// 用于头像更新时清理旧文件、附件删除时清理本地文件等场景。
/// 使用 `spawn_blocking` 避免阻塞异步运行时。
///
/// # 安全（P0-3）
/// `allowed_root` 为已解析的受控上传根目录（如 `resolve_upload_dir(common_dir)`），
/// 函数内部通过 `canonicalize` + 路径边界校验强制 `file_path` 必须位于该根目录内，
/// 杜绝调用方疏漏导致任意文件删除。
/// 仅删除文件（不递归删除目录）。
pub async fn delete_upload_file(
    file_path: &str,
    allowed_root: &str,
) -> Result<(), crate::common::error::AppError> {
    let path = file_path.to_string();
    let root = allowed_root.to_string();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        // b589：错误串会被 with_source 带进 tracing，不得把上传根目录绝对路径
        // 拼进 io::Error 文案（只说明原因，调用方拿 500 脱敏响应）。
        let canonical_root = std::fs::canonicalize(&root).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "上传根目录不存在")
        })?;
        // 目标不存在视为删除成功（幂等）
        let canonical_path = match std::fs::canonicalize(&path) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        // 路径边界校验：canonical_path 必须以 canonical_root 开头，且下一字符为分隔符或结束
        let root_str = canonical_root.to_string_lossy();
        let path_str = canonical_path.to_string_lossy();
        let sep = std::path::MAIN_SEPARATOR as u8;
        let within = path_str == root_str.as_ref()
            || (path_str.starts_with(root_str.as_ref())
                && path_str.as_bytes().get(root_str.len()) == Some(&sep));
        if !within {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "删除目标不在受控上传目录内",
            ));
        }
        // b589：canonicalize 与 remove_file 之间目标被并发删除时按幂等成功处理
        // （与函数文档"文件不存在视为成功"一致），否则竞态会把幂等删除误报 500。
        match std::fs::remove_file(&canonical_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    })
    .await
    // b353：io 根因进 tracing（与 write 同口径）
    .map_err(|e| {
        crate::common::error::AppError::internal(&crate::tr!("error.upload.delete_task_failed"))
            .with_source(e)
    })?
    .map_err(|e| {
        crate::common::error::AppError::internal(&crate::tr!("error.upload.delete_failed"))
            .with_source(e)
    })?;
    Ok(())
}

/// 校验文件 magic bytes 是否匹配预期 MIME 类型
///
/// 基于文件扩展名检查前几个字节，防止伪造扩展名上传可执行文件等危险内容。
/// 不引入新 crate 依赖，仅做前缀字节匹配。
///
/// 支持的扩展名与 magic bytes：
/// - jpg/jpeg: `FF D8 FF`
/// - png: `89 50 4E 47 0D 0A 1A 0A`
/// - gif: `47 49 46 38` (GIF8)
/// - pdf: `25 50 44 46` (%PDF)
/// - doc/xls: `D0 CF 11 E0 A1 B1 1A E1`（OLE2 复合文档）
/// - docx/xlsx/pptx/zip: `50 4B 03 04` (PK..)
/// - txt: 无固定 magic；但拒绝伪装成文本的 HTML/脚本内容
///
/// # 参数
/// - `bytes`: 文件内容（至少包含 magic bytes 长度）
/// - `ext`: 文件扩展名（小写，不含点）
///
/// # 返回（P0-3 严格化）
/// - true: magic bytes 匹配，或扩展名属显式放行的纯文本类（txt）
/// - false: magic bytes 不匹配，或扩展名无对应 magic 映射（不再默认放行）
pub fn validate_magic_bytes(bytes: &[u8], ext: &str) -> bool {
    let magic: &[u8] = match ext {
        "jpg" | "jpeg" => &[0xFF, 0xD8, 0xFF],
        "png" => &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        "gif" => &[0x47, 0x49, 0x46, 0x38],
        "pdf" => &[0x25, 0x50, 0x44, 0x46],
        "doc" | "xls" => &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        "docx" | "xlsx" | "pptx" | "zip" => &[0x50, 0x4B, 0x03, 0x04],
        // txt 无固定 magic bytes：显式放行，但需拒绝伪装成文本的标记/脚本内容
        "txt" => return !looks_like_markup_or_script(bytes),
        // 其余扩展名无 magic 映射：fail-closed 拒绝（原实现返回 true 放行，P0-3 收紧）
        _ => return false,
    };
    bytes.starts_with(magic)
}

/// 启发式检测文本内容是否伪装为 HTML/XML/脚本（P0-3 存储型 XSS 防线）
///
/// 仅对 `txt` 生效：若文本以 `<html`、`<!DOCTYPE`、`<!--`、`<script`、`<?xml`、`<svg` 等
/// 标记开头，拒绝（防止上传伪装成 txt 的网页，被静态托管后仍可被浏览器解析执行）。
fn looks_like_markup_or_script(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_lowercase();
    let head = head.trim_start_matches('\u{feff}').trim_start();
    head.starts_with("<html")
        || head.starts_with("<!doctype")
        || head.starts_with("<!--")
        || head.starts_with("<script")
        || head.starts_with("<?xml")
        || head.starts_with("<svg")
        || head.starts_with("<iframe")
        || head.starts_with("<object")
        || head.starts_with("<embed")
}

/// 流式读取 multipart 字段并限长（P0-3 OOM DoS 修复）
///
/// 原实现 `field.bytes()` 将整个文件读入内存后再校验大小，超大字段可直接打爆内存。
/// 本函数用 `field.chunk()` 边读边累计，超过 `max_size` 立即中止并返回错误，
/// 不将超大内容读入内存（累计缓冲上限 = max_size + 单 chunk 大小）。
///
/// # 返回
/// `(bytes, ext, original_filename)`：
/// - bytes: 已限长读取的内容
/// - ext: 从原始文件名推断的扩展名（小写，可能为 None）
/// - original_filename: 原始文件名
pub async fn read_field_limited(
    field: &mut Field<'_>,
    max_size: usize,
) -> Result<(Vec<u8>, Option<String>, Option<String>), AppError> {
    let original_filename = field.file_name().map(|s| s.to_string());
    let ext = original_filename
        .as_deref()
        .and_then(|name| std::path::Path::new(name).extension())
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());

    let mut bytes: Vec<u8> = Vec::new();
    // 剩余可接收字节数 = max_size - 已接收。原实现按 max_size + 1 初始化并只在
    // `chunk_len > remaining` 时拒绝，导致**总量恰好等于 max_size + 1** 的输入
    // （最后一块正好吃满剩余额度或整个 body 恰好多 1 字节）被当作合法返回（b525）。
    let mut remaining = max_size as u64;
    while let Some(chunk) = field
        .chunk()
        .await
        // b353：multipart 解析器错误原文此前直进响应体（b351 bad_request 形态漏网的最后
        // 一处 io 家族）——通用文案进响应、根因进 tracing（与 storage/local 同口径）。
        .map_err(|e| AppError::bad_request(&crate::tr!("error.file.read_failed")).with_source(e))?
    {
        let chunk_len = chunk.len() as u64;
        if chunk_len > remaining {
            // 超限：丢弃本次 chunk，返回 **413**（b408：413 已进 `map_status` 已知码，
            // 不再需要"413 语义的 400"这种状态与语义不符的降级）
            return Err(AppError::new(
                413,
                crate::tr!("error.file.too_large", max = max_size / 1024 / 1024),
            ));
        }
        remaining -= chunk_len;
        bytes.extend_from_slice(&chunk);
    }
    Ok((bytes, ext, original_filename))
}

/// 由路径中的 kind 段（`file` / `avatar`）反查配置目录（如 `uploads/file`）
///
/// 供鉴权预览/下载路由把 `uploads/{tid}/{kind}/{key}` 还原为存储后端的 `dir` 参数。
/// 仅当 kind 与配置目录末段完全一致时命中，避免请求路径段被用于拼接任意目录。
pub fn resolve_kind_dir(cfg: &UploadConfig, kind: &str) -> Option<String> {
    [&cfg.common_dir, &cfg.avatar_dir]
        .into_iter()
        .find(|dir| {
            PathBuf::from(dir)
                .file_name()
                .and_then(|leaf| leaf.to_str())
                == Some(kind)
        })
        .cloned()
}

/// 扩展名是否落在运维白名单内（大小写不敏感，`jpg`/`jpeg` 按图片别名归一并比较）。
pub(crate) fn is_ext_allowed(allowed_exts: &[String], ext: &str) -> bool {
    let normalized = crate::common::image::normalize_ext(ext);
    allowed_exts
        .iter()
        .any(|allowed| crate::common::image::normalize_ext(allowed) == normalized)
}

/// 统一文件保存入口（P0-3 上传链路收敛）
///
/// 三处上传 handler（common_handler / file_handler / 头像）此前各自重复实现
/// 大小校验、扩展名白名单、magic bytes、写盘逻辑且安全水位不一。本函数统一：
/// 1. 空文件检查
/// 2. 大小检查（调用方已流式限长，此处双保险）
/// 3. 扩展名白名单校验 + 危险扩展名强制拒绝（DANGEROUS_EXTS）
/// 4. magic bytes 严格校验（图片以实际类型为准，文本类拒绝伪装标记内容）
/// 5. 生成 UUID 文件名（ext 净化）
/// 6. spawn_blocking 写盘
///
/// `tenant_id` 为上传者租户（平台 = 0），决定落盘/对象 key 的 `{tid}` 段。
pub async fn save_upload_bytes(
    storage: &dyn crate::storage::StorageBackend,
    bytes: &[u8],
    declared_ext: Option<&str>,
    original_filename: Option<&str>,
    upload_cfg: &UploadConfig,
    tenant_id: i64,
    kind: UploadKind,
) -> Result<UploadedFile, AppError> {
    if bytes.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.file_empty"
        )));
    }
    let (allowed_exts, max_size, dir, url_prefix) = kind.config(upload_cfg);

    // 大小双保险（调用方流式限长后此处再校验一次，防配置差异）——b408：同样返回 413
    if bytes.len() > max_size {
        return Err(AppError::new(
            413,
            crate::tr!("error.file.too_large", max = max_size / 1024 / 1024),
        ));
    }

    if let Some(name) = original_filename
        && !original_filename_is_acceptable(name)
    {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }

    // 扩展名白名单 + 危险类型强制拒绝
    let declared_ext = declared_ext.ok_or_else(|| {
        AppError::bad_request(&crate::tr!("error.common_handler.file_ext_unknown"))
    })?;
    let declared_ext = declared_ext.to_lowercase();
    if DANGEROUS_EXTS.contains(&declared_ext.as_str()) {
        tracing::warn!(ext = %declared_ext, "拒绝上传危险扩展名（静态托管 XSS/执行风险）");
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.unsupported_type",
            ext = declared_ext
        )));
    }
    if !is_ext_allowed(allowed_exts, &declared_ext) {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.unsupported_type",
            ext = declared_ext
        )));
    }

    // magic bytes 校验：图片类以实际识别结果为准（防伪造扩展名），其余走严格映射
    let image_exts: &[&str] = &["jpg", "jpeg", "png", "gif"];
    let ext = if image_exts.contains(&declared_ext.as_str()) {
        let detected = crate::common::image::detect_image_ext(bytes).ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.common_handler.image_format_unknown"))
        })?;
        if crate::common::image::normalize_ext(&declared_ext)
            != crate::common::image::normalize_ext(&detected)
        {
            tracing::warn!(
                declared = %declared_ext,
                detected = %detected,
                "图片扩展名与实际类型不一致，以 magic bytes 为准"
            );
        }
        // 实际类型会覆盖声明扩展名落盘，因此必须用 detected 再走一遍白名单：
        // 否则运维只放行 jpg 时，声明 jpg 却携带 PNG 字节会以 .png 成功落盘。
        if DANGEROUS_EXTS.contains(&detected.as_str()) || !is_ext_allowed(allowed_exts, &detected) {
            tracing::warn!(
                declared = %declared_ext,
                detected = %detected,
                "图片实际类型不在运维允许扩展名白名单内"
            );
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.unsupported_type",
                ext = detected
            )));
        }
        detected
    } else {
        if !validate_magic_bytes(bytes, &declared_ext) {
            tracing::warn!(ext = %declared_ext, "文件内容与扩展名不匹配（magic bytes 校验失败）");
            return Err(AppError::bad_request(&crate::tr!(
                "error.file.unsupported_type",
                ext = declared_ext
            )));
        }
        declared_ext
    };

    // 生成唯一文件名（ext 已在函数内净化）
    let new_filename = gen_uuid_filename(&ext)?;

    // 保存到当前存储后端（local 写本地磁盘 / s3 上传对象），URL 由后端返回；
    // 路径含上传者租户维度（`uploads/{tid}/...`），实现物理隔离
    let url = storage
        .save(dir, tenant_id, &new_filename, url_prefix, bytes)
        .await?;

    Ok(UploadedFile {
        new_filename,
        url,
        size: bytes.len() as u64,
        ext,
        original_filename: original_filename.map(|s| s.to_string()),
    })
}

#[cfg(test)]
mod tests {
    //! 覆盖意图：上传链路各纯函数与错误分支——`UploadKind` 配置选择、
    //! `gen_uuid_filename` 扩展名净化、`validate_magic_bytes` / `looks_like_markup_or_script`
    //! 的各类 magic 匹配、`resolve_upload_root` / `resolve_upload_dir` 的绝对路径直返、
    //! `write_upload_file` / `delete_upload_file` 的临时目录读写与路径边界校验、
    //! `read_field_limited` 的 multipart 流式限长，以及 `save_upload_bytes` 的全部分支
    //! （空文件 / 超限 / 缺扩展名 / 危险扩展名 / 白名单外 / magic 不匹配 / 图片按实际类型）。

    use super::*;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    use crate::storage::StorageBackend;

    const PNG_MAGIC: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    const JPG_MAGIC: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0];
    const PDF_MAGIC: &[u8] = b"%PDF-1.7";
    const OLE_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    const ZIP_MAGIC: &[u8] = &[0x50, 0x4B, 0x03, 0x04];

    /// b91：上传目录的兜底创建失败不得 `.ok()` 静默。后续写入本来就会失败，但"目录建不出来"
    /// 这条成因必须留在日志里（路径只打最后一段，C.9），否则运维只看到"上传失败"。
    #[test]
    fn fallback_dir_creation_failure_must_leave_a_trace() {
        let text = crate::common::prod_scan::prod_file(
            "src/common/upload.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert!(
            !text.contains("create_dir_all(fallback).await.ok()"),
            "目录兜底创建失败不得用 .ok() 静默吞掉"
        );
        assert!(
            text.contains("上传目录兜底创建失败"),
            "采集面里必须能看到兜底创建失败的留痕点"
        );
        // 合成双向：缺陷形状必须被抓、合规形状不得误报
        assert!(
            "tokio::fs::create_dir_all(fallback).await.ok();"
                .contains("create_dir_all(fallback).await.ok()")
        );
        assert!(
            !"if let Err(err) = tokio::fs::create_dir_all(fallback).await {"
                .contains("create_dir_all(fallback).await.ok()")
        );
    }

    // ---------- UploadKind 配置选择 ----------

    #[test]
    fn upload_kind_selects_common_config() {
        let cfg = UploadConfig::default();
        let (exts, max, dir, prefix) = UploadKind::Common.config(&cfg);
        assert_eq!(exts, &cfg.common_allowed_exts);
        assert_eq!(max, cfg.common_max_size);
        assert_eq!(dir, &cfg.common_dir);
        assert_eq!(prefix, &cfg.common_url_prefix);
    }

    #[test]
    fn upload_kind_selects_avatar_config() {
        let cfg = UploadConfig::default();
        let (exts, max, dir, prefix) = UploadKind::Avatar.config(&cfg);
        assert_eq!(exts, &cfg.avatar_allowed_exts);
        assert_eq!(max, cfg.avatar_max_size);
        assert_eq!(dir, &cfg.avatar_dir);
        assert_eq!(prefix, &cfg.avatar_url_prefix);
    }

    #[test]
    fn resolve_kind_dir_matches_config_leaf_only() {
        let cfg = UploadConfig::default();
        // kind 段等于配置目录末段时命中
        assert_eq!(resolve_kind_dir(&cfg, "file"), Some(cfg.common_dir.clone()));
        assert_eq!(
            resolve_kind_dir(&cfg, "avatar"),
            Some(cfg.avatar_dir.clone())
        );
        // 任意/穿越路径段均不命中（防止路径段被用于拼接旁路目录）
        assert_eq!(resolve_kind_dir(&cfg, ""), None);
        assert_eq!(resolve_kind_dir(&cfg, ".."), None);
        assert_eq!(resolve_kind_dir(&cfg, "uploads/file"), None);
        assert_eq!(resolve_kind_dir(&cfg, "other"), None);
    }

    // ---------- gen_uuid_filename ----------

    #[test]
    fn gen_uuid_filename_ok_and_lowercases() {
        let name = gen_uuid_filename("PNG").expect("合法扩展名应成功");
        assert!(name.ends_with(".png"), "实际: {name}");
        let uuid_part = name.trim_end_matches(".png");
        assert!(
            uuid::Uuid::parse_str(uuid_part).is_ok(),
            "应为 UUID: {name}"
        );
    }

    #[test]
    fn gen_uuid_filename_rejects_bad_ext() {
        assert!(gen_uuid_filename("").is_err()); // 空
        assert!(gen_uuid_filename("a".repeat(11).as_str()).is_err()); // 超 10 位
        assert!(gen_uuid_filename("a/b").is_err()); // 含路径分隔符
        assert!(gen_uuid_filename("..").is_err()); // 穿越
        assert!(gen_uuid_filename("a b").is_err()); // 含空格
        assert!(gen_uuid_filename("中文").is_err()); // 非 ASCII
    }

    // ---------- validate_magic_bytes / looks_like_markup_or_script ----------

    #[test]
    fn magic_bytes_match_per_extension() {
        assert!(validate_magic_bytes(JPG_MAGIC, "jpg"));
        assert!(validate_magic_bytes(JPG_MAGIC, "jpeg"));
        assert!(validate_magic_bytes(PNG_MAGIC, "png"));
        assert!(validate_magic_bytes(b"GIF89a...", "gif"));
        assert!(validate_magic_bytes(b"GIF87a...", "gif"));
        assert!(validate_magic_bytes(PDF_MAGIC, "pdf"));
        assert!(validate_magic_bytes(OLE_MAGIC, "doc"));
        assert!(validate_magic_bytes(OLE_MAGIC, "xls"));
        assert!(validate_magic_bytes(ZIP_MAGIC, "docx"));
        assert!(validate_magic_bytes(ZIP_MAGIC, "xlsx"));
        assert!(validate_magic_bytes(ZIP_MAGIC, "pptx"));
        assert!(validate_magic_bytes(ZIP_MAGIC, "zip"));
        // txt：纯文本放行
        assert!(validate_magic_bytes(b"hello plain text", "txt"));
    }

    #[test]
    fn magic_bytes_reject_mismatch_and_unknown() {
        // 内容与扩展名不匹配
        assert!(!validate_magic_bytes(b"not a jpeg", "jpg"));
        assert!(!validate_magic_bytes(PNG_MAGIC, "jpg"));
        assert!(!validate_magic_bytes(b"not pdf", "pdf"));
        // 未知扩展名 fail-closed
        assert!(!validate_magic_bytes(b"anything", "xyz"));
        assert!(!validate_magic_bytes(b"anything", ""));
        // txt 伪装成标记内容 → 拒绝
        assert!(!validate_magic_bytes(b"<html>hi</html>", "txt"));
        assert!(!validate_magic_bytes(b"<script>alert(1)</script>", "txt"));
    }

    #[test]
    fn looks_like_markup_or_script_prefixes() {
        // 各标记前缀均应判为“伪装文本”
        assert!(looks_like_markup_or_script(b"<html>"));
        assert!(looks_like_markup_or_script(b"<!DOCTYPE html>"));
        assert!(looks_like_markup_or_script(b"<!-- comment -->"));
        assert!(looks_like_markup_or_script(b"<script>"));
        assert!(looks_like_markup_or_script(b"<?xml version=\"1.0\"?>"));
        assert!(looks_like_markup_or_script(b"<svg>"));
        assert!(looks_like_markup_or_script(b"<iframe>"));
        assert!(looks_like_markup_or_script(b"<object>"));
        assert!(looks_like_markup_or_script(b"<embed>"));
        // 大小写不敏感 + 前导空白/BOM
        assert!(looks_like_markup_or_script(b"  <HTML>"));
        assert!(looks_like_markup_or_script(b"\xEF\xBB\xBF<html>"));
        // 普通文本放行
        assert!(!looks_like_markup_or_script(b"hello world"));
        assert!(!looks_like_markup_or_script(b"< not a tag"));
    }

    #[test]
    fn original_filename_bound_accepts_255_chars_and_rejects_oversize_or_control() {
        assert!(original_filename_is_acceptable("报告.pdf"));
        assert!(original_filename_is_acceptable(&format!(
            "{}.zip",
            "文".repeat(251)
        )));
        assert!(!original_filename_is_acceptable(""));
        assert!(!original_filename_is_acceptable(&format!(
            "{}.zip",
            "a".repeat(252)
        )));
        assert!(!original_filename_is_acceptable("evil\nname.zip"));
        assert!(!original_filename_is_acceptable("evil\u{0000}.zip"));
        // 4 字节 UTF-8 字符：255 个字符合法（字节数 1020 = 255×4）
        assert!(original_filename_is_acceptable(&"😀".repeat(255)));
        assert!(!original_filename_is_acceptable(&"😀".repeat(256)));
    }

    // ---------- resolve_upload_root / resolve_upload_dir ----------

    #[test]
    fn resolve_upload_root_absolute_path_passes_through() {
        // 绝对 common_dir：取父目录后 is_absolute 直接返回，不触碰文件系统
        let cfg = UploadConfig {
            common_dir: if cfg!(windows) {
                r"C:\stepby\uploads\file".to_string()
            } else {
                "/srv/stepby/uploads/file".to_string()
            },
            avatar_dir: if cfg!(windows) {
                r"C:\stepby\uploads\avatar".to_string()
            } else {
                "/srv/stepby/uploads/avatar".to_string()
            },
            ..Default::default()
        };
        let root = resolve_upload_root(&cfg);
        assert!(root.is_absolute(), "应返回绝对路径: {root:?}");
        let expected = std::path::Path::new(&cfg.common_dir)
            .parent()
            .expect("有父目录");
        assert_eq!(root, expected);
    }

    /// b551：主根跟随 `common_dir`（分片合并落点），不是只看 `avatar_dir`。
    #[tokio::test]
    async fn resolve_upload_roots_covers_both_configured_trees_and_dedupes() {
        let distinct = UploadConfig {
            common_dir: if cfg!(windows) {
                r"C:\stepby\common\file".to_string()
            } else {
                "/srv/stepby/common/file".to_string()
            },
            avatar_dir: if cfg!(windows) {
                r"D:\stepby\avatar\upload".to_string()
            } else {
                "/mnt/stepby/avatar/upload".to_string()
            },
            ..Default::default()
        };
        let expected = vec![
            std::path::Path::new(&distinct.common_dir)
                .parent()
                .expect("common 有父目录")
                .to_path_buf(),
            std::path::Path::new(&distinct.avatar_dir)
                .parent()
                .expect("avatar 有父目录")
                .to_path_buf(),
        ];
        assert_eq!(resolve_upload_roots(&distinct), expected);
        assert_eq!(resolve_upload_roots_async(&distinct).await, expected);
        assert_eq!(resolve_upload_root(&distinct), expected[0]);
        assert_eq!(resolve_upload_root_async(&distinct).await, expected[0]);

        let same_parent = UploadConfig {
            common_dir: if cfg!(windows) {
                r"C:\stepby\uploads\file".to_string()
            } else {
                "/srv/stepby/uploads/file".to_string()
            },
            avatar_dir: if cfg!(windows) {
                r"C:\stepby\uploads\avatar".to_string()
            } else {
                "/srv/stepby/uploads/avatar".to_string()
            },
            ..Default::default()
        };
        let roots = resolve_upload_roots(&same_parent);
        assert_eq!(roots.len(), 1, "同父目录必须去重");
        assert_eq!(resolve_upload_roots_async(&same_parent).await, roots);
    }

    #[tokio::test]
    async fn resolve_upload_dir_absolute_path_passes_through() {
        let dir = if cfg!(windows) {
            r"C:\stepby\uploads\file"
        } else {
            "/srv/stepby/uploads/file"
        };
        let resolved = resolve_upload_dir(dir).await;
        assert_eq!(resolved, std::path::PathBuf::from(dir));
    }

    #[tokio::test]
    async fn resolve_upload_root_async_uses_configured_parent() {
        let cfg = UploadConfig {
            common_dir: if cfg!(windows) {
                r"C:\stepby\uploads\file".to_string()
            } else {
                "/srv/stepby/uploads/file".to_string()
            },
            avatar_dir: if cfg!(windows) {
                r"C:\stepby\uploads\avatar".to_string()
            } else {
                "/srv/stepby/uploads/avatar".to_string()
            },
            ..Default::default()
        };
        let root = resolve_upload_root_async(&cfg).await;
        assert_eq!(
            root,
            std::path::Path::new(&cfg.common_dir)
                .parent()
                .expect("有父目录")
        );
        assert_eq!(root, resolve_upload_root(&cfg));
    }

    /// 分片暂存/清理必须使用配置派生的上传根，不能再写死 `resolve_upload_dir("uploads")`：
    /// 后者按 CWD 解析（CWD 与 exe 不同或目录配置为绝对路径时会落错盘），
    /// 导致 `.tmp` 孤儿清扫扫错目录、暂存区与最终对象分离。
    #[test]
    fn chunk_temp_and_cleanup_use_configured_upload_root() {
        let scan = crate::common::prod_scan::Scan::default();
        let handler =
            crate::common::prod_scan::prod_file("src/handler/upload_chunk_handler.rs", &scan)
                .text();
        assert!(!handler.contains("resolve_upload_dir(\"uploads\")"));
        assert_eq!(
            handler
                .matches("resolve_upload_root_async(&state.config.upload)")
                .count(),
            4,
            "分片 init/part/session/complete/abort 四处目录解析必须同源走配置根"
        );
        let scheduler = crate::common::prod_scan::prod_file("src/scheduler/mod.rs", &scan).text();
        assert!(!scheduler.contains("resolve_upload_dir(\"uploads\")"));
        assert!(
            scheduler.contains("resolve_upload_roots_async(&config.upload)"),
            "定时清扫必须解析全部配置根（common/avatar 分属不同父目录时都要扫）"
        );
        assert!(
            scheduler.contains("TmpSweep::combine("),
            "多根 .tmp 清扫结果必须合并后统一上报告警"
        );
    }

    // ---------- write_upload_file ----------

    #[tokio::test]
    async fn write_upload_file_writes_bytes_and_creates_dirs() {
        let root = temp_root();
        let dir = root.join("nested/deeper");
        let path = dir.join("a.txt");
        let size = write_upload_file(path.clone(), &dir.to_string_lossy(), b"hello")
            .await
            .expect("写入失败");
        assert_eq!(size, 5);
        assert_eq!(std::fs::read(&path).expect("应存在"), b"hello");
        std::fs::remove_dir_all(&root).ok();
    }

    // ---------- delete_upload_file ----------

    #[tokio::test]
    async fn delete_upload_file_deletes_and_is_idempotent() {
        let root = temp_root();
        let file = root.join("victim.txt");
        std::fs::write(&file, b"x").expect("写文件失败");
        delete_upload_file(&file.to_string_lossy(), &root.to_string_lossy())
            .await
            .expect("删除失败");
        assert!(!file.exists());
        // 不存在视为成功（幂等）
        delete_upload_file(&file.to_string_lossy(), &root.to_string_lossy())
            .await
            .expect("重复删除应幂等");
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn delete_upload_file_rejects_path_outside_root() {
        let root_a = temp_root();
        let root_b = temp_root();
        let victim = root_b.join("secret.txt");
        std::fs::write(&victim, b"x").expect("写文件失败");
        // root_a 下删除 root_b 的文件 → 越界拒绝
        let err = delete_upload_file(&victim.to_string_lossy(), &root_a.to_string_lossy())
            .await
            .expect_err("越界删除应失败");
        assert_eq!(err.code, 500); // internal（脱敏）
        assert!(victim.exists(), "越界删除不应生效");
        std::fs::remove_dir_all(&root_a).ok();
        std::fs::remove_dir_all(&root_b).ok();
    }

    #[tokio::test]
    async fn delete_upload_file_missing_root_is_error() {
        let root = temp_root().join("does_not_exist");
        let err = delete_upload_file(
            &root.join("f.txt").to_string_lossy(),
            &root.to_string_lossy(),
        )
        .await
        .expect_err("根目录不存在应报错");
        assert_eq!(err.code, 500);
    }

    /// b589：目录目标删除必须报错（NotFound 幂等分支不得吞掉其它 IO 错误）。
    #[tokio::test]
    async fn b589_delete_upload_file_directory_target_still_errors() {
        let root = temp_root();
        let dir = root.join("nested");
        std::fs::create_dir_all(&dir).expect("建目录夹具失败");
        let err = delete_upload_file(&dir.to_string_lossy(), &root.to_string_lossy())
            .await
            .expect_err("目录不是可删除文件，必须报错");
        assert_eq!(err.code, 500);
        assert!(dir.exists(), "删除失败不得改动目录");
        std::fs::remove_dir_all(&root).ok();
    }

    /// b589 形状锁：delete_upload_file 的 canonicalize→remove 窗口必须显式按 NotFound
    /// 幂等成功，且缺失根目录错误文案不得拼入绝对路径。
    #[test]
    fn b589_delete_upload_file_is_race_idempotent_and_sanitized() {
        let src = include_str!("upload.rs");
        let body = crate::common::prod_scan::fn_body(src, "pub async fn delete_upload_file(")
            .expect("delete_upload_file 函数体必须可定位");
        assert!(
            !body.contains("上传根目录不存在: {root}"),
            "缺失根目录错误文案不得拼入绝对路径"
        );
        assert!(
            body.contains("上传根目录不存在"),
            "缺失根目录仍须保留可辨识原因"
        );
        assert!(
            body.matches("ErrorKind::NotFound").count() >= 2,
            "canonicalize 与 remove_file 都必须显式处理 NotFound"
        );
        assert!(
            body.contains("Ok(())"),
            "remove_file 的 NotFound 分支必须返回幂等成功"
        );
    }

    // ---------- read_field_limited（multipart 流式限长） ----------

    /// 解析 multipart body 并读取第一个字段（完全异步，不嵌套 block_on）
    async fn read_first_field(
        body: &str,
        boundary: &str,
        max_size: usize,
    ) -> Result<(Vec<u8>, Option<String>, Option<String>), AppError> {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::extract::multipart::Multipart;
        use axum::http::Request;
        let req = Request::builder()
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body.to_string()))
            .expect("构造 multipart 请求失败");
        let mut mp = Multipart::from_request(req, &())
            .await
            .expect("解析 multipart 失败");
        let mut field = mp
            .next_field()
            .await
            .expect("读取字段失败")
            .expect("应存在字段");
        read_field_limited(&mut field, max_size).await
    }

    #[tokio::test]
    async fn read_field_limited_captures_bytes_ext_and_name() {
        let boundary = "XBOUND";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\nContent-Type: text/plain\r\n\r\nhello world\r\n--{boundary}--\r\n"
        );
        let (bytes, ext, name) = read_first_field(&body, boundary, 1024)
            .await
            .expect("读取成功");
        assert_eq!(bytes, b"hello world");
        assert_eq!(ext.as_deref(), Some("txt"));
        assert_eq!(name.as_deref(), Some("report.txt"));
    }

    #[tokio::test]
    async fn read_field_limited_rejects_oversize() {
        let boundary = "XBOUND";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n\r\n{}\r\n--{boundary}--\r\n",
            "x".repeat(100)
        );
        let err = read_first_field(&body, boundary, 10)
            .await
            .expect_err("超限应失败");
        // b408：超限的语义是 413 Payload Too Large（此前是"413 语义的 400"，
        // 而 413 未进 map_status 已知码时还会出现 HTTP 200 + body 413 的矛盾）
        assert_eq!(err.code, 413);
        assert!(err.message.contains("MB"), "实际: {}", err.message);
    }

    #[tokio::test]
    async fn read_field_limited_enforces_exact_limit_boundary() {
        let boundary = "XBOUND";
        let body = |payload: &str| {
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"edge.txt\"\r\n\r\n{payload}\r\n--{boundary}--\r\n"
            )
        };
        // 恰好等于 max_size：放行
        let (bytes, ..) = read_first_field(&body("0123456789"), boundary, 10)
            .await
            .expect("恰好等于上限必须放行");
        assert_eq!(bytes, b"0123456789");
        // 恰好 max_size + 1：必须 413（b525：旧实现只在 chunk > remaining 才拒，
        // 总量正好多吃 1 字节会漏过）
        let err = read_first_field(&body("0123456789A"), boundary, 10)
            .await
            .expect_err("上限 + 1 字节必须被拒");
        assert_eq!(err.code, 413);
    }

    // ---------- save_upload_bytes（mock 后端） ----------

    /// 记录保存调用（tenant_id, dir, key, bytes）
    type SaveCalls = Vec<(i64, String, String, Vec<u8>)>;

    /// 记录保存调用（tenant_id, dir, key, bytes）的内存 mock 后端
    struct MockBackend(Arc<Mutex<SaveCalls>>);

    #[async_trait]
    impl StorageBackend for MockBackend {
        fn kind(&self) -> &'static str {
            "mock"
        }

        async fn save(
            &self,
            dir: &str,
            tenant_id: i64,
            key: &str,
            _url_prefix: &str,
            bytes: &[u8],
        ) -> Result<String, AppError> {
            self.0.lock().unwrap().push((
                tenant_id,
                dir.to_string(),
                key.to_string(),
                bytes.to_vec(),
            ));
            Ok(format!("mock://{tenant_id}/{dir}/{key}"))
        }

        async fn read(
            &self,
            _dir: &str,
            _tenant_id: i64,
            _key: &str,
        ) -> Result<Option<Vec<u8>>, AppError> {
            Ok(None)
        }

        async fn read_limited(
            &self,
            _dir: &str,
            _tenant_id: i64,
            _key: &str,
            _max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, AppError> {
            Ok(None)
        }

        async fn delete(&self, _dir: &str, _tenant_id: i64, _key: &str) -> Result<(), AppError> {
            Ok(())
        }

        async fn list(
            &self,
            _dir: &str,
            _tenant_id: i64,
            _url_prefix: &str,
        ) -> Result<crate::storage::StorageListing, AppError> {
            Ok(crate::storage::StorageListing::default())
        }
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_empty() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        let err = save_upload_bytes(
            &backend,
            b"",
            Some("png"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("空文件应失败");
        assert_eq!(err.code, 400);
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_too_large() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        // common_max_size 默认 10MB，给 11MB 数据（不实际分配，用重复小向量）
        let big: Vec<u8> = vec![0u8; cfg.common_max_size + 1];
        let err = save_upload_bytes(
            &backend,
            &big,
            Some("png"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("超限应失败");
        assert_eq!(
            err.code, 413,
            "超限必须是 413（与 read_field_limited 同口径）"
        );
        assert!(err.message.contains("MB"));
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_missing_ext() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        let err = save_upload_bytes(&backend, b"data", None, None, &cfg, 0, UploadKind::Common)
            .await
            .expect_err("缺扩展名应失败");
        assert_eq!(err.code, 400);
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_dangerous_ext() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        // 即使 html 不在白名单也会被 DANGEROUS_EXTS 强制拒绝
        let err = save_upload_bytes(
            &backend,
            b"<html></html>",
            Some("html"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("危险扩展名应失败");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("html"));
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_ext_not_in_whitelist() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        let err = save_upload_bytes(
            &backend,
            b"data",
            Some("xyz"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("白名单外应失败");
        assert_eq!(err.code, 400);
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_magic_mismatch_for_non_image() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        // 声明 pdf 但内容是纯文本 → magic 校验失败
        let err = save_upload_bytes(
            &backend,
            b"not a pdf at all",
            Some("pdf"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("magic 不匹配应失败");
        assert_eq!(err.code, 400);
    }

    #[tokio::test]
    async fn save_upload_bytes_rejects_detected_image_outside_whitelist() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig {
            common_allowed_exts: vec!["jpg".to_string()],
            ..Default::default()
        };
        let err = save_upload_bytes(
            &backend,
            PNG_MAGIC,
            Some("jpg"),
            Some("photo.jpg"),
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("实际识别为 PNG 但运维只允许 jpg，必须以实际类型复检并拒绝");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("png"));
        assert!(
            backend.0.lock().unwrap().is_empty(),
            "被拒绝的上传不得写入存储后端"
        );
    }

    #[tokio::test]
    async fn save_upload_bytes_treats_jpg_jpeg_as_same_whitelist_alias() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig {
            common_allowed_exts: vec!["jpeg".to_string()],
            ..Default::default()
        };
        let file = save_upload_bytes(
            &backend,
            JPG_MAGIC,
            Some("jpg"),
            Some("photo.jpg"),
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect("白名单配置 jpeg 时声明 jpg 属于同一图片类型，应放行");
        assert_eq!(file.ext, "jpg");
        assert!(file.new_filename.ends_with(".jpg"));
    }

    #[tokio::test]
    async fn save_upload_bytes_image_uses_detected_real_type() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        // 声明 jpg 但字节为 PNG → 以 magic 识别结果 png 为准保存
        let file = save_upload_bytes(
            &backend,
            PNG_MAGIC,
            Some("jpg"),
            Some("photo.jpg"),
            &cfg,
            7,
            UploadKind::Common,
        )
        .await
        .expect("应按实际类型保存");
        assert_eq!(file.ext, "png");
        assert!(file.new_filename.ends_with(".png"));
        assert_eq!(file.size, PNG_MAGIC.len() as u64);
        assert_eq!(file.original_filename.as_deref(), Some("photo.jpg"));
        assert_eq!(
            file.url,
            format!("mock://7/{}/{}", cfg.common_dir, file.new_filename)
        );
        // 后端收到 key = 生成的 UUID 文件名，tenant_id = 上传者租户
        let calls = backend.0.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 7, "应把上传者租户透传给存储后端");
        assert_eq!(calls[0].1, cfg.common_dir);
        assert_eq!(calls[0].2, file.new_filename);
        assert_eq!(calls[0].3, PNG_MAGIC);
    }

    #[tokio::test]
    async fn save_upload_bytes_image_matches_declared() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        let file = save_upload_bytes(
            &backend,
            JPG_MAGIC,
            Some("jpeg"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect("JPEG 应成功");
        assert_eq!(file.ext, "jpg"); // jpeg 归一为 jpg
        assert!(file.new_filename.ends_with(".jpg"));
    }

    #[tokio::test]
    async fn save_upload_bytes_non_image_success() {
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig::default();
        let file = save_upload_bytes(
            &backend,
            b"hello world",
            Some("txt"),
            None,
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect("txt 应成功");
        assert_eq!(file.ext, "txt");
        assert!(file.new_filename.ends_with(".txt"));
    }

    #[tokio::test]
    async fn save_upload_bytes_chunked_allows_over_common_max() {
        // 批次十八回归点：CommonChunked 上限 = common_chunk_max_total_size，
        // 合并对象 >common_max_size(10MB) 不再被统一校验链拒绝（G-10 死能力缺陷实证修复）
        let backend = MockBackend(Arc::new(Mutex::new(Vec::new())));
        let cfg = UploadConfig {
            common_max_size: 10 * 1024 * 1024,
            common_chunk_max_total_size: 64 * 1024 * 1024, // 故意 ≠ 10MB，验证走 chunk 档
            ..Default::default()
        };
        let mut bytes = vec![b'P', b'K', 0x03, 0x04];
        bytes.resize(11 * 1024 * 1024, 0xAB);
        let saved = save_upload_bytes(
            &backend,
            &bytes,
            Some("zip"),
            Some("big.zip"),
            &cfg,
            0,
            UploadKind::CommonChunked,
        )
        .await
        .expect("11MB 合并对象在 CommonChunked 档应通过");
        assert_eq!(saved.size as usize, bytes.len());
        // 同样字节在 Common 档必须仍被拒（上限语义未串档）
        let err = save_upload_bytes(
            &backend,
            &bytes,
            Some("zip"),
            Some("big.zip"),
            &cfg,
            0,
            UploadKind::Common,
        )
        .await
        .expect_err("Common 档 10MB 上限应仍拒绝");
        let _ = err;
    }

    // ---------- 测试辅助 ----------

    fn temp_root() -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("stepby_upload_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("创建临时目录失败");
        root
    }
    /// b402：通用上传只许走私有档写入（0600，同 storage/local.rs 的部署面证据）
    #[test]
    fn common_upload_writes_go_through_private_writer() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let view = prod_scan::prod_file("src/common/upload.rs", &cfg).text();
        assert!(!view.is_empty(), "采集面塌了：upload.rs 一行都没扫到");
        assert!(
            !view.contains("atomic_write::write_atomic("),
            "通用上传出现公有档写入——必须走 write_atomic_private"
        );
        assert!(
            view.contains("atomic_write::write_atomic_private(&file_path_clone"),
            "私有档接线缺失"
        );
    }
}
