//! 实时系统日志查看 Handler（Log Tail）
//!
//! 设计要点：
//! - 定位：系统监控预留的「实时日志」能力，读取 tracing 按日轮转的应用日志文件
//!   （<log.file_path>/app.log.YYYY-MM-DD，见 initialize 中 tracing_appender::rolling::daily("app.log")），
//!   供运维无需登入服务器即可排查问题。
//! - `files`：列出日志目录下所有应用日志文件（名称、大小、修改时间）。
//! - `tail`：读取指定日志文件的**尾部**（默认最近 500 行，上限 2000 行），
//!   支持级别（TRACE/DEBUG/INFO/WARN/ERROR）与关键字过滤，适合配合前端自动刷新做实时追踪。
//! - 安全（L-1）：文件名经白名单规则 `app.log.YYYY-MM-DD` 校验（前缀 + 日期三段 4-2-2），
//!   杜绝路径穿越（`../`、`/`、绝对路径）；目录解析限定在日志根目录内。
//! - 性能：文件 IO（读取尾部）在 `spawn_blocking` 中执行，异步上下文中一次性最多读取
//!   尾部 4MB（超过则仅取尾 4MB），从尾部解析出行后只返回末尾 `lines` 行，避免整文件
//!   读入内存导致 OOM。

use std::io::Read;
use std::sync::Arc;

use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::common::disk_space::human_bytes;
use crate::common::log_file::{is_valid_log_file_name, resolve_log_root};
use crate::common::{AjaxResult, AppError};
use crate::state::AppState;

/// 一次最多读取的日志尾部字节数（4MB），防止超大日志文件整读内存
const TAIL_READ_LIMIT_BYTES: u64 = 4 * 1024 * 1024;
/// 返回的最大行数（默认 500，上限 2000）
const DEFAULT_TAIL_LINES: u64 = 500;
const MAX_TAIL_LINES: u64 = 2000;

/// 从一行 tracing 纯文本日志中提取日志级别（找不到视为 INFO）
fn extract_level(line: &str) -> String {
    // tracing 文本格式：`2026-08-18T10:00:00.123Z  INFO target: msg`
    for token in line.split_whitespace() {
        if matches!(token, "TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR") {
            return token.to_string();
        }
    }
    "INFO".to_string()
}

/// 按级别过滤（level 为空表示不过滤）
fn level_matches(level_filter: &str, row_level: &str) -> bool {
    let f = level_filter.to_uppercase();
    if f.is_empty() || f == "ALL" {
        return true;
    }
    // 支持等级语义：取 >= 该级别的日志（如 ERROR 只显示 ERROR；WARN 显示 WARN+ERROR）
    let rank = |l: &str| match l {
        "TRACE" => 0,
        "DEBUG" => 1,
        "INFO" => 2,
        "WARN" => 3,
        "ERROR" => 4,
        _ => 2,
    };
    rank(row_level) >= rank(&f)
}

/// 打开待读取的日志文件：只接受常规文件，且不跟随符号链接。
///
/// 文件列表使用 `DirEntry::metadata`（不跟随符号链接），tail 侧此前用 `path.is_file()`
/// 会跟随符号链接——若日志目录被放入 `app.log.YYYY-MM-DD -> /etc/passwd`，白名单文件名
/// 校验通过却读出目录外文件。这里统一用 `symlink_metadata()` 的 file_type 判定，拒绝
/// 符号链接与非普通文件；打开后再以文件句柄的 metadata 取大小，确保读取上界与句柄一致。
fn open_regular_log_file(path: &std::path::Path) -> std::io::Result<(std::fs::File, u64)> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "not a regular log file",
        ));
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "not a regular log file",
        ));
    }
    Ok((file, meta.len()))
}

// ==================== 尾部读取边界（b706） ====================

/// 读取日志尾部窗口的原始字节。
///
/// 返回 `(buf, has_probe)`：
/// - `size <= limit`：从当前位置（文件开头）最多读 `size` 字节，`has_probe=false`；
/// - `size > limit`：多读 1 字节作为“前置探测位”（起点为 `size - limit - 1`），
///   `has_probe=true`，窗口内容为 `buf[1..]`；
/// - 统一用 `Read::take` 而非 `read_exact`：文件在 `metadata` 与读取之间被轮转截断时
///   返回已读到的较短内容，不再因 `UnexpectedEof` 把一次正常查看变成 500；
///   文件增长也不会超限读取。
fn read_tail_raw<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    size: u64,
    limit: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let mut buf = Vec::new();
    if size > limit {
        reader.seek(std::io::SeekFrom::Start(size - limit - 1))?;
        reader.take(limit + 1).read_to_end(&mut buf)?;
        Ok((buf, true))
    } else {
        reader.take(size).read_to_end(&mut buf)?;
        Ok((buf, false))
    }
}

/// 计算尾部窗口内第一段**完整行**的起始偏移。
///
/// 截断点落在行中间时，窗口首行是残缺片段，不能作为日志行返回（它的级别会被
/// `extract_level` 误判成 INFO，文本也只剩半句）。有探测位时：
/// - 探测位是 `\n` ⇒ 窗口正好从行首开始，全部保留；
/// - 否则跳过窗口内第一个 `\n` 之前的不完整行；
/// - 窗口内没有换行 ⇒ 整窗都是同一残行，返回空内容，不返回半截日志。
fn tail_payload_offset(buf: &[u8], has_probe: bool) -> usize {
    if !has_probe || buf.is_empty() {
        return 0;
    }
    if buf[0] == b'\n' {
        return 1;
    }
    match buf[1..].iter().position(|&b| b == b'\n') {
        Some(pos) => 1 + pos + 1,
        None => buf.len(),
    }
}

// ==================== DTO ====================

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogFileInfo {
    pub file_name: String,
    pub file_size: u64,
    /// 文件大小（人类可读，如 1.5MB）
    pub file_size_str: String,
    pub last_modified: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogFilesResponse {
    pub rows: Vec<LogFileInfo>,
}

/// tail 的查询参数。
///
/// b425：补 `rename_all = "camelCase"` + 逐字段 `alias`（旧 snake_case 保持可用）。
/// 立案：全平台 300+ 查询参数都是 camelCase（`pageNum` / `userName` / `beginTime` …），
/// 只有本 DTO 还叫 `file_name`——按平台约定拼 `?fileName=…` 的调用方拿到的是
/// **400「请求参数解析失败」**（axum 的 Query 拒绝不点名缺哪个字段），排查成本远高于
/// 一个字段名。真机取证：`?fileName=app.log.2026-11-30` ⇒ 400，`?file_name=…` ⇒ 200。
/// `alias` 保留旧名 ⇒ 现有前端（`views/monitor/logtail` 发的就是 `file_name`）零改动。
#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct LogTailQuery {
    /// 日志文件名，如 app.log.2026-08-18
    #[serde(alias = "file_name")]
    pub file_name: String,
    /// 级别过滤（TRACE/DEBUG/INFO/WARN/ERROR，空=全部）
    pub level: Option<String>,
    /// 关键字过滤（子串匹配，空=不过滤）
    pub keyword: Option<String>,
    /// 返回最近的行数（默认 500，上限 2000，0=返回全部读取到的行）
    pub lines: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    /// 顺序号（本次返回批次内 1..n）
    pub no: u64,
    /// 日志级别
    pub level: String,
    /// 原始日志文本
    pub text: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LogTailResponse {
    pub file_name: String,
    /// 过滤后的总行数
    pub total: u64,
    pub rows: Vec<LogLine>,
}

/// 列出日志目录下符合白名单的轮转日志文件（按修改时间倒序）。
///
/// b589：目录不存在直接按 `read_dir` 的 NotFound 分流为空列表，不再先 `exists()`
/// 再 `read_dir`（两次 syscall 之间目录被删会把"首次启动尚无日志目录"误报成 500）；
/// 普通文件等非 NotFound 错误仍上抛。
fn collect_log_files(dir: &std::path::Path) -> std::io::Result<Vec<LogFileInfo>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut result: Vec<(i64, LogFileInfo)> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_valid_log_file_name(&name) {
            continue;
        }
        let size = meta.len();
        // b475：mtime 读不出（不支持 mtime 的 FS / 时钟异常）不再折成 0（1970-01-01
        // 会让"最新日志在前"的排序把它永远压到最后），改为跳过该文件的展示——
        // 与同文件 tail 的 NotFound 分流同理：取不到的事实不得编造值。
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let Some(modified) = modified_secs else {
            tracing::warn!("日志文件 {} 的 mtime 读取失败，跳过列表展示", name);
            continue;
        };
        let modified_str = chrono::DateTime::<chrono::Local>::from(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(modified as u64),
        )
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
        result.push((
            modified,
            LogFileInfo {
                file_name: name,
                file_size: size,
                file_size_str: human_bytes(size),
                last_modified: modified_str,
            },
        ));
    }
    // 按修改时间戳倒序（最新日志在前）；同一秒内按文件名倒序作稳定 tie-break
    // （b706：旧实现按格式化到秒的本地时间字符串排序，同秒文件顺序取决于目录枚举顺序）
    result.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.file_name.cmp(&a.1.file_name))
    });
    Ok(result.into_iter().map(|(_, info)| info).collect())
}

// ==================== Handler ====================

/// GET /monitor/log/files
/// 列出日志目录下的应用日志文件
#[utoipa::path(
    get,
    path = "/monitor/log/files",
    responses(
        (status = 200, description = "日志文件列表", body = AjaxResult<LogFilesResponse>),
        (status = 403, description = "非平台操作者"),
        (status = 500, description = "读取日志目录失败"),
    ),
    tag = "monitor-log"
)]
pub async fn files(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<LogFilesResponse>, AppError> {
    let log_dir = resolve_log_root(&state.config.log.file_path);

    // 目录读取 + 元数据全部在 spawn_blocking 中完成，避免阻塞 Tokio worker
    let entries: Vec<LogFileInfo> = tokio::task::spawn_blocking({
        let dir = log_dir;
        move || collect_log_files(&dir)
    })
    .await
    // b475：双层 map_err 补根因——io::Error 是 `Error + Send + Sync`，经 with_source
    // 进 tracing（不进响应体）；JoinError 本身实现 StdError，同款携带。
    .map_err(|e| AppError::internal(&crate::tr!("error.log.list_task_failed")).with_source(e))?
    .map_err(|e| AppError::internal(&crate::tr!("error.log.list_failed")).with_source(e))?;

    Ok(AjaxResult::success(LogFilesResponse { rows: entries }))
}

/// GET /monitor/log/tail
/// 读取指定日志文件尾部并过滤
#[utoipa::path(
    get,
    path = "/monitor/log/tail",
    params(LogTailQuery),
    responses(
        (status = 200, description = "日志尾部内容（含级别/关键字过滤）", body = AjaxResult<LogTailResponse>),
        (status = 400, description = "日志文件名非法或文件不存在"),
        (status = 403, description = "非平台操作者"),
        (status = 500, description = "读取日志失败"),
    ),
    tag = "monitor-log"
)]
pub async fn tail(
    State(state): State<Arc<AppState>>,
    Query(params): Query<LogTailQuery>,
) -> Result<AjaxResult<LogTailResponse>, AppError> {
    let file_name = params.file_name.trim().to_string();
    if file_name.is_empty() || !is_valid_log_file_name(&file_name) {
        return Err(AppError::bad_request(&crate::tr!("error.log.invalid_name")));
    }

    let level_filter = params.level.unwrap_or_default().to_uppercase();
    let keyword = params.keyword.unwrap_or_default();
    let lines_req = params
        .lines
        .unwrap_or(DEFAULT_TAIL_LINES)
        .min(MAX_TAIL_LINES);

    let log_dir = resolve_log_root(&state.config.log.file_path);

    // 读取尾部 + 过滤移入 spawn_blocking（文件 IO 阻塞工作移出 async 上下文）
    let rows = tokio::task::spawn_blocking({
        let dir = log_dir.clone();
        let file_name = file_name.clone();
        let level_filter = level_filter.clone();
        let keyword = keyword.clone();
        move || -> std::io::Result<Vec<LogLine>> {
            let path = dir.join(&file_name);
            // 双保险：拼接后仍须位于日志根目录内（白名单正则已排除路径穿越）
            if !path.starts_with(&dir) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid path",
                ));
            }
            let (mut file, size) = open_regular_log_file(&path)?;
            // 只读取尾部 TAIL_READ_LIMIT_BYTES，防止超大文件整读内存；
            // 截断点落在行中时丢弃残缺首行（b706，见 read_tail_raw/tail_payload_offset）
            let (raw, has_probe) = read_tail_raw(&mut file, size, TAIL_READ_LIMIT_BYTES)?;
            let payload_start = tail_payload_offset(&raw, has_probe);

            // 切分成行（跳过尾部空行）
            let content = String::from_utf8_lossy(&raw[payload_start..]);
            let mut lines: Vec<&str> = content.split('\n').collect();
            while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
                lines.pop();
            }

            // 先过滤，再取末尾 lines_req 行（返回的都是较新的）
            let mut matched: Vec<(String, String)> = Vec::new();
            for line in lines {
                if !keyword.is_empty() && !line.contains(&keyword) {
                    continue;
                }
                let level = extract_level(line);
                if !level_matches(&level_filter, &level) {
                    continue;
                }
                matched.push((level, line.trim_end().to_string()));
            }

            let take = if lines_req == 0 {
                matched.len()
            } else {
                (lines_req as usize).min(matched.len())
            };
            let start = matched.len().saturating_sub(take);
            let rows: Vec<LogLine> = matched[start..]
                .iter()
                .enumerate()
                .map(|(i, (level, text))| LogLine {
                    no: (i + 1) as u64,
                    level: level.clone(),
                    text: text.clone(),
                })
                .collect();

            Ok(rows)
        }
    })
    .await
    // b475：join 失败补根因（JoinError 实现 StdError；io 分支原本就带 e 并分流 NotFound）
    .map_err(|e| AppError::internal(&crate::tr!("error.log.tail_task_failed")).with_source(e))?
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AppError::bad_request(&crate::tr!("error.log.file_not_found"))
        } else {
            AppError::internal(&crate::tr!("error.log.tail_failed"))
        }
    })?;

    Ok(AjaxResult::success(LogTailResponse {
        file_name,
        total: rows.len() as u64,
        rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b706：tail 读取窗口必须容忍文件缩短（不得 read_exact 抛 UnexpectedEof），
    /// 且截断点落在行中时丢弃残缺首行，不能把半句日志当 INFO 行返回。
    #[test]
    fn read_tail_raw_and_offset_handle_truncation_and_line_boundaries() {
        use std::io::Cursor;

        // 小文件：全量读取，不设探测位
        let small = b"line1\nline2\n";
        let mut c = Cursor::new(small.to_vec());
        let (raw, probe) = read_tail_raw(&mut c, small.len() as u64, 1024).unwrap();
        assert!(!probe);
        assert_eq!(raw, small);
        assert_eq!(tail_payload_offset(&raw, probe), 0);

        // 起点在行中：探测位不是换行 ⇒ 跳过窗口内残缺首行（只留完整行 third）
        let file = b"first\nsecond\nthird\n";
        let limit = 12;
        let mut c = Cursor::new(file.to_vec());
        let (raw, probe) = read_tail_raw(&mut c, file.len() as u64, limit).unwrap();
        assert!(probe);
        assert!(raw.len() as u64 <= limit + 1);
        let payload = String::from_utf8_lossy(&raw[tail_payload_offset(&raw, probe)..]).to_string();
        assert_eq!(payload, "third\n", "残缺的 second 行不得作为日志行返回");

        // 起点正好在行首：探测位是换行 ⇒ 全部保留
        let file = b"old\nnew1\nnew2";
        let limit = 9; // 尾 9 字节 = "new1\nnew2"，前一字节是 '\n'
        let mut c = Cursor::new(file.to_vec());
        let (raw, probe) = read_tail_raw(&mut c, file.len() as u64, limit).unwrap();
        assert!(probe);
        let payload = String::from_utf8_lossy(&raw[tail_payload_offset(&raw, probe)..]).to_string();
        assert_eq!(payload, "new1\nnew2");

        // 窗口内没有换行 ⇒ 整窗都是同一残行，按空内容处理
        let file = b"aaa\nlongpartial";
        let mut c = Cursor::new(file.to_vec());
        let (raw, probe) = read_tail_raw(&mut c, file.len() as u64, 5).unwrap();
        assert!(probe);
        assert_eq!(tail_payload_offset(&raw, probe), raw.len());
        assert!(raw[tail_payload_offset(&raw, probe)..].is_empty());

        // 文件在 metadata 后被截短：读取返回较短内容或空，而不是 UnexpectedEof
        let mut c = Cursor::new(b"short".to_vec());
        let (raw, probe) = read_tail_raw(&mut c, 100, 10).unwrap();
        assert!(probe);
        assert!(raw.is_empty(), "seek 越过已截短文件末尾时应读到空窗口");
        let mut c = Cursor::new(b"short".to_vec());
        let (raw, probe) = read_tail_raw(&mut c, 10, 20).unwrap();
        assert!(!probe);
        assert_eq!(raw, b"short");
    }

    #[test]
    fn test_valid_log_file_name() {
        assert!(is_valid_log_file_name("app.log.2026-08-18"));
        assert!(is_valid_log_file_name("app.log.2026-08-18"));
        assert!(!is_valid_log_file_name("app.log.2026-8-18"));
        assert!(!is_valid_log_file_name("app.log.2026-08-18.txt"));
        assert!(!is_valid_log_file_name("../app.log.2026-08-18"));
        assert!(!is_valid_log_file_name("app.log.20260818"));
        assert!(!is_valid_log_file_name("x.log"));
        // 旧格式（app.YYYY-MM-DD.log）与 daily("app.log") 实际产物（app.log.YYYY-MM-DD）不同
        assert!(!is_valid_log_file_name("app.2026-08-18.log"));
        assert!(!is_valid_log_file_name("app.log.2026-08-18.log"));
    }

    #[test]
    fn open_regular_log_file_accepts_file_and_rejects_non_regular_paths() {
        let dir =
            std::env::temp_dir().join(format!("stepby_log_tail_{}_regular", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("app.log.2026-12-16");
        std::fs::write(&file_path, b"hello").unwrap();

        let (_, size) = open_regular_log_file(&file_path).unwrap();
        assert_eq!(size, 5);

        let dir_err = open_regular_log_file(&dir).unwrap_err();
        assert_eq!(dir_err.kind(), std::io::ErrorKind::NotFound);
        let missing_err = open_regular_log_file(&dir.join("missing.log")).unwrap_err();
        assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_log_file_rejects_symlink_to_outside_file() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("stepby_log_tail_{}_symlink", std::process::id()));
        let log_dir = base.join("logs");
        let outside = base.join("outside.txt");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(&outside, b"secret").unwrap();
        let link = log_dir.join("app.log.2026-12-16");
        symlink(&outside, &link).unwrap();

        let err = open_regular_log_file(&link).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "符号链接必须按不存在处理，不能跟随到日志目录外的目标文件"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// b589：目录缺失必须返回空列表；普通文件路径必须上抛错误，不得按缺失目录静默吞掉。
    #[test]
    fn collect_log_files_handles_missing_and_non_directory_paths() {
        let base = std::env::temp_dir().join(format!(
            "stepby_log_tail_{}_collect",
            uuid::Uuid::new_v4().simple()
        ));
        let logs = base.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("app.log.2026-12-16"), b"hello").unwrap();
        std::fs::write(logs.join("noise.txt"), b"ignored").unwrap();
        std::fs::create_dir_all(logs.join("app.log.2025-01-01")).unwrap();

        let rows = collect_log_files(&logs).expect("日志目录应可枚举");
        assert_eq!(rows.len(), 1, "只返回白名单内的普通日志文件");
        assert_eq!(rows[0].file_name, "app.log.2026-12-16");
        assert_eq!(rows[0].file_size, 5);

        let missing = base.join("missing-logs");
        let rows = collect_log_files(&missing).expect("缺失目录应返回空列表");
        assert!(rows.is_empty());

        let sentinel = base.join("sentinel.txt");
        std::fs::write(&sentinel, b"x").unwrap();
        assert!(
            collect_log_files(&sentinel).is_err(),
            "普通文件路径不得按缺失目录返回空列表"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// b589 形状锁：列表生产段不得用 `.exists()` 前置判断，必须经 helper 走 read_dir
    /// 的 NotFound 分流。
    #[test]
    fn b589_log_files_listing_never_exists_then_read_dir() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let view = prod_scan::prod_file("src/handler/monitor_log_handler.rs", &cfg).text();
        assert!(
            !view.is_empty(),
            "采集面塌了：monitor_log_handler.rs 一行都没扫到"
        );
        assert!(
            !view.contains(".exists()"),
            "日志文件列表不得用 exists 前置判断（目录消失竞态会把空列表误报 500）"
        );
        assert!(
            view.contains("collect_log_files(&dir)"),
            "files 必须委托给可测的 collect_log_files helper"
        );
        assert!(
            view.matches("ErrorKind::NotFound").count() >= 1,
            "collect_log_files 必须显式处理 read_dir 的 NotFound"
        );
    }

    #[test]
    fn test_extract_level() {
        assert_eq!(
            extract_level("2026-08-18T10:00:00.123Z  INFO handler: ok"),
            "INFO"
        );
        assert_eq!(
            extract_level("2026-08-18T10:00:00.123Z  ERROR handler: bad"),
            "ERROR"
        );
        assert_eq!(
            extract_level("2026-08-18T10:00:00.123Z  WARN handler: w"),
            "WARN"
        );
        assert_eq!(extract_level("some non-standard line"), "INFO");
    }

    #[test]
    fn test_level_matches() {
        assert!(level_matches("", "INFO"));
        assert!(level_matches("ALL", "ERROR"));
        assert!(!level_matches("ERROR", "INFO"));
        assert!(level_matches("ERROR", "ERROR"));
        assert!(level_matches("WARN", "ERROR"));
        assert!(!level_matches("WARN", "INFO"));
    }
}
