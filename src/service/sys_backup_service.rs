//! 数据备份/恢复 Service 层
//!
//! 职责：
//! - 创建数据库备份（通过 pg_dump / mysqldump / sqlite3 子进程）
//! - 恢复数据库备份（通过 psql / mysql / sqlite3 子进程）
//! - 备份日志分页查询 / 详情 / 批量删除
//! - 备份文件下载
//!
//! 安全要点：
//! - 备份目录通过 UploadConfig 配置，禁止写入任意路径
//! - 备份文件名采用 `{timestamp}_{uuid}.dump` 格式，禁用用户输入
//! - 子进程执行设置 5 分钟超时，避免恶意大库阻塞
//! - 恢复操作前校验文件路径穿越，必须位于备份目录内
//! - 备份目录通过路径规范化（canonicalize）二次校验

use sea_orm::{
    ConnectionTrait, DatabaseBackend, DatabaseConnection, FromQueryResult, Set, Statement,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::config::Settings;
use crate::entity::sys_backup_log::{
    ActiveModel as SysBackupLogActiveModel, Column as BackupLogColumn, Model as SysBackupLogModel,
};
use crate::repository::sys_backup_log::SysBackupLogRepository;

// ==================== 常量 ====================

/// 子进程超时时间（5 分钟），避免恶意大库阻塞后端。
///
/// `pub` 的理由：它是**请求层超时档的派生输入**（见 `middleware::request_timeout`）。
/// 留成私有常量会让那一层"记一个数"而不是"读一个事实"，而本仓反复的教训是
/// 记下来的数字迟早与它声称的那个预算脱钩（AGENTS 测试门禁 ㉘/⑰ 同族）。
pub const BACKUP_TIMEOUT_SECS: u64 = 300;

/// 备份文件存储子目录（相对工作目录）
const BACKUP_DIR: &str = "backups";

/// 「租户数据包」附加导出表（除 `initialize::TENANT_CARRYING_TABLES` 之外）：
/// 三张租户表族本体均以 `tenant_id` 为归属列，需随包导出（否则包内缺租户身份与域名/菜单）
const TENANT_PACKAGE_EXTRA_TABLES: &[&str] =
    &["sys_tenant", "sys_tenant_domain", "sys_tenant_menu"];

/// 备份日志的 `backup_type`：租户数据包导出
pub const BACKUP_TYPE_TENANT_EXPORT: &str = "tenant_export";

/// 整库备份自动轮转保留数量（默认安全：保留最近 10 份成功备份）
///
/// 背景：备份功能上线后每次 e2e / 手动备份均真实落盘且无自动清理，
/// 曾堆积 130+ 份（峰值单份 3.3GB，累计 15GB+）。每次成功备份后自动清理
/// 超出保留数的最旧整库备份（manual / auto）；`tenant_export` 租户留档与
/// `restore` 恢复记录（无落盘文件）不参与轮转；手动删除接口不受影响。
const RETAIN_SUCCESS_BACKUPS: usize = 10;

/// 恢复/备份失败原因的落库上限（字符）。
///
/// psql/mysql 的 stderr 是"每条失败语句一行"，大库恢复失败时可达几十 KB；
/// 无上限会把 `error_msg` 撑大并随列表接口回显。
///
/// b417：改造前这里是 **4000**，而列定义是 `VARCHAR(1000)`——钳制线比列宽大 4 倍，
/// 在 MySQL 严格模式/PG 上等于没钳（SQLite 不校验列宽，所以本仓测试一直看不见）。
/// 现改为引用 `common::text_limit` 的单一常量与实现（按**字符**截断，不在 UTF-8
/// 中间切断），仓库层 `SysBackupLogRepository::update` 还有第二道同源钳制。
const RESTORE_ERROR_MAX_CHARS: usize = crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS;

/// SQLite 恢复临时库文件名前缀（与业务文件隔离；陈旧清理只认这个前缀）。
const SQLITE_RESTORE_TEMP_PREFIX: &str = ".stepby-restore-";

/// SQLite 恢复校验的核心表：重建后的临时库必须全部含有。
///
/// 这一条挡的是"看起来成功、其实什么都没有"的三类备份：截断的 dump
/// （`BEGIN` 未 `COMMIT` ⇒ CLI 静默回滚、退出码 0）、空文件、以及别的系统的
/// SQLite 备份。只做 `integrity_check` 不够——空库同样 `ok`。
const SQLITE_RESTORE_REQUIRED_TABLES: &[&str] = &["sys_user", "sys_menu"];

/// 陈旧 SQLite 恢复临时文件的年龄阈值（秒）。
///
/// 恢复中途进程被杀会留下完整临时库（可能数百 MB）。下次恢复开头只清理
/// 超过该阈值的文件：正在进行的另一实例（多副本共库）不会被误删。
const SQLITE_RESTORE_TEMP_STALE_SECS: u64 = 2 * 60 * 60;

// ==================== DTO ====================

/// 备份日志分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupLogQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub backup_type: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&BackupLogQueryDto> for PageDomain {
    fn from(dto: &BackupLogQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 备份创建响应
#[derive(Debug, serde::Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupCreateVo {
    pub backup_id: i64,
    pub file_name: String,
    /// b420：**对外只回传文件名**——与 `entity::sys_backup_log::Model.file_path` 同一口径。
    /// 创建响应曾直接回传 `\\?\D:\…\backups\2026….db`，把部署目录交给客户端。
    #[serde(serialize_with = "crate::common::redact::serialize_file_name_only")]
    pub file_path: String,
    pub file_size: i64,
    /// 租户数据包导出中达到单表行数上限的表名。
    ///
    /// b486：该事实原先只写进 JSON 包体的 `truncatedTables`，接口响应与前端都看不到，
    /// 用户会以为下载到的是完整数据。空数组不序列化，保持整库备份响应形状不变。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub truncated_tables: Vec<String>,
}

/// 已打开的备份文件（下载处理器的入参输出）。
///
/// 除文件句柄与体积外，一并带出**归属事实**（`tenant_id` / `backup_type`）：b137 起
/// 下载要在 `sys_oper_log` 留痕，平台代管他租户数据包时必须记下目标租户——
/// 只返回 `(File, size, name)` 会让处理器拿不到这条归属，再查一次库等于同一事实读两遍。
pub struct OpenedBackupFile {
    /// 明文文件句柄：未加密备份**直通流式**（64KB 分块，RSS 峰值 = 分块大小）；
    /// 加密备份 = 解密产物临时明文文件的句柄（b404：整块解密进内存的旧通道已废弃——
    /// 3.3GB dump 的内存峰值是 3×文件大小，把 b99 的流式修复整块绕过）。
    /// **两条路都必为 `Some`**（契约由 b404 形状锁钉住）。
    pub file: Option<tokio::fs::File>,
    /// 加密备份的临时明文守卫（b404）：`decrypt_backup_to_temp` 产物的 Drop 守卫，
    /// 处理器必须把它 move 进响应流 state——流结束（EOF）或客户端中断（body 被
    /// drop）都会触发守卫删除临时明文；未加密备份为 `None`。
    pub plain_tmp: Option<TempPlainFileGuard>,
    /// 响应体大小（= `file` 的实际大小：未加密为密文即原文；加密为**明文**大小，
    /// Content-Length 与 egress 审计的"带走了多少数据"都用它）。
    pub size: u64,
    pub file_name: String,
    pub tenant_id: i64,
    pub backup_type: String,
}

// ==================== 辅助函数 ====================

/// 根据数据库 URL 判断数据库类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    Postgres,
    Mysql,
    Sqlite,
}

/// 从 database.url 解析数据库类型
///
/// - `postgres://` 或 `postgresql://` → Postgres
/// - `mysql://` → Mysql
/// - `sqlite://` 或 `sqlite://./data/stepby.db` → Sqlite
///
/// URL scheme 按 RFC 3986 不区分大小写（`url` 解析器对 `POSTGRES://` 也会接受），
/// 因此这里统一转小写后再判定，避免备份入口与连接串解析器口径不一致（b538）。
fn parse_db_kind(url: &str) -> Result<DbKind, ServiceError> {
    let trimmed = url.trim();
    let scheme = trimmed
        .split_once(':')
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    match scheme.as_str() {
        "postgres" | "postgresql" => Ok(DbKind::Postgres),
        "mysql" => Ok(DbKind::Mysql),
        "sqlite" => Ok(DbKind::Sqlite),
        _ => Err(ServiceError::bad_request(&crate::tr!(
            "error.backup.unsupported_db_type",
            url = trimmed.split("://").next().unwrap_or("")
        ))),
    }
}

/// 解析 SQLite 数据库文件路径
///
/// 支持 `sqlite://./data/stepby.db?mode=rwc` 和 `sqlite:./data/stepby.db` 两种格式
fn parse_sqlite_file_path(url: &str) -> Result<PathBuf, ServiceError> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let prefix_len = if lower.starts_with("sqlite://") {
        "sqlite://".len()
    } else if lower.starts_with("sqlite:") {
        "sqlite:".len()
    } else {
        0
    };
    // 前缀本身只含 ASCII，prefix_len 必然落在 UTF-8 字符边界上
    let stripped = &trimmed[prefix_len..];
    // 去掉 query 参数
    let path_str = stripped.split('?').next().unwrap_or(stripped);
    Ok(PathBuf::from(path_str))
}

/// 解析 PG/MySQL 连接信息
///
/// 返回 `(host, port, username, password, database)`。
///
/// b538：改用 `url::Url` 解析，修复手写切分在真实连接串上的四类错误：
/// 1. `?sslmode=require` / `?charset=utf8mb4` 等查询参数被拼进数据库名，子进程连不存在
///    的库（如 `stepby?sslmode=require`）；
/// 2. 用户名/密码/库名中的百分号编码（`p%40ss`、`p%3Ass`、`p%2Frd`）未解码，
///    子进程用字面量 `%40` 认证必然失败；
/// 3. 裸 IPv6 URL `postgres://u:p@[::1]/db` 在缺失端口时被 `rsplit_once(':')` 误拆成
///    host `[:` + port `1]`，带端口时又把 `[::1]` 连方括号交给 `pg_dump --host`；
/// 4. 缺失端口时产出空 `--port` 参数，应回落方言默认端口（PG 5432 / MySQL 3306）。
///
/// 非法/不完整连接串（无 host、空库名、端口 0、非 PG/MySQL scheme）在这里提前报
/// `error.backup.db_url_invalid`，不再把脏参数交给外部命令。
fn parse_db_conn_info(
    raw_url: &str,
) -> Result<(String, String, String, String, String), ServiceError> {
    let invalid = || ServiceError::bad_request(&crate::tr!("error.backup.db_url_invalid"));
    let parsed = url::Url::parse(raw_url.trim()).map_err(|_| invalid())?;
    let default_port = match parsed.scheme() {
        "postgres" | "postgresql" => 5432u16,
        "mysql" => 3306u16,
        _ => return Err(invalid()),
    };
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(invalid()),
    };
    if host.is_empty() {
        return Err(invalid());
    }
    let port_num = parsed.port().unwrap_or(default_port);
    if port_num == 0 {
        return Err(invalid());
    }
    let decode = |raw: &str| -> Result<String, ServiceError> {
        percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map(std::borrow::Cow::into_owned)
            .map_err(|_| invalid())
    };
    let user = decode(parsed.username())?;
    let pass = match parsed.password() {
        Some(p) => decode(p)?,
        None => String::new(),
    };
    let db_raw = parsed
        .path()
        .strip_prefix('/')
        .unwrap_or_else(|| parsed.path());
    if db_raw.is_empty() {
        return Err(invalid());
    }
    let db = decode(db_raw)?;
    if db.is_empty() {
        return Err(invalid());
    }
    Ok((host, port_num.to_string(), user, pass, db))
}

// ==================== 子进程参数与备份可恢复性判据 ====================

/// `pg_dump` 参数（纯函数：可恢复性契约由单测钉住）。
///
/// `--clean --if-exists` 是**可恢复性**的一半：默认 dump 只有 `CREATE TABLE`，
/// 回放到非空库会在第一条 `relation "x" already exists` 失败；带上 DROP 后
/// 新备份才能恢复到既有库，对空库则是一串无害 no-op。
fn pg_dump_args(host: &str, port: &str, user: &str, db: &str, file: &str) -> Vec<String> {
    vec![
        "--host".into(),
        host.into(),
        "--port".into(),
        port.into(),
        "--username".into(),
        user.into(),
        "--dbname".into(),
        db.into(),
        "--clean".into(),
        "--if-exists".into(),
        "--file".into(),
        file.into(),
    ]
}

/// `psql` 恢复参数（纯函数）。
///
/// `--single-transaction` + `ON_ERROR_STOP=1` 是**原子性**的两半：
/// psql 默认遇错继续执行、**退出码仍为 0** ⇒ 旧实现会把"前一半语句失败、
/// 后一半数据照常写入"记成恢复成功；两个开关合起来保证整份 dump 要么全部
/// 生效、要么全部回滚，失败时退出码非零。
fn pg_restore_args(host: &str, port: &str, user: &str, db: &str, file: &str) -> Vec<String> {
    vec![
        "--host".into(),
        host.into(),
        "--port".into(),
        port.into(),
        "--username".into(),
        user.into(),
        "--dbname".into(),
        db.into(),
        "--single-transaction".into(),
        "--set=ON_ERROR_STOP=1".into(),
        "--file".into(),
        file.into(),
    ]
}

/// `mysqldump` 参数（纯函数）。
///
/// - `--add-drop-table`：mysqldump 默认开启，但**显式写出**才能让"恢复可重放"
///   这件事在源码里可读、可测（判据不依赖客户端版本的默认值）；
/// - `--default-character-set=utf8mb4`：备份与恢复必须同字符集，否则中文数据
///   在客户端默认 latin1 的机器上静默乱码；
/// - `--protocol=TCP`：应用连接串（sqlx MySQL）始终走 TCP，而命令行客户端在
///   `--host=localhost` 时默认改走 Unix socket（忽略 `--port` 且可能连到另一个实例）；
///   显式指定协议保证备份对象与应用实际连接一致（b538）。
///
/// 选项全部排在库名之前：`mysqldump [options] db_name` 中库名之后的参数会被当作
/// 表名，旧实现把 `--result-file <file>` 放在库名后，存在解析成表名/回退 stdout 的风险。
fn mysqldump_args(host: &str, port: &str, user: &str, db: &str, file: &str) -> Vec<String> {
    vec![
        "--host".into(),
        host.into(),
        "--port".into(),
        port.into(),
        "--user".into(),
        user.into(),
        "--protocol=TCP".into(),
        "--single-transaction".into(),
        "--routines".into(),
        "--triggers".into(),
        "--add-drop-table".into(),
        "--default-character-set=utf8mb4".into(),
        "--result-file".into(),
        file.into(),
        db.into(),
    ]
}

/// `mysql` 恢复参数（纯函数）：字符集与 TCP 协议必须与 `mysqldump_args` 同源。
fn mysql_restore_args(host: &str, port: &str, user: &str, db: &str) -> Vec<String> {
    vec![
        "--host".into(),
        host.into(),
        "--port".into(),
        port.into(),
        "--user".into(),
        user.into(),
        "--protocol=TCP".into(),
        "--default-character-set=utf8mb4".into(),
        db.into(),
    ]
}

/// 备份文件大小校验：空文件与"与登记大小不一致"一律拒绝。
///
/// 两类都是真实事故形状：备份进程被杀留下半份、磁盘写满截断、文件被人替换。
/// 恢复是**破坏性**操作，必须在触碰在线库之前拦住；下载同样要拦——把截断的
/// 备份当成功件带离现场，等于把唯一可用的恢复材料也弄没了。
///
/// `recorded <= 0` 表示历史行没有可用的登记大小（早期 restore 记录），此时
/// 只判空文件，不误杀。
fn validate_backup_file_size(recorded: i64, actual: u64) -> Result<(), &'static str> {
    if actual == 0 {
        return Err("error.backup.dump_empty");
    }
    if recorded > 0 && actual != recorded as u64 {
        return Err("error.backup.dump_size_mismatch");
    }
    Ok(())
}

/// 把校验失败翻译成用户可见错误（参数化文案由 i18n 负责）。
fn backup_size_error(key: &str, recorded: i64, actual: u64) -> ServiceError {
    if key == "error.backup.dump_empty" {
        ServiceError::bad_request(&crate::tr!("error.backup.dump_empty"))
    } else {
        ServiceError::bad_request(&crate::tr!(
            "error.backup.dump_size_mismatch",
            expected = recorded,
            actual = actual
        ))
    }
}

/// 按字符截断恢复错误信息（保留可读性，避免 UTF-8 中间截断）。
fn truncate_restore_error(msg: &str) -> String {
    // b417：实现收口到 `common::text_limit`——此前本文件有一份私有 `chars().take()`
    // 实现，而它用的上限（4000）大于列宽（1000）。同一判据两份副本，必然两个严格度。
    crate::common::text_limit::clamp_chars(msg, RESTORE_ERROR_MAX_CHARS)
}

/// sqlite3 **点命令**的路径引用。
///
/// 点命令按空白切分参数：`.backup C:\a b\c.db` 会把路径截成两段、静默备份到
/// 错误位置。双引号内可保留单引号（Windows 路径常见），路径含双引号时改用
/// 单引号；两种引号同时出现（Unix 合法文件名）拒绝执行，而不是拼一个可疑命令。
///
/// **反斜杠必须先归一**（b99 实证）：sqlite3 的引号解析器**在引号内仍处理
/// 反斜杠转义**，`"C:\Users\..."` 会被读成 `C:Users...`（`\t` 之类变成控制字符），
/// `.backup` 于是一个字节都没写进在线库却**退出码 0** —— 上层据此报"恢复成功"。
/// Windows 接受正斜杠，统一转换；Unix 文件名允许反斜杠但点命令会吃掉它，
/// 直接拒绝而不是猜一个目标路径。
fn sqlite_dot_arg(path: &Path) -> Result<String, ServiceError> {
    let mut raw = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        raw = raw.replace('\\', "/");
    } else if raw.contains('\\') {
        return Err(ServiceError::internal(&crate::tr!(
            "error.backup.sqlite_path_unsupported"
        )));
    }
    if !raw.contains('"') {
        Ok(format!("\"{raw}\""))
    } else if !raw.contains('\'') {
        Ok(format!("'{raw}'"))
    } else {
        Err(ServiceError::internal(&crate::tr!(
            "error.backup.sqlite_path_unsupported"
        )))
    }
}

/// 读取数据库的 `PRAGMA user_version`（替换的落地指纹）。
///
/// 为什么不用 `schema_version/page_count`：两者都不是内容指纹——b99 实测
/// "写到别处"的那一轮直播库与临时库 `page_count` 完全相同，而 `schema_version`
/// 会因连接活动正常漂移。`user_version` 是 DB 头里的一个 32 位字段，`.backup`
/// 会逐页复制（已实测），且**合并式写入（WAL）下只有真正替换成功才会出现**。
async fn sqlite_user_version(db: &Path) -> Result<i64, ServiceError> {
    let out = run_sqlite_step(db, &["PRAGMA user_version;".to_string()], true, None).await?;
    if !out.status.success() {
        return Err(ServiceError::internal(&crate::tr!(
            "error.backup.sqlite_restore_swap_failed",
            err = truncate_restore_error(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim().parse().map_err(|_| {
        ServiceError::internal(&crate::tr!(
            "error.backup.sqlite_restore_swap_failed",
            err = truncate_restore_error(&format!("user_version 输出不可解析: {text:?}"))
        ))
    })
}

/// 写回 `PRAGMA user_version`（替换完成后把指纹还原成恢复前的值）。
async fn sqlite_set_user_version(db: &Path, value: i64) -> Result<(), ServiceError> {
    let out = run_sqlite_step(db, &[format!("PRAGMA user_version = {value};")], true, None).await?;
    if !out.status.success() {
        return Err(ServiceError::internal(&crate::tr!(
            "error.backup.sqlite_restore_swap_failed",
            err = truncate_restore_error(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    Ok(())
}

/// 确保备份目录存在并收紧为私有权限（Unix 0700）。
///
/// b589：旧实现先用 `if !dir.exists()` 跳过——升级前按默认 umask 建出的既有
/// 0755 目录因此永远得不到 `ensure_private_dir` 的幂等 chmod 收敛；同时
/// exists→mkdir 之间存在目录被并发删掉的竞态。`create_dir_all` 本身幂等且
/// 并发安全，直接每次都调用助手即可同时消除两个问题。
fn ensure_backup_dir_at(dir: &Path) -> Result<(), ServiceError> {
    crate::common::atomic_write::ensure_private_dir(dir)
        .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.mkdir_failed")))
}

/// 获取备份目录路径（不存在则创建，存在也幂等收紧权限）
///
/// 注：此函数执行同步 IO，调用方需在 spawn_blocking 中使用
fn ensure_backup_dir() -> Result<PathBuf, ServiceError> {
    let dir = PathBuf::from(BACKUP_DIR);
    ensure_backup_dir_at(&dir)?;
    Ok(dir)
}

/// 异步版本：在 spawn_blocking 中执行 ensure_backup_dir
async fn ensure_backup_dir_async() -> Result<PathBuf, ServiceError> {
    tokio::task::spawn_blocking(ensure_backup_dir)
        .await
        .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.mkdir_task_join_failed")))?
}

/// 校验备份文件路径必须位于备份目录内（防路径穿越）
///
/// 使用 canonicalize 二次校验规范化后路径仍以备份目录开头
async fn validate_backup_path(file_name: &str) -> Result<PathBuf, ServiceError> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
        || file_name.contains('\0')
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.backup.filename_invalid"
        )));
    }
    let dir = ensure_backup_dir_async().await?;
    // Defense-in-depth: canonicalize the directory to resolve any symlinks
    let canonical_dir = tokio::fs::canonicalize(&dir)
        .await
        .map_err(|_| ServiceError::bad_request(&crate::tr!("error.backup.filename_invalid")))?;
    let file_path = canonical_dir.join(file_name);
    Ok(file_path)
}

/// 读文件头判定是否加密格式（只读前 5 字节，大文件不整读）。
///
/// b587：文件头读失败必须上抛（调用方 `map_err` 转 internal），不得折成 0 字节
/// 误判为明文——否则加密备份会被当明文交给恢复/下载链路，破坏 fail-closed。
async fn is_encrypted_backup_file(path: &std::path::Path) -> std::io::Result<bool> {
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(path).await?;
    let mut head = [0u8; 5];
    let n = f.read(&mut head).await?;
    Ok(crate::utils::crypto::is_encrypted_file(&head[..n]))
}

/// 加密备份恢复窗口的**明文临时文件守卫**（b403）。
///
/// b395 初版是裸 `Option<PathBuf>` + restore 结束后显式 `remove_file`：只覆盖
/// 「语言内顺序失败路径」——`run_restore_process` 中途 panic（CatchPanicLayer
/// 接住后清理代码永不执行）或任务被 abort 时，明文 dump 照样残留。Drop 型
/// 守卫把清理挂到栈展开上，语言内所有死法（提前 return / panic unwind）都
/// 被覆盖；**进程被杀**（发布重启 / OOM / 断电——任何语言层机制都无效）则由
/// 启动期 [`sweep_stale_backup_tmp_files`] 形状清扫兜底。两层防线各管一种
/// 死法，缺一不可。
///
/// `pub`（b404）：下载处理器也要持有它——guard 必须随响应流 state 活到
/// body 消费完/客户端中断，提前 drop 会把还没流完的临时明文删掉；
/// `OpenedBackupFile::plain_tmp` 是 pub 字段，类型可见性必须对齐。
pub struct TempPlainFileGuard(PathBuf);

impl TempPlainFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(path)
    }
}

impl Drop for TempPlainFileGuard {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.0) {
            Ok(()) => {}
            // 已被并发清理/不存在：目标状态已达成，不算失败
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                file = %crate::common::redact::file_name_of(&self.0),
                error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                "加密备份的临时明文清理失败——启动期形状清扫将兜底"
            ),
        }
    }
}

/// 一轮备份目录孤儿临时文件清扫的结局（b403）：每数各自可归因，不合并成"清了几个"。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BackupTmpSweep {
    /// 形状命中的条目总数（三种形状合计；删除与否见下）
    pub candidates: u32,
    /// 本轮删除的文件数
    pub deleted: u32,
    /// 形状命中且超龄、但删除失败（权限/占用）⇒ 下次启动重试
    pub delete_failed: u32,
    /// 形状命中但 mtime 读不出来 ⇒ 本轮不删（不猜时刻）
    pub mtime_unknown: u32,
    /// 形状命中但在存活窗口内 ⇒ 必留（可能是另一副本的合法在途文件）
    pub kept_fresh: u32,
}

/// 备份目录孤儿形状判定（b403）——与三个生成点的命名**一一对应**：
///
/// 1. `*.enc_tmp`：加密中间件（`encrypt_backup_file_if_enabled` 的
///    `with_extension("enc_tmp")`），rename 前进程被杀即残留（密文，占盘）；
/// 2. `.enc_tmp_*.plain`：恢复用**明文 dump**（`decrypt_backup_to_temp` 的
///    UUID 命名），restore 窗口进程被杀即残留——**at-rest 加密直接破防**，
///    是本清扫存在的第一理由；
/// 3. `*.tmp`：`atomic_write` 私有档助手的隐藏中间件（`.{tag}.{pid}.{nano}.{seq}.tmp`），
///    b324 只扫上传区，备份目录的同形状残留此前无人捡。
///
/// 正常备份文件名恒为 `{timestamp}_{uuid}.{sql|db}`（租户包为 JSON），与三种
/// 孤儿形状零重叠，绝无误删面。判据只认这三个内部生成形状，禁止扩宽。
fn is_backup_tmp_orphan_shape(file_name: &str) -> bool {
    file_name.ends_with(".enc_tmp")
        || (file_name.starts_with(".enc_tmp_") && file_name.ends_with(".plain"))
        || file_name.ends_with(".tmp")
}

/// 单个孤儿候选的去留决策（从主循环拆出的纯决策，便于按形状计数与测试直驱）。
fn process_backup_tmp_candidate(
    path: &std::path::Path,
    stale_after_secs: i64,
    now: std::time::SystemTime,
) -> BackupTmpCandidateOutcome {
    let Ok(meta) = std::fs::metadata(path) else {
        return BackupTmpCandidateOutcome::MtimeUnknown;
    };
    let Ok(mtime) = meta.modified() else {
        return BackupTmpCandidateOutcome::MtimeUnknown;
    };
    let Ok(age) = now.duration_since(mtime) else {
        return BackupTmpCandidateOutcome::MtimeUnknown;
    };
    // 方向判据：age **恰等于**阈值不删（与 b324 上传区清扫同口径——"到了"不算"超了"）
    if age.as_secs() as i64 > stale_after_secs {
        BackupTmpCandidateOutcome::Delete
    } else {
        BackupTmpCandidateOutcome::KeepFresh
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BackupTmpCandidateOutcome {
    /// 超龄，删
    Delete,
    /// 存活窗口内，必留（可能是另一副本的合法在途文件）
    KeepFresh,
    /// 元数据读不出来，不删（不猜时刻）
    MtimeUnknown,
}

/// 孤儿清扫的存活窗口（秒）：与 impl 块内 `reconcile_interrupted_backups` 的
/// running 收敛同口径（`2 × 子进程超时 + 60`）——多副本共库时另一实例的
/// 合法在途文件 mtime 必新于该窗口，不会误删。
fn backup_tmp_orphan_stale_after_secs() -> i64 {
    (BACKUP_TIMEOUT_SECS * 2 + 60) as i64
}

/// 启动期清扫备份目录的孤儿临时文件（b403，与 b324 上传区 `.tmp` 清扫同族）。
///
/// 三个生成点的共同死法是「进程在 rename/消费前被杀」（发布重启 / OOM / 断电），
/// 语言层清理对此全部无效；`TempPlainFileGuard` 只管语言内失败路径，本函数
/// 只管进程被杀。幂等：清完再跑 `candidates == 0`。
pub async fn sweep_stale_backup_tmp_files() -> Result<BackupTmpSweep, ServiceError> {
    let dir = ensure_backup_dir_async().await?;
    let stale_after = backup_tmp_orphan_stale_after_secs();
    tokio::task::spawn_blocking(move || sweep_stale_backup_tmp_files_blocking(&dir, stale_after))
        .await
        .map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.file_exist_check_join_failed"))
        })?
}

/// 阻塞版清扫（`spawn_blocking` 内执行；测试直驱）。
///
/// 目录读不出来 ⇒ Err 上抛（挂点 warn 不阻断启动，本轮一个残留都没检查）。
fn sweep_stale_backup_tmp_files_blocking(
    dir: &Path,
    stale_after_secs: i64,
) -> Result<BackupTmpSweep, ServiceError> {
    let mut out = BackupTmpSweep::default();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| ServiceError::internal("备份目录读取失败").with_source(e))?;
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue; // 非 UTF-8 文件名：不在本仓生成形状内，不碰
        };
        if !is_backup_tmp_orphan_shape(name) {
            continue;
        }
        out.candidates += 1;
        match process_backup_tmp_candidate(&entry.path(), stale_after_secs, now) {
            BackupTmpCandidateOutcome::Delete => match std::fs::remove_file(entry.path()) {
                Ok(()) => out.deleted += 1,
                Err(_) => out.delete_failed += 1,
            },
            BackupTmpCandidateOutcome::KeepFresh => out.kept_fresh += 1,
            BackupTmpCandidateOutcome::MtimeUnknown => out.mtime_unknown += 1,
        }
    }
    Ok(out)
}

// ==================== SQLite 恢复：临时库重建 + 校验 + 原子替换 ====================

/// 运行一次 sqlite3 子进程（stdout/stderr 捕获，5 分钟超时，kill_on_drop）。
///
/// `safe=true` 时带 `-safe -bail`：**dump 是从磁盘读入的完整脚本，可能被人替换**，
/// `-safe` 禁掉 `.shell` / `.system` 等点命令（否则一条伪造的备份文件就是一次
/// 任意命令执行），`-bail` 让首个错误立即停止而不是继续执行后续语句。
async fn run_sqlite_step(
    db: &Path,
    args: &[String],
    safe: bool,
    stdin: Option<std::process::Stdio>,
) -> Result<std::process::Output, ServiceError> {
    let mut cmd = Command::new("sqlite3");
    if safe {
        cmd.arg("-safe").arg("-bail");
    }
    cmd.arg(db)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(stdin) = stdin {
        cmd.stdin(stdin);
    }
    let child = cmd
        .spawn()
        .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.sqlite3_failed")))?;
    tokio::time::timeout(
        Duration::from_secs(BACKUP_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| {
        ServiceError::internal(&crate::tr!(
            "error.backup.restore_process_timeout",
            secs = BACKUP_TIMEOUT_SECS
        ))
    })?
    .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.restore_process_exec_failed")))
}

/// dump 里由新版 sqlite3 CLI 写出的**保留表建表行**（还原时被 `-safe` 拒绝）。
///
/// sqlite3 ≥3.44 的 `.dump` 在 `sqlite_sequence` 非空时会写出
/// `CREATE TABLE IF NOT EXISTS sqlite_sequence(name,seq);`——而 `sqlite_sequence` 是
/// SQLite 的内部保留表名，`-safe`（b99 的反 RCE 防线）拒绝手工创建它 ⇒ 还原必然
/// 400 "无法解析"。实测（本机 sqlite3 3.53.4）：只剥掉这一行，`-safe` 恢复即可通过，
/// 且 `DELETE FROM sqlite_sequence` / `INSERT INTO sqlite_sequence` 会保留**自动递增值**。
///
/// 判据刻意用前缀而不是全字面：不同 CLI 版本的列清单措辞可能变，只要对象是保留表就该剥。
fn is_reserved_table_create_line(line: &str) -> bool {
    let t = line.trim_start().to_ascii_lowercase();
    t.starts_with("create table if not exists sqlite_sequence")
        || t.starts_with("create table sqlite_sequence")
}

/// 写出**过滤保留表建表行**的还原输入（流式，行缓冲，不把整个 dump 读进内存）。
///
/// 还原输入生成：把 dump 流式拷贝到 `out`，**剥离保留表 `sqlite_sequence` 的建表行**
/// （sqlite3 ≥3.44 的 `.dump` 会写出它，而 `-safe` 拒绝手工创建保留名 ⇒ 不过滤时
/// 任何真实库的还原必然 400，b365 实测）。行拆分用 `read_until(b'\n')`：对含非 UTF-8
/// 字节的"dump" 文件二进制安全（`lines()` 遇非法 UTF-8 会整体失败）。
/// `DELETE FROM` / `INSERT INTO sqlite_sequence` 保留——自动递增值不丢。
async fn write_filtered_dump(dump: PathBuf, out: PathBuf) -> Result<(), ServiceError> {
    tokio::task::spawn_blocking(move || -> Result<(), std::io::Error> {
        use std::io::BufRead as _;
        let src = std::fs::File::open(dump)?;
        let mut reader = std::io::BufReader::new(src);
        // b402：还原输入同样是全库内容（只剥保留表建表行），流式写也走私有档
        let dst = crate::common::atomic_write::create_private_file(&out)?;
        let mut writer = std::io::BufWriter::new(dst);
        let mut buf = Vec::with_capacity(64 * 1024);
        loop {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            let line = String::from_utf8_lossy(&buf);
            if is_reserved_table_create_line(&line) {
                continue;
            }
            std::io::Write::write_all(&mut writer, &buf)?;
        }
        std::io::Write::flush(&mut writer)?;
        Ok(())
    })
    .await
    .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed")))?
    .map_err(|e| {
        ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed")).with_source(e)
    })?;

    Ok(())
}

/// 删除临时库三件套 + 过滤还原输入（主文件 + `-wal` + `-shm` + `.filtered.sql`），
/// NotFound 视为已清理。
async fn cleanup_sqlite_temp(temp: &Path) {
    for suffix in ["", "-wal", "-shm", ".filtered.sql"] {
        let mut os = temp.as_os_str().to_os_string();
        os.push(suffix);
        let path = PathBuf::from(os);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                file = %path.file_name().unwrap_or_default().to_string_lossy(),
                error = %e,
                "{}",
                crate::tr!("error.backup.restore_sqlite_tmp_cleanup_failed")
            ),
        }
    }
}

/// 备份失败后删除半份产物：失败文件既不可下载也不可恢复（status=failed），
/// 留在盘上只会占空间，并在"登记大小 vs 实际大小"的校验里制造后续噪声。
async fn remove_partial_backup(path: &Path) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            file = %path.file_name().unwrap_or_default().to_string_lossy(),
            error = %e,
            "备份失败后清理半份产物失败"
        ),
    }
}

/// 清理超过 [`SQLITE_RESTORE_TEMP_STALE_SECS`] 的陈旧恢复临时库。
///
/// 只认固定前缀与三种后缀，且只删"够旧"的：多副本部署下另一实例正在进行的
/// 恢复不会被误删（它的临时库刚刚创建）。目录不可枚举只 WARN 不阻断——
/// 这是卫生动作，不是判据。
async fn sweep_stale_restore_temps(dir: &Path) {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!(error = %e, "SQLite 恢复临时文件清理：目录不可枚举，跳过");
            return;
        }
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(SQLITE_RESTORE_TEMP_PREFIX)
            || !(name.ends_with(".db")
                || name.ends_with(".db-wal")
                || name.ends_with(".db-shm")
                || name.ends_with(".filtered.sql"))
        {
            continue;
        }
        let stale = entry
            .metadata()
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age.as_secs() >= SQLITE_RESTORE_TEMP_STALE_SECS);
        if !stale {
            continue;
        }
        match tokio::fs::remove_file(entry.path()).await {
            Ok(()) => removed += 1,
            Err(e) => {
                tracing::warn!(file = %name, error = %e, "陈旧 SQLite 恢复临时文件删除失败")
            }
        }
    }
    if removed > 0 {
        tracing::info!(count = removed, "已清理陈旧 SQLite 恢复临时文件");
    }
}

/// 用 SQL 文本备份重建在线 SQLite 库（临时库 → 校验 → Backup API 原子替换）。
///
/// 为什么不能直接 `.read` 回放（旧实现）：
/// 1. `.dump` 产物是 `CREATE TABLE`（无 `IF NOT EXISTS`/`DROP`）⇒ 对非空库第一条
///    `table already exists` 就失败，**任何真实数据库的恢复都跑不通**（b99 实证）；
/// 2. SQLite CLI 遇错默认继续执行 ⇒ 表不存在时先建、再写一半数据，留下半恢复状态；
/// 3. `.read <path>` 还依赖点命令的空白切分，目录含空格时路径被截断。
///
/// 现方案：dump 经 **stdin** 喂给临时库（不经点命令解析、`-safe` 禁点命令），
/// 校验 `integrity_check=ok` 且核心表齐全后，用 SQLite Backup API（`.backup`）
/// 把临时库**原子替换**进在线库——目标库上的写事务保证读者要么看到旧内容、
/// 要么看到新内容，不会看到半成品；任何一步失败在线库都未被改动。
async fn restore_sqlite_from_dump(live_db: &Path, dump: &Path) -> Result<(), ServiceError> {
    let dir = live_db.parent().unwrap_or_else(|| Path::new("."));
    sweep_stale_restore_temps(dir).await;
    let temp = dir.join(format!(
        "{SQLITE_RESTORE_TEMP_PREFIX}{}.db",
        uuid::Uuid::new_v4().simple()
    ));

    let outcome: Result<(), ServiceError> = async {
        // 1) 重建临时库。stdin 接**过滤后的 dump**（流式行拷贝，不把整个 dump 读进内存）：
        //    sqlite3 ≥3.44 的 `.dump` 会写出保留表 `sqlite_sequence` 的建表行，而
        //    `-safe`（b99 反 RCE 防线）拒绝手工创建保留名 ⇒ 不过滤时任何真实库的
        //    还原必然 400（b365 实测，见 is_reserved_table_create_line 文档）。
        // 过滤输入挂在临时库同名前缀下（`temp` + ".filtered.sql"），
        // `cleanup_sqlite_temp` 的后缀清理才能覆盖到它（b365 修正：独立 uuid 命名会漏删）。
        let mut filtered_os = temp.as_os_str().to_os_string();
        filtered_os.push(".filtered.sql");
        let filtered = PathBuf::from(filtered_os);
        write_filtered_dump(dump.to_path_buf(), filtered.clone()).await?;
        tracing::info!("SQLite 恢复：已写出过滤还原输入（保留表建表行已剥离）");
        let dump_file = std::fs::File::open(&filtered).map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
        })?;
        let build = run_sqlite_step(
            &temp,
            &[],
            true,
            Some(std::process::Stdio::from(dump_file)),
        )
        .await?;
        if !build.status.success() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.sqlite_dump_invalid",
                err = truncate_restore_error(
                    String::from_utf8_lossy(&build.stderr).trim()
                )
            )));
        }

        // 2) 校验：完整 + 核心表齐全。
        //    截断的 dump（BEGIN 未 COMMIT）会被 SQLite 静默回滚、退出码 0，
        //    所以"命令成功"不等于"库建对了"——必须查事实。
        let names = SQLITE_RESTORE_REQUIRED_TABLES
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(",");
        let check_sql = format!(
            "PRAGMA integrity_check;\nSELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ({names});"
        );
        let check = run_sqlite_step(&temp, &[check_sql], true, None).await?;
        let stdout = String::from_utf8_lossy(&check.stdout);
        let mut lines = stdout.lines();
        let integrity = lines.next().unwrap_or("").trim().to_string();
        let table_count: i64 = lines
            .next()
            .and_then(|l| l.trim().parse().ok())
            .unwrap_or(-1);
        if !check.status.success() || integrity != "ok" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.sqlite_dump_corrupt",
                detail = truncate_restore_error(&format!(
                    "integrity_check={integrity}; stderr={}",
                    String::from_utf8_lossy(&check.stderr).trim()
                ))
            )));
        }
        if table_count != SQLITE_RESTORE_REQUIRED_TABLES.len() as i64 {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.sqlite_dump_incomplete",
                tables = SQLITE_RESTORE_REQUIRED_TABLES.join(", ")
            )));
        }

        // 3) 原子替换。`.backup` 必须在非 safe 模式执行（safe 模式禁用它），
        //    输入只有下方这一条自造点命令，不含 dump 内容。
        //    退出码 0 **不足以**证明替换落在在线库上（b99 实证：点命令把路径里的
        //    反斜杠当转义吃掉时，它写到了别处仍返回 0）⇒ 在临时库写一枚
        //    user_version 指纹，替换成功后在在线库读回，读不到就是没落地。
        let original_uv = sqlite_user_version(live_db).await?;
        let mut canary = (uuid::Uuid::new_v4().as_u128() & 0x7fff_ffff) as i64;
        if canary == 0 || canary == original_uv {
            canary = if original_uv == 1 { 2 } else { 1 };
        }
        let mark = run_sqlite_step(
            &temp,
            &[format!("PRAGMA user_version = {canary};")],
            true,
            None,
        )
        .await?;
        if !mark.status.success() {
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.sqlite_restore_swap_failed",
                err = truncate_restore_error(String::from_utf8_lossy(&mark.stderr).trim())
            )));
        }
        let live_arg = sqlite_dot_arg(live_db)?;
        let swap = run_sqlite_step(
            &temp,
            &[".timeout 10000".to_string(), format!(".backup {live_arg}")],
            false,
            None,
        )
        .await?;
        if !swap.status.success() {
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.sqlite_restore_swap_failed",
                err = truncate_restore_error(
                    String::from_utf8_lossy(&swap.stderr).trim()
                )
            )));
        }
        let landed = sqlite_user_version(live_db).await?;
        if landed != canary {
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.sqlite_restore_swap_failed",
                err = format!(
                    "在线库未出现备份指纹（期望 user_version={canary}，实际 {landed}）——                     备份可能写到了别的路径"
                )
            )));
        }
        // 指纹还原（不影响恢复结论：user_version 不参与业务）。
        if let Err(e) = sqlite_set_user_version(live_db, original_uv).await {
            tracing::warn!(error = %e, "SQLite 恢复：user_version 还原失败（不影响数据）");
        }
        Ok(())
    }
    .await;

    cleanup_sqlite_temp(&temp).await;
    outcome
}

// ==================== Service 实现 ====================

/// 备份日志允许排序的列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖备份日志业务展示列（主键、文件名、大小、类型、状态、时间）；
/// `file_path`（文件系统路径）、`error_msg`、`tenant_id` 等内部/敏感列不开放动态排序。
const BACKUP_LOG_SORTABLE_COLUMNS: &[(&str, BackupLogColumn)] = &[
    ("backup_id", BackupLogColumn::BackupId),
    ("file_name", BackupLogColumn::FileName),
    ("file_size", BackupLogColumn::FileSize),
    ("backup_type", BackupLogColumn::BackupType),
    ("status", BackupLogColumn::Status),
    ("create_time", BackupLogColumn::CreateTime),
];

/// 数据备份/恢复 Service
pub struct SysBackupService {
    backup_repo: SysBackupLogRepository,
    config: std::sync::Arc<Settings>,
}

impl SysBackupService {
    pub fn new(db: DatabaseConnection, config: std::sync::Arc<Settings>) -> Self {
        Self {
            backup_repo: SysBackupLogRepository::new(db),
            config,
        }
    }

    // ==================== b395：备份 at-rest 加密（能力位，默认关） ====================

    /// 备份产物加密钩子（create 侧，fail-closed）。
    ///
    /// `encryption = off` 时原样返回当前大小（现状行为，逐字节等价）；`aes256gcm` 时整块
    /// 加密并**原子替换**（先写 `.enc_tmp` 再 rename——加密中途崩溃不得留下半密文，
    /// 那比明文更糟：恢复侧既解不开又看似可用）。**任何加密失败按备份失败处理**：
    /// 用户要求了加密而产物没加密 = 静默降级，违反期望契约；调用方把 Err 归入既有的
    /// "失败清理唯一出口"，明文产物随之一并清理。
    async fn encrypt_backup_file_if_enabled(
        &self,
        file_path: &std::path::Path,
    ) -> Result<i64, ServiceError> {
        // b478：走枚举解析，**非法取值按失败处理**（不再静默落进 off 分支）。
        //
        // 原判据 `if encryption != "aes256gcm" { 不动文件 }` 是 fail-open：
        // `AES256GCM` / ` aes256gcm` / `aes-256-gcm` 等写法全部被当成 off，
        // 用户以为开启了加密，实际拿到明文整库 dump 且无任何日志。
        // 启动期 `validate_secrets` 已会拒绝非法值；这里再兜一层是因为
        // 配置也可能在运行期被热改（`sys_config` 之外的路径），两层缺一不可。
        let algorithm = match crate::config::settings::BackupEncryption::parse(
            &self.config.backup.encryption,
        ) {
            Some(crate::config::settings::BackupEncryption::Off) => {
                // off：不动文件，返回当前大小
                let meta = tokio::fs::metadata(file_path).await.map_err(|_| {
                    ServiceError::internal(&crate::tr!("error.backup.file_not_found"))
                })?;
                return Ok(meta.len() as i64);
            }
            Some(mode) => mode.crypto_algorithm().ok_or_else(|| {
                ServiceError::internal(&crate::tr!("error.backup.encryption_mode_invalid"))
            })?,
            None => {
                // 用户要求了加密但取值读不懂 ⇒ 备份失败（不得交付明文）
                tracing::error!(
                    configured = %self.config.backup.encryption,
                    "备份加密模式取值非法，拒绝产出明文备份（启动期本应已拒绝，请检查配置来源）"
                );
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.encryption_mode_invalid"
                )));
            }
        };

        let plaintext = tokio::fs::read(file_path)
            .await
            .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.file_not_found")))?;
        let plaintext_len = plaintext.len() as i64;
        let key = self.config.backup.encryption_key.clone();
        // b405/b647：明文 buffer move 进去原地加密（AES 通道峰值 1×；SM4-GCM crate
        // 返回独立密文 Vec，峰值 2×，由 `[backup].encryption=sm4gcm` 显式选择）。
        let encrypted = tokio::task::spawn_blocking(move || {
            crate::utils::crypto::encrypt_bytes_in_place_with_algorithm(plaintext, &key, algorithm)
        })
        .await
        .map_err(|e| ServiceError::internal(&e.to_string()))?
        .map_err(|e| ServiceError::internal("备份加密失败").with_source(e))?;

        // 原子替换：写临时文件 + rename（同目录 rename 保证原子性）
        let tmp_path = file_path.with_extension("enc_tmp");
        // b402：私有档落盘（Unix 0600）——密文同样是全库数据
        crate::common::atomic_write::write_atomic_private_async(&tmp_path, &encrypted)
            .await
            .map_err(|e| ServiceError::internal("加密产物写入失败").with_source(e))?;
        tokio::fs::rename(&tmp_path, file_path)
            .await
            .map_err(|e| ServiceError::internal("加密产物替换失败").with_source(e))?;

        tracing::info!(
            "备份产物已加密 (algorithm={}, file={}, plaintext_bytes={}, cipher_bytes={})",
            algorithm.as_str(),
            crate::common::redact::file_name_of(file_path),
            plaintext_len,
            encrypted.len()
        );
        Ok(encrypted.len() as i64)
    }

    /// 把密文备份解密成同目录临时明文文件（供 restore 子进程消费）。
    ///
    /// 返回临时文件路径；调用方必须用 [`TempPlainFileGuard`] 包住消费窗口
    /// （b403）——Drop 型守卫保证成功、失败、panic 展开三条路都删；
    /// **明文 dump 不得残留在磁盘上**（at-rest 加密的整个意义就在此），
    /// 进程被杀的死法由启动期 `sweep_stale_backup_tmp_files` 兜底。
    /// 解密失败（密钥不匹配/文件损坏/轮换旧密钥未配置）以 400 返回——
    /// 这是调用方可修正的配置问题，不是服务器内部错误。
    async fn decrypt_backup_to_temp(
        &self,
        encrypted_path: &std::path::Path,
    ) -> Result<std::path::PathBuf, ServiceError> {
        let blob = tokio::fs::read(encrypted_path)
            .await
            .map_err(|_| ServiceError::not_found(&crate::tr!("error.backup.file_not_found")))?;
        let key = self.config.backup.encryption_key.clone();
        let key_prev = self.config.backup.encryption_key_previous.clone();
        let plaintext = tokio::task::spawn_blocking(move || {
            // b404：blob move 进去原地解密（峰值 = 1×文件大小；旧签名 &blob 产出
            // 第二份明文 Vec，GB 级备份的解密窗口峰值 ≈ 2×）
            crate::utils::crypto::decrypt_bytes_with_previous(blob, &key, &key_prev)
        })
        .await
        .map_err(|e| ServiceError::internal(&e.to_string()))?
        .map_err(|e| {
            // b400：文案里是 `%{err}`，必须经 `tr!` 的命名参数传值——改造前的
            // `format!("{}: {}", tr!(...), e)` 把占位符原样留给用户看（i18n 占位符锁抓到）。
            ServiceError::bad_request(&crate::tr!(
                "error.backup.decrypt_failed",
                err = e.to_string()
            ))
        })?;

        let tmp_name = format!(".enc_tmp_{}.plain", uuid::Uuid::new_v4().simple());
        let dir = encrypted_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let tmp_path = dir.join(tmp_name);
        // b402：私有档落盘（Unix 0600）——**明文 dump** 是全量数据的最高敏形态，
        // 恢复窗口内它在盘上存在的时间也要是"仅属主可读"
        crate::common::atomic_write::write_atomic_private_async(&tmp_path, &plaintext)
            .await
            .map_err(|_| {
                ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
            })?;
        Ok(tmp_path)
    }

    /// b581：把 `running` 占位行经状态 CAS 推进到终态，并在记录已被并发删除时清理孤儿产物。
    ///
    /// 返回 CAS 成功后库内权威行；CAS 落空时：
    /// - 行仍在（已被其它路径推进终态，如启动期收敛抢先判失败）⇒ 409，不覆盖既有结局；
    /// - 行已不存在（并发物理删除）⇒ 先尽力清理不再被任何记录引用的产物，再 404。
    async fn finalize_running_log(
        &self,
        backup_id: i64,
        status: &str,
        error_msg: Option<String>,
        file_size: Option<i64>,
        orphan_cleanup_path: Option<&std::path::Path>,
    ) -> Result<SysBackupLogModel, ServiceError> {
        let applied = self
            .backup_repo
            .finish_running(backup_id, status, error_msg, file_size)
            .await?;
        if applied {
            return match self.backup_repo.find_by_id(backup_id).await? {
                Some(model) => Ok(model),
                None => {
                    if let Some(path) = orphan_cleanup_path {
                        remove_partial_backup(path).await;
                    }
                    Err(ServiceError::not_found(&crate::tr!(
                        "error.backup.record_not_found"
                    )))
                }
            };
        }
        match self.backup_repo.find_by_id(backup_id).await? {
            Some(_) => Err(ServiceError::conflict(&crate::tr!(
                "error.backup.record_state_changed"
            ))),
            None => {
                if let Some(path) = orphan_cleanup_path {
                    remove_partial_backup(path).await;
                }
                Err(ServiceError::not_found(&crate::tr!(
                    "error.backup.record_not_found"
                )))
            }
        }
    }

    /// 启动期收敛「卡在 running」的备份日志（b73，AGENTS B.6「失败审计」的数据面收口）。
    ///
    /// 形态：`create_backup` / 租户自导出先插 `status='running'` 占位行，子进程结束后写终态。
    /// 进程在子进程运行期间被杀（发布重启 / OOM / 会话回收）⇒ 该行**永久停留 running**：
    /// 备份列表页显示一个永远在跑的备份，运维无从判断结局，`find_excess_success_ids` 轮转也绕开它。
    ///
    /// 阈值取 `BACKUP_TIMEOUT_SECS` 的两倍再加一分钟：子进程自身已有 5 分钟超时，
    /// 超过 2×超时 + 余量仍为 running 的行**不可能是本进程的合法在途任务**。
    /// **多副本共库的口径**：另一实例真在跑的备份理论上可能落在此窗口内，故阈值必须远大于单次备份
    /// 预算（不得调小），且只写 `error_msg` 说明是"启动期收敛"，不删行——保留可追溯性。
    ///
    /// 幂等：只处理 `status='running'`，二次调用零命中；失败上抛（由调用方 best-effort 留痕）。
    pub async fn reconcile_interrupted_backups(&self) -> Result<u64, ServiceError> {
        let stale_before = crate::common::datetime::now_naive()
            - chrono::Duration::seconds((BACKUP_TIMEOUT_SECS * 2 + 60) as i64);
        let rows = self
            .backup_repo
            .find_stale_running(stale_before)
            .await
            .map_err(|e| ServiceError::internal("查询中断备份日志失败").with_source(e))?;
        let msg = format!(
            "备份进程未回写终态（超 {} 分钟仍为 running），已由启动期收敛判为失败；\
             若产物文件存在可手动校验后登记",
            (BACKUP_TIMEOUT_SECS * 2 + 60) / 60
        );
        let mut reconciled = 0u64;
        for row in rows {
            let backup_id = row.backup_id;
            // b581：状态机 CAS（仅 status='running' 可落 failed）——扫描与回写之间
            // 备份可能已成功收尾、也可能已被删除；这两种情况都不得被收敛覆盖或复活。
            let applied = self
                .backup_repo
                .finish_running(backup_id, "failed", Some(msg.clone()), None)
                .await
                .map_err(|e| {
                    ServiceError::internal(&format!("收敛中断备份日志失败 (backup_id={backup_id})"))
                        .with_source(e)
                })?;
            if applied {
                reconciled += 1;
            } else {
                tracing::info!(
                    backup_id,
                    "启动期收敛跳过：该行已不在 running（已被并发收尾或删除），不覆盖既有结局"
                );
            }
        }
        if reconciled > 0 {
            tracing::warn!(
                count = reconciled,
                "启动期收敛：{} 条备份日志卡在 running，已判为 failed（进程中断导致结局未知）",
                reconciled
            );
        }
        Ok(reconciled)
    }

    /// 最近一次成功整库备份的体积（磁盘余量估计的输入）。
    ///
    /// 取不到（无历史备份 / 查询失败）一律 `None`：调用方随即退化为保底余量判定，
    /// 不会因为"这是第一次备份"就跳过检查。
    ///
    /// b587：查询失败/记录缺失/文件大小非法必须留 WARN 后再降级。原实现用 `.ok()?`
    /// 把数据库故障与"确实没有历史备份"折成同一形态，运维在日志里看不到余量估计
    /// 已退化为 0（保底值），也无法发现库里的负体积脏数据。
    async fn latest_backup_size_hint(&self) -> Option<u64> {
        // `find_excess_success_ids(0)` = 全部成功整库备份 id（倒序，skip 0）
        let ids = match self.backup_repo.find_excess_success_ids(0).await {
            Ok(ids) => ids,
            Err(e) => {
                let detail = crate::common::redact::fold_abs_paths(&e.to_string());
                tracing::warn!(
                    error = %detail,
                    "查询最近成功整库备份失败，磁盘余量估计退化为保底值（fail-open）"
                );
                return None;
            }
        };
        let latest = ids.first().copied()?;
        let model = match self.backup_repo.find_by_id(latest).await {
            Ok(Some(model)) => model,
            Ok(None) => {
                tracing::warn!(
                    backup_id = latest,
                    "最近成功整库备份 id 对应记录缺失，磁盘余量估计退化为保底值（fail-open）"
                );
                return None;
            }
            Err(e) => {
                let detail = crate::common::redact::fold_abs_paths(&e.to_string());
                tracing::warn!(
                    backup_id = latest,
                    error = %detail,
                    "查询最近成功整库备份记录失败，磁盘余量估计退化为保底值（fail-open）"
                );
                return None;
            }
        };
        match u64::try_from(model.file_size) {
            Ok(size) => Some(size),
            Err(_) => {
                tracing::warn!(
                    backup_id = latest,
                    file_size = model.file_size,
                    "最近成功整库备份文件大小非法（负数/溢出），磁盘余量估计退化为保底值（fail-open）"
                );
                None
            }
        }
    }

    /// 备份产物落盘前的磁盘余量闸（b420，fail-open）。
    ///
    /// 判定口径全部在 `common::disk_space`（纯函数
    /// [`crate::common::disk_space::headroom_is_sufficient`] + 取数
    /// [`crate::common::disk_space::free_bytes_for`]），本方法只负责两件事：**取不到就放行 + 留痕**，
    /// **不够就 400 点名可用/需要**。
    ///
    /// 为什么不能让"量不出来"变成拒绝：容器化部署的挂载点（bind mount / overlayfs）
    /// 与路径前缀匹配常常对不上，那会让这台机器**永远**备份不了——比写满盘更确定的事故。
    async fn ensure_disk_headroom(&self, hint: Option<u64>) -> Result<(), ServiceError> {
        use crate::common::disk_space;
        let dir = std::path::PathBuf::from(BACKUP_DIR);
        let Some(free) = disk_space::free_bytes_for(&dir) else {
            tracing::warn!(
                dir = %crate::common::redact::file_name_of(&dir),
                "备份磁盘余量不可测（取不到该挂载点）⇒ 跳过检查，按原流程写入"
            );
            return Ok(());
        };
        let needed_hint = hint.unwrap_or(0);
        if disk_space::headroom_is_sufficient(free, needed_hint) {
            return Ok(());
        }
        Err(ServiceError::bad_request(&crate::tr!(
            "error.backup.insufficient_disk",
            free = disk_space::human_bytes(free),
            need = disk_space::human_bytes(disk_space::required_bytes(needed_hint)),
        )))
    }

    /// 创建数据库备份
    ///
    /// 流程：
    /// 1. 解析数据库类型
    /// 2. 生成唯一备份文件名 `{timestamp}_{uuid}.{ext}`
    /// 3. 调用对应工具子进程（pg_dump/mysqldump/sqlite3 .dump）
    /// 4. 5 分钟超时保护
    /// 5. 记录备份日志（成功/失败均记录）
    pub async fn create_backup(&self, operator: &str) -> Result<BackupCreateVo, ServiceError> {
        let db_url = self.config.database.url.clone();
        // b648：以下预检失败发生在写入 running 日志行之前，sys_backup_log 无失败行可查；
        // 显式登记到近期事件，由 backup_failed_24h 指标（失败日志行 + 未落行前置失败）统一告警。
        let kind = parse_db_kind(&db_url).inspect_err(|_| {
            crate::observability::metrics::MetricsRegistry::global().record_recent_event(
                crate::observability::metrics::RECENT_EVENT_BACKUP_FAILURE_UNLOGGED,
            );
        })?;

        // b420：落盘前的磁盘余量闸。必须排在插入 `running` 占位行之前——否则被拒的那次
        // 会留下一条永不终结的任务行（也正是 b418 要收敛的那类孤儿）。
        // 需要的空间按"最近一次成功整库备份的体积"估计（备份只会变大，125% 系数兜住增量）。
        self.ensure_disk_headroom(self.latest_backup_size_hint().await)
            .await
            .inspect_err(|_| {
                crate::observability::metrics::MetricsRegistry::global().record_recent_event(
                    crate::observability::metrics::RECENT_EVENT_BACKUP_FAILURE_UNLOGGED,
                );
            })?;

        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
        let uuid_str = uuid::Uuid::new_v4().simple().to_string();
        let ext = match kind {
            DbKind::Postgres => "sql",
            DbKind::Mysql => "sql",
            DbKind::Sqlite => "db",
        };
        let file_name = format!("{}_{}.{}", ts, uuid_str, ext);
        let file_path = validate_backup_path(&file_name).await.inspect_err(|_| {
            crate::observability::metrics::MetricsRegistry::global().record_recent_event(
                crate::observability::metrics::RECENT_EVENT_BACKUP_FAILURE_UNLOGGED,
            );
        })?;
        let file_path_str = file_path.to_string_lossy().to_string();

        let now = crate::common::datetime::now_naive();
        // 预创建一条 pending 日志（status=failed 占位，执行成功后更新为 success）
        let pending_am = SysBackupLogActiveModel {
            file_name: Set(file_name.clone()),
            file_path: Set(file_path_str.clone()),
            file_size: Set(0_i64),
            backup_type: Set("manual".to_string()),
            status: Set("running".to_string()),
            error_msg: Set(None),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        let backup_id = self.backup_repo.insert(pending_am).await?.backup_id;

        // 执行备份子进程
        let mut result = self.run_backup_process(kind, &db_url, &file_path).await;

        // 异步获取文件大小，避免阻塞 worker。
        // b475：三态收集——读取失败（spawn join 失败 / metadata Err）时**不能折成 0**：
        // 0 会让下方 `file_size <= 0` 分支把"产物状态未知"误判为"产物为空"，从而删掉
        // 一份可能完整、可恢复的备份（状态落库 failed + remove_partial_backup）。
        // metadata 失败只意味着此刻 stat 不出（权限/竞态删除/句柄问题），产物本身
        // 是子进程退出码 0 写出来的——按"未知"处理：不判空、不加密（加密以 size>0
        // 为前提，保持跳过）、不清理，error_msg 如实写明原因，交人工核查。
        #[derive(PartialEq)]
        enum ProductSize {
            /// metadata 成功读取到的字节数
            Measured(i64),
            /// metadata 失败：产物状态未知（不参与空产物判定与加密）
            Unknown(String),
        }
        let collected_size = {
            let fp = file_path.clone();
            match tokio::task::spawn_blocking(move || std::fs::metadata(fp)).await {
                Ok(Ok(m)) => ProductSize::Measured(m.len() as i64),
                Ok(Err(e)) => ProductSize::Unknown(format!("metadata: {e}")),
                Err(e) => ProductSize::Unknown(format!("spawn_blocking join: {e}")),
            }
        };
        let file_size = match &collected_size {
            ProductSize::Measured(v) => *v,
            ProductSize::Unknown(_) => 0,
        };

        // b395：加密钩子在"产物非空判定"之后、状态落库之前——off 模式逐字节等价
        // （只是多一次 metadata 读取）；aes256gcm 模式把产物整块加密（原子替换），
        // file_size 记**密文**大小（与磁盘事实一致，下载/恢复的体积校验都以它为基准）。
        // 加密失败（Err）归入下方 failed 分支：状态记 failed + 明文产物走唯一清理出口。
        // b475：metadata 未知时不加密（加密以 size>0 为前提），但**不**走失败分支——
        // 产物状态未知 ≠ 产物为空/损坏。
        let encrypt_result = match (&result, &collected_size) {
            (Ok(()), ProductSize::Measured(v)) if *v > 0 => {
                Some(self.encrypt_backup_file_if_enabled(&file_path).await)
            }
            _ => None,
        };
        let mut metadata_unknown_error: Option<String> = None;
        let file_size = match encrypt_result {
            Some(Ok(new_size)) => new_size,
            Some(Err(e)) => {
                tracing::error!("备份加密失败 (backup_id={})，按失败处理: {}", backup_id, e);
                result = Err(ServiceError::internal(&e.to_string()));
                file_size
            }
            None => file_size,
        };
        // metadata 未知且子进程本身成功：结果不能记 success（file_size=0 会污染
        // 体积校验与轮转），也不删产物——error_msg 写明原因，人工核查后处置。
        if let (Ok(()), ProductSize::Unknown(why)) = (&result, &collected_size) {
            metadata_unknown_error = Some(format!(
                "{}: {}",
                crate::tr!("error.backup.stat_unknown"),
                why
            ));
        }

        let (status, error_msg) = match result {
            // 退出码 0 但产物为空 ⇒ 不能记成功：这样的"备份"既不可恢复也不可下载，
            // 却会占掉一个保留位并把最旧的可用备份轮转掉。
            // 产物清理统一交给下方 `status == "failed"` 的唯一出口（见 :864 附近），
            // 本分支不重复清理——否则新增失败分支又会各写一份清理而漏网。
            // b475：仅在**确实读到 size==0** 时才判空产物；metadata 未知不走此分支
            // （否则 spawn_blocking 一次读失败就会删掉完整备份，见上方注释）。
            Ok(()) if collected_size == ProductSize::Measured(0) => {
                tracing::error!(
                    "备份产物为空 (backup_id={})，按失败处理（子进程退出码为 0）",
                    backup_id
                );
                (
                    "failed".to_string(),
                    Some(crate::tr!("error.backup.dump_empty")),
                )
            }
            // 退出码 0 但产物状态未知（metadata 读取失败）：保留产物、状态 failed、
            // 不清理——删错了比留着更难挽回。
            Ok(()) if matches!(&collected_size, ProductSize::Unknown(_)) => {
                let why = metadata_unknown_error.take().unwrap_or_default();
                tracing::error!(
                    "备份产物大小无法确认 (backup_id={})，保留产物按失败登记: {}",
                    backup_id,
                    why
                );
                ("failed".to_string(), Some(why))
            }
            // 退出码 0 且确实读到非空产物 ⇒ 成功
            Ok(()) => ("success".to_string(), None),
            Err(e) => {
                tracing::error!("备份失败 (backup_id={}): {}", backup_id, e);
                (
                    "failed".to_string(),
                    Some(truncate_restore_error(&e.to_string())),
                )
            }
        };

        // 半份产物清理的**唯一出口**：只要本轮判定为失败（含子进程非零退出、
        // spawn/timeout/wait 错误、退出码 0 但产物为空），一律在这里清理一次。
        // 子进程层不再各自清理——新增任何 Err 路径都自动被这道闸覆盖（单一事实源）。
        // b475 豁免：退出码 0 + 产物状态未知（metadata 读取失败）时**不清理**——
        // 产物可能完整可恢复，删错了比留着更难挽回（此时 status=failed 仅表示
        // "无法确认产物可用"，error_msg 已写明人工核查路径）。
        let keep_unknown_product = matches!(&collected_size, ProductSize::Unknown(_));
        if status == "failed" && !keep_unknown_product {
            remove_partial_backup(&file_path).await;
        }

        // 更新日志状态：b581 改为显式列 + status='running' 状态机 CAS（整行回写会覆盖并发
        // 收敛/删除的结果）；落败时由 finalize_running_log 区分 409 冲突 / 404 并清理孤儿产物。
        let updated = self
            .finalize_running_log(
                backup_id,
                &status,
                error_msg,
                Some(file_size),
                Some(&file_path),
            )
            .await?;

        if status == "failed" {
            return Err(ServiceError::internal(
                updated
                    .error_msg
                    .as_deref()
                    .unwrap_or(&crate::tr!("error.backup.db_backup_failed")),
            ));
        }

        // 成功备份后自动轮转（fail-open：清理异常只记警告，不影响本次备份结果）
        if let Err(e) = self.cleanup_excess_backups().await {
            tracing::warn!(
                "备份轮转清理失败（不影响本次备份 backup_id={}）: {}",
                updated.backup_id,
                e
            );
        }

        Ok(BackupCreateVo {
            backup_id: updated.backup_id,
            file_name: updated.file_name,
            file_path: updated.file_path,
            file_size: updated.file_size,
            truncated_tables: Vec::new(),
        })
    }

    /// 自动轮转：删除超出 `RETAIN_SUCCESS_BACKUPS` 的最旧整库备份（文件 + 日志记录）
    ///
    /// 复用 `delete_backups` 链路（含 canonicalize 路径二次校验、spawn_blocking 异步删文件），
    /// 保证与手动删除同级别的安全语义。
    async fn cleanup_excess_backups(&self) -> Result<(), ServiceError> {
        let excess_ids = self
            .backup_repo
            .find_excess_success_ids(RETAIN_SUCCESS_BACKUPS)
            .await?;
        if excess_ids.is_empty() {
            return Ok(());
        }
        tracing::info!(
            "备份轮转：保留最近 {} 份整库备份，清理 {} 份过期备份（ids 前缀 {:?}...）",
            RETAIN_SUCCESS_BACKUPS,
            excess_ids.len(),
            &excess_ids[..excess_ids.len().min(3)]
        );
        self.delete_backups(excess_ids).await
    }

    /// 导出「租户数据包」（台账 F-2 定案：整库备份保留 + 新增租户数据包导出；**不做**租户级恢复）
    ///
    /// 语义：把该租户在全部「承载租户归属」表（`initialize::TENANT_CARRYING_TABLES`，33 张，
    /// 逐表探测表/列存在性后按 `tenant_id = ?` 精确收窄）+ 租户表族本体
    /// （`sys_tenant` / `sys_tenant_domain` / `sys_tenant_menu`）的行导出为**单个 JSON 文件**
    /// 落盘到备份目录，并登记一条 `backup_type = "tenant_export"` 的备份日志
    /// ⇒ 直接复用既有备份列表 / 下载 / 删除链路（无需新增存储与清理逻辑）。
    ///
    /// 安全：
    /// - 本方法只服务平台专属能力（路由 `platform_only_guard` + `system:backup:*` 不在租户
    ///   可授集合），租户操作者一律 403；
    /// - 导出范围按 `tenant_id = ?` 精确过滤，不含其它租户数据；`tenant_id = 0`（平台租户）
    ///   同样允许导出（平台代管数据的自留包）；
    /// - 只导出不导入：租户级恢复需处理跨租户外键/依赖顺序，成本高收益低，明确不做。
    pub async fn export_tenant_package(
        &self,
        tenant_id: i64,
        operator: &str,
    ) -> Result<BackupCreateVo, ServiceError> {
        // b420：同族落盘入口也要过余量闸（数据包体积与租户数据量成正比，拿不出估计值
        // ⇒ 传 None 走保底余量）。与整库备份共用同一判据，不另立一套阈值。
        self.ensure_disk_headroom(None).await?;

        let db = self.backup_repo.base().db();
        let backend = db.get_database_backend();
        // PG 用 $n 占位符，SQLite/MySQL 用 ?
        let ph = |i: usize| -> String {
            if backend == DatabaseBackend::Postgres {
                format!("${i}")
            } else {
                "?".to_string()
            }
        };

        // 1. 租户存在性校验（不过滤 del_flag：回收站租户同样允许导出留档）
        let tenant_row = db
            .query_one_raw(Statement::from_sql_and_values(
                backend,
                format!(
                    "SELECT tenant_code, tenant_name FROM sys_tenant WHERE tenant_id = {}",
                    ph(1)
                ),
                [tenant_id.into()],
            ))
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.backup.tenant_not_found")))?;
        // 租户身份读不出来 ⇒ **整次导出失败**。这两个值会写进归档件，而归档是恢复动作的
        // 唯一输入：折成空串等于产出一份"租户编码为空"的档案，事后不可自愈（b154）。
        // 与 `sys_audit_change_service::resolve_operator` 的分工只看一件事——缺省值会不会
        // 成为不可逆动作的输入；会 ⇒ 上抛，不会 ⇒ 缺省 + 留痕。
        let tenant_code = crate::common::raw_cell::required_str(&tenant_row, "tenant_code")
            .map_err(|e| ServiceError::internal("租户编码读取失败").with_source(e))?;
        let tenant_name = crate::common::raw_cell::required_str(&tenant_row, "tenant_name")
            .map_err(|e| ServiceError::internal("租户名称读取失败").with_source(e))?;

        // 2. 逐表导出（表 / 列缺失则跳过并登记，兼容历史库）
        let mut tables = serde_json::Map::new();
        let mut table_counts = serde_json::Map::new();
        let mut skipped_tables: Vec<String> = Vec::new();
        // b476：本函数原为**无界全量导出**——`SELECT * FROM {table} WHERE tenant_id=?` 后
        // 整表行进内存再 `to_vec_pretty`，而 TENANT_CARRYING_TABLES 含 sys_oper_log /
        // sys_logininfor / sys_web_hook_log / sys_job_log / sys_msg_send_log 等日志表。
        // 大租户点"导出数据包"会长时间无响应乃至 OOM 重启，且全程无进度。两道上限：
        //   ① 高增长日志表**不随数据包导出**（它们是审计留痕，不是租户业务数据，
        //      且体量随时间无界增长）；登记进 skippedTables 并注明原因，便于离线识别。
        //   ② 其余表加 `LIMIT EXPORT_MAX_ROWS`，触顶登记进 truncatedTables（与其余导出族同口径）。
        const EXPORT_MAX_ROWS: u64 = crate::common::page::EXPORT_MAX_ROWS;
        const EXPORT_EXCLUDED_LOG_TABLES: &[&str] = &[
            "sys_oper_log",
            "sys_logininfor",
            "sys_web_hook_log",
            "sys_job_log",
            "sys_msg_send_log",
            "sys_frontend_error",
        ];
        let mut truncated_tables: Vec<String> = Vec::new();
        for table in crate::initialize::TENANT_CARRYING_TABLES
            .iter()
            .chain(TENANT_PACKAGE_EXTRA_TABLES.iter())
        {
            if EXPORT_EXCLUDED_LOG_TABLES.contains(table) {
                skipped_tables.push(format!("{table}（日志留痕表，不随数据包导出）"));
                continue;
            }
            if !crate::initialize::sso_table_exists(db, table).await? {
                skipped_tables.push((*table).to_string());
                continue;
            }
            if !crate::initialize::sso_has_column(db, table, "tenant_id").await? {
                skipped_tables.push((*table).to_string());
                continue;
            }
            // LIMIT 多取一行以判定"是否触顶"（EXPORT_MAX_ROWS+1 行即说明被截断）。
            // EXPORT_MAX_ROWS 是编译期常量，format! 注入无 SQL 注入面。
            let rows = db
                .query_all_raw(Statement::from_sql_and_values(
                    backend,
                    format!(
                        "SELECT * FROM {} WHERE tenant_id = {} LIMIT {}",
                        table,
                        ph(1),
                        EXPORT_MAX_ROWS + 1
                    ),
                    [tenant_id.into()],
                ))
                .await?;
            let truncated = rows.len() as u64 > EXPORT_MAX_ROWS;
            let take = if truncated {
                EXPORT_MAX_ROWS as usize
            } else {
                rows.len()
            };
            if truncated {
                tracing::warn!(
                    table = %table,
                    tenant_id,
                    cap = EXPORT_MAX_ROWS,
                    "租户数据包导出：单表行数达到上限，已截断（离线包中该表为不完整数据）"
                );
                truncated_tables.push((*table).to_string());
            }
            // 行 → JSON：sea-orm 的 `JsonValue`（= serde_json::Value）已实现 FromQueryResult，
            // 按各表实际列类型解码（三方言 sqlx 后端分支齐备），无需逐表维护实体映射。
            let mut json_rows: Vec<serde_json::Value> = Vec::with_capacity(take);
            for row in rows.iter().take(take) {
                json_rows.push(serde_json::Value::from_query_result(row, "")?);
            }
            table_counts.insert(
                (*table).to_string(),
                serde_json::Value::from(json_rows.len()),
            );
            tables.insert((*table).to_string(), serde_json::Value::Array(json_rows));
        }

        // 3. 组装包体（含包格式/版本与租户身份，便于离线识别与后续版本演进）
        let package = serde_json::json!({
            "format": "stepby-tenant-package",
            "version": 1,
            "exportedAt": crate::common::datetime::now_naive(),
            "tenantId": tenant_id,
            "tenantCode": tenant_code,
            "tenantName": tenant_name,
            "tableCounts": table_counts,
            "skippedTables": skipped_tables,
            // b476：被单表上限截断的表（离线包中这些表数据不完整，需另行核对）
            "truncatedTables": truncated_tables.clone(),
            "tables": tables,
        });

        // 4. 落盘 + 登记备份日志
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
        let uuid_str = uuid::Uuid::new_v4().simple().to_string();
        let file_name = format!("tenant_{}_{}_{}.json", tenant_id, ts, uuid_str);
        let file_path = validate_backup_path(&file_name).await?;
        let bytes = serde_json::to_vec_pretty(&package).map_err(|e| {
            tracing::error!("租户数据包序列化失败 (tenant_id={}): {}", tenant_id, e);
            ServiceError::internal(&crate::tr!("error.backup.tenant_export_serialize_failed"))
        })?;
        let file_size = bytes.len() as i64;
        let file_path_str = file_path.to_string_lossy().to_string();

        // b284：**先登记 running 再落盘**（与 create_backup 同范式）。原实现先把
        // 整租户包体（含 sys_user 全列，口令摘要在内）写到磁盘，再插备份日志：
        // 登记失败时接口 500，但文件已存在——既没有审计行可查"这次导出发生过"，
        // 也永远不会被 `cleanup_excess_backups` 轮转（它只删有日志行的文件），
        // 成为永久孤儿。反过来多一条 running 行是**可收敛**的：
        // `reconcile_interrupted_backups` 按 running 状态收尾。
        let am = SysBackupLogActiveModel {
            tenant_id: Set(tenant_id),
            file_name: Set(file_name.clone()),
            file_path: Set(file_path_str.clone()),
            file_size: Set(0_i64),
            backup_type: Set(BACKUP_TYPE_TENANT_EXPORT.to_string()),
            status: Set("running".to_string()),
            error_msg: Set(None),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(crate::common::datetime::now_naive())),
            ..Default::default()
        };
        let log_model = self.backup_repo.insert(am).await?;

        let file_path_for_write = file_path.clone();
        // b402：私有档落盘（Unix 0600）——整租户数据不进"其他本地用户可读"档
        let write_result = tokio::task::spawn_blocking(move || {
            crate::common::atomic_write::write_atomic_private(&file_path_for_write, &bytes)
        })
        .await;
        let write_err = match write_result {
            Ok(Ok(())) => None,
            Ok(Err(_)) => Some(ServiceError::internal(&crate::tr!(
                "error.backup.write_failed"
            ))),
            Err(_) => Some(ServiceError::internal(&crate::tr!(
                "error.backup.write_task_join_failed"
            ))),
        };
        if let Some(e) = write_err {
            // 半份产物按 create_backup 同口径清理（唯一出口不在本函数：这里只有一处写盘）
            remove_partial_backup(&file_path).await;
            // b581：状态机 CAS，只写 status/error_msg；记录已被并发删除时不复活、不报错打断原错误
            match self
                .backup_repo
                .finish_running(
                    log_model.backup_id,
                    "failed",
                    Some(truncate_restore_error(&e.to_string())),
                    None,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => tracing::warn!(
                    backup_id = log_model.backup_id,
                    "租户导出失败登记回写未命中：记录已被删除或已落终态，不覆盖既有状态"
                ),
                Err(upd) => tracing::warn!(
                    backup_id = log_model.backup_id,
                    error = %upd,
                    "租户导出失败登记回写失败，留 running 由巡检收敛"
                ),
            }
            return Err(e);
        }

        let log_model = self
            .finalize_running_log(
                log_model.backup_id,
                "success",
                None,
                Some(file_size),
                Some(&file_path),
            )
            .await?;

        // 与整库备份对称：导出成功后按配置收敛旧数据包（fail-open，不影响本次导出）。
        // 默认 `tenant_export_retain_count = 0` ⇒ 本方法立即返回，行为与改造前一致。
        if let Err(e) = self.cleanup_excess_tenant_exports().await {
            tracing::warn!(
                "租户数据包保留清理失败（不影响本次导出 backup_id={}）: {}",
                log_model.backup_id,
                e
            );
        }

        Ok(BackupCreateVo {
            backup_id: log_model.backup_id,
            file_name,
            file_path: file_path_str,
            file_size,
            truncated_tables,
        })
    }

    /// 自动收敛超量的租户数据包（`tenant_export`）：保留最近 `tenant_export_retain_count` 份。
    ///
    /// 返回删除条数（0 = 未配置 / 未超量）。
    ///
    /// 三条安全边界（与整库轮转同源，不另立一套）：
    /// - 配置为 0 ⇒ **不清理**（默认；租户数据包是留档，删不删由部署方决定）；
    /// - 只收 `status = 'success'`（`running` 正在写、`failed` 无落盘文件）；
    /// - 删除走 [`Self::delete_backups`]：复用 canonicalize 路径二次校验 + spawn_blocking，
    ///   与手动删除同级别的安全语义（不新写一份删除实现）。
    pub async fn cleanup_excess_tenant_exports(&self) -> Result<usize, ServiceError> {
        self.prune_tenant_exports_to(self.config.backup.tenant_export_retain_count)
            .await
    }

    /// [`Self::cleanup_excess_tenant_exports`] 的可显式传参版本。
    ///
    /// 拆出来的唯一理由：配置读取（`self.config.backup.…`）与"选谁删"这两件事必须能分别
    /// 证伪——配置项默认值由 `BackupConfig::default()` 的单测钉住，本函数的取舍语义由
    /// `find_excess_tenant_export_ids` 的库级单测钉住，接线由调度器形状锁钉住。
    pub async fn prune_tenant_exports_to(&self, keep: usize) -> Result<usize, ServiceError> {
        if keep == 0 {
            return Ok(0);
        }
        let excess_ids = self.backup_repo.find_excess_tenant_export_ids(keep).await?;
        if excess_ids.is_empty() {
            return Ok(0);
        }
        tracing::info!(
            "租户数据包保留：保留最近 {} 份，清理 {} 份过期数据包（ids 前缀 {:?}...）",
            keep,
            excess_ids.len(),
            &excess_ids[..excess_ids.len().min(3)]
        );
        let n = excess_ids.len();
        self.delete_backups(excess_ids).await?;
        Ok(n)
    }

    /// 执行备份子进程
    async fn run_backup_process(
        &self,
        kind: DbKind,
        db_url: &str,
        file_path: &Path,
    ) -> Result<(), ServiceError> {
        let file_path_str = file_path.to_string_lossy().to_string();

        // SQLite 单独处理：`.dump` 的 stdout **直接重定向到备份文件**。
        // 旧实现把整个 dump 收进 `output.stdout`（Vec<u8>）再写盘——100MB 级库
        // 每次备份都要先占一份等量内存。
        if kind == DbKind::Sqlite {
            let db_file = parse_sqlite_file_path(db_url)?;
            // b402：主 dump 目标是全库数据，stdout 直灌也要私有档（Unix 0600）
            let stdout_file = crate::common::atomic_write::create_private_file(file_path)
                .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.write_failed")))?;
            let child = tokio::process::Command::new("sqlite3")
                .arg(db_file)
                .arg(".dump")
                .stdout(std::process::Stdio::from(stdout_file))
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.sqlite3_failed")))?;
            let output = tokio::time::timeout(
                Duration::from_secs(BACKUP_TIMEOUT_SECS),
                child.wait_with_output(),
            )
            .await
            .map_err(|_| {
                ServiceError::internal(&crate::tr!(
                    "error.backup.process_timeout",
                    secs = BACKUP_TIMEOUT_SECS
                ))
            })?
            .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.process_exec_failed")))?;
            if !output.status.success() {
                // 半份产物由 create_backup 的失败唯一出口统一清理，本层不重复。
                let err = String::from_utf8_lossy(&output.stderr).to_string();
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.sqlite3_backup_failed",
                    err = truncate_restore_error(&err)
                )));
            }
            return Ok(());
        }

        // Postgres / MySQL 使用 --file/--result-file 直接写文件
        let mut cmd = match kind {
            DbKind::Postgres => {
                let (host, port, user, pass, db) = parse_db_conn_info(db_url)?;
                let mut c = Command::new("pg_dump");
                c.args(pg_dump_args(&host, &port, &user, &db, &file_path_str));
                c.env("PGPASSWORD", pass);
                c
            }
            DbKind::Mysql => {
                let (host, port, user, pass, db) = parse_db_conn_info(db_url)?;
                let mut c = Command::new("mysqldump");
                c.args(mysqldump_args(&host, &port, &user, &db, &file_path_str));
                // B7：将密码经 MYSQL_PWD 环境变量传递，避免明文出现在进程命令行
                // （`ps` / `/proc` 可见，属中危泄漏）。与下方 restore 分支及 Postgres
                // 的 PGPASSWORD 同构。MySQL 8.0 客户端会打印一条
                // "using password in environment variable" 提示，无害。
                c.env("MYSQL_PWD", pass);
                c
            }
            DbKind::Sqlite => {
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.sqlite3_branch_unreachable"
                )));
            }
        };

        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        // 5 分钟超时
        let child = cmd.spawn().map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.process_start_failed"))
        })?;

        let output = tokio::time::timeout(
            Duration::from_secs(BACKUP_TIMEOUT_SECS),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| {
            ServiceError::internal(&crate::tr!(
                "error.backup.process_timeout",
                secs = BACKUP_TIMEOUT_SECS
            ))
        })?
        .map_err(|_| ServiceError::internal(&crate::tr!("error.backup.process_exec_failed")))?;

        if !output.status.success() {
            // 半份产物由 create_backup 的失败唯一出口统一清理，本层不重复。
            let err = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.process_nonzero_exit",
                err = truncate_restore_error(&err)
            )));
        }
        Ok(())
    }

    /// 恢复数据库备份
    ///
    /// 流程：
    /// 1. 校验备份记录存在、状态成功、不是租户数据包
    /// 2. 校验文件路径穿越（必须位于备份目录内）
    /// 3. **校验文件非空且与登记大小一致**（截断/替换的备份在触碰在线库之前拦住）
    /// 4. 调用对应工具子进程（psql 原子事务 / mysql 流式 / sqlite3 临时库重建+原子替换）
    /// 5. 5 分钟超时保护
    /// 6. 记录恢复日志（backup_type=restore，含真实文件大小与截断后的错误原因）
    pub async fn restore_backup(&self, backup_id: i64, operator: &str) -> Result<(), ServiceError> {
        let log = self
            .backup_repo
            .find_by_id(backup_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.backup.record_not_found")))?;

        if log.status != "success" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.restore_status_invalid"
            )));
        }

        // 仅整库备份（manual/auto）可恢复：租户数据包（tenant_export）是 JSON 导出件，
        // 不承载整库结构，且 F-2 已定案「不做租户级恢复」（跨租户外键/依赖顺序成本高收益低）
        if log.backup_type == BACKUP_TYPE_TENANT_EXPORT {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.tenant_export_restore_unsupported"
            )));
        }

        // 校验文件路径穿越（取 basename 重新拼接）
        let base_name = std::path::Path::new(&log.file_name)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.backup.filename_invalid_restore"))
            })?
            .to_string();
        let file_path = validate_backup_path(&base_name).await?;
        let file_path_for_meta = file_path.clone();
        let actual_size = tokio::task::spawn_blocking(move || {
            std::fs::metadata(&file_path_for_meta).map(|m| m.len())
        })
        .await
        .map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.file_exist_check_join_failed"))
        })?
        .map_err(|_| ServiceError::not_found(&crate::tr!("error.backup.file_not_found")))?;

        let db_url = self.config.database.url.clone();
        let kind = parse_db_kind(&db_url)?;
        // 文件大小校验也走"记录恢复日志"的统一出口：恢复失败必须留痕，
        // 否则运维只能从 oper_log 猜这次点的是哪份备份、为什么被拒。
        // b395：加密备份的恢复——密文文件先解密到**同目录临时明文文件**，恢复子进程
        // 消费临时文件；明文文件（无 SBEN1 魔数）直通零变化。b403：清理改由
        // TempPlainFileGuard 的 Drop 承担——成功 / 失败 / panic 展开一律删
        // （明文 dump 不得残留——at-rest 加密的整个意义就在此）。
        let encrypted_head = is_encrypted_backup_file(&file_path).await.map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
        })?;
        let (restore_source_path, _enc_tmp_guard) = if encrypted_head {
            let tmp = self.decrypt_backup_to_temp(&file_path).await?;
            (tmp.clone(), Some(TempPlainFileGuard::new(tmp)))
        } else {
            (file_path.clone(), None)
        };

        let result = match validate_backup_file_size(log.file_size, actual_size) {
            Ok(()) => {
                self.run_restore_process(kind, &db_url, &restore_source_path)
                    .await
            }
            Err(key) => Err(backup_size_error(key, log.file_size, actual_size)),
        };
        // 临时明文清理（b403）：restore 结束即显式 drop（保持既有删除时机，不等函数尾）；
        // 即使本行之前的代码 panic 展开，Drop 也会兜住
        drop(_enc_tmp_guard);

        let now = crate::common::datetime::now_naive();
        // 失败时保留**原始错误码**回给客户端：早前这里统一包成 internal(500)，
        // 于是"备份被截断/内容非法"这类 400 级可修正错误在界面上变成 500，
        // 运维只能看到一串 `ServiceError(code=400, ...)` 的字符串化消息。
        let (status, error_msg, failure) = match result {
            Ok(()) => ("success".to_string(), None, None),
            Err(e) => {
                let message = truncate_restore_error(&e.message);
                tracing::error!("恢复失败 (backup_id={}): {}", backup_id, message);
                let returned = ServiceError {
                    code: e.code,
                    message: message.clone(),
                    retry_after: e.retry_after,
                    source: e.source,
                };
                ("failed".to_string(), Some(message), Some(returned))
            }
        };

        // 记录恢复日志（独立记录，保留原备份记录不变）
        //
        // b476：整库已被覆写（`run_restore_process` 已完成）是**不可逆事实**，此时插入
        // 恢复日志失败**绝不能 `?` 返回 500**——界面会报"恢复失败"，运维据此再点一次恢复，
        // 对一个已生效的不可逆操作重复执行（数据被二次覆写）。故插入失败只 WARN 留痕、
        // 仍按恢复子进程的真实结局返回。与 `create_backup` 的"先占位行"范式同向：
        // 宁可少一条恢复记录，也不谎报恢复失败。
        let am = SysBackupLogActiveModel {
            file_name: Set(log.file_name.clone()),
            file_path: Set(log.file_path.clone()),
            // 恢复行此前记的是"被恢复备份的登记大小"（早期版本为 0），
            // 现统一记**本次实际读取的文件大小**：它与 decision 使用的元数据同源。
            file_size: Set(actual_size as i64),
            backup_type: Set("restore".to_string()),
            status: Set(status.clone()),
            error_msg: Set(error_msg.clone()),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        if let Err(e) = self.backup_repo.insert(am).await {
            tracing::error!(
                backup_id,
                error = %e,
                "恢复已完成但恢复日志写入失败：库已被覆写，本次恢复结局以子进程结果为准（勿因本条日志失败而重复恢复）"
            );
        }

        if let Some(err) = failure {
            return Err(err);
        }

        Ok(())
    }

    /// 执行恢复子进程
    ///
    /// 三种方言的可恢复性/原子性口径（b99 收口）：
    /// - **SQLite**：dump 是 SQL 文本，不能直接回放到非空库 ⇒ 临时库重建 + 校验
    ///   + Backup API 原子替换（见 [`restore_sqlite_from_dump`]）；
    /// - **PostgreSQL**：`--single-transaction` + `ON_ERROR_STOP=1` ⇒ 要么全生效、
    ///   要么全回滚（psql 默认遇错继续且退出码 0，会把半写记成成功）；
    /// - **MySQL**：`mysql` 客户端默认遇错中止，dump 自带 `DROP TABLE IF EXISTS`
    ///   （`mysqldump --add-drop-table` 默认开启）⇒ 可重放；输入流式喂入。
    async fn run_restore_process(
        &self,
        kind: DbKind,
        db_url: &str,
        file_path: &Path,
    ) -> Result<(), ServiceError> {
        let file_path_str = file_path.to_string_lossy().to_string();

        // MySQL 单独处理：需要通过 stdin 喂入 SQL 文件内容（避免 shell 重定向带来的命令注入）
        if kind == DbKind::Mysql {
            return self.run_mysql_restore(db_url, file_path).await;
        }

        let mut cmd = match kind {
            DbKind::Postgres => {
                let (host, port, user, pass, db) = parse_db_conn_info(db_url)?;
                let mut c = Command::new("psql");
                c.args(pg_restore_args(&host, &port, &user, &db, &file_path_str));
                c.env("PGPASSWORD", pass);
                c
            }
            DbKind::Mysql => {
                // P3 修复: 使用 i18n key 替代硬编码中文
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.mysql_restore_branch_unreachable"
                )));
            }
            DbKind::Sqlite => {
                let db_file = parse_sqlite_file_path(db_url)?;
                return restore_sqlite_from_dump(&db_file, file_path).await;
            }
        };

        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let child = cmd.spawn().map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.restore_process_start_failed"))
        })?;

        let output = tokio::time::timeout(
            Duration::from_secs(BACKUP_TIMEOUT_SECS),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| {
            ServiceError::internal(&crate::tr!(
                "error.backup.restore_process_timeout",
                secs = BACKUP_TIMEOUT_SECS
            ))
        })?
        .map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.restore_process_exec_failed"))
        })?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.restore_process_nonzero_exit",
                err = truncate_restore_error(&err)
            )));
        }
        Ok(())
    }

    /// MySQL 恢复子进程：把 dump 文件**流式**喂入 stdin。
    ///
    /// 安全设计（修复 C-1 命令注入）：
    /// - 不使用 `sh -c "mysql ... < file"` 拼接 shell 命令
    /// - 直接 `Command::new("mysql")` + 参数化传参，完全绕过 shell
    /// - SQL 文件内容通过 stdin pipe 传入，等价于 `< file` 重定向但无注入风险
    ///
    /// 内存口径（b99）：旧实现先 `std::fs::read` 整个 dump，注释却写着"分块写入，
    /// 避免一次性占用过多内存"——**与事实相反**，峰值等于文件大小。现改为
    /// `tokio::io::copy` 从文件读到 stdin，进程内存与 dump 大小无关。
    async fn run_mysql_restore(&self, db_url: &str, file_path: &Path) -> Result<(), ServiceError> {
        let (host, port, user, pass, db) = parse_db_conn_info(db_url)?;

        let mut cmd = Command::new("mysql");
        cmd.args(mysql_restore_args(&host, &port, &user, &db))
            // 安全：通过 MYSQL_PWD 环境变量传递密码，避免通过命令行参数泄漏到进程列表
            .env("MYSQL_PWD", &pass)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.restore_process_start_failed"))
        })?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            ServiceError::internal(&crate::tr!("error.backup.restore_process_start_failed"))
        })?;
        let mut file = tokio::fs::File::open(file_path).await.map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
        })?;

        // 写侧独立任务：子进程提前退出（SQL 错误）时 copy 会拿到 EPIPE，
        // 结论以子进程退出码为准；写侧错误只在"子进程成功但没读完"时上报。
        //
        // panic 隔离（AGENTS B.6）：写侧只做 IO，理论上不会 panic，但任务一旦 panic，
        // `JoinHandle` 只剩 `JoinError`（原因丢失）且"子进程还没读完"这一事实也会被
        // 误读成执行失败。用 catch_unwind 把 panic 收敛成一条 io 错误，与 EPIPE 同路。
        // 超时由上方的 `wait_with_output` 统一兜住，超时/异常时 `abort()` 掉本任务。
        let writer = tokio::spawn(async move {
            let copied = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async {
                let copied = tokio::io::copy(&mut file, &mut stdin).await;
                drop(stdin);
                copied
            }))
            .await;
            copied.unwrap_or_else(|_| Err(std::io::Error::other("mysql restore writer panicked")))
        });

        let waited = tokio::time::timeout(
            Duration::from_secs(BACKUP_TIMEOUT_SECS),
            child.wait_with_output(),
        )
        .await;
        let output = match waited {
            Err(_) => {
                writer.abort();
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.restore_process_timeout",
                    secs = BACKUP_TIMEOUT_SECS
                )));
            }
            Ok(Ok(output)) => output,
            Ok(Err(_)) => {
                writer.abort();
                return Err(ServiceError::internal(&crate::tr!(
                    "error.backup.restore_process_exec_failed"
                )));
            }
        };
        let copied = writer.await.map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.restore_process_exec_failed"))
        })?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.restore_process_nonzero_exit",
                err = truncate_restore_error(&err)
            )));
        }
        if copied.is_err() {
            // 子进程成功但 dump 没读完 ⇒ 数据不完整，不能记成功
            return Err(ServiceError::internal(&crate::tr!(
                "error.backup.read_backup_file_failed"
            )));
        }
        Ok(())
    }

    /// 分页查询备份日志（**租户自助只读**：`operator_tid != 0` 时结构性收窄）
    ///
    /// 批次 2（能力位 `backup.visibility`）：租户操作者**只能**看到本租户的
    /// `tenant_export` 数据包行——同时施加 `tenant_id = 自己` 与
    /// `backup_type = 'tenant_export'` 两道条件：
    /// - 前者防跨租户读取；
    /// - 后者防读到整库备份行（其 `file_name` / `file_path` / `file_size` 即宿主库元数据）。
    ///
    /// 平台操作者（`operator_tid == 0`）行为不变（全量 + 原有筛选条件）。
    pub async fn get_backup_log_page(
        &self,
        query: BackupLogQueryDto,
        operator_tid: i64,
    ) -> Result<(Vec<SysBackupLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_backup_log::Entity>(
                prop,
                BACKUP_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        let is_tenant = crate::common::tenant::tenant_scope(operator_tid).is_some();
        let (rows, total) = self
            .backup_repo
            .find_page_filtered(
                offset,
                limit,
                query.backup_type.as_deref(),
                query.status.as_deref(),
                begin,
                end,
                crate::common::tenant::tenant_scope(operator_tid),
                is_tenant,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 查询备份日志详情（**租户自助只读**：`operator_tid != 0` 时行级校验）
    ///
    /// 租户只能读取本租户的 `tenant_export` 行；其余一律 403（含"记录不存在"以外的
    /// 他租户行——不区分 404/403 会让租户可枚举 backup_id 的归属）。
    pub async fn get_backup_by_id(
        &self,
        backup_id: i64,
        operator_tid: i64,
    ) -> Result<SysBackupLogModel, ServiceError> {
        let model = self
            .backup_repo
            .find_by_id(backup_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.backup.record_not_found")))?;
        Self::ensure_backup_visible(&model, operator_tid)?;
        Ok(model)
    }

    /// 备份行的**租户可见性**守卫（纯函数，便于单测）
    ///
    /// - 平台操作者（`operator_tid == 0`）⇒ 放行；
    /// - 租户操作者 ⇒ 必须 `backup_type == 'tenant_export'` **且** `tenant_id == 自己`。
    pub(crate) fn ensure_backup_visible(
        model: &SysBackupLogModel,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if operator_tid == 0 {
            return Ok(());
        }
        if model.backup_type == BACKUP_TYPE_TENANT_EXPORT
            && crate::common::tenant::tenant_allowed(operator_tid, model.tenant_id)
        {
            return Ok(());
        }
        Err(ServiceError::forbidden(&crate::tr!(
            "error.backup.tenant_scope_denied"
        )))
    }

    /// 批量删除备份日志（批量查询 + 异步删除文件，避免 N+1 与阻塞 IO）
    pub async fn delete_backups(&self, ids: Vec<i64>) -> Result<(), ServiceError> {
        // 批量查询所有备份记录（避免循环内 N+1 查询）
        let logs = self.backup_repo.find_by_ids(&ids).await?;

        // b581：正在执行的备份/导出尚在写产物，删记录+删文件会让后台任务落终态时
        // 找不到行并把孤儿产物留在磁盘上；整批拒绝（全部不删），等任务收尾后重试。
        if logs.iter().any(|log| log.status == "running") {
            return Err(ServiceError::conflict(&crate::tr!(
                "error.backup.delete_running"
            )));
        }

        // 收集需要删除的原始文件路径（manual/auto/tenant_export 有落盘文件，
        // restore 类型只是恢复记录、无自有文件，不删）
        let mut raw_paths: Vec<PathBuf> = Vec::new();
        for log in &logs {
            if (log.backup_type == "manual"
                || log.backup_type == "auto"
                || log.backup_type == BACKUP_TYPE_TENANT_EXPORT)
                && !log.file_path.is_empty()
            {
                raw_paths.push(PathBuf::from(&log.file_path));
            }
        }

        // 在 spawn_blocking 中完成 canonicalize + 路径校验 + 删除，
        // 避免 canonicalize 同步 IO 阻塞 Tokio worker
        if !raw_paths.is_empty() {
            let backup_dir = PathBuf::from(BACKUP_DIR);
            tokio::task::spawn_blocking(move || {
                let dir_canonical = match backup_dir.canonicalize() {
                    Ok(p) => Some(p),
                    Err(e) => {
                        // 目录不可解析时**一个文件都删不掉**，而记录仍会被清理（见下方 delete_by_ids）
                        // ⇒ 必须留痕，否则磁盘上留下的是一批无人知晓的孤儿文件（b97）。
                        tracing::warn!(
                            error = %e,
                            "备份目录不可解析：本轮跳过全部文件删除（数据库记录仍会被清理）"
                        );
                        None
                    }
                };
                for path in &raw_paths {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("<非 UTF-8 文件名>");
                    // 二次校验路径在备份目录内（canonicalize 在阻塞线程中执行）
                    match path.canonicalize() {
                        Ok(canonical) => {
                            if !dir_canonical
                                .as_ref()
                                .is_some_and(|d| canonical.starts_with(d))
                            {
                                tracing::warn!(
                                    file = %name,
                                    "备份文件不在备份目录内，拒绝删除（记录仍会被清理）"
                                );
                            } else if let Err(e) = std::fs::remove_file(&canonical) {
                                tracing::warn!(file = %name, error = %e, "删除备份文件失败");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                file = %name,
                                error = %e,
                                "备份文件不存在或不可解析，跳过删除"
                            );
                        }
                    }
                }
            })
            .await
            .map_err(|_| {
                ServiceError::internal(&crate::tr!("error.backup.delete_file_task_failed"))
            })?;
        }

        self.backup_repo.delete_by_ids(ids).await?;
        Ok(())
    }

    /// 打开备份文件用于**流式下载**（返回文件句柄、实际大小、原始文件名）
    ///
    /// 批次 2：`operator_tid != 0`（租户操作者）时先做行级可见性校验——只能下载
    /// **本租户的 `tenant_export` 数据包**，整库备份（manual/auto/restore）一律 403。
    /// 请求层另需 `backup.visibility` 达 `full` 档（`view_only` 不放行下载面）。
    ///
    /// b99：返回句柄而不是 `Vec<u8>`——备份是整库快照（可达 GB 级），
    /// 旧实现每次下载都把整个文件读进内存再交给响应体，内存峰值等于文件大小。
    /// 与恢复同口径校验"非空 + 与登记大小一致"：把被截断的备份当成功件带走，
    /// 等于把唯一可用的恢复材料也弄没了。
    pub async fn open_backup_file(
        &self,
        backup_id: i64,
        operator_tid: i64,
    ) -> Result<OpenedBackupFile, ServiceError> {
        let log = self.get_backup_by_id(backup_id, operator_tid).await?;
        if log.status != "success" {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.backup.download_status_invalid"
            )));
        }
        let base_name = std::path::Path::new(&log.file_name)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.backup.filename_invalid_restore"))
            })?
            .to_string();
        let file_path = validate_backup_path(&base_name).await?;
        let meta = tokio::fs::metadata(&file_path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ServiceError::not_found(&crate::tr!("error.backup.file_not_found"))
            } else {
                ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
            }
        })?;
        let actual_size = meta.len();
        if let Err(key) = validate_backup_file_size(log.file_size, actual_size) {
            return Err(backup_size_error(key, log.file_size, actual_size));
        }

        // b395：加密备份的下载走解密通道（管理员拿到的是**可用明文 dump**，与既有
        // 下载语义一致——"下载备份 = 拿到数据"）；密文本体在服务器盘上保持加密
        // （at-rest 目标由磁盘侧达成）。未加密备份直通流式（零行为变化）。
        // b404：解密产物**落同目录临时明文文件再流式**——旧通道整读密文 + 整块解密
        // + 响应体三份拷贝，3.3GB dump 的 RSS 峰值 ≈ 3×文件大小（resource_gate 2
        // permits 下并发两路就是 20GB），把 b99 的流式修复整块绕过。临时明文的
        // 生命周期与 restore 同语义（消费完即删；进程被杀由启动期清扫兜底），
        // guard 随 OpenedBackupFile 返回、处理器 move 进响应流 state。
        let encrypted_head = is_encrypted_backup_file(&file_path).await.map_err(|_| {
            ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
        })?;
        let (file, plain_tmp, size) = if encrypted_head {
            let tmp = self.decrypt_backup_to_temp(&file_path).await?;
            let plain_meta = tokio::fs::metadata(&tmp).await.map_err(|_| {
                ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
            })?;
            let plain_size = plain_meta.len();
            let fh = tokio::fs::File::open(&tmp).await.map_err(|_| {
                ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
            })?;
            (Some(fh), Some(TempPlainFileGuard::new(tmp)), plain_size)
        } else {
            (
                Some(tokio::fs::File::open(&file_path).await.map_err(|_| {
                    ServiceError::internal(&crate::tr!("error.backup.read_backup_file_failed"))
                })?),
                None,
                actual_size,
            )
        };
        Ok(OpenedBackupFile {
            file,
            plain_tmp,
            size,
            file_name: log.file_name,
            tenant_id: log.tenant_id,
            backup_type: log.backup_type,
        })
    }
}

#[cfg(test)]
mod tenant_visibility_tests {
    use super::*;

    /// 构造一条仅用于可见性判定的备份行（不需要真实文件）
    fn row(tenant_id: i64, backup_type: &str) -> SysBackupLogModel {
        SysBackupLogModel {
            tenant_id,
            backup_id: 1,
            file_name: "x.sql".to_string(),
            file_path: "/tmp/x.sql".to_string(),
            file_size: 1,
            backup_type: backup_type.to_string(),
            status: "success".to_string(),
            error_msg: None,
            create_by: None,
            create_time: None,
        }
    }

    /// 批次 2 回归锁：租户只能读**本租户的 tenant_export**，整库备份与他租户行一律 403
    ///
    /// 可证伪性：若删掉 `backup_type == BACKUP_TYPE_TENANT_EXPORT` 这一半条件，
    /// "租户读自己的整库备份"断言会从 Err(403) 变成 Ok ⇒ 变红（那等于把宿主库元数据
    /// 与整库文件下载面下放给租户）。
    #[test]
    fn test_ensure_backup_visible_tenant_scope() {
        const TID: i64 = 9100;
        // 平台操作者：全量放行
        for bt in ["manual", "auto", BACKUP_TYPE_TENANT_EXPORT, "restore"] {
            assert!(
                SysBackupService::ensure_backup_visible(&row(TID, bt), 0).is_ok(),
                "平台操作者应可读 {bt} 行"
            );
        }
        // 租户操作者：只有本租户的 tenant_export 可读
        assert!(
            SysBackupService::ensure_backup_visible(&row(TID, BACKUP_TYPE_TENANT_EXPORT), TID)
                .is_ok(),
            "租户应可读本租户的数据包导出行"
        );
        for bt in ["manual", "auto", "restore"] {
            let err = SysBackupService::ensure_backup_visible(&row(TID, bt), TID)
                .expect_err("租户不得读整库/恢复类备份行");
            assert_eq!(err.code, 403, "{bt} 应 403，实际 {err:?}");
        }
        // 跨租户：他租户的 tenant_export 亦不可读
        let err =
            SysBackupService::ensure_backup_visible(&row(TID + 1, BACKUP_TYPE_TENANT_EXPORT), TID)
                .expect_err("租户不得读他租户的数据包行");
        assert_eq!(err.code, 403);
        // 平台租户行（tenant_id = 0）对租户同样不可见
        let err = SysBackupService::ensure_backup_visible(&row(0, BACKUP_TYPE_TENANT_EXPORT), TID)
            .expect_err("租户不得读平台租户的数据包行");
        assert_eq!(err.code, 403);
    }
}

#[cfg(test)]
mod backup_restore_contract_tests {
    use super::*;

    /// PG 备份必须自带 DROP：否则新备份无法恢复到既有库（b99 实证 SQLite 同族缺陷）。
    #[test]
    fn pg_dump_args_make_backup_restorable_on_non_empty_db() {
        let args = pg_dump_args("db", "5432", "u", "app", "/b/x.sql");
        assert!(args.contains(&"--clean".to_string()), "必须带 --clean");
        assert!(
            args.contains(&"--if-exists".to_string()),
            "必须带 --if-exists"
        );
        assert_eq!(
            args[args.len() - 2..],
            ["--file".to_string(), "/b/x.sql".to_string()],
            "文件参数必须成对且位置不变"
        );
    }

    /// psql 默认遇错继续执行且退出码 0 ⇒ 旧实现会把半写记成成功。
    #[test]
    fn pg_restore_args_are_atomic_and_fail_closed() {
        let args = pg_restore_args("db", "5432", "u", "app", "/b/x.sql");
        assert!(
            args.contains(&"--single-transaction".to_string()),
            "恢复必须整份一个事务"
        );
        assert!(
            args.contains(&"--set=ON_ERROR_STOP=1".to_string()),
            "首个错误必须中止并返回非零"
        );
    }

    /// MySQL 备份/恢复两端字符集必须同源，且 dump 必须能重放（DROP + CREATE）。
    #[test]
    fn mysql_args_align_charset_and_are_replayable() {
        let dump = mysqldump_args("db", "3306", "u", "app", "/b/x.sql");
        assert!(dump.contains(&"--add-drop-table".to_string()));
        assert!(dump.contains(&"--default-character-set=utf8mb4".to_string()));
        // b538：显式 TCP 协议，避免 --host=localhost 被客户端改走 Unix socket
        assert!(dump.contains(&"--protocol=TCP".to_string()));
        // 选项必须在库名之前，防止库名后的 --result-file 被当成表名
        let result_file_at = dump
            .iter()
            .position(|a| a == "--result-file")
            .expect("dump 必须带 --result-file");
        let db_at = dump
            .iter()
            .position(|a| a == "app")
            .expect("dump 必须包含库名");
        assert!(
            result_file_at + 1 < db_at,
            "MySQL 选项必须在库名之前：{dump:?}"
        );
        let restore = mysql_restore_args("db", "3306", "u", "app");
        assert!(
            restore.contains(&"--default-character-set=utf8mb4".to_string()),
            "恢复侧漏掉字符集 ⇒ 中文静默乱码"
        );
        assert!(
            restore.contains(&"--protocol=TCP".to_string()),
            "恢复侧必须与备份侧同样走 TCP"
        );
        assert_eq!(restore.last().map(String::as_str), Some("app"));
    }

    /// b538：真实 DATABASE_URL 形态必须完整解析（查询参数隔离、百分号解码、
    /// IPv6 主机去方括号、缺省端口回落方言默认值），非法串提前拒绝。
    #[test]
    fn db_conn_info_parses_percent_query_ipv6_and_default_ports() {
        let (host, port, user, pass, db) = parse_db_conn_info(
            "postgres://app:p%40ss%3Aw%2Frd@[2001:db8::1]:6543/stepby%2Ddb?sslmode=require",
        )
        .expect("合法 PG URL 必须可解析");
        assert_eq!(host, "2001:db8::1", "IPv6 主机必须去掉方括号交给 --host");
        assert_eq!(port, "6543");
        assert_eq!(user, "app");
        assert_eq!(pass, "p@ss:w/rd", "密码百分号编码必须解码后再进 PGPASSWORD");
        assert_eq!(db, "stepby-db", "查询参数不得混入库名");

        let (host, port, user, pass, db) =
            parse_db_conn_info("postgresql://app@db.internal/stepby?sslmode=require")
                .expect("缺省端口的 PG URL 必须回落 5432");
        assert_eq!(
            (host.as_str(), port.as_str(), user.as_str()),
            ("db.internal", "5432", "app")
        );
        assert_eq!(pass, "");
        assert_eq!(db, "stepby");

        let (host, port, user, pass, db) =
            parse_db_conn_info("mysql://root:pw@[::1]/app?charset=utf8mb4")
                .expect("缺省端口的 IPv6 MySQL URL 必须可解析");
        assert_eq!(
            (
                host.as_str(),
                port.as_str(),
                user.as_str(),
                pass.as_str(),
                db.as_str()
            ),
            ("::1", "3306", "root", "pw", "app")
        );

        // 缺 host / 空库名 / 端口 0 / 非 PG/MySQL scheme 一律提前拒绝
        assert!(parse_db_conn_info("postgres:///stepby").is_err());
        assert!(parse_db_conn_info("postgres://app@db.internal/").is_err());
        assert!(parse_db_conn_info("postgres://app@db.internal:0/stepby").is_err());
        assert!(parse_db_conn_info("redis://app@db.internal:6379/0").is_err());
    }

    #[test]
    fn db_kind_and_sqlite_path_accept_case_insensitive_scheme() {
        assert_eq!(
            parse_db_kind("POSTGRESQL://u:p@h/db").unwrap(),
            DbKind::Postgres
        );
        assert_eq!(parse_db_kind("  MySQL://u:p@h/db ").unwrap(), DbKind::Mysql);
        assert_eq!(
            parse_db_kind("SQLITE://./data/stepby.db?mode=rwc").unwrap(),
            DbKind::Sqlite
        );
        assert_eq!(
            parse_sqlite_file_path("SQLITE://./data/stepby.db?mode=rwc").unwrap(),
            PathBuf::from("./data/stepby.db")
        );
        assert_eq!(
            parse_sqlite_file_path("sqlite:./data/stepby.db?mode=rwc").unwrap(),
            PathBuf::from("./data/stepby.db")
        );
    }

    #[test]
    fn backup_size_guard_rejects_empty_and_mismatch() {
        assert_eq!(
            validate_backup_file_size(100, 0),
            Err("error.backup.dump_empty")
        );
        assert_eq!(
            validate_backup_file_size(100, 99),
            Err("error.backup.dump_size_mismatch")
        );
        assert_eq!(
            validate_backup_file_size(100, 101),
            Err("error.backup.dump_size_mismatch")
        );
        assert_eq!(validate_backup_file_size(100, 100), Ok(()));
        // 历史行没有登记大小（0）时只判空文件，不误杀
        assert_eq!(validate_backup_file_size(0, 5), Ok(()));
    }

    #[test]
    fn restore_error_truncation_is_char_safe() {
        let long: String = "错".repeat(RESTORE_ERROR_MAX_CHARS + 10);
        let out = truncate_restore_error(&long);
        // b417：上限是**列宽**（`VARCHAR(1000)`），省略号必须计入——改造前这里断言
        // `MAX + 1`，于是"钳制"自身就比列宽多一个字符，在 MySQL 严格模式/PG 上照样
        // 1406 / value too long。判据从"截到上限再补省略号"改成"结果恒 ≤ 上限"。
        assert_eq!(out.chars().count(), RESTORE_ERROR_MAX_CHARS);
        assert!(out.ends_with('…'));
        assert_eq!(RESTORE_ERROR_MAX_CHARS, 1000, "必须等于列宽");
        let short = "普通错误";
        assert_eq!(truncate_restore_error(short), short);
        // 多字节安全：不得在 UTF-8 中间切断（截断结果必须可正常转回字符串）
        assert!(out.chars().all(|c| c == '错' || c == '…'));
    }

    #[test]
    fn sqlite_dot_arg_quotes_paths_with_spaces_and_quotes() {
        assert_eq!(
            sqlite_dot_arg(Path::new("C:/data/stepby.db")).unwrap(),
            "\"C:/data/stepby.db\""
        );
        assert_eq!(
            sqlite_dot_arg(Path::new("D:/a b/c.db")).unwrap(),
            "\"D:/a b/c.db\""
        );
        // 含单引号：双引号包裹可保留单引号
        assert_eq!(
            sqlite_dot_arg(Path::new("D:/o'brien/db")).unwrap(),
            "\"D:/o'brien/db\""
        );
        // 含双引号：改用单引号
        assert_eq!(
            sqlite_dot_arg(Path::new("D:/a\"b/db")).unwrap(),
            "'D:/a\"b/db'"
        );
        // Windows 反斜杠必须归一为正斜杠：点命令解析器会在引号内把 `\` 当转义，
        // `"C:\Users\..."` 会被读成 `C:Users...` 并静默写到别处（b99 实证）。
        #[cfg(windows)]
        assert_eq!(
            sqlite_dot_arg(Path::new(r"D:\data\stepby.db")).unwrap(),
            "\"D:/data/stepby.db\""
        );
        // 两种引号同时出现：拒绝而不是拼一个可疑命令
        assert!(sqlite_dot_arg(Path::new("D:/a'b\"c/db")).is_err());
    }

    /// b284：租户数据包必须**先登记 running 再落盘**，失败路径要清理半份产物
    ///
    /// 判据顺序不能反：先写文件后登记，登记失败即留下含整租户数据（含口令摘要）
    /// 且无审计行的孤儿文件，永不被轮转；反过来多一条 running 行可由
    /// `reconcile_interrupted_backups` 收敛。
    #[test]
    fn tenant_export_registers_before_writing_file() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let start = prod
            .find("pub async fn export_tenant_package(")
            .expect("export_tenant_package 必须存在");
        let rest = &prod[start..];
        let end = rest
            .find("/// 执行备份子进程")
            .expect("export_tenant_package 结束锚点必须存在");
        let body = &rest[..end];

        let insert_at = body
            .find("self.backup_repo.insert(am)")
            .expect("必须先登记备份日志");
        let write_at = body
            .find("write_atomic_private(&file_path_for_write")
            .expect("必须经私有档写文件（b402：0600）");
        assert!(
            insert_at < write_at,
            "登记必须先于落盘（顺序反了会留下无审计行的整租户数据文件）"
        );
        assert!(
            body.contains("status: Set(\"running\".to_string())"),
            "预登记行必须是 running（success 会让巡检以为已完成）"
        );
        assert!(
            body.contains("remove_partial_backup(&file_path)"),
            "写盘失败必须清理半份产物"
        );
        assert!(
            body.contains("finalize_running_log(") && body.contains("\"success\""),
            "成功后必须经状态 CAS 把登记行推进到 success（否则永远是 running）"
        );
    }

    /// 失败路径的半份产物清理必须是**上层唯一出口**（b263）：
    /// 子进程 spawn/timeout/wait 失败时 `?` 直接返回，文件已 create 却可能残留；
    /// 把清理收敛到 create_backup 的 `status == "failed"` 一处，新增任何 Err 路径
    /// 都自动覆盖。散落在子进程层的清理副本会随新分支再次漏网，故结构上禁掉。
    #[test]
    fn partial_backup_cleanup_is_single_sourced_at_failed_status() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // ① 唯一出口存在：status=failed ⇒ 清理恰好一次（在 create_backup 段内）
        let create_start = prod
            .find("pub async fn create_backup(")
            .expect("create_backup 必须存在");
        // 锚点必须是**下一个函数的签名**：b284 起 `export_tenant_package` 也有自己的
        // 半份产物清理（写盘失败），用更远的锚点会把两处一起计数而误判"散落副本"。
        let create_end = prod
            .find("pub async fn export_tenant_package(")
            .expect("create_backup 结束锚点必须存在");
        let create_body = &prod[create_start..create_end];
        assert!(
            create_body.contains("if status == \"failed\""),
            "必须有 status=failed 的唯一清理出口"
        );
        let cleanup_in_create = create_body
            .matches("remove_partial_backup(&file_path)")
            .count();
        assert_eq!(
            cleanup_in_create, 1,
            "create_backup 内清理必须恰好一处，实际 {cleanup_in_create}（散落副本会漏网）"
        );
        // b475：产物状态未知（metadata 读取失败）时必须豁免清理——判据 = 清理出口
        // 的 `if` 条件必须带 `!keep_unknown_product`。删掉豁免会重演
        // "spawn_blocking 一次读失败 ⇒ file_size 折 0 ⇒ 误删完整备份"。
        assert!(
            create_body.contains("!keep_unknown_product"),
            "status=failed 清理出口必须豁免『产物状态未知』（b475：metadata 失败不得删可能完整的备份）"
        );
        assert!(
            create_body.contains("ProductSize::Measured(0)"),
            "空产物判定必须以『确实读到 size==0』为前提（metadata 未知不得折成 0 判空）"
        );

        // ② 子进程层不得再有清理副本（否则两套口径漂移）
        let proc_start = prod
            .find("async fn run_backup_process(")
            .expect("run_backup_process 必须存在");
        let proc_end = prod
            .find("/// 恢复数据库备份")
            .expect("run_backup_process 结束锚点必须存在");
        assert!(proc_end > proc_start, "锚点顺序必须正确");
        let proc_body = &prod[proc_start..proc_end];
        assert_eq!(
            proc_body.matches("remove_partial_backup(").count(),
            0,
            "子进程层不得自行清理——清理责任全收口在 create_backup 失败出口"
        );

        // ③ 三条易漏的 `?` 早退路径仍在（防止有人误删子进程而让守卫空转）
        assert!(
            proc_body.contains(".spawn()") && proc_body.contains(".await"),
            "子进程执行链必须仍在"
        );
    }

    /// b395 形状锁：备份 at-rest 加密的三处接线 + 配置契约。
    ///
    /// 判的是**结构面**（函数存在、调用点在位、顺序正确），行为面由 crypto_tests 的
    /// 二进制 roundtrip 族 + 本锁共同覆盖。任何一处被拆（加密钩子挪到产物校验之前、
    /// 解密通道从 restore/download 消失、密钥强度校验被删）都立即红。
    #[test]
    fn b395_backup_encryption_wiring_is_complete() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // ① create 侧：加密钩子必须在"产物非空判定"分支内（只对成功的 dump 加密），
        //    且失败必须转成 result 的 Err（归入 failed 清理唯一出口）
        let create_start = prod
            .find("pub async fn create_backup(")
            .expect("create_backup 必须存在");
        let create_body_start = &prod[create_start..];
        let create_end = create_body_start
            .find("成功备份后自动轮转")
            .expect("create_backup 结束锚点必须存在");
        let create_body = &create_body_start[..create_end];
        assert!(
            create_body.contains("encrypt_backup_file_if_enabled(&file_path)"),
            "create_backup 必须调用加密钩子（能力位实现点）"
        );
        assert!(
            create_body.contains("Some(self.encrypt_backup_file_if_enabled"),
            "加密钩子必须在 Ok 且产物非空的分支内（空产物/失败产物不得加密）"
        );
        assert!(
            create_body.contains("ServiceError::internal(&e.to_string())"),
            "加密失败必须转成 result 的 Err（fail-closed：要求加密而产物未加密 = 静默降级）"
        );

        // ② restore 侧：魔数判定 → 解密临时文件 → 恢复 → 双路清理
        let restore_start = prod
            .find("pub async fn restore_backup(")
            .expect("restore_backup 必须存在");
        let restore_body = &prod[restore_start..];
        let restore_end = restore_body
            .find("pub async fn get_backup_log_page(")
            .expect("restore_backup 结束锚点必须存在");
        let restore = &restore_body[..restore_end];
        let dec_at = restore
            .find("is_encrypted_backup_file(&file_path)")
            .expect("restore 必须先判定加密魔数");
        let restore_at = restore
            .find("run_restore_process(kind, &db_url, &restore_source_path)")
            .expect("restore 必须消费解密产物路径");
        // b403：清理腿由 TempPlainFileGuard 承担（Drop 兜 panic 展开），
        // restore 结束处显式 drop 保持既有删除时机
        let cleanup_at = restore
            .find("drop(_enc_tmp_guard)")
            .expect("临时明文必须在恢复后经 TempPlainFileGuard 删除");
        assert!(
            restore.contains("TempPlainFileGuard::new(tmp)"),
            "解密产物必须包进 TempPlainFileGuard（裸 Option<PathBuf> 兜不住 panic 展开）"
        );
        assert!(
            dec_at < restore_at && restore_at < cleanup_at,
            "restore 链序必须为：魔数判定 → 解密 → 恢复 → 临时明文清理（明文残留 = at-rest 加密失效）"
        );

        // ③ download 侧：b404 起解密产物落临时明文文件再流式（内存单帧通道废弃）——
        //    旧 `plaintext: Option<Vec<u8>>` 复活即红
        assert!(
            !prod.contains("pub plaintext: Option<Vec<u8>>"),
            "加密下载的整块内存解密通道必须绝迹（3.3GB dump 的 RSS 峰值 ≈ 3×文件大小）"
        );
        assert!(
            prod.contains("pub plain_tmp: Option<TempPlainFileGuard>"),
            "OpenedBackupFile 必须带临时明文守卫通道（guard 随响应流 state 活到 body 终结）"
        );
        assert!(
            prod.contains("decrypt_bytes_with_previous(blob, &key, &key_prev)"),
            "解密必须复用 k0/k1 双密钥解密入口（restore 与 download 同源），且 blob 必须 move 进去（b404 原地解密 = 峰值 1×）"
        );

        // ④ 配置契约：settings.rs 的 validate_secrets 必须校验密钥强度（fail-closed）
        let settings_src = include_str!("../config/settings.rs");
        let settings_prod = settings_src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(settings_src);
        // b478：判据从"钉某个字面量"改为"钉**调用形态**"。
        //
        // 原判据查 `backup.encryption == "aes256gcm"` 这个裸字符串比较。本轮把那种
        // 比较**换掉了**（它正是缺陷：任何拼写差异都静默落进 off 分支 ⇒ 明文落盘）。
        // 若判据仍钉旧字面量，就等于要求代码保留缺陷形态才能通过——这正是本仓
        // 反复强调的"判据钉得太具体，修复反而判红"。
        //
        // 现在守两件**真正**的事：
        //   ① `validate_secrets` 必须走枚举解析（`BackupEncryption::parse`），
        //      即"每种取值都被显式分类"，而不是与某个字面量比较；
        //   ② 解析的 None 分支必须拒绝启动（`bail!`），否则非法值被当成 off。
        // 判 `parse(` 的**调用形态**（带括号）而不是裸名：裸名会被注释/文档满足。
        assert!(
            settings_prod.contains("BackupEncryption::parse("),
            "备份加密模式必须经 BackupEncryption::parse 分类（裸字符串比较会把拼写差异静默当成 off ⇒ 明文落盘）"
        );
        assert!(
            settings_prod.contains("encryption 取值非法"),
            "非法加密模式必须在启动期拒绝（validate_secrets 的 None 分支必须 bail）"
        );
        assert!(
            settings_prod.contains("pub backup: BackupConfig"),
            "Settings 必须挂 backup 配置段"
        );
    }
    /// b402：备份产物的落盘必须**全部**走私有档助手（Unix 0600 / 目录 0700）。
    ///
    /// 判据：本文件生产段内不得再出现裸 `std::fs::write(` / `tokio::fs::write(` /
    /// `File::create(`——新增写点必须进 `atomic_write::write_atomic_private(_async)`，
    /// 否则 umask 022 默认 0644 会把全库 dump 交给所有本地用户。
    /// 采集面是整份 `include_str!` 的生产视图（剥注释 + 字符串保留）：
    /// 字面量计数在夹具与真实文件上同源，`mod tests` 内的引用不算（剥除）。
    #[test]
    fn backup_writes_all_go_through_private_file_writer() {
        use crate::common::prod_scan::{self, Comments, Scan};
        let cfg = Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[],
            ..Default::default()
        };
        let file = prod_scan::prod_file("src/service/sys_backup_service.rs", &cfg);
        assert!(
            !file.lines.is_empty(),
            "采集面塌了：sys_backup_service.rs 一行都没扫到"
        );
        let view = file.text();
        for banned in ["std::fs::write(", "tokio::fs::write(", "File::create("] {
            let n = view.matches(banned).count();
            assert_eq!(
                n, 0,
                "备份服务生产段出现裸写盘 `{banned}`（{n} 处）——必须走 atomic_write 私有档助手"
            );
        }
        // 助手必须在场（三个写点 + 目录），采集面塌成"全删光"时这里先红
        for needle in [
            "write_atomic_private_async(&tmp_path",
            "write_atomic_private(&file_path_for_write",
            "create_private_file(&out)",
            "create_private_file(file_path)",
            "ensure_private_dir(dir)",
        ] {
            assert!(view.contains(needle), "私有档接线缺失：{needle}");
        }
        // b589：目录权限收敛不得被 `.exists()` 前置判断跳过（既有 0755 目录也要收敛）；
        // 生产段也不得用 `.display()` 直接输出含部署目录的路径。
        assert!(
            !view.contains(".exists()"),
            "备份服务生产段不得用 exists 前置判断（目录收紧/竞态）"
        );
        assert!(
            !view.contains(".display()"),
            "备份服务生产段日志不得直接输出完整路径"
        );
        let dir_fn = crate::common::prod_scan::fn_body(
            include_str!("sys_backup_service.rs"),
            "fn ensure_backup_dir()",
        )
        .expect("ensure_backup_dir 函数体必须可定位");
        assert!(
            dir_fn.contains("ensure_backup_dir_at(&dir)"),
            "ensure_backup_dir 必须无条件委托权限收紧 helper"
        );
        assert!(
            view.matches("file_name_of(").count() >= 3,
            "临时明文告警/加密日志/磁盘余量告警都必须只输出文件名"
        );
    }

    /// b589：ensure_backup_dir_at 对既有目录必须幂等收紧（Unix 0755→0700），
    /// 对不存在嵌套目录必须创建成功。
    #[test]
    fn b589_ensure_backup_dir_at_creates_and_tightens_existing_dir() {
        let base = std::env::temp_dir().join(format!(
            "stepby_b589_backup_dir_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let nested = base.join("nested");
        ensure_backup_dir_at(&nested).expect("不存在目录必须创建成功");
        assert!(nested.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755))
                .expect("预置 0755 失败");
            ensure_backup_dir_at(&nested).expect("既有目录权限收紧必须成功");
            let mode = std::fs::metadata(&nested)
                .expect("读目录元信息")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o700,
                "既有 0755 备份目录必须收敛为 0700，实际 {mode:o}"
            );
        }

        ensure_backup_dir_at(&nested).expect("重复调用必须幂等成功");
        std::fs::remove_dir_all(&base).ok();
    }

    // ==================== b403：孤儿临时文件双防线 ====================

    /// 把 `path` 的 mtime 显式设为 `t`（std 1.75+ 的 `File::set_modified`，
    /// 与 upload_chunk 的 b324 夹具同法）。
    fn set_mtime_b403(path: &std::path::Path, t: std::time::SystemTime) {
        let f = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("打开夹具文件失败");
        f.set_modified(t).expect("设置 mtime 失败");
    }

    /// Drop 守卫的两条行为判据：作用域结束必删；文件已不存在不 panic。
    #[test]
    fn temp_plain_guard_deletes_file_on_drop_and_tolerates_missing() {
        let dir =
            std::env::temp_dir().join(format!("b403_guard_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("建夹具目录失败");
        let p = dir.join("plain_dump.txt");
        std::fs::write(&p, b"plaintext-dump").expect("建夹具文件失败");
        {
            let _g = TempPlainFileGuard::new(p.clone());
            assert!(p.exists(), "守卫存续期内文件必须在");
        }
        assert!(!p.exists(), "Drop 必须删除明文临时文件");
        // NotFound 臂：目标状态已达成，不得 panic
        drop(TempPlainFileGuard::new(dir.join("no_such_file")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 形状判定与三个生成点一一对应：命中三孤儿形状；正常备份名零命中。
    #[test]
    fn backup_tmp_orphan_shape_judgement_matches_generation_points() {
        // 命中面：三孤儿形状
        assert!(is_backup_tmp_orphan_shape("20261130_abcd1234.enc_tmp"));
        assert!(is_backup_tmp_orphan_shape(".enc_tmp_9f8e7d6c5b4a.plain"));
        assert!(is_backup_tmp_orphan_shape(".avatar.123.456.tmp"));
        // 误删面：正常备份 / 租户包 / 加密备份（加密是原地替换，文件名不带 .enc）
        assert!(!is_backup_tmp_orphan_shape("20261130_abcd1234.sql"));
        assert!(!is_backup_tmp_orphan_shape("20261130_abcd1234.db"));
        assert!(!is_backup_tmp_orphan_shape("20261130_abcd1234.json"));
        // 名字里含片段但形状不合：不命中
        assert!(!is_backup_tmp_orphan_shape("20261130_enc_tmp_abcd.sql"));
        assert!(!is_backup_tmp_orphan_shape(".enc_tmp_not_plain.txt"));
        assert!(!is_backup_tmp_orphan_shape("backup_20261130.tmp.bak"));
    }

    /// 清扫行为：超龄三形状必删；正常备份文件（即便 mtime 更老）零误删；幂等。
    #[test]
    fn backup_tmp_sweep_deletes_stale_orphans_and_never_touches_real_backups() {
        let dir =
            std::env::temp_dir().join(format!("b403_sweep_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("建夹具目录失败");
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);

        let mk = |name: &str| -> std::path::PathBuf {
            let p = dir.join(name);
            std::fs::write(&p, b"x").expect("建夹具文件失败");
            p
        };
        // 超龄孤儿：三种形状
        let orphans = [
            mk("20261130_deadbeef.enc_tmp"),
            mk(".enc_tmp_0123456789abcdef.plain"),
            mk(".sql.1.2.tmp"),
        ];
        for p in &orphans {
            set_mtime_b403(p, two_hours_ago);
        }
        // 真实备份：更老也不会被碰（形状不符）
        let real = [
            mk("20250101_1111.sql"),
            mk("20250101_2222.db"),
            mk("20250101_3333.json"),
        ];
        for p in &real {
            set_mtime_b403(
                p,
                two_hours_ago - std::time::Duration::from_secs(86400 * 365),
            );
        }

        let first =
            sweep_stale_backup_tmp_files_blocking(&dir, backup_tmp_orphan_stale_after_secs())
                .expect("清扫失败");
        assert_eq!(first.candidates, 3, "只有三孤儿形状命中");
        assert_eq!(first.deleted, 3, "超龄孤儿必须全删");
        assert_eq!(first.kept_fresh, 0);
        assert_eq!(first.mtime_unknown, 0);
        assert_eq!(first.delete_failed, 0);
        for p in &orphans {
            assert!(!p.exists(), "超龄孤儿必须消失: {}", p.display());
        }
        for p in &real {
            assert!(p.exists(), "真实备份零误删: {}", p.display());
        }

        // 幂等：清完再跑零命中
        let second =
            sweep_stale_backup_tmp_files_blocking(&dir, backup_tmp_orphan_stale_after_secs())
                .expect("二次清扫失败");
        assert_eq!(second.candidates, 0, "清扫必须幂等");
        assert_eq!(second.deleted, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 阈值方向判据：age 恰等于窗口不删（"到了"不算"超了"，与 b324 上传区同口径）；
    /// 窗口内的新鲜孤儿必留（可能是另一副本的合法在途文件）。
    ///
    /// 方向判据直驱纯决策函数（mtime 与判定共用同一 `now`，无时钟流逝竞态）；
    /// 集成路径只验"窗口内必留"（30s ≪ 660s，时钟差无法翻转）。
    #[test]
    fn backup_tmp_sweep_keeps_fresh_orphans_and_respects_threshold_direction() {
        let dir =
            std::env::temp_dir().join(format!("b403_fresh_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("建夹具目录失败");
        let stale_after = backup_tmp_orphan_stale_after_secs(); // 660s
        let now = std::time::SystemTime::now();

        // 窗口内（新鲜）：走真实 sweep，必留
        let fresh = dir.join(".enc_tmp_freshwindow.plain");
        std::fs::write(&fresh, b"x").expect("建夹具文件失败");
        set_mtime_b403(&fresh, now - std::time::Duration::from_secs(30));

        let out = sweep_stale_backup_tmp_files_blocking(&dir, stale_after).expect("清扫失败");
        assert_eq!(out.candidates, 1);
        assert_eq!(out.kept_fresh, 1, "窗口内的孤儿必须留");
        assert_eq!(out.deleted, 0);
        assert!(fresh.exists(), "必留文件必须原样在");

        // 方向判据：直驱纯决策函数，mtime 与 now 同源 ⇒ age 恰等于阈值
        let boundary = dir.join("boundary.enc_tmp");
        std::fs::write(&boundary, b"x").expect("建夹具文件失败");
        set_mtime_b403(
            &boundary,
            now - std::time::Duration::from_secs(stale_after as u64),
        );
        assert_eq!(
            process_backup_tmp_candidate(&boundary, stale_after, now),
            BackupTmpCandidateOutcome::KeepFresh,
            "age 恰等于阈值必须不删（方向判据：到了不算超了）"
        );
        // 超阈 1 秒即翻转为删
        let over = dir.join("over.enc_tmp");
        std::fs::write(&over, b"x").expect("建夹具文件失败");
        set_mtime_b403(
            &over,
            now - std::time::Duration::from_secs(stale_after as u64 + 1),
        );
        assert_eq!(
            process_backup_tmp_candidate(&over, stale_after, now),
            BackupTmpCandidateOutcome::Delete,
            "age 超阈 1 秒必须判删"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// mtime_unknown 归因：元数据读不出的候选不删、不猜时刻（b324 同判据）。
    #[test]
    fn backup_tmp_sweep_counts_mtime_unknown_for_unreadable_candidate() {
        let missing = std::env::temp_dir().join(format!(
            "b403_no_such_{}.enc_tmp",
            uuid::Uuid::new_v4().simple()
        ));
        assert_eq!(
            process_backup_tmp_candidate(
                &missing,
                backup_tmp_orphan_stale_after_secs(),
                std::time::SystemTime::now()
            ),
            BackupTmpCandidateOutcome::MtimeUnknown,
            "元数据读不出的候选必须归因 mtime_unknown"
        );
    }

    /// b403 形状锁：孤儿形状的生成点与清扫判据一一对应；restore 清理腿必须由
    /// Drop 守卫承担（裸 async 清理腿绝迹）；启动挂点必须在 initialize。
    ///
    /// 判据面是整份 `include_str!` 的生产视图：任何一腿被删（新孤儿形状不进
    /// 判据 / restore 退回裸清理 / 启动挂点被摘）都立即红。
    #[test]
    fn backup_tmp_orphan_shapes_cover_all_generation_points() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // 三个生成点在位（判据与生成点一一对应的左边）
        assert!(
            prod.contains("with_extension(\"enc_tmp\")"),
            "加密中间件生成点（with_extension）缺失"
        );
        assert!(
            prod.contains("format!(\".enc_tmp_"),
            "恢复明文生成点（UUID 命名）缺失"
        );
        assert!(
            prod.contains("write_atomic_private_async(&tmp_path"),
            "私有档写点缺失（其隐藏 .tmp 中间件也是清扫对象）"
        );

        // 清扫判据三腿并存（删腿即红：新形状残留无人捡）
        for needle in [
            "file_name.ends_with(\".enc_tmp\")",
            "file_name.starts_with(\".enc_tmp_\") && file_name.ends_with(\".plain\")",
            "file_name.ends_with(\".tmp\")",
        ] {
            assert!(prod.contains(needle), "清扫判据缺腿：{needle}");
        }

        // restore 清理腿：Drop 守卫承担 + 显式 drop；裸 async 清理腿绝迹
        assert!(
            prod.contains("TempPlainFileGuard::new(tmp)"),
            "restore 必须用 TempPlainFileGuard 包住明文窗口"
        );
        assert!(
            prod.contains("drop(_enc_tmp_guard)"),
            "restore 结束处必须显式 drop 保持既有删除时机"
        );
        assert!(
            !prod.contains("remove_file(&tmp).await"),
            "裸 async 清理腿必须绝迹（与 Drop 守卫并存 = 双份清理语义）"
        );

        // 启动挂点在 initialize（清扫不挂启动 = 进程被杀死法仍无人管）
        let init_src = include_str!("../initialize/mod.rs");
        let init_prod = init_src.split("#[cfg(test)]").next().unwrap_or(init_src);
        assert!(
            init_prod.contains("sweep_stale_backup_tmp_files()"),
            "启动期清扫挂点缺失（initialize 必须与 running 收敛并列调用）"
        );
        assert!(
            init_prod.contains("TempPlainFileGuard"),
            "initialize 文档锚点引用缺失——挂点注释必须声明与 Drop 守卫的分工"
        );
    }

    /// b404 形状锁：加密备份下载必须**解密到同目录临时明文文件再流式**，
    /// 整块内存解密通道（`plaintext: Option<Vec<u8>>` 单帧流）绝迹。
    ///
    /// 判据面 = service + handler 双文件生产视图：下载接线（decrypt → 临时句柄
    /// → guard 随流）被拆或旧通道复活都立即红。
    #[test]
    fn backup_download_streams_decrypted_tmp_file() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);

        // ① service：restore 与 download 两条路都必须走 decrypt_backup_to_temp
        let n_dec = prod.matches("decrypt_backup_to_temp(&file_path)").count();
        assert_eq!(
            n_dec, 2,
            "restore 与 download 必须各有一个解密接线点，实际 {n_dec} 处"
        );
        // guard 构造恰好两处（restore + download open）——少了是接线被拆，
        // 多了说明有第三条解密通道没走守卫
        let n_guard = prod.matches("TempPlainFileGuard::new(").count();
        assert_eq!(
            n_guard, 2,
            "TempPlainFileGuard 必须恰两处接线（restore/download），实际 {n_guard} 处"
        );
        // 整块内存解密在 service 内绝迹（decrypt_bytes_with_previous 只允许
        // 存在于 decrypt_backup_to_temp 单点——新调用方默认不绕闸）
        let n_crypto_direct = prod.matches("decrypt_bytes_with_previous(").count();
        assert_eq!(
            n_crypto_direct, 1,
            "decrypt_bytes_with_previous 必须单点收口在 decrypt_backup_to_temp，实际 {n_crypto_direct} 处"
        );

        // ② handler：单帧流绝迹 + guard move 进 unfold state
        let hsrc = include_str!("../handler/sys_backup_handler.rs");
        let hprod = hsrc.split("#[cfg(test)]").next().unwrap_or(hsrc);
        assert!(
            !hprod.contains("plaintext"),
            "下载处理器不得再出现 plaintext 通道（内存单帧已废弃）"
        );
        assert!(
            !hprod.contains("stream::once"),
            "下载流不得用 stream::once 单帧形态（整块进内存）"
        );
        assert!(
            hprod.contains("(file, plain_tmp)"),
            "guard 必须 move 进 unfold state（流终结/客户端中断都触发 Drop 删临时明文）"
        );
        // 变异实录（b404）：`let _held = plain_tmp` + state 塞 `None::<Guard>` 的形态
        // 能骗过上面的 contains（闭包参数名恒为 `(file, plain_tmp)`）——它把 guard
        // 留在 handler 局部、state 空。锁补一条禁字面（类型标注形态即红）。
        assert!(
            !hprod.contains("None::<"),
            "unfold state 不得塞 None 占位（guard 必须真实进 state）"
        );
    }
}

/// 备份落盘的磁盘余量闸（b420）
///
/// 立案：备份轮转解决"历史文件太多"，但**这一次**写盘仍可能写满盘——3 GB dump 落到
/// 只剩 500 MB 的盘上是 ENOSPC：备份失败、数据库写失败、全站 500，而人们看到的第一条
/// 错误是"备份失败"。既有防抖只有"同一人 60s 一次" + 全局许可 1，与剩余空间无关。
///
/// 判定口径在 `common::disk_space`（纯函数可双测），本模块只钉**接线与顺序**：
/// 闸必须在插入 `running` 占位行之前——否则被拒的那次会留一条永不终结的任务行，
/// 正是 b418 花整轮去收敛的孤儿形态。
#[cfg(test)]
mod disk_headroom_wiring_tests {
    use crate::common::prod_scan;

    /// 两个落盘入口（整库备份 + 租户数据包导出）都必须过闸，且早于建任务行
    #[test]
    fn backup_writes_check_headroom_before_creating_task_rows() {
        let src = include_str!("sys_backup_service.rs");
        for sig in [
            "pub async fn create_backup(",
            "pub async fn export_tenant_package(",
        ] {
            let body = prod_scan::fn_body(src, sig)
                .unwrap_or_else(|| panic!("{sig} 必须存在（改名/搬移必须同步本锁）"));
            let gate = body.find("ensure_disk_headroom(").unwrap_or_else(|| {
                panic!("{sig} 没接磁盘余量闸 ⇒ 该入口仍可能把盘写满（全站 500）")
            });
            let insert = body
                .find("self.backup_repo.insert(")
                .unwrap_or_else(|| panic!("{sig} 里找不到 insert 调用 ⇒ 本锁的对照点要同步更新"));
            assert!(
                gate < insert,
                "{sig} 的余量闸必须排在插入 running 占位行**之前**：\
                 否则被拒的那次会留下一条永不终结的任务行（b418 的孤儿形态），\
                 当前顺序相反（gate={gate} insert={insert}）"
            );
        }
    }

    /// 正控：两条入口各自独立命中，不是"同一次 find 走了两遍"
    #[test]
    fn the_two_entries_are_really_different_bodies() {
        let src = include_str!("sys_backup_service.rs");
        let a = prod_scan::fn_body(src, "pub async fn create_backup(").expect("create");
        let b = prod_scan::fn_body(src, "pub async fn export_tenant_package(").expect("export");
        assert_ne!(a, b, "两个入口取到了同一段函数体 ⇒ 判据已退化成一条");
    }
}

/// 备份路径脱敏契约（b420）
///
/// 立案（真机取证）：`POST /system/backup` 与 `GET /system/backup/list` 的响应里
/// `filePath` 是 `\\?\D:\Projects\stepby\stepby-axum\backups\20261201_….db`——盘符、
/// 部署目录、Windows 扩展长度前缀全部交给客户端。而前端的下载/恢复只按 `backupId`
/// 走（`filePath` 在 `.vue` 视图层零引用），这条字段对外价值为零、侦察价值为全部。
///
/// 两条出口（entity Model 的 list/info + `BackupCreateVo` 的 create）各自独立声明了
/// `serialize_with`，任何一条漏掉都会让"另一条修好了"变成假象，所以判据必须**两条都测**。
#[cfg(test)]
mod path_redaction_tests {
    use super::*;
    use crate::common::prod_scan;

    const WIN_PATH: &str = r"\\?\D:\Projects\stepby\stepby-axum\backups\20261201_025951_d509fbc85f0f49a58942601c793b722b.db";
    const WIN_FILE: &str = "20261201_025951_d509fbc85f0f49a58942601c793b722b.db";
    const POSIX_PATH: &str = "/srv/stepby/backups/20261201_x.db";

    /// entity Model（list/info 两条出口的载荷）
    #[test]
    fn backup_log_model_serializes_only_file_name() {
        let m = SysBackupLogModel {
            tenant_id: 0,
            backup_id: 7,
            file_name: WIN_FILE.to_string(),
            file_path: WIN_PATH.to_string(),
            file_size: 1,
            backup_type: "manual".to_string(),
            status: "success".to_string(),
            error_msg: None,
            create_by: None,
            create_time: None,
        };
        let v = serde_json::to_value(&m).expect("Model 必须可序列化");
        let fp = v["filePath"]
            .as_str()
            .expect("filePath 字段必须仍在（前端类型有声明）");
        assert_eq!(fp, WIN_FILE, "Windows 绝对路径必须折叠成文件名");
        assert!(
            !crate::common::redact::contains_abs_path(fp),
            "回传值不得命中绝对路径形态：{fp}"
        );
        // 反序列化面不受影响（serialize_with 只改出口；若有导入/回放链路仍能读原值）
        let back: SysBackupLogModel = serde_json::from_value(v).expect("Model 必须仍可反序列化");
        assert_eq!(back.backup_id, 7);
    }

    /// 创建响应 VO（create 出口）
    #[test]
    fn backup_create_vo_serializes_only_file_name() {
        let vo = BackupCreateVo {
            backup_id: 8,
            file_name: "x.db".to_string(),
            file_path: POSIX_PATH.to_string(),
            file_size: 2,
            truncated_tables: Vec::new(),
        };
        let v = serde_json::to_value(&vo).expect("VO 必须可序列化");
        assert_eq!(
            v["filePath"].as_str(),
            Some("20261201_x.db"),
            "POSIX 路径同样只留末段文件名"
        );
        assert!(
            v.get("truncatedTables").is_none(),
            "无截断时不得新增字段，整库备份响应形状必须不变"
        );
    }

    /// b486：租户数据包截断必须随响应出站，而不是只藏在下载文件里。
    #[test]
    fn backup_create_vo_surfaces_tenant_export_truncation() {
        let vo = BackupCreateVo {
            backup_id: 9,
            file_name: "tenant_1.json".to_string(),
            file_path: POSIX_PATH.to_string(),
            file_size: 3,
            truncated_tables: vec!["sys_user".to_string(), "sys_oper_log".to_string()],
        };
        let v = serde_json::to_value(&vo).expect("VO 必须可序列化");
        assert_eq!(
            v["truncatedTables"],
            serde_json::json!(["sys_user", "sys_oper_log"]),
            "截断表名必须以 camelCase 出站，前端才能据此警告"
        );
    }

    /// 接线锁：导出函数必须把**同一个** `truncated_tables` 同时写进离线包和响应 VO。
    /// 只测 VO 序列化挡不住“函数返回时传了空 Vec”——那正是 b486 立案前的形态。
    #[test]
    fn tenant_export_body_wires_truncated_tables_into_response() {
        let src = include_str!("sys_backup_service.rs");
        let body = prod_scan::fn_body(src, "pub async fn export_tenant_package(")
            .expect("export_tenant_package 必须存在（改名/搬移必须同步本锁）");
        assert!(
            body.contains("\"truncatedTables\": truncated_tables.clone()"),
            "离线包必须保留完整截断清单（clone 给响应侧共用，不得只留一份）"
        );
        let (_, response) = body
            .rsplit_once("Ok(BackupCreateVo {")
            .expect("导出函数必须返回 BackupCreateVo");
        assert!(
            response.contains("truncated_tables,"),
            "响应 VO 必须带上 truncated_tables；否则前端只能看到“导出成功”而拿不到不完整事实"
        );
    }

    /// 形状锁：两条出口的 `file_path` 字段都必须声明 `serialize_with`
    ///
    /// 只测"当前值对不对"抓不到"有人后来删掉属性"——删掉后值又变回绝对路径，
    /// 而只有跑真机才会发现。这里直接钉住声明形态。
    #[test]
    fn both_backup_path_exits_declare_serialize_with() {
        for (label, src) in [
            (
                "entity/sys_backup_log.rs",
                include_str!("../entity/sys_backup_log.rs"),
            ),
            (
                "service/sys_backup_service.rs",
                include_str!("sys_backup_service.rs"),
            ),
        ] {
            let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
            assert!(
                prod.contains(
                    r#"serialize_with = "crate::common::redact::serialize_file_name_only""#
                ),
                "{label} 的 file_path 出口没挂脱敏属性 ⇒ 服务器部署目录会重新泄露给客户端"
            );
        }
    }

    /// `file_name_only` 的边界（无分隔符 / 尾部分隔符 / 空串）
    #[test]
    fn file_name_only_handles_edges() {
        use crate::common::redact::file_name_only;
        assert_eq!(file_name_only("x.db"), "x.db");
        assert_eq!(file_name_only("/a/b/x.db"), "x.db");
        assert_eq!(file_name_only(r"C:\a\b\x.db"), "x.db");
        assert_eq!(
            file_name_only("/a/b/"),
            "b",
            "尾部分隔符必须被跳过，不能返回空串"
        );
        assert_eq!(file_name_only(""), "<unknown>");
    }
}

/// 租户数据包保留（b420）
///
/// 立案：整库备份有 `RETAIN_SUCCESS_BACKUPS` 份数轮转，而 `tenant_export` 被明确排除
/// （留档语义）⇒ 它是全仓唯一"只增不减"的备份产物，清理手段只有"逐条手删"。
///
/// 判据分工（三面各自可证伪，避免"一个绿灯盖三件事"）：
/// - **默认值面**：`BackupConfig::default().tenant_export_retain_count == 0`（现状等价）；
/// - **取舍面**：`find_excess_tenant_export_ids` 在真实库上只挑 `tenant_export + success`，
///   跳过最新 keep 条，`manual`/`running` 一律不进清单；
/// - **接线面**：清理轮必须调用它，且**排在 `retention_mode=keep` 早退之前**
///   （只判"有没有调用"抓不到顺序——b74 实证：判集合不判顺序，两种语义会静默互换）。
#[cfg(test)]
mod tenant_export_retention_tests {
    use super::*;
    use crate::repository::sys_backup_log::SysBackupLogRepository;
    use crate::repository::test_support::migrated_db;

    async fn seed_row(db: &sea_orm::DatabaseConnection, id: i64, btype: &str, status: &str) {
        let sql = format!(
            "INSERT INTO sys_backup_log (tenant_id, backup_id, file_name, file_path, file_size, \
             backup_type, status, error_msg, create_by, create_time) VALUES \
             (0, {id}, 'b420-{id}.json', '/nonexistent/b420-{id}.json', 1, '{btype}', '{status}', \
             NULL, 'probe', '2026-12-01 00:00:00')"
        );
        db.execute_unprepared(&sql).await.expect("插入备份行");
    }

    #[test]
    fn default_retain_count_is_zero_so_behaviour_is_unchanged() {
        assert_eq!(
            crate::config::settings::BackupConfig::default().tenant_export_retain_count,
            0,
            "默认必须为 0（不清理）：租户数据包是留档，自动删除必须由部署方显式开启"
        );
    }

    #[tokio::test]
    async fn excess_ids_only_cover_tenant_export_success() {
        let db = migrated_db().await.expect("迁移后的临时库");
        // 5 条成功的 tenant_export（旧→新 9101..9105）
        for id in 9101..=9105 {
            seed_row(&db, id, "tenant_export", "success").await;
        }
        // 3 条成功的整库备份：分池计数，绝不能出现在数据包清单里
        for id in 9201..=9203 {
            seed_row(&db, id, "manual", "success").await;
        }
        // 正在写的数据包：不得被收敛（否则会把另一个实例正在写的产物删掉）
        seed_row(&db, 9106, "tenant_export", "running").await;
        // 失败的数据包：没有落盘文件，不该进清单
        seed_row(&db, 9107, "tenant_export", "failed").await;

        let repo = SysBackupLogRepository::new(db.clone());
        let excess = repo.find_excess_tenant_export_ids(2).await.expect("查询");
        let mut got = excess.clone();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![9101, 9102, 9103],
            "keep=2 必须只留最新两份成功数据包（9104/9105），其余按 id 升序进清单"
        );
        assert!(
            !excess.contains(&9201) && !excess.contains(&9106) && !excess.contains(&9107),
            "manual / running / failed 一律不得进收敛清单：{excess:?}"
        );

        // 未超量 ⇒ 空清单（幂等零删除是常态，不该触发删除链路）
        assert!(
            repo.find_excess_tenant_export_ids(10)
                .await
                .expect("查询")
                .is_empty(),
            "keep=10 时只有 5 条成功数据包，不得产出任何删除项"
        );

        // 分池的对照：整库备份的轮转口径不受数据包影响（同库同表，两条判据互不串味）
        let manual_excess = repo.find_excess_success_ids(2).await.expect("查询");
        assert_eq!(
            manual_excess.len(),
            1,
            "3 条 manual 保留 2 条 ⇒ 恰 1 条进轮转（若与数据包混池这里会多出 3 条）"
        );
    }

    /// 接线 + 顺序：调度器清理轮必须调用数据包收敛，且调用点必须在 keep 早退**之前**
    #[test]
    fn cleanup_round_prunes_tenant_exports_before_keep_early_return() {
        let src = include_str!("../scheduler/mod.rs");
        let at = src
            .find("async fn cleanup_expired_logs_inner")
            .expect("清理轮函数必须存在（改名/搬移必须同步本锁）");
        let body_end = src[at..].find("\n}\n").map(|i| at + i).unwrap_or(src.len());
        let body = &src[at..body_end];

        let prune_at = body
            .find("cleanup_excess_tenant_exports")
            .expect("清理轮必须调用租户数据包收敛 ⇒ 否则配置项是死开关");
        let keep_at = body
            .find("LogRetentionMode::Keep")
            .expect("清理轮必须保留 keep 档早退（本锁需要它作为顺序基准）");
        assert!(
            prune_at < keep_at,
            "数据包收敛必须排在 retention_mode=keep 早退之前：\
             keep 是\"日志不清理\"，不该连带关掉备份产物收敛（当前顺序相反）"
        );
        // 正控：本锁的字符串确实分别命中两件事，不是同一个位置自比
        assert_ne!(prune_at, keep_at, "两个判据命中了同一位置 ⇒ 锁已失效");
    }
}

/// b581：备份日志生命周期状态机 CAS 与在途删除保护。
#[cfg(test)]
mod b581_backup_log_lifecycle_tests {
    use super::*;
    use crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS;
    use crate::repository::sys_backup_log::SysBackupLogRepository;
    use crate::repository::test_support::migrated_db;
    use sea_orm::ConnectionTrait;
    use sea_orm::DatabaseConnection;

    fn test_settings() -> std::sync::Arc<Settings> {
        let template =
            std::fs::read_to_string("config/config.toml.example").expect("读取配置模板（夹具）");
        std::sync::Arc::new(toml::from_str::<Settings>(&template).expect("解析配置模板"))
    }

    async fn seed_log(
        db: &DatabaseConnection,
        id: i64,
        status: &str,
        backup_type: &str,
        create_time: Option<&str>,
        file_path: &str,
    ) {
        let sql = format!(
            "INSERT INTO sys_backup_log \
             (tenant_id, backup_id, file_name, file_path, file_size, backup_type, status, error_msg, create_by, create_time) \
             VALUES ('000000', {id}, 'b581-{id}.db', '{file_path}', 77, '{backup_type}', '{status}', NULL, 'probe', {ct})",
            ct = create_time
                .map(|t| format!("'{t}'"))
                .unwrap_or_else(|| "NULL".to_string()),
        );
        db.execute_unprepared(&sql)
            .await
            .expect("seed sys_backup_log");
    }

    #[tokio::test]
    async fn finish_running_is_status_cas_and_clamps_error() {
        let db = migrated_db().await.expect("migrated_db");
        let repo = SysBackupLogRepository::new(db.clone());
        seed_log(&db, 9401, "running", "manual", None, "").await;
        seed_log(&db, 9402, "success", "manual", None, "").await;
        seed_log(&db, 9403, "failed", "manual", None, "").await;
        seed_log(&db, 9404, "running", "tenant_export", None, "").await;

        // running → success 带 file_size，只更新终态列，身份/类型等列不动
        assert!(
            repo.finish_running(9401, "success", None, Some(123))
                .await
                .expect("推进成功")
        );
        let row = repo.find_by_id(9401).await.unwrap().unwrap();
        assert_eq!(row.status, "success");
        assert_eq!(row.file_size, 123);
        assert!(row.error_msg.is_none());
        assert_eq!(row.backup_type, "manual");
        assert_eq!(row.create_by.as_deref(), Some("probe"));
        assert_eq!(row.file_name, "b581-9401.db");

        // 已终态行不再被覆盖（重复回写/迟到回写均 0 行）
        assert!(
            !repo
                .finish_running(9401, "failed", Some("late".into()), None)
                .await
                .expect("迟到回写")
        );
        let row = repo.find_by_id(9401).await.unwrap().unwrap();
        assert_eq!(row.status, "success");
        assert!(row.error_msg.is_none());
        assert_eq!(row.file_size, 123);

        // success/failed 起点都不可被状态机推进；不存在的 id 返回 false
        assert!(
            !repo
                .finish_running(9402, "failed", None, None)
                .await
                .unwrap()
        );
        assert!(
            !repo
                .finish_running(9403, "success", None, None)
                .await
                .unwrap()
        );
        assert!(
            !repo
                .finish_running(999_999, "success", None, None)
                .await
                .unwrap()
        );

        // 超长错误按字符钳制到列宽（补 … 计入上限），且 file_size=None 不改原值
        let long = "错".repeat(LOG_TEXT_COLUMN_MAX_CHARS + 500);
        assert!(
            repo.finish_running(9404, "failed", Some(long), None)
                .await
                .expect("失败落终态")
        );
        let row = repo.find_by_id(9404).await.unwrap().unwrap();
        assert_eq!(row.status, "failed");
        assert_eq!(row.file_size, 77, "未传 file_size 时不得覆盖既有大小");
        let msg = row.error_msg.expect("失败原因必须落库");
        assert_eq!(msg.chars().count(), LOG_TEXT_COLUMN_MAX_CHARS);
        assert!(msg.ends_with('…'));
    }

    #[tokio::test]
    async fn finalize_running_log_returns_authoritative_row_and_handles_conflict_or_missing() {
        let db = migrated_db().await.expect("migrated_db");
        let svc = SysBackupService::new(db.clone(), test_settings());
        let repo = SysBackupLogRepository::new(db.clone());
        seed_log(&db, 9411, "running", "manual", None, "").await;

        let model = svc
            .finalize_running_log(9411, "success", None, Some(456), None)
            .await
            .expect("首次推进成功");
        assert_eq!(model.status, "success");
        assert_eq!(model.file_size, 456);

        // 再推进（模拟另一路迟到回写）：409 冲突，既有结局原样保留
        let err = svc
            .finalize_running_log(9411, "failed", Some("late".into()), None, None)
            .await
            .expect_err("已终态必须拒绝覆盖");
        assert_eq!(err.code, 409);
        let row = repo.find_by_id(9411).await.unwrap().unwrap();
        assert_eq!(row.status, "success");
        assert!(row.error_msg.is_none());

        // 记录被并发物理删除：404，并清理旧路径上不再被任何记录引用的孤儿产物
        let orphan =
            std::env::temp_dir().join(format!("b581-orphan-{}.db", uuid::Uuid::new_v4().simple()));
        std::fs::write(&orphan, b"partial").expect("写临时孤儿件");
        let err = svc
            .finalize_running_log(9412, "success", None, Some(10), Some(&orphan))
            .await
            .expect_err("缺行必须 404");
        assert_eq!(err.code, 404);
        assert!(!orphan.exists(), "缺行时孤儿产物必须被清理");
    }

    #[tokio::test]
    async fn reconcile_only_fails_stale_running_rows() {
        let db = migrated_db().await.expect("migrated_db");
        let svc = SysBackupService::new(db.clone(), test_settings());
        let repo = SysBackupLogRepository::new(db.clone());
        let now = crate::common::datetime::now_naive()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let stale = (crate::common::datetime::now_naive() - chrono::Duration::days(6))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        seed_log(&db, 9431, "running", "manual", Some(&stale), "").await;
        seed_log(&db, 9432, "running", "manual", Some(&now), "").await;

        let n = svc.reconcile_interrupted_backups().await.expect("收敛");
        assert_eq!(n, 1, "只收敛超时行");
        let old = repo.find_by_id(9431).await.unwrap().unwrap();
        assert_eq!(old.status, "failed");
        assert!(
            old.error_msg
                .as_deref()
                .is_some_and(|m| m.contains("running"))
        );
        let fresh = repo.find_by_id(9432).await.unwrap().unwrap();
        assert_eq!(fresh.status, "running", "在途新任务不得被误收敛");
        assert_eq!(svc.reconcile_interrupted_backups().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn delete_backups_rejects_running_rows_without_partial_delete() {
        let db = migrated_db().await.expect("migrated_db");
        let svc = SysBackupService::new(db.clone(), test_settings());
        let repo = SysBackupLogRepository::new(db.clone());
        seed_log(&db, 9441, "running", "tenant_export", None, "").await;
        seed_log(&db, 9442, "success", "manual", None, "").await;

        let err = svc
            .delete_backups(vec![9441, 9442])
            .await
            .expect_err("含在途导出必须整批拒绝");
        assert_eq!(err.code, 409);
        assert!(repo.find_by_id(9441).await.unwrap().is_some());
        assert!(repo.find_by_id(9442).await.unwrap().is_some(), "整批不删");

        // 终态行可正常删除；缺行仍保持幂等
        svc.delete_backups(vec![9442]).await.expect("终态删除");
        assert!(repo.find_by_id(9442).await.unwrap().is_none());
        svc.delete_backups(vec![999_998]).await.expect("缺行幂等");
    }

    #[test]
    fn b581_backup_log_lifecycle_uses_running_state_cas() {
        let src = include_str!("sys_backup_service.rs");
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        assert!(
            !prod.contains("self.backup_repo.update("),
            "生产段不得再出现整行无条件 update（必须走状态机 CAS）"
        );
        for old in [
            "let mut am: SysBackupLogActiveModel = row.into();",
            "let mut update_am: SysBackupLogActiveModel = log_model.into();",
            "let mut fail_am: SysBackupLogActiveModel = log_model.into();",
            "let mut ok_am: SysBackupLogActiveModel = log_model.into();",
        ] {
            assert!(!prod.contains(old), "遗留整行回写赋值: {old}");
        }
        assert!(
            prod.matches(".finish_running(").count() >= 3,
            "helper、reconcile 与失败登记路径必须直连 finish_running 状态 CAS"
        );
        assert!(
            prod.contains("async fn finalize_running_log(")
                && prod.matches(".finalize_running_log(").count() >= 2,
            "create_backup 与 export 成功路径必须经 finalize_running_log 落终态"
        );
        assert!(prod.contains("log.status == \"running\""));
        assert!(prod.contains("error.backup.delete_running"));
        assert!(prod.contains("error.backup.record_state_changed"));
        let repo_src = include_str!("../repository/sys_backup_log.rs");
        assert!(repo_src.contains("pub async fn finish_running("));
        assert!(repo_src.contains(".filter(Column::Status.eq(\"running\"))"));
        assert!(!repo_src.contains("pub async fn update("));
        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("delete_running:"));
        assert!(zh.contains("record_state_changed:"));
        assert!(en.contains("delete_running:"));
        assert!(en.contains("record_state_changed:"));
    }
}

/// b587：备份链路错误折叠与降级可观测性治理。
#[cfg(test)]
mod b587_backup_error_handling_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::ConnectionTrait;

    fn test_settings() -> std::sync::Arc<Settings> {
        let template =
            std::fs::read_to_string("config/config.toml.example").expect("读取配置模板（夹具）");
        std::sync::Arc::new(toml::from_str::<Settings>(&template).expect("解析配置模板"))
    }

    async fn seed_log(db: &DatabaseConnection, id: i64, file_size: i64, status: &str) {
        let sql = format!(
            "INSERT INTO sys_backup_log \
             (tenant_id, backup_id, file_name, file_path, file_size, backup_type, status, error_msg, create_by, create_time) \
             VALUES ('000000', {id}, 'b587-{id}.db', '', {file_size}, 'manual', '{status}', NULL, 'probe', NULL)"
        );
        db.execute_unprepared(&sql)
            .await
            .expect("seed sys_backup_log");
    }

    /// b587：磁盘余量估计只取最新 success 整库备份；无历史/记录缺失/负体积都必须
    /// 返回 None 交给保底余量判定，且不得退而使用更旧记录或静默当 0。
    #[tokio::test]
    async fn b587_latest_backup_size_hint_uses_latest_success_and_rejects_corrupt_size() {
        let db = migrated_db().await.expect("migrated_db");
        let svc = SysBackupService::new(db.clone(), test_settings());
        assert_eq!(
            svc.latest_backup_size_hint().await,
            None,
            "无历史成功备份时必须返回 None（交由保底余量判定）"
        );

        seed_log(&db, 9501, 111, "success").await;
        seed_log(&db, 9502, 222, "success").await;
        seed_log(&db, 9503, 999, "running").await;
        assert_eq!(
            svc.latest_backup_size_hint().await,
            Some(222),
            "取倒序首条 success 整库备份的体积，不得采用 running 行"
        );

        seed_log(&db, 9504, -7, "success").await;
        assert_eq!(
            svc.latest_backup_size_hint().await,
            None,
            "最新成功行 file_size 非法时不得静默当 0，也不得退取更旧记录"
        );
    }

    /// b587：文件头魔数判定读取真实文件；缺失文件必须返回 Err（fail-closed），
    /// 不得把打开/读取失败折成空文件头而误判为明文。
    #[tokio::test]
    async fn b587_is_encrypted_backup_file_reads_magic_and_propagates_open_error() {
        let dir = std::env::temp_dir().join(format!("b587_bk_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        let plain = dir.join("plain.sql");
        std::fs::write(&plain, b"-- plain sql dump").expect("写明文夹具");
        let encrypted = dir.join("encrypted.sql");
        std::fs::write(&encrypted, b"SBEN1payload").expect("写密文夹具");
        let empty = dir.join("empty.sql");
        std::fs::write(&empty, b"").expect("写空文件夹具");
        let missing = dir.join("missing.sql");

        assert!(
            !is_encrypted_backup_file(&plain).await.expect("读明文头"),
            "普通 SQL dump 不得误判为加密格式"
        );
        assert!(
            is_encrypted_backup_file(&encrypted)
                .await
                .expect("读密文头"),
            "SBEN1 文件头必须判为加密格式"
        );
        assert!(
            !is_encrypted_backup_file(&empty).await.expect("读空文件头"),
            "空文件不得误判为加密格式"
        );
        assert!(
            is_encrypted_backup_file(&missing).await.is_err(),
            "文件头读取失败必须上抛 Err（fail-closed），不得折成明文"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b587 形状锁：备份链路的读写错误不得折成默认值静默降级；降级路径必须留痕。
    #[test]
    fn b587_backup_error_paths_do_not_fold_failures() {
        let src = include_str!("sys_backup_service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            !prod.contains(".read(&mut head).await.unwrap_or(0)"),
            "文件头读取失败不得折成 0 字节（会把加密备份误判为明文）"
        );
        assert!(
            prod.contains("f.read(&mut head).await?;"),
            "文件头读取必须用 ? 传播 IO 错误"
        );
        assert!(
            !prod.contains(".find_excess_success_ids(0).await.ok()?"),
            "成功备份列表查询失败不得静默折叠为 None"
        );
        for marker in [
            "查询最近成功整库备份失败",
            "查询最近成功整库备份记录失败",
            "最近成功整库备份文件大小非法",
        ] {
            assert!(
                prod.contains(marker),
                "磁盘余量估计降级路径必须留 WARN 痕迹：{marker}"
            );
        }
    }
}
