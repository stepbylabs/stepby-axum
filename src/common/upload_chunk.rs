// stepby-axum/src/common/upload_chunk.rs
//! 分片上传/断点续传（G-10，P3 按需项——方案深审 2026-10-06 定稿）
//!
//! **架构取舍**：分片先落**服务端本地暂存区**（`__chunks/{tid}/{sid}/{idx}`），
//! complete 时服务端拼接 → 整对象校验（白名单 + magic bytes）→ `ensure_clean`
//! 扫描 → 经 `StorageBackend::save` 写最终存储。刻意**不使用 S3 multipart 直传**：
//! multipart Complete 前无法对整对象做扫描（违反"merge 后整扫"约束），且会绕过
//! `save_upload_bytes` 的统一校验链。代价是大文件需占用服务端暂存盘与内存
//! （总上限 [`UploadConfig::common_chunk_max_total_size`]，默认 1GB）——
//! 更大文件的流式校验重构另行立项。
//!
//! 三约束（深审定稿）：
//! 1. **分片不扫、merge 后整扫**——分片字节不构成完整文件，扫描无意义且会误拒；
//! 2. **会话记账经 SharedStore trait**（`get`/`set_ex`/`consume`/`del` 通用 KV 承载，
//!    JSON 会话 + TTL，禁止任何 redis 裸调用）；
//! 3. **并发硬上限**——complete 阶段 `Semaphore::try_acquire`（fail-closed 快速失败
//!    429），单机内存峰值 = 总上限 × 并发许可数。
//!
//! 断点续传语义：会话记录已收分片索引（`received`），客户端经
//! `GET /common/upload/chunk/session/{id}` 查询后仅补传缺失分片；
//! 会话 TTL（`chunk_session_ttl_secs`，默认 2h）到期自动失效，孤儿分片文件
//! 由内置定时任务 `chunk_cleanup` 按 mtime 清理。

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::common::error::AppError;
use crate::common::i18n::pick_owned;
use crate::config::UploadConfig;

/// 分片上传并发许可数（complete 拼接/校验/扫描阶段的内存保护，A2 硬上限）
pub const CHUNK_COMPLETE_PERMITS: usize = 2;

/// 进程级并发闸（complete 阶段专用；try_acquire fail-closed，不排队占连接）
pub fn complete_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(CHUNK_COMPLETE_PERMITS))
}

/// 分片会话（SharedStore JSON 载荷）
///
/// `received` 用 BTreeSet：分片乱序到达时索引天然有序，merge 按序拼接、
/// 序列化输出稳定（断点续传查询返回确定性列表）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkSession {
    /// 原始文件名（仅用于 complete 后回显 original_filename，不落盘）
    pub file_name: String,
    /// 扩展名（小写，init 时校验白名单后冻结——complete 按此校验，防中途换名绕过）
    pub ext: String,
    /// 分片总数
    pub total_parts: u32,
    /// 文件总大小（字节；init 记录——merge 预分配容量用，避免 1GB 级多次 realloc）
    /// #[serde(default)] 兼容旧会话载荷（TTL 2h 内的升级窗口）
    #[serde(default)]
    pub total_size: u64,
    /// 客户端声明的单片字节数（init 记录；b256：真实客户端固定 5MiB 切片，
    /// `ceil(total/parts)` 只是**下界**，单片上限必须取两者较大值，否则 9MiB
    /// 这类非整除文件的首片会被误拒。旧载荷 default 0 = 仅用推导下界，fail-closed）
    #[serde(default)]
    pub part_size: u64,
    /// 已收分片索引（0-based）
    pub received: BTreeSet<u32>,
    /// 上传者租户（分片目录隔离维度；init 冻结，complete 校验归属）
    pub tenant_id: i64,
}

impl ChunkSession {
    /// SharedStore key（租户维度隔离，防跨租户会话操作）
    pub fn store_key(tenant_id: i64, session_id: &str) -> String {
        format!("upload_session:{tenant_id}:{session_id}")
    }

    /// 反序列化校验（存储值损坏/被篡改时返回 Err 而非 panic）
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        serde_json::from_str(raw).map_err(|e| {
            AppError::bad_request(&pick_owned(
                format!("分片会话数据损坏: {e}"),
                format!("Chunk session data is corrupted: {e}"),
            ))
        })
    }

    /// 序列化（SharedStore 写入载荷）
    pub fn serialize(&self) -> String {
        // self 结构不含非可序列化成员，序列化不可能失败；unwrap 语义上等价于
        // "违反不变量"（Rust 专家规范：expect 信息说明被违反的不变量）
        serde_json::to_string(self).expect("ChunkSession 序列化不变量被违反：含非可序列化成员")
    }
}

/// complete 幂等结果载荷（b197）：与会话键分开存放，TTL 到期才失效。
///
/// 立的案：complete 是"拼接 → 整对象扫描 → 落最终存储 → 删会话键"的长任务，前端在
/// `LONG_TASK_TIMEOUT`（390s）后按网络错误重试同一 sessionId。旧实现删会话键在最后，
/// 两个并发 complete 会各自 `get` 到会话、各自 `save_upload_bytes` 生成**不同的 UUID 文件名**
/// ⇒ 同一份上传落两份最终文件，其中一份成永久孤儿（chunk_cleanup 只扫暂存区、不扫最终对象）。
/// 且若重试在首个 complete 删键之后到达，会拿 400 session_missing——用户看到失败，文件却已上传。
///
/// 修复是**幂等 complete**：成功后把结果写进本结构对应的键，重复/并发请求先读它并原样回放，
/// 不再二次落盘。与 `write_guard::chunk_complete_key` 的互斥闸配合——闸保证"判定首次"与
/// "落盘 + 记账"是同一原子决定（AGENTS b129）；本结构保证闸释放后任何迟到请求都能拿到同一结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedUpload {
    pub url: String,
    pub file_name: String,
    pub new_file_name: String,
    pub original_filename: String,
}

impl CompletedUpload {
    /// SharedStore key（与会话键同租户维度，独立前缀避免撞名）
    pub fn result_key(tenant_id: i64, session_id: &str) -> String {
        format!("upload_complete:{tenant_id}:{session_id}")
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        serde_json::from_str(raw).map_err(|e| {
            AppError::bad_request(&pick_owned(
                format!("分片完成结果数据损坏: {e}"),
                format!("Chunk completion result is corrupted: {e}"),
            ))
        })
    }

    pub fn serialize(&self) -> String {
        serde_json::to_string(self).expect("CompletedUpload 序列化不变量被违反")
    }
}

/// 校验 session_id 形态（UUID，防路径穿越/键注入）
pub fn validate_session_id(session_id: &str) -> Result<(), AppError> {
    let ok = !session_id.is_empty()
        && session_id.len() == 36
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_session_invalid"
        )))
    }
}

/// 分片暂存区的目录名（双下划线前缀与业务目录 file/avatar 隔离）。
///
/// **唯一**一处字面量：改造前 scheduler 的清理任务另写了一份 `root.join("__chunks")`，
/// 两份字面量就是两份布局事实源（AGENTS ㉘）。它们今天恰好一致，而"恰好一致"不是保证——
/// 改名那天写入侧照常写、清理侧扫空目录，孤儿文件无限堆积且**没有任何判据会红**。
pub const CHUNKS_DIR_NAME: &str = "__chunks";

/// 分片暂存区根目录：`{upload_root}/__chunks`
///
/// 写入侧（[`chunk_dir`]）与清理侧（[`sweep_stale_chunk_dirs`]）都必须经这一条路径取根。
pub fn chunks_root(upload_root: &std::path::Path) -> PathBuf {
    upload_root.join(CHUNKS_DIR_NAME)
}

/// 分片暂存目录：`{upload_root}/__chunks/{tid}/{sid}/`
///
/// `__chunks` 双下划线前缀与业务目录（file/avatar）隔离；租户维度二级隔离。
/// 返回 abs 路径（不存在则由调用方在写分片时 create_dir_all）。
pub fn chunk_dir(upload_root: &std::path::Path, tenant_id: i64, session_id: &str) -> PathBuf {
    chunks_root(upload_root)
        .join(tenant_id.to_string())
        .join(session_id)
}

/// 一次目录读取的结局：**"没有条目"与"读不出来"是两件事**（AGENTS 69/70 一族在文件系统侧的断面）。
///
/// 改造前清理任务写的是 `let Ok(tenant_dirs) = std::fs::read_dir(&chunks_root) else { return 0 }`
/// 与逐租户的 `else { continue }`——权限被拒、盘满、句柄耗尽、目录正在被换出，全部读成
/// "暂存区很干净"。表现是运维看到的"孤儿文件已兜底清理"根本没发生，且一条痕迹都不留。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirRead {
    /// 目录存在且读成功（条目见 `DirListing::entries`）
    Listed,
    /// 目录不存在：从未使用过分片上传，或上一轮已清空 ⇒ **不是**缺陷
    Absent,
    /// 读不出来（存在但打不开/枚举失败）⇒ **不是**"没有残留"
    Unreadable,
}

/// [`list_dir`] 的产出：结局 + 条目路径 + 失败原因（已折叠绝对路径，C.9）。
#[derive(Debug)]
pub struct DirListing {
    pub outcome: DirRead,
    pub entries: Vec<PathBuf>,
    /// 仅 [`DirRead::Unreadable`] 时有值：一句可归因的原因（不含绝对路径）。
    pub reason: Option<String>,
    /// 枚举过程中单个条目读取失败的条数（瞬时抖动的痕迹，不得静默丢弃）。
    pub entry_errors: usize,
}

/// `NotFound` 一支的裁决：**"这条路不存在"与"这条路存在却枚举不出"是两件事**。
///
/// 拆成纯函数的两个理由都由盘上给出，不是为拆而拆：
/// ① 这一支在本机**构造不出来**——它要求"路径在场而 `read_dir` 报 NotFound"。本机实测
///    创建符号链接被拒（`New-Item -ItemType SymbolicLink` ⇒ `UnauthorizedAccessException`，
///    未开开发者模式且非管理员），而把文件当目录读在 Windows 上落进的是 `Err(e)` 那第三支
///    （kind 是 `Uncategorized`，不是 `NotFound`）。于是判定本身只能由"输入 → 结局"的纯对账
///    证伪（㉖：新判据的采集面只能由把缺陷形状改回去的真变异给）。
/// ② 拆出来之后调用点才有可静态抓的锚：它必须把**在场探测的真值**递进来。写成常量
///    `false` 就是本项要消除的那一类折叠（MA 那枚变异改的正是这一句，端到端零红），
///    而"存在 ⇒ Absent"的取反同样只能由形状锁抓。
#[must_use]
pub fn not_found_outcome(path_present: bool) -> DirRead {
    if path_present {
        DirRead::Unreadable
    } else {
        DirRead::Absent
    }
}

/// 读一个目录并**保留三态**——本模块所有目录扫描的唯一入口。
pub fn list_dir(dir: &std::path::Path) -> DirListing {
    match std::fs::read_dir(dir) {
        Ok(iter) => {
            let mut entries = Vec::new();
            let mut entry_errors = 0usize;
            for item in iter {
                match item {
                    Ok(entry) => entries.push(entry.path()),
                    Err(e) => {
                        entry_errors += 1;
                        tracing::warn!(
                            error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                            "分片暂存区扫描：单个目录条目读取失败（该条目本轮未被检查，下一轮仍有机会）"
                        );
                    }
                }
            }
            DirListing {
                outcome: DirRead::Listed,
                entries,
                reason: None,
                entry_errors,
            }
        }
        // 目录不存在是常态（未用过分片上传的部署、上一轮已清空），与"读不出来"必须分开
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 这一步是承重的：`NotFound` 也可能来自"**这条路存在但不是目录**"——Windows 把
            // `ERROR_DIRECTORY` 解成 Uncategorized、Linux 把 `ENOTDIR` 解成 `NotADirectory`，
            // 两侧 kind 不一致，任何按 kind 的判定都会随平台漂移。用元数据把"确实不存在"与
            // "存在但读不了"分开——后者正是本项要消除的那一类静默失效。
            let outcome = not_found_outcome(std::fs::symlink_metadata(dir).is_ok());
            DirListing {
                entries: Vec::new(),
                reason: (outcome == DirRead::Unreadable).then(|| {
                    crate::common::redact::fold_abs_paths(&format!("存在但无法作为目录读取: {e}"))
                }),
                entry_errors: 0,
                outcome,
            }
        }
        Err(e) => DirListing {
            outcome: DirRead::Unreadable,
            entries: Vec::new(),
            reason: Some(crate::common::redact::fold_abs_paths(&e.to_string())),
            entry_errors: 0,
        },
    }
}

/// 会话目录的"是否过期"判定：**取不到时刻**不得读成"不过期"。
///
/// 改造前是 `.metadata().and_then(|m| m.modified()).ok().and_then(|age| …).is_some_and(…)`
/// ——四段折叠把"时刻读不出来"折成 `false`（= 新鲜的、不删），与"确实还新鲜"同形。
/// 那一支的真实成因是元数据竞态（扫描与删除并发）或平台限制，本轮**不动它**并留计数，
/// 下一轮再看一眼——这比"按最旧处理直接删"安全，也比"当作新鲜悄悄跳过"诚实。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleVerdict {
    /// 已超过 `stale_after` ⇒ 可删
    Stale,
    /// 仍在窗口内（含 mtime 晚于 `now` 的时钟偏移：不删）
    Fresh,
    /// 时刻取不到 ⇒ 本轮不删，只计数
    Unknown,
}

/// 纯函数：由 mtime、`now` 与阈值给出三态判定（`None` ⇒ [`StaleVerdict::Unknown`]）。
pub fn stale_verdict(
    mtime: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
    stale_after: std::time::Duration,
) -> StaleVerdict {
    let Some(mtime) = mtime else {
        return StaleVerdict::Unknown;
    };
    match now.duration_since(mtime) {
        Ok(age) if age > stale_after => StaleVerdict::Stale,
        // 含 age <= stale_after（还新鲜）与 Err(mtime 在 now 之后 = 时钟偏移）——两者都**不删**
        _ => StaleVerdict::Fresh,
    }
}

/// 删除结局归类：`NotFound`（已被 abort / complete 删掉）= 幂等成功，其它 `Err` = 真失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    AlreadyGone,
    Failed,
}

/// 纯函数：把一次 `remove_dir_all` 的结局折成三态（**只有三态**，不给"失败"留静默通道）。
pub fn classify_remove(res: &Result<(), std::io::Error>) -> RemoveOutcome {
    match res {
        Ok(()) => RemoveOutcome::Removed,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RemoveOutcome::AlreadyGone,
        Err(e) => {
            tracing::warn!(
                error = %crate::common::redact::fold_abs_paths(&e.to_string()),
                "分片暂存目录清理失败（孤儿文件下一轮重试）"
            );
            RemoveOutcome::Failed
        }
    }
}

/// 一轮孤儿分片清理的结局：**每个数各自可归因**，不合并成"清理了几个"。
///
/// 计数一律不含路径（C.9：绝对路径不得进日志/对外文本）。
///
/// **刻意不 `impl Default`**：`root` 没有安全的缺省值——把"根目录状态未知"落成 `Absent`
/// 就等于本项要消除的那个缺陷换了个位置（"没检查"读成"没残留"）。构造只能来自
/// [`sweep_stale_chunk_dirs`]，这样每一轮的每个数都有出处。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleSweep {
    /// 本轮删除的会话目录数
    pub removed: usize,
    /// 判定过期但删除失败（下一轮重试）
    pub remove_failed: usize,
    /// 租户层目录"存在却列不出来"的租户数——这些租户下的会话**一个都没被列出**
    ///
    /// 判据是**分方向**的，两种相反取向（AGENTS 69/70/73 那一族在这里的落点）：
    /// · **多一个数**（拆出第二层租户计数却没有任何递增点）⇒ 一条恒 0 的档，
    ///   "有观测"的样子比没观测更坏（㉜(a) 同族）；
    /// · **少一个数**（把它折叠进 `removed`/"本轮干净"）⇒ 真故障读成成功。
    /// 两个方向各由一条判据盯着：本字段的计数腿（合成租户层不可读 ⇒ 必须进数）与
    /// `chunk_cleanup_folds_are_gone_in_both_implementations` 那条形状腿（折叠形状必须点名）。
    pub unreadable_tenants: usize,
    /// mtime 取不到而本轮未删的会话目录
    pub mtime_unknown: usize,
    /// 枚举目录条目时的瞬时失败条数（根 + 租户两层合计）
    pub entry_errors: usize,
    /// 清理空租户目录时**非良性**的失败条数（`DirectoryNotEmpty`/`NotFound` 属常态，不计）
    pub prune_unexpected: usize,
    /// 根目录的三态结局
    pub root: DirRead,
}

impl StaleSweep {
    /// 模块内私有构造：`root` 的起点是 **`Unreadable`**（不是 `Absent`）。
    ///
    /// 这是 fail-closed 的方向：在根目录真的被读过之前，"本轮残留数"就是不可知的，
    /// 于是 `needs_attention()` 会如实为真。将来任何新增的提前返回分支忘了赋值，症状是
    /// 多打一行 WARN，而不是"把没检查读成没残留"——那正是本项要消除的形状。
    fn new() -> Self {
        Self {
            removed: 0,
            remove_failed: 0,
            unreadable_tenants: 0,
            mtime_unknown: 0,
            entry_errors: 0,
            prune_unexpected: 0,
            root: DirRead::Unreadable,
        }
    }

    /// 是否需要在日志里点名：**"该动手却没做成"**的每一类都算，`Absent` 与"本轮无过期"不算。
    ///
    /// 方向取"宁多勿漏"：漏一次 ⇒ 孤儿文件无限堆积且无人知道；多报一次 ⇒ 一行 WARN。
    pub fn needs_attention(&self) -> bool {
        self.remove_failed > 0
            || self.unreadable_tenants > 0
            || self.mtime_unknown > 0
            || self.entry_errors > 0
            || self.prune_unexpected > 0
            || self.root == DirRead::Unreadable
    }

    /// 一句自足的结论（不含路径，不含"同上"）：供 WARN/INFO 直接打出。
    pub fn detail(&self) -> String {
        let root = match self.root {
            DirRead::Listed => "listed",
            DirRead::Absent => "absent",
            DirRead::Unreadable => "unreadable",
        };
        format!(
            "root={root} removed={} remove_failed={} unreadable_tenants={} \
             mtime_unknown={} entry_errors={} prune_unexpected={}",
            self.removed,
            self.remove_failed,
            self.unreadable_tenants,
            self.mtime_unknown,
            self.entry_errors,
            self.prune_unexpected,
        )
    }
}

/// 扫 `{upload_root}/__chunks/{tid}/{sid}/` 并删除 mtime 超过 `stale_after` 的会话目录。
///
/// **同步阻塞 fs**——调用方必须包在 `spawn_blocking` 里（§5.55 收散点，慢盘不占 Tokio worker）。
/// `now` 由调用方给出（判据可注入时刻，不必等真过 TTL 两小时才能证伪）。
///
/// 语义与改造前逐条对齐，只把"读不出来"从静默改为计数：
/// · 会话目录过期 ⇒ 递归删除，失败进 `remove_failed`（下一轮重试）；
/// · 租户目录删完会话后空了 ⇒ 顺带清掉，非空/已消失属常态，其它失败进 `prune_unexpected`；
/// · 根目录不存在 ⇒ `root=Absent`，正常安静返回（未使用分片上传的部署每轮都会走到这里）。
pub fn sweep_stale_chunk_dirs(
    upload_root: &std::path::Path,
    stale_after: std::time::Duration,
    now: std::time::SystemTime,
) -> StaleSweep {
    let mut out = StaleSweep::new();
    let root = chunks_root(upload_root);
    let tenants = list_dir(&root);
    out.root = tenants.outcome;
    out.entry_errors = tenants.entry_errors;
    if tenants.outcome != DirRead::Listed {
        if let Some(reason) = tenants.reason {
            tracing::warn!(
                root = %crate::common::redact::fold_abs_paths(&reason),
                "chunk_cleanup: 分片暂存区根目录读不出来 ⇒ 本轮一条残留都没检查"
            );
        }
        return out;
    }

    for tenant_path in tenants.entries {
        let sessions = list_dir(&tenant_path);
        out.entry_errors += sessions.entry_errors;
        match sessions.outcome {
            // 这一层读不出来 ⇒ 该租户下的残留本轮一个都没检查（不是"该租户没有残留"）
            DirRead::Unreadable => {
                out.unreadable_tenants += 1;
                if let Some(reason) = sessions.reason {
                    tracing::warn!(
                        detail = %reason,
                        "chunk_cleanup: 租户分片目录读不出来 ⇒ 跳过该租户，下一轮重试"
                    );
                }
                continue;
            }
            // 目录在两次读之间被 complete/abort 删掉了 ⇒ 无事可做
            DirRead::Absent => {}
            DirRead::Listed => {}
        }

        for session_path in sessions.entries {
            let mtime = match std::fs::metadata(&session_path) {
                Ok(m) => m.modified().ok(),
                Err(e) => {
                    // 元数据都取不到：连"它还在不在"都判不了 ⇒ 不删，只计数
                    tracing::warn!(
                        detail = %crate::common::redact::fold_abs_paths(&e.to_string()),
                        "chunk_cleanup: 会话目录元数据读取失败 ⇒ 本轮不删"
                    );
                    out.mtime_unknown += 1;
                    continue;
                }
            };
            match stale_verdict(mtime, now, stale_after) {
                StaleVerdict::Fresh => {}
                StaleVerdict::Unknown => out.mtime_unknown += 1,
                StaleVerdict::Stale => {
                    match classify_remove(&std::fs::remove_dir_all(&session_path)) {
                        RemoveOutcome::Removed => out.removed += 1,
                        RemoveOutcome::AlreadyGone => {}
                        RemoveOutcome::Failed => out.remove_failed += 1,
                    }
                }
            }
        }

        // 租户目录空了顺带清掉（保持暂存区扁平）。非空是常态 ⇒ 不算失败；
        // 其它错误（权限/IO）才进计数，否则一次真故障会被"正常空目录清理"的噪声永久埋掉。
        if let Err(e) = std::fs::remove_dir(&tenant_path) {
            let benign = matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            );
            if !benign {
                out.prune_unexpected += 1;
                tracing::warn!(
                    detail = %crate::common::redact::fold_abs_paths(&e.to_string()),
                    "chunk_cleanup: 空的租户分片目录清理失败"
                );
            }
        }
    }
    out
}

/// 分片文件名（索引零填充定宽，字典序 = 数值序，便于目录巡检与排序清理）
pub fn part_file_name(index: u32) -> String {
    format!("{index:08}.part")
}

/// b194：从**磁盘分片文件**反解已收索引——这是 received 的唯一事实源。
///
/// 为什么不用 session JSON 里的 `received`：那是一份"读-改-写"的整体快照，前端 3 路并发
/// 传片时各请求读同一旧值、各自 insert 后整体覆盖 ⇒ 后写覆盖先写、永久少片，会话卡到 TTL
/// 过期。磁盘上的 `00000003.part` 文件是每次 `chunk_part` 写入后**天然存在**的事实，不需要
/// 任何锁或原子原语；merge 本来就逐个读这些文件，故以它为权威与 merge 判定完全同源。
///
/// 只认严格 `NNNNNNNN.part`（8 位数字 + 后缀）且索引 < total_parts，忽略其它文件（防残留/
/// 伪造文件名混入 receivedIndexes）。三态（同 b129 纪律）：
/// - **目录不存在** = 确定的空集（Some(vec![])）：init 后尚无分片落盘、或所有片都被拒时的
///   正常状态。b256 实测：超上限片被 400 拒后查 session 进度，因目录从未创建而拿 500
///   「共享态存储暂不可用」——把"没有分片"误报成"存储坏了"。调用方 merge 据此返回
///   400 chunk_parts_missing、进度端点据此返回 received=0，均为正确业务响应。
/// - **目录存在但读失败**（权限/损坏/路径是文件）= None：调用方必须 fail-closed 报错，
///   不得读成"没收到任何分片"（空集与读不出来必须可区分）。
/// - 目录可读 = Some(实际分片索引)。
pub fn received_from_disk(dir: &std::path::Path, total_parts: u32) -> Option<Vec<u32>> {
    // b256：三态判定复用 list_dir 单源（与 cleanup 的目录扫描共用同一事实源）——它用
    // symlink_metadata 精确区分"真不存在"(Absent) 与"存在但读不了"(Unreadable)，不依赖
    // read_dir 错误的 kind（Windows 的 ERROR_DIRECTORY 解成 Uncategorized、Linux 的 ENOTDIR
    // 解成 NotADirectory，按 kind 判会随平台漂移）。
    let listing = list_dir(dir);
    match listing.outcome {
        DirRead::Absent => return Some(Vec::new()), // init 后无分片落盘 = 确定空集
        DirRead::Unreadable => return None,         // 存在但读不出来 ⇒ fail-closed
        DirRead::Listed => {}
    }
    // 枚举期间有条目读失败 ⇒ 索引可能不完整，宁可 fail-closed 也不读成"缺片"让客户端重传
    // 覆盖/让 merge 误判完整性（list_dir 已对每个失败条目留 WARN）。
    if listing.entry_errors > 0 {
        return None;
    }
    let mut out = Vec::new();
    for path in &listing.entries {
        // 只认普通文件：同名目录（哪怕索引在范围内）不是分片，merge 也读不出 ⇒ 跳过，
        // 否则断点续传会以为收到了那片而不再补传，最后 merge 卡死。
        // 元数据本身读不出来（竞态被删）⇒ 该文件不可判定，整批 fail-closed 返回 None。
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.is_file() => {}
            Ok(_) => continue, // 同名目录/特殊文件：不是分片，跳过（与原实现同语义）
            Err(_) => return None,
        }
        let Some(name) = path.file_name() else {
            continue;
        };
        let name = name.to_string_lossy();
        let Some(stem) = name.strip_suffix(".part") else {
            continue;
        };
        if stem.len() != 8 || !stem.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(idx) = stem.parse::<u32>()
            && idx < total_parts
        {
            out.push(idx);
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// [`received_from_disk`] 的**异步入口**——异步上下文（handler / merge）一律走这里。
///
/// 为什么需要它（b283）：`received_from_disk` 是同步阻塞 fs（`read_dir` + 逐条目
/// `symlink_metadata`），成本与分片数成正比；`chunk_init` 允许 `total_parts ≤ 10_000`
/// ⇒ 单次进度查询/每片上传都会在 Tokio worker 上做最多一万次 syscall。慢盘（或带实时
/// 扫描的 Windows）下单次可达数十毫秒，多用户并发上传时直接表现为整机请求延迟抖动。
/// 语义与同步版**逐条相同**（含三态：不存在=空集、读不出=None），只换执行线程：
/// `spawn_blocking` 的 JoinError（线程池关闭/任务 panic）按"读不出来"fail-closed。
pub async fn received_from_disk_async(dir: &std::path::Path, total_parts: u32) -> Option<Vec<u32>> {
    let dir = dir.to_path_buf();
    match tokio::task::spawn_blocking(move || received_from_disk(&dir, total_parts)).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "分片目录扫描任务失败（进度判据不可得）");
            None
        }
    }
}

/// 单片期望大小（服务端由 `total_size`/`total_parts` 推导，向上取整）。
///
/// 这是**下界**而不是单片上限：真实客户端按固定片长切片（前端 5MiB），
/// 非整除文件（9MiB/2 片）每片都大于 `ceil(total/parts)`。单片上限一律经
/// [`part_size_limit`] 取，禁止直接拿本函数当判据（b256 回归：9MiB 文件首片必被拒）。
pub fn expected_part_size(total_size: u64, total_parts: u32) -> u64 {
    total_size.div_ceil(total_parts as u64)
}

/// 单片字节上限 = max(推导下界, min(客户端声明片长, body_limit))。
///
/// 单一事实源：init 的"单片 ≤ body limit"预检、`chunk_size` 回执与 upload_part
/// 落盘前的"实际字节数 ≤ 上限"校验必须共用这一份推导，否则两处口径漂移会让
/// 超限分片写入暂存盘（累计可达 `total_parts × body_limit` ⇒ 磁盘/OOM DoS，b255）。
///
/// - `part_size_hint` = 客户端 init 声明值；旧会话载荷/未声明时为 0 ⇒ 只取推导下界；
/// - 声明值封顶 `body_limit`（更大的单片根本过不了 body limit，按上限截断即可，
///   真实超限会被逐片实际字节校验拒绝）；
/// - 总落盘上界由 `validate_init` 的容量闸钳住：`hint × parts ≤ total + body_limit`，
///   未声明 hint 时上界即 `expected × parts ≤ total + parts`（取整余量），两者都远小于
///   `parts × body_limit`。
pub fn part_size_limit(
    total_size: u64,
    total_parts: u32,
    part_size_hint: u64,
    body_limit: usize,
) -> u64 {
    expected_part_size(total_size, total_parts).max(part_size_hint.min(body_limit as u64))
}

/// init 校验：扩展名白名单 + 危险拒绝 + 总大小上限 + 分片大小与 body limit 相容
///
/// 与 [`crate::common::upload::save_upload_bytes`] 的校验口径一致（同一套
/// `DANGEROUS_EXTS` / allowed_exts）——init 早失败优于 complete 晚失败。
pub fn validate_init(
    file_name: &str,
    total_parts: u32,
    total_size: u64,
    part_size_hint: u64,
    body_limit: usize,
    cfg: &UploadConfig,
) -> Result<String, AppError> {
    use crate::common::upload::{DANGEROUS_EXTS, is_ext_allowed, original_filename_is_acceptable};

    if !original_filename_is_acceptable(file_name) {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.invalid_name"
        )));
    }

    let ext = file_name
        .rsplit('.')
        .next()
        .map(|e| e.to_lowercase())
        .filter(|e| !e.is_empty() && *e != file_name.to_lowercase())
        .ok_or_else(|| {
            AppError::bad_request(&crate::tr!("error.common_handler.file_ext_unknown"))
        })?;
    if DANGEROUS_EXTS.contains(&ext.as_str()) {
        tracing::warn!(ext = %ext, "分片上传拒绝危险扩展名（静态托管 XSS/执行风险）");
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.unsupported_type",
            ext = ext
        )));
    }
    let allowed = is_ext_allowed(&cfg.common_allowed_exts, &ext);
    if !allowed {
        return Err(AppError::bad_request(&crate::tr!(
            "error.file.unsupported_type",
            ext = ext
        )));
    }

    let max_total = cfg.common_chunk_max_total_size as u64;
    if total_size == 0 || total_size > max_total {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_total_too_large",
            max = max_total / 1024 / 1024
        )));
    }
    if total_parts == 0 || total_parts > 10_000 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_parts_invalid"
        )));
    }
    // b256：单片上限取 max(推导下界, min(声明片长, body_limit))——前端固定 5MiB 切片，
    // 9MiB/2 片的单片是 5MiB > ceil(9/2)=4.5MiB，旧口径（只判 expected ≤ body）会放行 init
    // 却在 part 阶段按 4.5MiB 误拒首片。声明值超 body limit 同样直接拒（过不了 body 层）。
    if part_size_hint > body_limit as u64 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_part_too_large",
            limit = body_limit / 1024 / 1024
        )));
    }
    let limit = part_size_limit(total_size, total_parts, part_size_hint, body_limit);
    if limit > body_limit as u64 {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_part_too_large",
            limit = body_limit / 1024 / 1024
        )));
    }
    if part_size_hint > 0 {
        let claimed = part_size_hint.saturating_mul(total_parts as u64);
        // 放大闸：声明片长 × 片数不得超过 总大小 + 一片的量化余量。
        // 逐片实际上限 = limit ≤ max(expected, body_limit) ⇒ 总落盘
        // ≤ parts×limit ≤ max(total+parts, parts×body_limit)，后者仅在不声明 hint 时出现，
        // 且被 init 的 body 预检与逐片实际字节校验双重钳住（b255 的 DoS 面不复现）。
        if claimed > total_size.saturating_add(body_limit as u64) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.common_handler.chunk_parts_invalid"
            )));
        }
        // 收缩闸：声明片数远超片长所需（其余片必为空/重复）同样拒绝
        if claimed < total_size.saturating_sub(part_size_hint) {
            return Err(AppError::bad_request(&crate::tr!(
                "error.common_handler.chunk_parts_invalid"
            )));
        }
    }
    Ok(ext)
}

/// merge 纯逻辑：按索引序读分片文件拼接为完整字节
///
/// 内存语义：总上限（默认 1GB，批次十八 64MB→1GB）× 并发许可（2）为进程内存峰值
/// 上界（约 2GB，部署机内存预留见 audit 后记十五）；超上限的流式校验重构另行立项。
/// 预分配 `total_size` 容量：1GB 级拼接避免 Vec 多次倍增 realloc（峰值瞬时 1.5×）。
pub async fn merge_parts(
    dir: &std::path::Path,
    session: &ChunkSession,
) -> Result<Vec<u8>, AppError> {
    // b194：完整性判据从 session.received（并发读改写会丢片）迁到磁盘事实源。
    // 目录读不出来 ⇒ fail-closed（空集与"读不出来"必须可区分，不得读成"没有分片"）。
    let on_disk = received_from_disk_async(dir, session.total_parts)
        .await
        .ok_or_else(|| {
            tracing::error!("分片目录读取失败（merge 完整性判据不可得）");
            AppError::internal(&crate::tr!("error.common_handler.chunk_store_unavailable"))
        })?;
    if on_disk.len() != session.total_parts as usize {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common_handler.chunk_parts_missing",
            received = on_disk.len(),
            total = session.total_parts
        )));
    }
    // 预分配（total_size 缺省 0 = 旧会话载荷，退化为逐次扩容的既有行为）；
    // 硬上界 clamp 防会话载荷被篡改谎报 total_size 触发一次性巨量分配（防御纵深）
    const MERGE_PREALLOC_CAP: u64 = 1024 * 1024 * 1024; // = 当前默认总上限 1GB
    let mut parts: Vec<u8> =
        Vec::with_capacity(session.total_size.min(MERGE_PREALLOC_CAP) as usize);
    for idx in 0..session.total_parts {
        let path = dir.join(part_file_name(idx));
        let bytes = tokio::fs::read(&path).await.map_err(|_| {
            AppError::bad_request(&crate::tr!(
                "error.common_handler.chunk_part_missing",
                index = idx
            ))
        })?;
        parts.extend_from_slice(&bytes);
    }
    Ok(parts)
}

/// 删除会话的全部暂存分片（complete 成功 / abort / 测试清理共用）
pub async fn cleanup_chunk_dir(dir: &std::path::Path) {
    if let Err(e) = tokio::fs::remove_dir_all(dir).await {
        // 目录不存在（已清理）视为成功；其它错误仅日志（清理失败不阻断主流程）
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!("分片暂存目录清理失败（孤儿文件将由定时任务兜底）: {e}");
        }
    }
}

/// 一轮 `.tmp` 孤儿文件清扫的结局（b324）：每数各自可归因，不合并成"清了几个"。
///
/// 立案（可靠性深审 P2）：[`crate::common::atomic_write::write_atomic`] 的失败路径会
/// 清理自己的临时文件，但**进程硬杀**（SIGKILL / OOM / 断电）发生在"create 与 rename
/// 之间"时，`.tmp` 永久残留——失败路径的清理帮不上这种死法。这些文件落在**最终对象
/// 目录**（avatar/file 等上传根树），不在分片暂存区 ⇒ [`sweep_stale_chunk_dirs`] 的
/// 目录级扫描永远碰不到它们，堆积无人知晓。
///
/// 判据：文件名以 `.tmp` 结尾且 mtime 超过 `stale_after`（与分片区的
/// `chunk_session_ttl_secs + 600` 余量同哲学——活跃写盘的窗口远小于它，绝不误删）。
/// 分片暂存区（`__chunks`）被刻意跳过：它的兜底是目录级生命周期（会话 TTL），文件级
/// 扫描与它职责重叠且会重复统计。
///
/// **同步阻塞 fs**——调用方必须包在 `spawn_blocking` 里（与 [`sweep_stale_chunk_dirs`]
/// 同模式）。`now` 由调用方注入（判据可证伪，不必真等 24h）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmpSweep {
    /// 本轮删除的 `.tmp` 文件数
    pub removed: usize,
    /// 判定超龄但删除失败（下一轮重试）
    pub remove_failed: usize,
    /// `.tmp` 存在但 mtime 读不出来 ⇒ 本轮不删（不猜时刻）
    pub mtime_unknown: usize,
    /// 子目录列不出来 ⇒ 该子树下的 `.tmp` **一个都没检查**（不是"该子树干净"）
    pub unreadable_dirs: usize,
    /// 枚举目录条目时的瞬时失败条数（list_dir 的 entry_errors 汇总）
    pub entry_errors: usize,
    /// 根目录的三态结局
    pub root: DirRead,
}

impl TmpSweep {
    fn new() -> Self {
        Self {
            removed: 0,
            remove_failed: 0,
            mtime_unknown: 0,
            unreadable_dirs: 0,
            entry_errors: 0,
            root: DirRead::Unreadable,
        }
    }

    /// 与 [`StaleSweep::needs_attention`] 同哲学：该动手却没做成 / 没检查成，都要点名。
    pub fn needs_attention(&self) -> bool {
        self.remove_failed > 0
            || self.mtime_unknown > 0
            || self.unreadable_dirs > 0
            || self.entry_errors > 0
            || self.root == DirRead::Unreadable
    }

    /// 合并多棵上传根（`common_dir` / `avatar_dir` 父目录不同时）的清扫结果。
    ///
    /// 计数字段逐项求和；根状态取最需要关注的一档：任一 `Unreadable` ⇒ `Unreadable`，
    /// 否则任一 `Listed` ⇒ `Listed`，全部 `Absent` 才返回 `Absent`，保证
    /// `needs_attention()` 不会因为第二个根读不出来而被第一个根的成功掩盖。
    pub fn combine(sweeps: &[TmpSweep]) -> Self {
        let mut out = Self::new();
        out.root = if sweeps.iter().any(|s| s.root == DirRead::Unreadable) {
            DirRead::Unreadable
        } else if sweeps.iter().any(|s| s.root == DirRead::Listed) {
            DirRead::Listed
        } else {
            DirRead::Absent
        };
        for s in sweeps {
            out.removed += s.removed;
            out.remove_failed += s.remove_failed;
            out.mtime_unknown += s.mtime_unknown;
            out.unreadable_dirs += s.unreadable_dirs;
            out.entry_errors += s.entry_errors;
        }
        out
    }

    /// 一句自足的结论（不含路径）：供 WARN/INFO 直接打出。
    pub fn detail(&self) -> String {
        let root = match self.root {
            DirRead::Listed => "listed",
            DirRead::Absent => "absent",
            DirRead::Unreadable => "unreadable",
        };
        format!(
            "root={root} removed={} remove_failed={} mtime_unknown={} unreadable_dirs={} entry_errors={}",
            self.removed,
            self.remove_failed,
            self.mtime_unknown,
            self.unreadable_dirs,
            self.entry_errors,
        )
    }
}

/// 扫 `{upload_root}` 树（跳过 `__chunks`，见 [`TmpSweep`] 立案）并删除 mtime 超过
/// `stale_after` 的 `.tmp` 文件。
///
/// · 深度优先但**显式栈**（不递归——恶意深目录树下栈溢出不可接受，目录深度无上界）；
/// · 只删**文件**（符号链接/目录一律不碰，`file_type().is_file()` 判据）；
/// · `.tmp` 后缀判据覆盖 atomic_write 的隐藏形状 `.{tag}.{pid}.{nano}.{seq}.tmp`；
/// · 根目录不存在 ⇒ `root=Absent` 正常安静返回（未使用上传的部署每轮都会走到这里）。
pub fn sweep_stale_tmp_files(
    upload_root: &std::path::Path,
    stale_after: std::time::Duration,
    now: std::time::SystemTime,
) -> TmpSweep {
    let mut out = TmpSweep::new();
    let listing = list_dir(upload_root);
    out.root = listing.outcome;
    if listing.outcome != DirRead::Listed {
        if let Some(reason) = listing.reason {
            tracing::warn!(
                root = %crate::common::redact::fold_abs_paths(&reason),
                "tmp_sweep: 上传根目录读不出来 ⇒ 本轮一个 .tmp 残留都没检查"
            );
        }
        return out;
    }

    // 显式栈的深度优先：list_dir 的 entries 是**混合条目**（目录+文件同列，见 DirListing 文档），
    // 因此**入栈前必须分类**——只有 is_dir() 的条目进栈；文件直接进入候选判定。
    // （否则文件路径被 pop 后送去 list_dir，"存在但不是目录"会被 not_found_outcome
    // 判成 Unreadable，一次扫描就把根下的每个文件都错报成 unreadable_dirs。）
    let mut stack: Vec<std::path::PathBuf> = Vec::new();
    for path in listing.entries {
        classify_entry(&path, &mut stack, stale_after, now, &mut out);
    }
    while let Some(dir) = stack.pop() {
        // 跳过分片暂存区（职责分离，见 TmpSweep 文档）
        if dir.file_name().is_some_and(|n| n == CHUNKS_DIR_NAME) {
            continue;
        }
        let entries = list_dir(&dir);
        out.entry_errors += entries.entry_errors;
        match entries.outcome {
            DirRead::Listed => {
                for path in entries.entries {
                    classify_entry(&path, &mut stack, stale_after, now, &mut out);
                }
            }
            // 子目录在两次遍历之间被删掉 ⇒ 无事可做；真读不出来 ⇒ 计数点名
            DirRead::Absent => {}
            DirRead::Unreadable => {
                out.unreadable_dirs += 1;
                if let Some(reason) = entries.reason {
                    tracing::warn!(
                        detail = %reason,
                        "tmp_sweep: 子目录读不出来 ⇒ 该子树的 .tmp 本轮未检查"
                    );
                }
                continue;
            }
        }
    }
    out
}

/// 单个混合条目的分类（入栈前判定）：目录进栈、文件进候选判定、元数据读不出的
/// `.tmp` 形状条目计 `mtime_unknown`（不猜时刻——与 [`process_tmp_candidate`] 同归因）。
fn classify_entry(
    path: &std::path::Path,
    stack: &mut Vec<std::path::PathBuf>,
    stale_after: std::time::Duration,
    now: std::time::SystemTime,
    out: &mut TmpSweep,
) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => stack.push(path.to_path_buf()),
        Ok(m) => process_tmp_candidate(path, m.is_file(), stale_after, now, out),
        Err(_) => {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".tmp"))
            {
                out.mtime_unknown += 1;
            }
        }
    }
}

/// 单个条目的 `.tmp` 候选判定与删除（从主循环拆出的纯决策，便于按形状计数）。
///
/// 判龄复用 [`stale_verdict`] 单一事实源（与分片目录级判据同款：age 严格大于阈值才删、
/// 时钟偏移一律按新鲜处理、时刻取不到计 `mtime_unknown` 不猜）。删除结局经
/// [`RemoveOutcome`] 归类——`NotFound`（并发方已删）= 幂等成功。
fn process_tmp_candidate(
    path: &std::path::Path,
    is_file: bool,
    stale_after: std::time::Duration,
    now: std::time::SystemTime,
    out: &mut TmpSweep,
) {
    let is_tmp = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".tmp"));
    if !is_tmp || !is_file {
        return;
    }
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => {
            out.mtime_unknown += 1;
            return;
        }
    };
    if stale_verdict(meta.modified().ok(), now, stale_after) != StaleVerdict::Stale {
        return;
    }
    match std::fs::remove_file(path) {
        Ok(()) => out.removed += 1,
        Err(e) => match classify_remove(&Err(e)) {
            RemoveOutcome::Removed | RemoveOutcome::AlreadyGone => out.removed += 1,
            RemoveOutcome::Failed => out.remove_failed += 1,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg() -> UploadConfig {
        crate::config::UploadConfig {
            backend: "local".to_string(),
            avatar_dir: "avatar".to_string(),
            avatar_url_prefix: "/uploads/avatar".to_string(),
            avatar_allowed_exts: vec!["png".to_string()],
            avatar_max_size: 1_000_000,
            common_dir: "file".to_string(),
            common_url_prefix: "/uploads/file".to_string(),
            common_allowed_exts: vec!["png".to_string(), "zip".to_string(), "pdf".to_string()],
            common_max_size: 10 * 1024 * 1024,
            common_chunk_max_total_size: 1024 * 1024 * 1024,
            chunk_session_ttl_secs: 7200,
            s3: Default::default(),
        }
    }

    /// b255：单片上限由服务端推导，任何一片都不得超；末片可更小。
    #[test]
    fn expected_part_size_is_server_derived_and_bounded() {
        assert_eq!(expected_part_size(100, 10), 10); // 整除
        assert_eq!(expected_part_size(101, 10), 11); // 向上取整
        assert_eq!(expected_part_size(1, 10_000), 1); // 极端小片：上限 1 字节
        // 放大攻击形态：声明 1MB/10000 片 ⇒ 单片上限 105 字节，不是 body_limit。
        let cap = expected_part_size(1024 * 1024, 10_000);
        assert!(cap <= 105, "单片上限必须来自 total_size 推导，实得 {cap}");
        assert!(
            cap * 10_000 <= 1024 * 1024 + 10_000,
            "累计落盘不超过声明总量（含取整）"
        );
    }

    /// b256 回归：真实客户端（前端固定 5MiB 切片、8MiB 分流）对非整除文件
    /// 每片都大于 `ceil(total/parts)`。单片上限必须取 `max(下界, 声明片长)`，
    /// 否则 9MiB/2 片的首片会被 4.5MiB 误拒——b255 只按 expected 判上限的缺陷形态。
    #[test]
    fn part_size_limit_accepts_real_client_shapes() {
        const MIB: u64 = 1024 * 1024;
        const BODY: usize = 10 * 1024 * 1024;
        // 9MiB 文件：前端 parts=ceil(9/5)=2、每片 5MiB
        assert_eq!(part_size_limit(9 * MIB, 2, 5 * MIB, BODY), 5 * MIB);
        // 12MiB 文件：parts=3、每片 5MiB
        assert_eq!(part_size_limit(12 * MIB, 3, 5 * MIB, BODY), 5 * MIB);
        // 末片更小，不抬高上限
        assert_eq!(part_size_limit(10_000_001, 2, 5 * MIB, BODY), 5 * MIB);
        // 声明的片长小于推导下界 ⇒ 取下界（客户端声明不会让上限缩到判不了）
        assert_eq!(part_size_limit(100, 2, 1, BODY), 50);
        // 未声明（旧客户端/旧载荷）= 只取下界
        assert_eq!(part_size_limit(9 * MIB, 2, 0, BODY), 9 * MIB / 2);
        // 声明值超 body limit 被截断，不放大到 body 之外
        assert_eq!(part_size_limit(100, 2, 100 * MIB, BODY), 10 * MIB);
    }

    /// b256：init 必须放行真实客户端形状（9MiB/2 片/5MiB 与 12MiB/3 片/5MiB），
    /// 同时把"声大量小"的放大面钳在 total + body_limit 以内。
    #[test]
    fn validate_init_accepts_real_shapes_and_bounds_amplification() {
        let cfg = base_cfg();
        const MIB: u64 = 1024 * 1024;
        const BODY: usize = 10 * 1024 * 1024;
        // 真实客户端两种形状都必须通过
        assert!(validate_init("a.zip", 2, 9 * MIB, 5 * MIB, BODY, &cfg).is_ok());
        assert!(validate_init("a.zip", 3, 12 * MIB, 5 * MIB, BODY, &cfg).is_ok());
        // 未声明 part_size 的旧客户端照常
        assert!(validate_init("a.zip", 2, 9 * MIB, 0, BODY, &cfg).is_ok());
        // 放大攻击：1MiB 总量声明 10000 片、片长 10MiB ⇒ 总容量闸拒绝
        assert!(validate_init("a.zip", 10_000, MIB, 10 * MIB, BODY, &cfg).is_err());
        // 声明片长超 body limit ⇒ 直接拒（单请求根本过不了 body 层）
        assert!(validate_init("a.zip", 2, 9 * MIB, 20 * MIB, BODY, &cfg).is_err());
        // 收缩面（片数远超片长所需）照旧拒绝
        assert!(validate_init("a.zip", 100, 9 * MIB, 1024, BODY, &cfg).is_err());
    }

    /// b194：磁盘是 received 的事实源。并发落 0/2/1 三片（乱序）后扫描必须全收且有序——
    /// 这正是 session JSON read-modify-write 会丢、而磁盘不会丢的形态（可证伪）。
    #[test]
    fn received_from_disk_is_ordered_and_complete_regardless_of_write_order() {
        let td = std::env::temp_dir().join(format!("chunk_recv_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&td).unwrap();
        for idx in [2u32, 0, 1] {
            std::fs::write(td.join(part_file_name(idx)), b"x").unwrap();
        }
        // 噪声：非法文件名、越界索引，都不得进 received
        std::fs::write(td.join("nonsense.part"), b"x").unwrap();
        std::fs::write(td.join("99999999.part"), b"x").unwrap(); // >= total_parts(3)
        let got = received_from_disk(&td, 3).expect("目录可读");
        assert_eq!(got, vec![0, 1, 2]);
        std::fs::remove_dir_all(&td).ok();
    }

    /// 目录伪装成分片名（在索引范围内）不得被算作已收——否则断点续传误判后 merge 卡死。
    #[test]
    fn received_from_disk_ignores_directory_disguised_as_part() {
        let td = std::env::temp_dir().join(format!("chunk_dirpart_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(td.join(part_file_name(0))).unwrap(); // 00000000.part 是目录
        let got = received_from_disk(&td, 3).expect("目录可读");
        assert!(got.is_empty(), "目录不得被算作分片：{got:?}");
        std::fs::remove_dir_all(&td).ok();
    }

    /// b256 三态：目录**不存在** = 确定空集（init 后无分片落盘的正常态），不是"读不出来"。
    /// 调用方据此回 received=0 / 400 chunk_parts_missing，不再误报 500。
    #[test]
    fn received_from_disk_missing_dir_is_empty_not_none() {
        let missing = std::env::temp_dir().join(format!("chunk_no_such_{}", uuid::Uuid::new_v4()));
        assert_eq!(received_from_disk(&missing, 3), Some(Vec::new()));
    }

    /// fail-closed：目录**存在但读失败**（路径是普通文件 ⇒ read_dir 报 NotADirectory）
    /// 必须返回 None（调用方报错），不得读成"没有分片"（空集）。与上面的 NotFound 分支
    /// 合起来钉死三态：空集 / 读不出来 / 有分片互不混淆。
    #[test]
    fn received_from_disk_unreadable_is_none_not_empty() {
        let file = std::env::temp_dir().join(format!("chunk_not_a_dir_{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, b"x").expect("造一个普通文件当目录路径");
        assert_eq!(received_from_disk(&file, 3), None);
        std::fs::remove_file(&file).ok();
    }

    #[test]
    fn test_validate_init_happy_path() {
        let cfg = base_cfg();
        let ext = validate_init(
            "photo.zip",
            4,
            10 * 1024 * 1024,
            3 * 1024 * 1024,
            10 * 1024 * 1024,
            &cfg,
        )
        .unwrap();
        assert_eq!(ext, "zip");
    }

    #[test]
    fn test_validate_init_rejects_dangerous_and_unlisted() {
        let cfg = base_cfg();
        assert!(validate_init("evil.html", 1, 100, 0, 10 * 1024 * 1024, &cfg).is_err());
        assert!(validate_init("evil.exe", 1, 100, 0, 10 * 1024 * 1024, &cfg).is_err());
        assert!(validate_init("no_ext_allowed.txt", 1, 100, 0, 10 * 1024 * 1024, &cfg).is_err());
    }

    #[test]
    fn test_validate_init_accepts_jpg_jpeg_alias_consistently() {
        let mut cfg = base_cfg();
        cfg.common_allowed_exts = vec!["jpeg".to_string()];
        let ext = validate_init("photo.jpg", 1, 100, 0, 10 * 1024 * 1024, &cfg).unwrap();
        assert_eq!(ext, "jpg");
        assert!(
            validate_init("photo.png", 1, 100, 0, 10 * 1024 * 1024, &cfg).is_err(),
            "别名归一不能放宽到未配置的图片类型"
        );
    }

    #[test]
    fn test_validate_init_rejects_oversize_and_parts() {
        let cfg = base_cfg();
        // 总超限（> 1GB）
        assert!(
            validate_init("big.zip", 8, 1025 * 1024 * 1024, 0, 10 * 1024 * 1024, &cfg).is_err()
        );
        // 零分片 / 超分片数
        assert!(validate_init("a.zip", 0, 100, 0, 10 * 1024 * 1024, &cfg).is_err());
        assert!(validate_init("a.zip", 10_001, 100, 0, 10 * 1024 * 1024, &cfg).is_err());
        // 单片推导大小 > body limit（构造总大小合法但片数过少导致单片超限）
        assert!(validate_init("a.zip", 1, 20 * 1024 * 1024, 0, 10 * 1024 * 1024, &cfg).is_err());
    }

    #[test]
    fn test_validate_init_bounds_original_filename() {
        let cfg = base_cfg();
        const BODY: usize = 10 * 1024 * 1024;
        let at_limit = format!("{}.zip", "a".repeat(251));
        assert_eq!(at_limit.chars().count(), 255);
        assert!(validate_init(&at_limit, 1, 100, 0, BODY, &cfg).is_ok());
        let over_limit = format!("{}.zip", "a".repeat(252));
        assert!(validate_init(&over_limit, 1, 100, 0, BODY, &cfg).is_err());
        assert!(validate_init("", 1, 100, 0, BODY, &cfg).is_err());
        assert!(validate_init("evil\n.zip", 1, 100, 0, BODY, &cfg).is_err());
        assert!(validate_init("evil\0.zip", 1, 100, 0, BODY, &cfg).is_err());
        // 超大 JSON 文件名不应先逐字符扫描再拒：直接按字节上界快速失败
        let huge = format!("{}.zip", "a".repeat(1_000_000));
        assert!(validate_init(&huge, 1, 100, 0, BODY, &cfg).is_err());
    }

    #[test]
    fn test_session_id_validation() {
        assert!(validate_session_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
        // 路径穿越 / 键注入 / 错误长度
        assert!(validate_session_id("../../etc").is_err());
        assert!(validate_session_id("").is_err());
        assert!(validate_session_id("short").is_err());
        assert!(validate_session_id("550e8400-e29b-41d4-a716-44665544000!").is_err());
    }

    #[test]
    fn test_part_file_name_zero_padded() {
        assert_eq!(part_file_name(0), "00000000.part");
        assert_eq!(part_file_name(12345), "00012345.part");
        // 字典序 = 数值序
        assert!(part_file_name(9) < part_file_name(10));
    }

    #[test]
    fn test_session_roundtrip_and_store_key() {
        let mut s = ChunkSession {
            file_name: "a.zip".to_string(),
            ext: "zip".to_string(),
            total_parts: 3,
            // 批次十八：total_size 新字段——serde default 兼容旧载荷（下方 parse 验证）
            total_size: 11 * 1024 * 1024,
            // b256：客户端声明片长，同样走 serde default（旧载荷 = 0）
            part_size: 5 * 1024 * 1024,
            received: BTreeSet::from([2, 0]),
            tenant_id: 5,
        };
        let raw = s.serialize();
        let parsed = ChunkSession::parse(&raw).unwrap();
        assert_eq!(parsed.received, BTreeSet::from([0, 2]));
        assert_eq!(parsed.tenant_id, 5);
        // total_size 往返 + 预分配容量来源
        assert_eq!(parsed.total_size, 11 * 1024 * 1024);
        assert_eq!(parsed.part_size, 5 * 1024 * 1024);
        // 键含租户维度
        assert_eq!(ChunkSession::store_key(5, "abc"), "upload_session:5:abc");
        // 损坏数据 parse 返回 Err（不 panic）
        assert!(ChunkSession::parse("not-json").is_err());
        // 旧会话载荷（无 total_size 字段）→ serde default 兼容
        let legacy = serde_json::json!({
            "file_name": "a.zip", "ext": "zip", "total_parts": 2,
            "received": [0, 1], "tenant_id": 0
        });
        let parsed_legacy = ChunkSession::parse(&legacy.to_string()).unwrap();
        assert_eq!(parsed_legacy.total_size, 0);
        assert_eq!(
            parsed_legacy.part_size, 0,
            "旧载荷缺 part_size 必须 default 0"
        );
        s.received.insert(1);
        assert_eq!(s.received.len(), 3);
    }

    /// b197：幂等结果键必须与会话键同租户维度、独立前缀，且结果载荷可往返。
    #[test]
    fn test_completed_upload_result_key_and_roundtrip() {
        let done = CompletedUpload {
            url: "/uploads/5/uuid.pdf".to_string(),
            file_name: "/uploads/5/uuid.pdf".to_string(),
            new_file_name: "uuid.pdf".to_string(),
            original_filename: "报告.pdf".to_string(),
        };
        let raw = done.serialize();
        let parsed = CompletedUpload::parse(&raw).unwrap();
        assert_eq!(parsed.url, done.url);
        assert_eq!(parsed.original_filename, done.original_filename);
        // 键含租户维度、与会话键前缀不同（撞名会让 get 会话拿到结果 JSON）
        assert_eq!(
            CompletedUpload::result_key(5, "abc"),
            "upload_complete:5:abc"
        );
        assert_ne!(
            CompletedUpload::result_key(5, "abc"),
            ChunkSession::store_key(5, "abc")
        );
        assert_ne!(
            CompletedUpload::result_key(5, "abc"),
            CompletedUpload::result_key(6, "abc")
        );
        assert!(CompletedUpload::parse("not-json").is_err());
    }

    #[tokio::test]
    async fn test_merge_parts_order_and_missing() {
        let tmp = std::env::temp_dir().join(format!("it_chunk_{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&tmp).await.unwrap();
        let session = ChunkSession {
            file_name: "a.bin".to_string(),
            ext: "bin".to_string(),
            total_parts: 3,
            total_size: 8, // AAA+BBB+CC = 8 字节（预分配容量来源）
            part_size: 0,
            received: BTreeSet::from([0, 1, 2]),
            tenant_id: 0,
        };
        for (idx, content) in [(0u32, b"AAA".as_slice()), (1, b"BBB"), (2, b"CC")] {
            tokio::fs::write(tmp.join(part_file_name(idx)), content)
                .await
                .unwrap();
        }
        let merged = merge_parts(&tmp, &session).await.unwrap();
        assert_eq!(merged, b"AAABBBCC");

        // b194：session.received 为空（并发覆盖丢失的旧快照）但磁盘有全部分片 ⇒ merge 必须成功。
        // 这一条钉死"磁盘是权威、不再读 session.received"——若实现退回旧判据，这里立刻红。
        let stale_meta = ChunkSession {
            received: BTreeSet::new(),
            ..session.clone()
        };
        assert_eq!(merge_parts(&tmp, &stale_meta).await.unwrap(), b"AAABBBCC");

        // 缺片：磁盘少 1 片 → Err（与 session.received 声称多少无关）
        tokio::fs::remove_file(tmp.join(part_file_name(1)))
            .await
            .unwrap();
        assert!(merge_parts(&tmp, &session).await.is_err());
        let full_meta = ChunkSession {
            received: BTreeSet::from([0, 1, 2]),
            ..session.clone()
        };
        assert!(
            merge_parts(&tmp, &full_meta).await.is_err(),
            "磁盘缺片时 session 声称齐全也必须 Err"
        );

        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn test_cleanup_chunk_dir_idempotent() {
        let tmp = std::env::temp_dir().join(format!("it_chunk_{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&tmp).await.unwrap();
        cleanup_chunk_dir(&tmp).await;
        // 二次清理（目录已不存在）静默成功
        cleanup_chunk_dir(&tmp).await;
    }

    // ==================== b156 #50：孤儿分片清理的三态通道 ====================

    /// 一个一次性暂存区根目录（`{tmp}/uploads`），用例结束物理删除。
    ///
    /// 刻意用 uuid 命名：清理判据扫的是**真实目录树**，同机并行用例若共用 `__chunks`
    /// 就会互相删到对方的夹具（AGENTS ㉕：隔离必须由磁盘作证，不能由名字作证）。
    struct ScratchRoot(PathBuf);

    impl ScratchRoot {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!("it_{tag}_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).expect("建一次性暂存区根目录失败");
            Self(root)
        }

        fn session(&self, tenant: i64, sid: &str) -> PathBuf {
            let dir = chunk_dir(&self.0, tenant, sid);
            std::fs::create_dir_all(&dir).expect("建会话目录失败");
            std::fs::write(dir.join("00000000.part"), b"x").expect("写分片夹具失败");
            dir
        }

        /// 在 `after` 之后**确实拿到一个更大的 mtime** 时才把目录留在原地。
        ///
        /// 立项是实测事实，不是谨慎：本机（NTFS + Windows 系统时钟）连续创建两个目录常常
        /// 得到**完全相同**的时间戳（探针读数 `diff_ns=0`，且事后往目录里追加条目也不刷新它的
        /// mtime），而分开时的间距**没有任何下限**——b157 权威轮实测到 656.5µs（此前注释写的
        /// "粒度约 15.6ms"被这一枚读数证伪：那只是同一系统时钟下的另一种取值）。
        /// 于是"一老一新"的混合态**不能**由创建顺序假设，也不能假设"至少差 1ms"，
        /// 只能观察到时间戳真的分开才算夹具成立（㉞：落定只能由事实判，不能由秒表判）。
        /// 取不到分离 ⇒ 响亮 panic 并写出预算，绝不把判据放宽成"两个时间戳相同也算"。
        fn session_after(&self, tenant: i64, sid: &str, after: std::time::SystemTime) -> PathBuf {
            for _ in 0..40 {
                let dir = self.session(tenant, sid);
                if dir_mtime(&dir) > after {
                    return dir;
                }
                std::fs::remove_dir_all(&dir).expect("回收未分开的夹具目录失败");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!(
                "40 次重试（≈200ms）内目录 mtime 都没有前进 ⇒ 本机文件系统的时间戳粒度\u{3e}\
                 该夹具的预算，必须换构造方式（例如显式设置 mtime），不得放宽混合态判据"
            )
        }
    }

    impl Drop for ScratchRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 取目录的 mtime（判据只用来**推阈值**，不假设创建顺序）。
    ///
    /// 取不到就 panic 并点名是哪个夹具：那属"判据的输入坏了"（AGENTS ②），不得让后面的
    /// 断言拿一个假时刻继续跑——那样红出来会被读成产品缺陷。
    fn dir_mtime(dir: &std::path::Path) -> std::time::SystemTime {
        std::fs::metadata(dir)
            .and_then(|m| m.modified())
            .unwrap_or_else(|e| {
                panic!(
                    "夹具目录的 mtime 取不到 ⇒ 阈值无从推起（{}）",
                    crate::common::redact::fold_abs_paths(&e.to_string())
                )
            })
    }

    /// ---------- b324：`.tmp` 孤儿文件清扫（sweep_stale_tmp_files）的行为判据 ----------
    ///
    /// 文件级夹具用 `File::set_modified` 显式注入 mtime——与目录级夹具的轮询构造
    /// （`session_after`）不同，文件的时间戳可以被**精确设置**，不受文件系统时间戳
    /// 粒度困扰（混合态不再需要"观察到时间戳分开"的预算）。
    ///
    /// 把 `path` 的 mtime 显式设为 `t`（std 1.75+ 的 `File::set_modified`）。
    fn set_file_mtime(path: &std::path::Path, t: std::time::SystemTime) {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("打开夹具文件以设置 mtime 失败");
        f.set_modified(t).expect("设置 mtime 失败");
    }

    /// A：混合态——只有超龄 `.tmp` 被删；新鲜的 `.tmp`、最终对象、`__chunks` 区一律不碰。
    #[test]
    fn tmp_sweep_deletes_only_stale_tmp_files() {
        let tmp = ScratchRoot::new("b324_tmpsweep_a");
        let now = std::time::SystemTime::now();
        let old_time = now - std::time::Duration::from_secs(3600);
        let stale_after = std::time::Duration::from_secs(1800);

        // ① 根下的老 .tmp（atomic_write 隐藏形状）：必删
        let old_tmp = tmp.0.join(".avatar.123.456.tmp");
        std::fs::write(&old_tmp, b"x").expect("写夹具失败");
        set_file_mtime(&old_tmp, old_time);
        // ② 根下的新鲜 .tmp（正在写的）：必留
        let fresh_tmp = tmp.0.join(".avatar.999.1.tmp");
        std::fs::write(&fresh_tmp, b"x").expect("写夹具失败");
        // ③ 最终对象（重命名产物，永无 .tmp 后缀但形状相邻）：必留
        let keep = tmp.0.join("final.png");
        std::fs::write(&keep, b"img").expect("写夹具失败");
        // ④ 嵌套子目录里的老 .tmp：必删（树扫必须下探）
        let nested = tmp.0.join("file");
        std::fs::create_dir_all(&nested).expect("建夹具子目录失败");
        let nested_old = nested.join(".f.1.2.tmp");
        std::fs::write(&nested_old, b"x").expect("写夹具失败");
        set_file_mtime(&nested_old, old_time);
        // ⑤ 分片暂存区里的老 .tmp：必留（职责分离——跳过 __chunks）
        let chunks = chunks_root(&tmp.0);
        std::fs::create_dir_all(&chunks).expect("建 __chunks 夹具失败");
        let chunks_old = chunks.join(".z.1.2.tmp");
        std::fs::write(&chunks_old, b"x").expect("写夹具失败");
        set_file_mtime(&chunks_old, old_time);

        let sweep = sweep_stale_tmp_files(&tmp.0, stale_after, now);
        assert_eq!(sweep.root, DirRead::Listed, "根必须可读，实际 {sweep:?}");
        assert_eq!(
            sweep.removed, 2,
            "只应删根与子目录两枚超龄 .tmp，实际 {sweep:?}"
        );
        assert_eq!(sweep.remove_failed, 0, "{sweep:?}");
        assert_eq!(sweep.mtime_unknown, 0, "{sweep:?}");
        assert_eq!(sweep.unreadable_dirs, 0, "{sweep:?}");
        assert!(
            !old_tmp.exists() && !nested_old.exists(),
            "两枚超龄 .tmp 必须消失（old_root={} / old_nested={}）",
            old_tmp.exists(),
            nested_old.exists()
        );
        assert!(
            fresh_tmp.exists() && keep.exists() && chunks_old.exists(),
            "新鲜 .tmp / 最终对象 / __chunks 区文件必须原样在"
        );
        assert!(
            !sweep.needs_attention(),
            "干净的一轮不得报需要关注：{}",
            sweep.detail()
        );
    }

    /// A2：阈值方向对照——同一条 `.tmp` 在"age 恰等于阈值"时必须不删。
    ///
    /// 少了这一条，"永远不删"的实现也能通过 A。
    #[test]
    fn tmp_sweep_keeps_file_when_threshold_not_reached() {
        let tmp = ScratchRoot::new("b324_tmpsweep_a2");
        let path = tmp.0.join(".x.1.1.tmp");
        std::fs::write(&path, b"x").expect("写夹具失败");
        let m = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .expect("取夹具 mtime 失败");
        let one_sec = std::time::Duration::from_secs(1);
        let sweep = sweep_stale_tmp_files(&tmp.0, one_sec, m + one_sec);
        assert_eq!(
            (sweep.removed, sweep.remove_failed, path.exists()),
            (0, 0, true),
            "age 恰等于阈值（严格大于才过期）时必须不删，实际 {sweep:?}"
        );
        assert!(!sweep.needs_attention(), "{}", sweep.detail());
    }

    /// A3：根目录不存在 ⇒ `Absent` 安静返回（未使用上传的部署每轮都走到这里）。
    #[test]
    fn tmp_sweep_treats_absent_root_as_quiet_normal() {
        let tmp = ScratchRoot::new("b324_tmpsweep_a3");
        let missing = tmp.0.join("no_such_dir");
        let sweep = sweep_stale_tmp_files(
            &missing,
            std::time::Duration::from_secs(1),
            std::time::SystemTime::now(),
        );
        assert_eq!(sweep.root, DirRead::Absent, "{sweep:?}");
        assert_eq!(sweep.removed, 0, "{sweep:?}");
        assert!(
            !sweep.needs_attention(),
            "Absent 是常态不是缺陷：{}",
            sweep.detail()
        );
    }

    #[test]
    fn tmp_sweep_combine_sums_counters_and_keeps_worst_root_state() {
        let tmp = ScratchRoot::new("b551_tmpsweep_combine");
        let now = std::time::SystemTime::now();
        let old = tmp.0.join(".combine.1.1.tmp");
        std::fs::write(&old, b"x").expect("写夹具失败");
        set_file_mtime(&old, now - std::time::Duration::from_secs(3600));
        let listed = sweep_stale_tmp_files(&tmp.0, std::time::Duration::from_secs(600), now);
        let absent = sweep_stale_tmp_files(
            &tmp.0.join("missing_root"),
            std::time::Duration::from_secs(600),
            now,
        );
        assert_eq!(listed.root, DirRead::Listed);
        assert_eq!(absent.root, DirRead::Absent);
        let merged = TmpSweep::combine(&[listed, absent]);
        assert_eq!(merged.removed, 1, "两棵树的删除数必须求和: {merged:?}");
        assert_eq!(merged.root, DirRead::Listed, "{merged:?}");
        assert!(!merged.needs_attention(), "{}", merged.detail());

        let mut unreadable = TmpSweep::new();
        unreadable.root = DirRead::Unreadable;
        unreadable.remove_failed = 2;
        unreadable.unreadable_dirs = 3;
        let mut counted = TmpSweep::new();
        counted.root = DirRead::Listed;
        counted.mtime_unknown = 4;
        counted.entry_errors = 5;
        let bad = TmpSweep::combine(&[counted, unreadable]);
        assert_eq!(bad.root, DirRead::Unreadable, "任一不可读必须覆盖为不可读");
        assert_eq!(bad.remove_failed, 2);
        assert_eq!(bad.unreadable_dirs, 3);
        assert_eq!(bad.mtime_unknown, 4);
        assert_eq!(bad.entry_errors, 5);
        assert!(
            bad.needs_attention(),
            "不可读根不得被另一颗根的 Listed 掩盖"
        );
    }

    /// A4：`mtime_unknown` 归因——形状是 `.tmp` 但元数据读不出的条目必须计数（不猜时刻）。
    ///
    /// 用"不存在的 .tmp 路径"直接驱动纯决策函数 `process_tmp_candidate`：
    /// metadata Err ⇒ `mtime_unknown` 必须进数（盘上构造不出"在场却读不出"，与
    /// not_found_outcome 的 ① 同哲学——判据由合成输入证伪）。
    #[test]
    fn tmp_candidate_counts_unknown_mtime_instead_of_guessing() {
        let mut out = TmpSweep::new();
        let missing =
            std::env::temp_dir().join(format!("it_b324_no_such_{}.tmp", uuid::Uuid::new_v4()));
        process_tmp_candidate(
            &missing,
            true,
            std::time::Duration::from_secs(1),
            std::time::SystemTime::now(),
            &mut out,
        );
        assert_eq!(
            (out.mtime_unknown, out.removed, out.remove_failed),
            (1, 0, 0),
            "元数据读不出的 .tmp 必须进 mtime_unknown，实际 {out:?}"
        );
    }

    /// A：混合态——只有超过阈值的会话目录被删，新鲜的那个原样留着。
    ///
    /// 这是**行为**判据（不是"函数体里出现过 list_dir"那种形状锁）：删错了就是删错了，
    /// 只能由磁盘上的存在性作证（AGENTS 78(c)：语义只能由行为用例承重）。
    #[test]
    fn sweep_deletes_only_the_stale_session_dir() {
        let tmp = ScratchRoot::new("b156_sweep_a");
        let old = tmp.session(7, "sid-old");
        let m_old = dir_mtime(&old);
        // 阈值由**实测的两个时间戳**推出，不假设"过了多少毫秒"：夹具保证 m_fresh > m_old，
        // 取二者间距的一半 ⇒ old 必然越过阈值、fresh 的 age 恰为 0 必然留在阈值内。
        let fresh = tmp.session_after(7, "sid-fresh", m_old);
        let m_fresh = dir_mtime(&fresh);
        let age_old = m_fresh
            .duration_since(m_old)
            .expect("夹具已保证 m_fresh 晚于 m_old");
        // 夹具的两条**构造前提**，不是"间距够不够大"：
        // ① 两个时刻必须真的分开（`session_after` 已保证，这里再判一次是给判据自己兜底——
        //    将来若有人把夹具换成"按创建顺序假设"，这一条会当场红而不是让下面假绿）；
        // ② 由半距推出的阈值必须**严格小于** old 的年龄，否则混合态构造不出来。
        // 刻意**不**设"至少 1ms"这类量级下限：`sweep` 的参照时刻由参数显式给定（`now = m_fresh`），
        // 新鲜目录的 age 恒为 0，任何正的间距都构造得出混合态；把下限记成机器时间戳粒度会让
        // 同一份代码在快机器上红（b157 权威轮实测 656.5µs 即为此），属 ④ 禁的"结论由环境决定"。
        assert!(
            age_old > std::time::Duration::ZERO,
            "夹具的两个 mtime 相同 ⇒ 阈值无从推起，混合态没被构造出来"
        );
        let stale_after = age_old / 2;
        assert!(
            stale_after < age_old,
            "阈值 {stale_after:?} 没有落在 old 的年龄 {age_old:?} 之内 ⇒ 判据的输入坏了"
        );

        let sweep = sweep_stale_chunk_dirs(&tmp.0, stale_after, m_fresh);
        assert_eq!(
            sweep.root,
            DirRead::Listed,
            "根目录必须判为可读，实际 {sweep:?}"
        );
        assert_eq!(sweep.removed, 1, "只应删掉过期那一个，实际 {sweep:?}");
        assert_eq!(sweep.remove_failed, 0, "{sweep:?}");
        assert!(
            !old.exists() && fresh.exists(),
            "过期目录必须消失、新鲜目录必须原样在（old 已删={} / fresh 仍在={}）",
            !old.exists(),
            fresh.exists()
        );
        assert!(
            !sweep.needs_attention(),
            "干净的一轮（删掉了该删的、没删不该删的）不得报需要关注：{}",
            sweep.detail()
        );
    }

    /// A2：`stale_after` 生效方向——同一条目录在"阈值还没到"时必须留在原地。
    ///
    /// 少了这一条对照组，"永远不删"的实现也能通过 A（A 只断"过期那个被删"）。
    #[test]
    fn sweep_keeps_the_dir_when_threshold_not_reached() {
        let tmp = ScratchRoot::new("b156_sweep_a2");
        let dir = tmp.session(9, "sid-only");
        let m = dir_mtime(&dir);
        let one_sec = std::time::Duration::from_secs(1);
        let sweep = sweep_stale_chunk_dirs(&tmp.0, one_sec, m + one_sec);
        assert_eq!(
            (sweep.removed, sweep.remove_failed, dir.exists()),
            (0, 0, true),
            "age 恰等于阈值（严格大于才过期）时必须不删，实际 {sweep:?}"
        );
        assert!(
            !sweep.needs_attention(),
            "阈值未到属正常安静：{}",
            sweep.detail()
        );
        // 正向对照：把 `now` 再推后 1ms 就必须删 ⇒ 证明上面那个 0 是"没到点"而不是"没在扫"。
        // 取 1ms 而不是 1ns：`SystemTime` 在本机按 FILETIME（100ns）往返，实测 `±1ns`
        // 被截回原值 ⇒ 那条对照会**恒不删**，判据就红在自己的时刻精度上（⑯(a) 的同族）。
        let again = sweep_stale_chunk_dirs(
            &tmp.0,
            one_sec,
            m + one_sec + std::time::Duration::from_millis(1),
        );
        assert_eq!(
            (again.removed, again.root, dir.exists()),
            (1, DirRead::Listed, false),
            "同一夹具过点后必须删掉，否则上一条的 0 无法归因于阈值：{again:?}"
        );
    }

    /// B：根目录不存在 ⇒ 安静（`Absent` 且不需要关注），与"存在但读不出来"必须分成两档。
    #[test]
    fn absent_root_is_quiet_but_unreadable_root_is_not() {
        let tmp = ScratchRoot::new("b156_sweep_b");
        let sweep = sweep_stale_chunk_dirs(
            &tmp.0,
            std::time::Duration::from_secs(1),
            std::time::SystemTime::now(),
        );
        assert_eq!(
            sweep.root,
            DirRead::Absent,
            "未用过分片上传的部署必须读成缺失，实际 {sweep:?}"
        );
        assert!(
            !sweep.needs_attention(),
            "缺失态是常态，不得每轮产出噪声（⑯(c)）：{}",
            sweep.detail()
        );
        assert_eq!(sweep.removed, 0, "{sweep:?}");

        // 存在但**不是目录** ⇒ 绝不能读成"没有残留"。这是本项立案的形状：
        // `let Ok(..) = read_dir(..) else { return 0 }` 在这一支给出的正是"零残留"。
        std::fs::write(chunks_root(&tmp.0), b"not a dir").expect("把 __chunks 写成文件失败");
        let bad = sweep_stale_chunk_dirs(
            &tmp.0,
            std::time::Duration::from_secs(1),
            std::time::SystemTime::now(),
        );
        assert_eq!(
            bad.root,
            DirRead::Unreadable,
            "路径存在却不是目录 ⇒ 必须判 Unreadable（两侧 kind 不一致由 symlink_metadata 兜住）：{bad:?}"
        );
        assert!(
            bad.needs_attention(),
            "根本没检查成的一轮必须可观测，否则兜底承诺是假的：{}",
            bad.detail()
        );
        assert!(
            !bad.detail().contains(&tmp.0.to_string_lossy().to_string()),
            "detail 不得含绝对路径（C.9）：{}",
            bad.detail()
        );
    }

    /// C：租户层条目"存在却列不出来" ⇒ 进 `unreadable_tenants` 并跳过该租户，
    /// 而**同一次扫描里另一个租户照常清理**（少这一半，"整轮放弃"也能把计数做出 1）。
    #[test]
    fn unreadable_tenant_is_counted_without_stopping_the_round() {
        let tmp = ScratchRoot::new("b156_sweep_c");
        // 租户层的父层必须先存在，否则"写一个坏租户条目"根本落不了地
        // （实测失败形状：`NotFound`——`__chunks` 还没被任何夹具创建过）。
        std::fs::create_dir_all(chunks_root(&tmp.0)).expect("建租户层根目录失败");
        let dead = chunks_root(&tmp.0).join("11");
        std::fs::write(&dead, b"corrupt").expect("把租户条目写成文件失败");
        let victim = tmp.session(12, "sid-stale");
        let now = dir_mtime(&victim) + std::time::Duration::from_secs(2);

        let sweep = sweep_stale_chunk_dirs(&tmp.0, std::time::Duration::from_secs(1), now);
        assert_eq!(
            sweep.unreadable_tenants, 1,
            "坏租户必须进自己的数：{sweep:?}"
        );
        assert_eq!(
            sweep.removed, 1,
            "坏租户不得让整轮放弃（其余租户照常清理）：{sweep:?}"
        );
        assert!(!victim.exists(), "好租户下的过期目录必须被删：{sweep:?}");
        assert!(
            sweep.needs_attention(),
            "有租户没检查成 ⇒ 本轮残留数不可知，必须可观测：{}",
            sweep.detail()
        );
    }

    /// D：`stale_verdict` 的三态与边界（纯函数，注入时刻 ⇒ 不依赖真过 TTL 两小时）。
    ///
    /// 越过阈值那一支取 **1ms** 而不是 1ns：实测本机 `SystemTime` 的运算按 FILETIME
    /// 的 100ns 粒度往返，`±1ns` 会被截回原值 ⇒ 那种对照会**恒不成立**，判据红在自己的
    /// 时刻精度上而不是产品上（⑯(a)）。"严格大于"这一维由上面那条"恰等于阈值 ⇒ Fresh"
    /// 单独钉住，越过幅度多大都不改变它是否成立。
    #[test]
    fn stale_verdict_separates_fresh_stale_and_unknown() {
        let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let gap = std::time::Duration::from_secs(10);
        assert_eq!(
            stale_verdict(None, base, gap),
            StaleVerdict::Unknown,
            "时刻取不到**不得**读成「新鲜不删」"
        );
        assert_eq!(
            stale_verdict(Some(base), base, gap),
            StaleVerdict::Fresh,
            "age=0 远未到阈值"
        );
        assert_eq!(
            stale_verdict(Some(base - gap), base, gap),
            StaleVerdict::Fresh,
            "恰好等于阈值不判过期（严格大于）——这条边界写成等号会让刚过点的目录被删"
        );
        assert_eq!(
            stale_verdict(
                Some(base - gap - std::time::Duration::from_millis(1)),
                base,
                gap
            ),
            StaleVerdict::Stale,
            "超过阈值 1ms 即过期"
        );
        // mtime 晚于 now（NTP 回拨 / 时钟偏移）：`duration_since` 返回 Err ⇒ 判新鲜而不是"过期删除"
        assert_eq!(
            stale_verdict(Some(base + gap), base, gap),
            StaleVerdict::Fresh,
            "未来的 mtime 属时钟异常，不得据此删除用户数据"
        );
    }

    /// E：删除结局三态——幂等消失 ≠ 成功，真失败必须计数且留痕。
    #[test]
    fn remove_outcome_separates_removed_gone_and_failed() {
        let tmp = ScratchRoot::new("b156_sweep_e");
        let dir = tmp.session(3, "sid-remove");
        let ok = std::fs::remove_dir_all(&dir);
        assert_eq!(classify_remove(&ok), RemoveOutcome::Removed, "{ok:?}");

        // 真实 NotFound：对已不存在的目录再删一次（complete/abort 抢先清理的常态）
        let gone = std::fs::remove_dir_all(&dir);
        assert_eq!(
            classify_remove(&gone),
            RemoveOutcome::AlreadyGone,
            "幂等消失不得计成失败，否则每轮都有一堆假告警：{gone:?}"
        );

        let denied: Result<(), std::io::Error> = Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "synthetic",
        ));
        assert_eq!(
            classify_remove(&denied),
            RemoveOutcome::Failed,
            "真故障必须落进 Failed（否则「清理失败」与「没有残留」同形）"
        );
    }

    /// 纯对账：`NotFound` 一支的裁决**两个方向都受力**。
    ///
    /// 这一支在本机造不出来（`not_found_outcome` 的文档写明了实测缘由），所以判定本身
    /// 只能由"输入 → 结局"的纯用例证伪——把两个分支改回折叠形状必须红（㉖）。
    #[test]
    fn not_found_outcome_separates_absent_from_present_but_unreadable() {
        assert_eq!(
            not_found_outcome(false),
            DirRead::Absent,
            "确实不存在 ⇒ 静默，不得报成读不出来"
        );
        assert_eq!(
            not_found_outcome(true),
            DirRead::Unreadable,
            "在场却枚举不出 ⇒ 必须不是 Absent（本项要消除的正是这一折）"
        );
        assert_ne!(
            not_found_outcome(true),
            not_found_outcome(false),
            "两种结局同形 ⇒ 三态退化成两态"
        );
    }

    /// 接线反查：`list_dir` 的 `NotFound` 一支必须把**在场探测的真值**递给裁决。
    ///
    /// 立项是盘上变异 MA：把 `is_ok()` 换成常量 `false` 之后**端到端零红**（Windows 上
    /// 这一支走不到），判定与调用点之间没有任何可抓的缝。这条尺把"递常量""递取反""没有
    /// 调用点"三个坏形状各签一条，合规形状必须不报（否则反证抓到的是写法而不是缺陷）。
    #[test]
    fn not_found_arm_feeds_the_presence_probe_into_the_decision() {
        let body = crate::common::prod_scan::fn_body(&chunks_production_view(), "pub fn list_dir(")
            .expect("list_dir 的函数体必须取得到（改名或形状变了就同步改判据，不得放宽）");
        let gaps = not_found_wiring_gaps(&body);
        assert!(
            gaps.is_empty(),
            "NotFound 一支的裁决没有吃到在场探测 ⇒ {gaps:?}"
        );

        let constant = not_found_wiring_gaps(&synthetic_list_dir_body("false"));
        assert_eq!(
            constant.len(),
            1,
            "递常量 false 的形状（正是 MA 那一枚）必须恰好报一条：{constant:?}"
        );
        let negated = not_found_wiring_gaps(&synthetic_list_dir_body(
            "std::fs::symlink_metadata(dir).is_err()",
        ));
        assert_eq!(
            negated.len(),
            1,
            "把在场探测取反的形状必须恰好报一条：{negated:?}"
        );
        let absent_call = not_found_wiring_gaps(
            "fn list_dir(dir: &std::path::Path) -> DirListing { DirListing { outcome: DirRead::Absent, entries: Vec::new(), reason: None, entry_errors: 0 } }",
        );
        assert_eq!(
            absent_call.len(),
            1,
            "裁决调用点整个消失时必须报（\"判定存在但没人调\"= 没判，⑮）：{absent_call:?}"
        );
        assert!(
            not_found_wiring_gaps(&synthetic_list_dir_body(
                "std::fs::symlink_metadata(dir).is_ok()",
            ))
            .is_empty(),
            "合规的合成形状不得误报 ⇒ 否则上面三条抓到的是字符串而不是缺陷"
        );
    }

    /// 合成一个只含"裁决调用"的体，实参由参数给——四个方向共用同一份口径（两份实现必漂，㉘）。
    fn synthetic_list_dir_body(arg: &str) -> String {
        format!(
            "fn list_dir_probe(dir: &std::path::Path) {{ let _ = {}{arg}); }}",
            ["not_found_outcome", "("].concat()
        )
    }

    /// `not_found_outcome` 调用点的**实参区间**（按括号配对取，取不到即 `None`）。
    ///
    /// needle 按段拼：这个字面串若完整写在判据源码里，反查会因为"文件里提到过它"而恒成立（㉔）。
    fn not_found_call_arg(code: &str) -> Option<String> {
        let head = ["not_found_outcome", "("].concat();
        let at = code.find(&head)? + head.len();
        let mut depth = 1usize;
        let mut out = String::new();
        for ch in code[at..].chars() {
            match ch {
                '(' => {
                    depth += 1;
                    out.push(ch);
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(out);
                    }
                    out.push(ch);
                }
                _ => out.push(ch),
            }
        }
        None
    }

    /// 三个坏方向各返回**恰好一条**原因（先具体后一般，两个方向同时坏时抓到最先的那条即可）。
    ///
    /// 读的是**掩码后并按空白压扁**的体：注释里提一句不得算接上（⑬），
    /// `cargo fmt` 把调用折成多行不得算断开（⑰：陈旧性只能判语义，不能判字节）。
    fn not_found_wiring_gaps(body: &str) -> Vec<String> {
        let code = flattened_code(body);
        let Some(arg) = not_found_call_arg(&code) else {
            return vec!["裁决函数从未被调用 ⇒ 判定与接线各自存在、互不相干".to_string()];
        };
        if arg == "true" || arg == "false" {
            return vec![format!("实参是字面常量 ⇒ 三态被折回两态：{arg}")];
        }
        if arg.contains(".is_err()") || arg.starts_with('!') {
            return vec![format!(
                "实参把在场探测取反 ⇒ \"在场\"会被读成\"不在场\"：{arg}"
            )];
        }
        if !arg.contains(&["symlink", "_metadata"].concat()) {
            return vec![format!("递给裁决的实参里没有在场探测：{arg}")];
        }
        Vec::new()
    }

    /// F：形状锁——清理体与调度器接线都不得再用折叠形态；采集面**收窄到被约束的那一段**，
    /// 并由合成反证自证有牙（"存在一次"与"每一处"之分，AGENTS 66(c)；区间收窄，b150(g)）。
    #[test]
    fn chunk_cleanup_folds_are_gone_in_both_implementations() {
        use crate::common::fold_scan::silent_folds;

        let gaps = silent_folds(sweep_body_source().as_str());
        assert!(
            gaps.is_empty(),
            "清理实现里重新出现折叠形态 ⇒ 静默失效回来了：{gaps:?}"
        );
        // 区间必须真的取到了东西：空串与"没有折叠"在上面的断言里逐字节同形（⑥）。
        // 锚点取**体内**的调用而不是函数名——`fn_body` 给的是花括号之间的内容，
        // 永远不含签名，拿名字判会恒假（㉖：分支的作用由实测给，不由作者给）。
        assert!(
            sweep_body_source().contains("list_dir("),
            "清理体窗口里连 `list_dir(` 都没有 ⇒ 区间取错了，这把形状锁结构性失明"
        );

        // 有牙反证：四种历史形状逐一喂进同一把尺，每一种都必须被点名
        for synthetic in [
            "if stale && std::fs::remove_dir_all(p).is_ok() { removed += 1; }",
            "let stale = m.is_some_and(|age| age > gap);",
            "for e in std::fs::read_dir(d).flatten() {",
            "let _ = std::fs::remove_dir(t);",
        ] {
            assert!(
                !silent_folds(synthetic).is_empty(),
                "合成折叠必须被抓到，否则这把尺结构性失明：{synthetic}"
            );
        }

        // 调度器那一侧：接线在、但清理体一个字都不留在任务里（两处实现必漂，㉘）
        let (masked, raw) = scheduler_chunk_job_source();
        assert!(
            masked.contains("sweep_stale_chunk_dirs("),
            "定时任务必须走单一实现，实际:\n{masked}"
        );
        for banned in [
            "read_dir",
            "remove_dir_all",
            "remove_dir(",
            "is_some_and(",
            "stale_after >",
        ] {
            assert!(
                !masked.contains(banned),
                "定时任务里不得再留第二份清理实现（片段 {banned}）"
            );
        }
        // 掩码承重：改造说明的注释里逐条写着改造前的形状，不掩码这条判据就会红在散文上
        // （⑬：刀口只能落在代码上）。这一段确实有东西被折掉，才算证明读的是代码。
        assert_ne!(
            masked, raw,
            "任务闭包里的注释/字符串必须被折掉 ⇒ 反查读的是散文而不是代码"
        );
    }

    /// G：`StaleSweep` 的**每一个**计数字段都必须在清理体里有写入点。
    ///
    /// 立项是 ㉜(a)：拆出一档计数却没有任何递增点，症状是日志里多一条恒 0 的数——
    /// "有观测"的样子比没观测更坏，因为它把"这件事从没发生"伪装成"这件事发生了且是零"。
    /// 判据**不抄 HEAD 的字段名清单**（手抄的清单必然漂，㉘），而是从结构体定义派生集合，
    /// 再逐个回查清理体：新增一档而忘了接线 ⇒ 这里红，删掉一处接线 ⇒ 这里也红。
    #[test]
    fn every_sweep_counter_has_an_increment_point() {
        let counters = sweep_counter_fields();
        assert!(
            counters.len() >= 5,
            "从 StaleSweep 只派生出 {} 个计数字段 ⇒ 结构体解析空跑了（扫不到 ≠ 干净，⑥）：{counters:?}",
            counters.len()
        );
        let gaps = missing_increments(&counters, &sweep_body_source());
        assert!(
            gaps.is_empty(),
            "这些计数字段在清理体里没有任何写入点 ⇒ 一条恒 0 的档：{gaps:?}"
        );

        // 有牙反证：三个方向都受力，缺任何一个都可能让这把尺恒绿
        let one = ["removed".to_string()];
        assert_eq!(
            missing_increments(&one, "fn x() { out.remove_failed += 1; }"),
            one.to_vec(),
            "缺递增点必须被点名，否则这把尺结构性失明"
        );
        assert!(
            missing_increments(&one, "fn x() { out.removed += 1; }").is_empty(),
            "有递增点必须不报（方向取准，不是见字段就红）"
        );
        assert_eq!(
            missing_increments(&one, "// out.removed += 1\nfn x() {}"),
            one.to_vec(),
            "只在注释里提一句不得算接上 ⇒ 回查必须读掩码后的代码（⑬）"
        );
    }

    /// 清理实现的**函数体**（不含同模块里其它无关函数），供形状锁读。
    ///
    /// 收窄而不是取"到 `#[cfg(test)]` 之前的整段"：那一窗口里有 `cleanup_chunk_dir` 等
    /// 与本项无关的实现，合法写法会让这把锁每轮产出噪声（⑯(c)）。
    fn sweep_body_source() -> String {
        crate::common::prod_scan::fn_body(
            &chunks_production_view(),
            "pub fn sweep_stale_chunk_dirs(",
        )
        .expect("清理实现的函数体必须取得到（改名或形状变了就同步改判据，不得放宽）")
    }

    /// 生产视图（测试模块之前的一切）。
    ///
    /// 函数体与结构体两条腿共用同一份边界：两处各写一遍切法，改天就会漂（㉘）。
    fn chunks_production_view() -> String {
        let src = include_str!("upload_chunk.rs");
        let cut = src
            .find(CHUNKS_TEST_CUT)
            .expect("必须能在测试模块属性处切出生产视图");
        src[..cut].to_string()
    }

    /// 从 `StaleSweep` 的定义派生 `usize` 计数字段名。
    ///
    /// `root: DirRead` 不在集合里——它是枚举结局，由三态判据（`absent_root_is_quiet_…`）
    /// 与 `needs_attention()` 单独盯，拿"有没有 `out.root=`"当尺只会多一条噪声。
    fn sweep_counter_fields() -> Vec<String> {
        let body =
            crate::common::prod_scan::fn_body(&chunks_production_view(), "pub struct StaleSweep")
                .expect("StaleSweep 的定义体必须取得到");
        body.lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("pub "))
            .filter_map(|rest| rest.split_once(':'))
            .filter(|(_, ty)| ty.trim().trim_end_matches(',') == "usize")
            .map(|(name, _)| name.trim().to_string())
            .collect()
    }

    /// 逐个计数字段回查写入点：`out.<字段> += …` 或 `out.<字段> = …`。
    ///
    /// 读的是**掩码后并按空白压扁**的体：注释里的"顺手提一句"不得算接上（⑬），
    /// 而 `out.x\n    += 1` 这种 `cargo fmt` 折行形状不得算没接上（⑰：陈旧性只能判语义）。
    fn missing_increments(fields: &[String], body: &str) -> Vec<String> {
        let code = flattened_code(body);
        fields
            .iter()
            .filter(|name| {
                let plus = format!("out.{name}+=");
                let assign = format!("out.{name}=");
                !(code.contains(&plus) || code.contains(&assign))
            })
            .cloned()
            .collect()
    }

    /// b324：`.tmp` 清扫（TmpSweep）的计数字段解析——与 [`sweep_counter_fields`] 同判据。
    fn tmp_sweep_counter_fields() -> Vec<String> {
        let body =
            crate::common::prod_scan::fn_body(&chunks_production_view(), "pub struct TmpSweep")
                .expect("TmpSweep 的定义体必须取得到");
        body.lines()
            .map(str::trim)
            .filter_map(|line| line.strip_prefix("pub "))
            .filter_map(|rest| rest.split_once(':'))
            .filter(|(_, ty)| ty.trim().trim_end_matches(',') == "usize")
            .map(|(name, _)| name.trim().to_string())
            .collect()
    }

    /// `.tmp` 清扫的递增点分布在**三个函数**（主扫 + 分类 + 单文件决策）——
    /// 递增点判据必须读全部三处的合并体，否则只有主扫里的写入算"接上"。
    fn tmp_sweep_body_source() -> String {
        let view = chunks_production_view();
        [
            "pub fn sweep_stale_tmp_files(",
            "fn classify_entry(",
            "fn process_tmp_candidate(",
        ]
        .iter()
        .map(|mark| {
            crate::common::prod_scan::fn_body(&view, mark)
                .expect("tmp 清扫实现的函数体必须取得到（改名或形状变了就同步改判据，不得放宽）")
        })
        .collect::<Vec<_>>()
        .join("\n")
    }

    /// b324 形状锁：TmpSweep 的每个计数字段都必须有递增点（与
    /// `every_sweep_counter_has_an_increment_point` 同判据——同一判据必须覆盖同类结构，
    /// 否则新清扫器的档位将来被重构时静默变恒 0）。
    #[test]
    fn every_tmp_sweep_counter_has_an_increment_point() {
        let counters = tmp_sweep_counter_fields();
        assert!(
            counters.len() >= 5,
            "从 TmpSweep 只派生出 {} 个计数字段 ⇒ 结构体解析空跑了（扫不到 ≠ 干净，⑥）：{counters:?}",
            counters.len()
        );
        let gaps = missing_increments(&counters, &tmp_sweep_body_source());
        assert!(
            gaps.is_empty(),
            "这些计数字段在 .tmp 清扫体里没有任何写入点 ⇒ 一条恒 0 的档：{gaps:?}"
        );
    }

    /// b324 形状锁：TmpSweep 的每个计数档都必须到达运维看得见的 `detail()`。
    #[test]
    fn every_tmp_sweep_counter_reaches_the_operator_visible_detail() {
        let counters = tmp_sweep_counter_fields();
        // TmpSweep 与 StaleSweep 各有一个 detail——必须从 `impl TmpSweep` **切片后**取体
        // （全视图的第一个 `pub fn detail` 是文件前部 StaleSweep 的，直取会钉错对象）。
        let view = chunks_production_view();
        let start = view
            .find("impl TmpSweep")
            .expect("impl TmpSweep 必须取得到（改名或形状变了就同步改判据，不得放宽）");
        let detail =
            crate::common::prod_scan::fn_body(&view[start..], "pub fn detail(&self) -> String")
                .expect("TmpSweep 的 detail 函数体必须取得到");
        let code = flattened_code(&detail);
        let gaps: Vec<&String> = counters
            .iter()
            .filter(|name| !code.contains(&format!("self.{name}")))
            .collect();
        assert!(
            gaps.is_empty(),
            "这些计数字段没进 detail() ⇒ 档位在涨但没人看得见（有观测、没出口 = 没观测）：{gaps:?}"
        );
    }

    /// 每个计数字段都必须到达**运维看得见的那一句**：`detail()`。
    ///
    /// 上一条判据钉的是"数在涨"，这一条钉的是"涨的时候有人看得见"——两者互相顶不了：
    /// 新增一档并接上递增点、却忘了写进 `detail()`，症状是日志与告警里永远缺这一档，
    /// 而清理体照旧打"本轮已处理"（AGENTS ㉜(a)：有观测、没出口 = 没观测）。
    #[test]
    fn every_sweep_counter_reaches_the_operator_visible_detail() {
        let counters = sweep_counter_fields();
        assert!(
            counters.len() >= 5,
            "从 StaleSweep 只派生出 {} 个计数字段 ⇒ 结构体解析空跑了（扫不到 ≠ 干净，⑥）：{counters:?}",
            counters.len()
        );
        let gaps = counters_without_reference(&counters, &detail_body_source(), "self.");
        assert!(
            gaps.is_empty(),
            "这些计数字段没进 `detail()` ⇒ 运维看到的结论里根本没有这一档：{gaps:?}"
        );

        // 有牙反证：三个方向都受力——少一档 / 两档都在 / 只在注释里提一句
        let two = ["removed".to_string(), "mtime_unknown".to_string()];
        assert_eq!(
            counters_without_reference(
                &two,
                "fn detail(&self) -> String { format!(\"x={}\", self.removed) }",
                "self."
            )
            .len(),
            1,
            "少一档必须恰好报一条（缺出口与缺递增点是两件事，各抓各的）"
        );
        assert!(
            counters_without_reference(
                &two,
                "fn detail(&self) -> String { let _ = self.removed; let _ = self.mtime_unknown; String::new() }",
                "self."
            )
            .is_empty(),
            "两档都在时必须不报 ⇒ 否则上面那条抓到的是字符串而不是缺陷"
        );
        assert_eq!(
            counters_without_reference(
                &two,
                "// self.removed 早就印过了\nfn detail(&self) -> String { let _ = self.mtime_unknown; String::new() }",
                "self."
            )
            .len(),
            1,
            "只在注释里提一句不得算出口（⑬）"
        );
    }

    /// `detail()` 的函数体——与清理体、计数字段共用同一份生产视图（切法两份必漂，㉘）。
    fn detail_body_source() -> String {
        crate::common::prod_scan::fn_body(&chunks_production_view(), "pub fn detail(&self")
            .expect("detail() 的函数体必须取得到（改名或形状变了就同步改判据，不得放宽）")
    }

    /// 逐个字段回查"`<前缀><字段>`"是否出现在压扁后的体里。
    ///
    /// 与 `missing_increments` 是**两个判据**（那一条要写入点，本条要出口点），
    /// 但共用同一份 `flattened_code`：掩码与压空白各写一遍必然漂（㉘）。
    fn counters_without_reference(fields: &[String], body: &str, prefix: &str) -> Vec<String> {
        let code = flattened_code(body);
        fields
            .iter()
            .filter(|name| !code.contains(&format!("{prefix}{name}")))
            .cloned()
            .collect()
    }

    /// 掩码（注释与字符串折掉）后再压掉全部空白。
    ///
    /// 两个方向都是承重的：注释里"顺手提一句"不得算接上（⑬），而 `cargo fmt` 把一行折成
    /// 多行不得算断开（⑰：陈旧性只能判语义，不能判字节）。
    fn flattened_code(body: &str) -> String {
        crate::common::prod_scan::masked_body_source(body)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// 调度器里那条分片清理任务的闭包体：返回（**掩码后**，原文）两份。
    ///
    /// 两份一起给，是为了让"掩码承重"这件事自己可证（上一条判据的 `assert_ne!`）——
    /// 只给掩码后的那份，就无法区分"注释被折掉了"与"这一段本来就没注释"。
    ///
    /// 视图边界：切在测试模块之前（needle 按全文匹配会被判据自己的源码喂饱，㊴），
    /// 窗口取 `"chunk cleanup task"` 之后第一个任务闭包。
    fn scheduler_chunk_job_source() -> (String, String) {
        let src = include_str!("../scheduler/mod.rs");
        let cut = src
            .find(&["\n#[cfg(test)]\n", "mod tests {"].concat())
            .expect("调度器的测试模块边界必须存在");
        let prod = &src[..cut];
        let at = prod
            .find(&["\"", "chunk cleanup task", "\""].concat())
            .expect("分片清理任务的注册锚点必须在生产视图里");
        let closure =
            crate::common::prod_scan::fn_body(&prod[at..], &["move |_uuid, _l|", " {"].concat())
                .expect("任务闭包体必须取得到（形状变了就同步改判据，不得放宽）");
        (
            crate::common::prod_scan::masked_body_source(&closure),
            closure,
        )
    }

    /// 测试模块边界（拼出来而不是写全，免得判据读到自己那一行，㉔）。
    const CHUNKS_TEST_CUT: &str = "\n#[cfg(test)]";

    /// b283 形状锁：异步上下文不得直接调用**同步**分片扫描
    ///
    /// `received_from_disk` 是 `read_dir` + 逐条目 `symlink_metadata` 的阻塞 fs，
    /// 成本与 `total_parts` 成正比（上限 10_000）。异步侧唯一合法入口是
    /// `received_from_disk_async`（`spawn_blocking`）。判据锚定"同步函数被调用"这一
    /// 建立动作：定义模块自身（本文件，含异步包装的实现）豁免，其余生产文件出现
    /// `received_from_disk(` 即红——注释与测试里的讨论不算（`prod_scan` 已把注释置空、
    /// 测试模块截断）。变异实证：把任一 handler 改回同步调用，本用例当场点名文件。
    #[test]
    fn sync_chunk_scan_must_not_be_called_from_async_context() {
        let cfg = crate::common::prod_scan::Scan::default();
        let files = crate::common::prod_scan::prod_files(&cfg);
        assert!(
            files.len() > 200,
            "采集面异常（只扫到 {} 个生产文件）⇒ 判据没在工作",
            files.len()
        );
        let needle = ["received_from_disk", "("].concat();
        let mut hits: Vec<String> = Vec::new();
        for f in &files {
            if f.rel == "src/common/upload_chunk.rs" {
                continue; // 定义模块：同步实现 + 异步包装都在这里
            }
            let text = f.text();
            let mut idx = 0usize;
            while let Some(p) = text[idx..].find(&needle) {
                let pos = idx + p;
                // 异步入口的名字是 `received_from_disk_async(`，前缀以 `async` 结尾
                if !text[..pos].ends_with("async") {
                    hits.push(f.rel.clone());
                    break;
                }
                idx = pos + needle.len();
            }
        }
        assert!(
            hits.is_empty(),
            "同步分片扫描被异步上下文直接调用（必须走 received_from_disk_async）: {hits:?}"
        );
    }
}
