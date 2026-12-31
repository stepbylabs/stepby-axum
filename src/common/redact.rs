// stepby-axum/src/common/redact.rs
//! 对外文本的敏感形态折叠（C.9 脱敏口径的单一事实源）
//!
//! 为什么单独成模块：绝对路径折叠此前只活在 `handler/health_probes.rs::sanitize_detail`
//! 里（b73 为 `/health` 免鉴权端点补的），而"错误文案进响应体"是同一个泄露面——
//! 判据散落两处必然漂移（同 AGENTS「写了没接线＝没写」的反面：接了但只接一处）。
//! 现在 `/health` 探针 detail 与 `AppError` 响应体出口都调本函数。
//!
//! 判据是"未认证者能从这条字符串推断出什么"，不是"这算不算敏感字段"：
//! 部署目录结构（`D:\Projects\stepby\uploads\…`）对未认证访问者没有排障价值，
//! 只有侦察价值 ⇒ 折叠；而 URL 与端口、单段 API 片段是排障必需且不含目录结构 ⇒ 保留。

use std::sync::LazyLock;

/// POSIX 绝对路径的**已知文件系统根**首段（Linux FHS + macOS + 容器/CI 常见挂载）
///
/// 为什么按"已知根"而不是"任意 ≥3 段"：后者会把 API 路由模板一起折叠掉。
/// 实测（b74 轮 27 的控制组先撞到）：`路由 /system/user/list 未登记权限映射`
/// 这条排障必需文案含三段，按"任意 ≥3 段"会被折成 `路由 <path> 未登记`——
/// 过度脱敏摧毁排障能力，同 AGENTS C.9"边界口径必须同时钉住不误伤排障必需信息"。
/// 文件系统根是**有界集合**（FHS 稳定 + 容器惯例），而路由前缀是无界的（业务随意增删），
/// 按有界集合判定既不漂移又覆盖常见部署形态。
/// 与路由首段的**碰撞已机械核对**（`PERM_ROUTE_TABLE` 全部首段：ai/common/dashboard/
/// getInfo/getRouters/logout/monitor/oauth2/report/sso/system/tool/unlockscreen ⇒ 零交集）。
///
/// 已知残留（如实登记）：非本集合的自定义挂载根（`/nfs-store/…`）不被折叠，
/// 主防线仍是**源头只报 `file_name()`** + 出口侧独立探针（见 `api_contract_guard`）。
const POSIX_FS_ROOTS: &[&str] = &[
    "app",
    "apps",
    "bin",
    "boot",
    "data",
    "dev",
    "etc",
    "home",
    "lib",
    "lib64",
    "media",
    "mnt",
    "opt",
    "proc",
    "private",
    "root",
    "run",
    "sbin",
    "srv",
    "sys",
    "tmp",
    "usr",
    "var",
    "Volumes",
    "workspace",
    "Users",
];

/// 文件系统绝对路径（Windows 盘符/UNC 形态 / POSIX "已知根 + ≥2 层段"形态）
///
/// 三条分支的边界口径（防"过度脱敏把有用的信息也抹了"）：
/// · Windows 盘符：`盘符:分隔符 + ASCII 段`，段字符集**不含**括号/空格/CJK ⇒ `（D:\a\b）` 只吃路径不吃 `）`；
/// · Windows UNC：`\\server\share[\...]`（网络盘/共享目录部署同样属于目录结构泄露）；
/// · POSIX：必须**行首或空白起手**、首段 ∈ [`POSIX_FS_ROOTS`]、再跟 ≥2 层段
///   ⇒ `https://host/v1/models`（紧跟域名）与 `/system/user/list`（非文件系统根）都不误伤。
static ABS_PATH_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    let roots = POSIX_FS_ROOTS.join("|");
    regex::Regex::new(&format!(
        r"(?P<boundary>^|\s)(?:/(?:{roots})(?:/[A-Za-z0-9._-]+)+)+|[A-Za-z]:[\\/](?:[A-Za-z0-9._-]+[\\/]?)+|\\\\[A-Za-z0-9._$-]+\\[A-Za-z0-9._$-]+(?:\\[A-Za-z0-9._$-]+)*"
    ))
    .expect("静态正则")
});

/// 把文本中的文件系统绝对路径折叠为 `<path>`，保留路径前的边界字符
/// （空格/行首），使句子读起来仍是完整一句，排障价值只损失目录结构本身。
pub fn fold_abs_paths(text: &str) -> String {
    ABS_PATH_RE
        .replace_all(text, |caps: &regex::Captures| match caps.name("boundary") {
            Some(b) => format!("{}<path>", b.as_str()),
            None => "<path>".to_string(),
        })
        .to_string()
}

/// 文本是否含文件系统绝对路径（供边界锁与日志判据复用同一形态定义）
pub fn contains_abs_path(text: &str) -> bool {
    ABS_PATH_RE.is_match(text)
}

/// 只取路径的**最后一段**（文件名/目录名），用于"日志里要看得见是哪个文件，
/// 但不能把部署目录交出去"的场合（C.9：源头只报 `file_name()`）。
///
/// b694：按**两种分隔符**切分，不依赖 `std::path::Path::file_name()` 的宿主平台语义。
/// 该函数会在 Linux 上处理 Windows 形态的路径（日志/配置/测试夹具里的 `D:\a\b\x.bin`），
/// 而 Linux 的 `Path` 不把 `\` 当分隔符 ⇒ 旧实现把整条带盘符路径原样返回（脱敏泄漏 +
/// 跨平台单测红）。与 [`file_name_only`] 同口径，`.`/`..`/空路径回退 `<unknown>`。
pub fn file_name_of(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    match raw.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) {
        Some(seg) if seg != "." && seg != ".." => seg.to_string(),
        _ => "<unknown>".to_string(),
    }
}

/// 把**文件系统路径字符串**折叠成只有文件名（`D:\a\b\x.db` → `x.db`；`/srv/db/x.db` → `x.db`）。
///
/// 与 [`fold_abs_paths`] 的分工：后者面向**自由文本**（错误文案/日志），把路径替换成
/// `<path>` 占位；本函数面向**结构化响应字段**，字段语义（"是哪个文件"）必须保留，
/// 只需要去掉目录结构。两者共用同一份"什么算绝对路径"的认知，不各写一套正则。
///
/// 立案（b420，真机取证）：`sys_backup_log.file_path` 原样回传
/// `\\?\D:\Projects\stepby\stepby-axum\backups\2026….db` —— 盘符、部署目录、Windows
/// 扩展长度前缀全部交给客户端，而前端的下载/恢复都只按 `backupId` 走
/// （`filePath` 在 `.vue` 视图层零引用），这条字段的对外价值是零、侦察价值是全部。
///
/// 口径：只取最后一个分隔符之后的部分；无分隔符（已经是文件名）原样返回。
pub fn file_name_only(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("<unknown>")
        .to_string()
}

/// serde `serialize_with` 入口：响应体里的路径字段一律只回传文件名。
///
/// 挂在 entity 字段上而不是逐个 handler 手工改值，是为了让**新增出口自动继承**
/// 脱敏（list / info / create 三条出口共用同一份 Model，手改必然漏一条）。
pub fn serialize_file_name_only<S>(path: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&file_name_only(path))
}

// ==================== 遥测文本：查询值脱敏（b132） ====================
//
// 缺陷形态（开发库实测）：`sys_frontend_error.page_url` 直接存 `location.href`，
// 而列表页筛选值会写进地址栏（b131 的 `syncUrlQuery`）⇒ 按用户名/手机号搜索时的一次
// JS 错误，就把用户输入持久化进管理端可查的遥测表。实测 178,386 行里 39,039 行带
// 查询串，其中 `userName=` 命中 2,112 行。
//
// 边界方向与 C.9 一致：**值一律遮蔽，键名保留**（排障要知道"是哪个参数"），
// 凭据类键（`code`/`state`/`token`/`ticket`/`secret`…）**键值一起丢弃**。
// 与前端 `utils/telemetrySanitize.ts` 同口径；前端负责"尽量不发脏数据"，
// 本函数负责**边界兜底**（客户端是用户可改的外部输入，不脱敏就等于没脱敏）。

/// 凭据类查询键：键与值都不进遥测
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "code",
    "state",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "ticket",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
];

/// 遥测 page_url 的字符上限（与前端 `MAX_TELEMETRY_PAGE_URL_CHARS` 同值）
pub const MAX_TELEMETRY_PAGE_URL_CHARS: usize = 512;

/// `sys_oper_log.oper_url` 的字符上限，**必须与迁移里 `string_len(255)` 一致**。
///
/// 为什么不直接用 255 这个裸字面量：列宽是迁移的事实，这里是写入侧的事实，
/// 两处各自写死就会漂移——漂移的表现是"SQLite 全绿、MySQL 在批量删除时 500"，
/// 而这恰好是本仓最常见的部署差异（AGENTS 铁律「写入侧与读取侧必须同口径」）。
/// 由 `oper_url_cap_matches_column_width` 直接读迁移源码钉住两处的相等关系。
pub const OPER_URL_MAX_CHARS: usize = 255;

fn is_query_key_char(c: char) -> bool {
    // `%` 允许百分号编码键（如 `access%5Ftoken`）进入值遮蔽分支（b520）；
    // 否则自由文本脱敏会整段跳过该参数并把 SECRET 原样留在错误消息里。
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']' | '%')
}

/// 把百分号编码的 query 键解码成原始字节（非法转义按字面字节保留）。
fn percent_decode_key_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// 查询键是否属于凭据类；按 URL 解码后比较，挡住 `access%5Ftoken` 这类编码绕过。
fn query_key_is_sensitive(raw_key: &str) -> bool {
    let decoded = percent_decode_key_bytes(raw_key);
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|s| decoded.eq_ignore_ascii_case(s.as_bytes()))
}

/// 查询值的终止字符：空白与常见包裹符。刻意把 `)`、`,`、`;`、`}` 也算进去，
/// 免得把 `(?token=abc)` 这类括号里的整段吃掉（过度脱敏会毁掉排障文本）。
fn is_query_value_end(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '&' | '#' | '"' | '\'' | '<' | '>' | '`' | ')' | ',' | ';' | ']' | '}'
        )
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    value.chars().take(max_chars).collect()
}

/// 截断并打上"被截断"的可见标记（用于审计字段）。
///
/// 与 `truncate_chars` 的差别只有一点，但对审计是决定性的：`truncate_chars` 截完
/// 与"原文就这么长"**逐字节同形**，值班看到 `/system/post/1,2,3` 无从判断是用户只选了
/// 三个还是被截了。这里补 `…` 让截断成为可观测事实（总长度仍 ≤ `max_chars`）。
fn truncate_with_marker(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    // 留 1 个字符位给标记：保证结果长度不超过列宽
    let keep = max_chars.saturating_sub(1);
    let mut out: String = value.chars().take(keep).collect();
    out.push('…');
    out
}

/// 遥测用的页面地址：origin + path + 参数名（值换 `***`），凭据类参数整体丢弃，
/// hash 整段丢弃；畸形输入退化为"去掉查询串与 hash"，绝不 panic。
pub fn sanitize_telemetry_page_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let (base, query) = match raw.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (raw, None),
    };
    let base = base.split('#').next().unwrap_or(base);
    let mut out = String::with_capacity(base.len() + 32);
    out.push_str(base);
    if let Some(query) = query {
        let query = query.split('#').next().unwrap_or("");
        let mut kept: Vec<String> = Vec::new();
        for pair in query.split('&') {
            let (key, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            if key.is_empty() || value.is_empty() {
                continue;
            }
            if query_key_is_sensitive(key) {
                continue;
            }
            kept.push(format!("{key}=***"));
        }
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    truncate_chars(&out, MAX_TELEMETRY_PAGE_URL_CHARS)
}

/// 操作日志 `oper_url` 专用脱敏：保留 path 与非敏感 query 参数**原值**（P0-M2 要求
/// "通过 query 传参的操作可审计"，角色授权 cancelAll/selectAll 等靠参数值定位），
/// 只**整对删除**凭据类 query 参数（键+值都不落库）。
///
/// 与 `sanitize_telemetry_page_url`（把所有值换 `***`）口径不同，不可复用：那会把
/// 审计所需的参数值一并毁掉，等于用"看不见"冒充"安全"。与 `redact_query_values`
/// 也不同：后者遮蔽所有值，同样毁审计面。这里只认 `SENSITIVE_QUERY_KEYS` 单一事实源，
/// 键名大小写不敏感；无 query / 畸形输入原样返回（不做有损改写）。
///
/// **长度上限 `OPER_URL_MAX_CHARS`**（b450）：`sys_oper_log.oper_url` 列宽 255。
/// 批量删除的路径形如 `/system/post/1,2,3,…`，几百个 id 就是上千字符——SQLite 不校验
/// 长度（本地/测试环境永远看不见），MySQL 抛 1406、PG 抛 22001，**整条操作日志写失败**，
/// 而失败发生在"操作已经执行完、只差记一笔"的位置 ⇒ 审计链丢条目且无人知晓。
/// 真机取证：库内 2 行 `oper_url` 长度 2700 / 1212，均超声明列宽。
///
/// 上限刻意留出 1 字符余量给截断标记的语义：
/// 截到 `MAX-1` 再补 `…`，保证"看得见被截断"而不是悄悄少一段。
pub fn sanitize_oper_url(raw: &str) -> String {
    let sanitized = match raw.split_once('?') {
        None => raw.to_string(),
        Some((path, query)) => {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|pair| {
                    let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
                    !query_key_is_sensitive(key)
                })
                .filter(|pair| !pair.is_empty())
                .collect();
            if kept.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{}", kept.join("&"))
            }
        }
    };
    truncate_with_marker(&sanitized, OPER_URL_MAX_CHARS)
}

/// 任意文本（错误 message / stack）里的查询值脱敏：`?k=v` / `&k=v` / `#k=v` 的值换成 `***`。
/// 无查询对时逐字符返回原串；对已遮蔽文本幂等。
///
/// `#` 与 `?`/`&` 同权：OAuth 回调等把凭据放在 URL fragment 里（`#access_token=...`），
/// 只认 `?`/`&` 会让整段 fragment 凭据原样进入错误日志/响应体。
pub fn redact_query_values(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    if !text.contains('?') && !text.contains('&') && !text.contains('#') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if (c == '?' || c == '&' || c == '#')
            && i + 1 < chars.len()
            && is_query_key_char(chars[i + 1])
        {
            let mut key_end = i + 1;
            while key_end < chars.len() && is_query_key_char(chars[key_end]) {
                key_end += 1;
            }
            if key_end < chars.len() && chars[key_end] == '=' {
                let mut value_end = key_end + 1;
                while value_end < chars.len() && !is_query_value_end(chars[value_end]) {
                    value_end += 1;
                }
                if value_end > key_end + 1 {
                    out.push(c);
                    out.extend(chars[i + 1..=key_end].iter());
                    out.push_str("***");
                    i = value_end;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 该折叠的必须折叠（双向判据的"红"侧）
    #[test]
    fn folds_windows_and_posix_absolute_paths() {
        assert_eq!(
            fold_abs_paths(
                "上传目录不可写（D:\\Projects\\stepby\\uploads\\file）: Permission denied"
            ),
            "上传目录不可写（<path>）: Permission denied"
        );
        assert_eq!(
            fold_abs_paths("写入 /var/lib/stepby/uploads 失败"),
            "写入 <path> 失败"
        );
        assert_eq!(fold_abs_paths("/etc/hosts"), "<path>");
        // 盘符大小写与反斜杠/正斜杠混用都要吃掉
        assert_eq!(
            fold_abs_paths("open C:/logs/a.txt failed"),
            "open <path> failed"
        );
        // Windows UNC 共享路径（网络盘部署）同样是目录结构泄露，必须折叠
        assert_eq!(
            fold_abs_paths(r"backup failed at \\fileserver\stepby\backups\2026.db"),
            "backup failed at <path>"
        );
        assert_eq!(
            fold_abs_paths(r"open \\fileserver\share failed"),
            "open <path> failed"
        );
    }

    /// 不该折叠的一条都不许动（过度脱敏会摧毁排障能力，同属缺陷）
    #[test]
    fn keeps_urls_ports_and_route_templates() {
        // URL：域名后的路径紧跟 authority，不构成"空白起手的已知根路径"
        assert_eq!(
            fold_abs_paths("GET https://api.example.com/v1/models 返回 401"),
            "GET https://api.example.com/v1/models 返回 401"
        );
        assert_eq!(
            fold_abs_paths("redis 连接失败 redis://127.0.0.1:6379/0"),
            "redis 连接失败 redis://127.0.0.1:6379/0"
        );
        // **API 路由模板必须原样保留**：b74 轮 27 的锁实测撞到旧判据把
        // `路由 /system/user/list 未登记` 折成 `路由 <path> 未登记`——权限映射类错误
        // 文案整族失去排障价值。判据改为"POSIX 分支只认已知文件系统根"，
        // 文件系统根是有界集合（FHS 稳定），路由前缀是无界集合（业务随意增删）。
        for route in [
            "路由 /system/user/list 未登记权限映射",
            "档位检查 /monitor/operlog/clean 未登记",
            "端点 /ai/chat 并发闸已满",
        ] {
            assert_eq!(fold_abs_paths(route), route, "路由模板被误伤: {route}");
        }
        // 相对路径不误伤
        assert_eq!(
            fold_abs_paths("目录 uploads/local 不存在"),
            "目录 uploads/local 不存在"
        );
    }

    /// 已知残留（如实登记，不假装没有）：非 FHS 的自定义挂载根（如 `/nfs-store/a/b`）
    /// 不会被本判据折叠。缓解手段是**源头纪律**（只报 `file_name()`）+ 出口侧的
    /// 独立探针（`integration_tests/common_handler.rs` 用更宽的判据断言 `/health` detail，
    /// 故意不复用本函数——否则本函数失效时那条锁会跟着恒真）。
    #[test]
    fn known_residual_non_fhs_root_is_not_folded() {
        assert_eq!(
            fold_abs_paths("写入 /nfs-store/apps/stepby/uploads 失败"),
            "写入 /nfs-store/apps/stepby/uploads 失败"
        );
        // 而任意 FHS 根（含两层形态）必须折
        assert_eq!(fold_abs_paths("写入 /srv/apps/x 失败"), "写入 <path> 失败");
        assert_eq!(fold_abs_paths("读取 /etc/passwd 失败"), "读取 <path> 失败");
    }

    /// `contains_abs_path` 与 `fold_abs_paths` 必须同判据（同一正则，不得两份口径）
    #[test]
    fn detector_and_folder_agree() {
        assert!(contains_abs_path(r"D:\Projects\stepby\uploads\file"));
        // 折叠后逐字不变的串，检测器也不得报——否则两处口径漂移
        for text in [
            "路由 /system/user/list 未登记",
            "目录 uploads/local 不存在",
            "GET https://api.example.com/v1/models 返回 401",
        ] {
            assert_eq!(fold_abs_paths(text), text, "折叠器误伤：{text}");
            assert!(!contains_abs_path(text), "检测器误报：{text}");
        }
    }

    /// `file_name_of` 只留末段（日志面用，不带目录）
    #[test]
    fn file_name_of_keeps_only_last_segment() {
        assert_eq!(
            file_name_of(std::path::Path::new(r"D:\a\b\part-1.bin")),
            "part-1.bin"
        );
        assert_eq!(
            file_name_of(std::path::Path::new("/var/lib/x/y.log")),
            "y.log"
        );
        assert_eq!(file_name_of(std::path::Path::new("..")), "<unknown>");
    }

    // ---------- b132：遥测查询值脱敏 ----------

    #[test]
    fn telemetry_page_url_keeps_origin_path_and_names_only() {
        assert_eq!(
            sanitize_telemetry_page_url(
                "http://localhost:8080/system/user?pageNum=1&pageSize=10&userName=e2e_view_abc"
            ),
            "http://localhost:8080/system/user?pageNum=***&pageSize=***&userName=***"
        );
        // 纯路径原样（没有可泄露的查询值）
        assert_eq!(
            sanitize_telemetry_page_url("http://h/monitor/online"),
            "http://h/monitor/online"
        );
    }

    #[test]
    fn telemetry_page_url_drops_credentials_and_hash() {
        let out = sanitize_telemetry_page_url(
            "https://sso.example.com/callback?code=abc123&state=xyz&access_token=tok&ticket=t1&redirect=%2Fhome#frag",
        );
        assert_eq!(out, "https://sso.example.com/callback?redirect=***");
        for secret in ["abc123", "xyz", "tok", "t1", "frag"] {
            assert!(!out.contains(secret), "凭据泄漏: {secret} in {out}");
        }
        // 大小写不敏感
        assert_eq!(
            sanitize_telemetry_page_url("http://h/p?CODE=abc&Token=t"),
            "http://h/p"
        );
    }

    #[test]
    fn telemetry_page_url_handles_malformed_and_empty() {
        assert_eq!(sanitize_telemetry_page_url(""), "");
        assert_eq!(sanitize_telemetry_page_url("   "), "");
        // 空值参数不产生噪声；无 `=` 的裸参数直接丢弃
        assert_eq!(
            sanitize_telemetry_page_url("http://h/a?empty=&flag&x=1"),
            "http://h/a?x=***"
        );
        // 相对/畸形形态不 panic：base 原样保留，查询值照常遮蔽
        assert_eq!(sanitize_telemetry_page_url("/p?x=1"), "/p?x=***");
        assert_eq!(
            sanitize_telemetry_page_url("not a url?x=1"),
            "not a url?x=***"
        );
    }

    #[test]
    fn telemetry_page_url_is_length_capped() {
        let long = format!(
            "http://h/p?{}",
            (0..200)
                .map(|i| format!("k{i}=v{i}"))
                .collect::<Vec<_>>()
                .join("&")
        );
        let out = sanitize_telemetry_page_url(&long);
        assert_eq!(out.chars().count(), MAX_TELEMETRY_PAGE_URL_CHARS);
        assert!(out.starts_with("http://h/p?k0=***"));
    }

    #[test]
    fn oper_url_drops_only_credential_params_and_keeps_audit_values() {
        // 正控：非敏感参数值必须原样保留（P0-M2 审计目的），凭据键整对删除
        assert_eq!(
            sanitize_oper_url("/system/user?userId=5&roleId=2&pageNum=1"),
            "/system/user?userId=5&roleId=2&pageNum=1"
        );
        assert_eq!(
            sanitize_oper_url("/system/user?userId=5&token=SECRET&pageNum=1&password=pw"),
            "/system/user?userId=5&pageNum=1"
        );
        // 大小写不敏感（SENSITIVE_QUERY_KEYS 单一事实源）
        assert_eq!(
            sanitize_oper_url("/sso/cb?CODE=abc&state=xyz&ok=1"),
            "/sso/cb?ok=1"
        );
        // 无 query / 全敏感 / 畸形：不 panic、不留空 ?
        assert_eq!(sanitize_oper_url("/system/user"), "/system/user");
        assert_eq!(sanitize_oper_url("/p?token=x"), "/p");
        assert_eq!(sanitize_oper_url("/p?token=x&"), "/p");
        // 幂等：已脱敏的 URL 再过一次不变
        let once = sanitize_oper_url("/p?userId=5&token=x");
        assert_eq!(sanitize_oper_url(&once), once);
        // 百分号编码的凭据键不得绕过删除（Query 解码后服务端看到的是同一凭据参数）
        assert_eq!(
            sanitize_oper_url("/sso/cb?access%5Ftoken=SECRET&%74oken=t2&ok=1"),
            "/sso/cb?ok=1"
        );
        assert!(!sanitize_oper_url("/p?pass%77ord=pw").contains("pw"));
        assert_eq!(
            sanitize_telemetry_page_url("http://h/p?access%5Ftoken=SECRET&%74oken=t2&x=1"),
            "http://h/p?x=***"
        );
    }

    /// b450 缺陷本体：批量删除的 id 列表会让 oper_url 远超列宽 255。
    ///
    /// 真机取证：库内 2 行长度 2700 / 1212，均来自 `/system/post/<几百个 id>`。
    /// SQLite 不校验长度（本地永远看不见），MySQL 报 1406、PG 报 22001 ⇒ 操作日志
    /// 写失败，而失败点在"操作已执行完、只差记一笔"之后，审计链静默丢条目。
    #[test]
    fn oper_url_is_length_capped_to_column_width() {
        let ids: String = (1..=400)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let long = format!("/system/post/{ids}");
        assert!(long.chars().count() > OPER_URL_MAX_CHARS, "夹具必须超限");
        let out = sanitize_oper_url(&long);
        assert!(
            out.chars().count() <= OPER_URL_MAX_CHARS,
            "超过列宽会写库失败: {} 字符",
            out.chars().count()
        );
    }

    /// 截断必须**可见**：末尾留 `…`，否则"原文就长这样"与"被截了"逐字节同形。
    #[test]
    fn oper_url_truncation_is_visible() {
        let ids: String = (1..=400)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let out = sanitize_oper_url(&format!("/system/post/{ids}"));
        assert!(out.ends_with('…'), "截断标记缺失（审计看不出被截）: {out}");
        assert_eq!(
            out.chars().count(),
            OPER_URL_MAX_CHARS,
            "截断后必须恰好占满列宽（留 1 位给标记）"
        );
    }

    /// 未超限的 URL 一个字符都不许动（含中文 path，按**字符**而非字节计）。
    #[test]
    fn oper_url_under_limit_is_untouched() {
        let short = "/system/user?userId=5&roleId=2";
        assert_eq!(sanitize_oper_url(short), short);
        // 中文 path：字符数远小于字节数，按字节截会误伤
        let cjk = "/system/菜单/列表";
        assert_eq!(sanitize_oper_url(cjk), cjk);
    }

    /// 写入侧上限必须与迁移声明的列宽**相等**。
    ///
    /// 只测"截断生效"不够：把常量从 255 改成 300 后所有上面的用例仍然全绿，
    /// 而 MySQL 上又开始 1406。这条直接读迁移源码钉住两处数字。
    #[test]
    fn oper_url_cap_matches_column_width() {
        let mig = include_str!("../../migration/src/migrations/m20250711_000001_init.rs");
        let at = mig
            .find("Alias::new(\"oper_url\")")
            .expect("迁移里必须还有 oper_url 列定义");
        let window = &mig[at..(at + 400).min(mig.len())];
        let width: usize = window
            .split("string_len(")
            .nth(1)
            .and_then(|s| s.split(')').next())
            .and_then(|s| s.trim().parse().ok())
            .expect("oper_url 必须声明 string_len");
        assert_eq!(
            OPER_URL_MAX_CHARS, width,
            "写入侧上限与列宽不一致 ⇒ SQLite 绿、MySQL 1406"
        );
    }

    /// 截断**不得**破坏下游依赖的路径前缀语义。
    ///
    /// `oper_log` 里有按 oper_url 前缀选字段名的判定（`extract_record_id` 用
    /// `starts_with("/system/post")` 之类）。截断只发生在**尾部**，所以前缀必然完好
    /// ——这条把该前提钉成断言，免得将来有人把截断改成"中间省略"而后缀判定静默全错。
    #[test]
    fn oper_url_truncation_keeps_path_prefix() {
        let ids: String = (1..=400)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let out = sanitize_oper_url(&format!("/system/post/{ids}"));
        assert!(
            out.starts_with("/system/post/"),
            "截断后路径前缀必须完好（下游按它选字段名）: {out}"
        );
        // 末段已不再是单个合法 i64 ⇒ extract_record_id 会落到"从 body 取"的策略 2，
        // 这是批量请求的正确行为（批量本来就没有单一 record_id）。
        let last = out.rsplit('/').next().unwrap_or("");
        assert!(
            last.parse::<i64>().is_err(),
            "批量请求的末段不该被误解析成单条 id: {last}"
        );
    }

    #[test]
    fn query_values_are_redacted_in_free_text() {
        assert_eq!(
            redact_query_values("Resource load failed: IMG http://h/a.png?token=SECRET&size=64"),
            "Resource load failed: IMG http://h/a.png?token=***&size=***"
        );
        assert_eq!(
            redact_query_values("GET /system/user/list?phonenumber=13800000000 failed"),
            "GET /system/user/list?phonenumber=*** failed"
        );
        // 括号里的查询串：只吃值，不吃右括号
        assert_eq!(redact_query_values("(see /a?x=1)"), "(see /a?x=***)");
        // 幂等
        let once = redact_query_values("a?userName=***&y=1");
        assert_eq!(redact_query_values(&once), once);
        // 百分号编码键也必须吃掉值（b520）
        assert_eq!(
            redact_query_values("GET /a?access%5Ftoken=SECRET&x%20y=2 failed"),
            "GET /a?access%5Ftoken=***&x%20y=*** failed"
        );
        // fragment 里的查询对同样遮蔽（OAuth 回调形如 #access_token=...，此前整段漏掉）
        assert_eq!(
            redact_query_values("OAuth failed: https://h/cb#access_token=SECRET&state=xyz"),
            "OAuth failed: https://h/cb#access_token=***&state=***"
        );
        assert_eq!(
            redact_query_values("only fragment #token=SECRET"),
            "only fragment #token=***"
        );
        // 紧邻 # 的普通查询对：值在 # 处截止，后面的 fragment 对继续遮蔽
        assert_eq!(
            redact_query_values("https://h/p?x=1#token=SECRET"),
            "https://h/p?x=***#token=***"
        );
    }

    #[test]
    fn plain_text_is_not_mangled() {
        // 无查询对：逐字符不变（含等号的散文、堆栈里的 "reading \"length\"" 都不误伤）
        for text in [
            "TypeError: Cannot read properties of undefined (reading \"length\")",
            "a=1 is not a query (no ? or & prefix)",
            "at fn (http://h/static/js/index.js:1:2)",
            "color: #fff; background: #abc",
        ] {
            assert_eq!(redact_query_values(text), text, "误伤: {text}");
        }
        assert_eq!(redact_query_values(""), "");
    }

    // ==== 会话标识进日志的形状锁（b156 ⑧）====================================
    //
    // 立项事实：租户踢线对**每条**吊销失败的会话打 `warn!(token_hash = %token_hash, …)`。
    // 哈希不可逆，却是一枚**稳定的**会话标识（同一会话在任何一条日志里都是同一串），
    // 一次存储抖动就把整批会话标识写进日志面，拿到日志的人能把它跨批次串起来。
    // 这与本批 `common::token_binding` 模块文档那句"永不报键名 / 令牌哈希"直接矛盾，
    // 也与 C.9"判据是未认证者能从这条字符串推断出什么"同一条口径。
    //
    // 改造前实测：全 `src` 生产码的字段形态恰好 2 处（`sys_tenant_service.rs` 的踢线臂、
    // `sso_service.rs` 内省的缺 `exp_at` 臂），两处都已换成"计数 + 客户端/租户"这种
    // **不是标识符**的归因 ⇒ 今天能立一条通用锁、判 0 违规，而不是逐点记得。

    /// 名字类**分段**拼出：判据源码里不出现连续的被禁词（前言 ㉔——反向 needle
    /// 若以字面量落在判据自己身上，"谁出现谁红"就会被判据自己的登记行满足掉）。
    fn identity_names() -> String {
        [
            ("to", "ken"),
            ("ha", "sh"),
            ("se", "cret"),
            ("pass", "word"),
            ("pass", "wd"),
            ("cre", "dential"),
            ("pri", "vate_key"),
            ("licen", "se_key"),
            ("api", "_key"),
        ]
        .iter()
        .map(|(a, b)| format!("{a}{b}"))
        .collect::<Vec<_>>()
        .join("|")
    }

    /// 文本里"标识符被当成日志字段"的 **(行号, 该行)**。
    ///
    /// 两条分支：`标识符 = %expr`（tracing 字段形态）与 `, %标识符` / `( %标识符`
    /// （tracing 的 `%` 简写）。两型都只在**代码**里成立，所以匹配读掩码后的视图：
    /// 实测今天原文命中的一整批全是两类合法形状——参数化 SQL 里的 `token_hash = ?`
    /// （字符串内容）与描述被禁形状的注释（`sys_tenant_service.rs:2485` 正是本批留下的
    /// 取证句）。读原文的锁会红在自己的文档上（前言 74(d)"解释规则的文本自己触犯规则"），
    /// 读掩码后代码的锁判的才是"这个标识符真的进了日志字段"。
    ///
    /// 入参是**生产码视图**（注释行已 blank、字符串仍在）：掩码只用于匹配，
    /// 给人看的那一行取入参原文（前言 ⑯(a)"匹配读掩码、显示取原文"）——
    /// 把掩码后的行打给人看，会把 `"Lua 执行失败"` 折成一片空白，归因时还得再开一次文件。
    ///
    /// 已知局限（按实登记）：本锁判的是**字段名**，值是截断尾串还是全量它看不见；
    /// 字段名落在名字类里就一律要求改归因（下面红字文案给出两条动作）。
    fn identity_log_hits(code: &str) -> Vec<(usize, String)> {
        static RE: LazyLock<regex::Regex> = LazyLock::new(|| {
            let names = identity_names();
            regex::Regex::new(&format!(
                r"[A-Za-z0-9_]*(?:{names})[A-Za-z0-9_]*\s*=\s*[%?]|[,(]\s*[%?]\s*[A-Za-z0-9_]*(?:{names})[A-Za-z0-9_]*\b"
            ))
            .expect("静态正则")
        });
        let view = crate::common::prod_scan::masked_body_source(code);
        let lines: Vec<&str> = code.lines().collect();
        RE.find_iter(&view)
            .map(|m| {
                // 掩码逐字节等长、normalize(Blank) 不删行 ⇒ 视图行号 == 文件行号
                let line = view[..m.start()].matches('\n').count() + 1;
                let excerpt = lines.get(line - 1).map(|l| l.trim()).unwrap_or_default();
                (line, excerpt.to_string())
            })
            .collect()
    }

    #[test]
    fn identity_log_hits_is_falsifiable_on_both_sides() {
        // 必须被抓：字段形态 / `%` 简写 / `cargo fmt` 折成多行 / `?` Debug 形态
        let caught: &[(&str, &str)] = &[
            (
                "字段形态",
                r#"tracing::warn!(token_hash = %token_hash, "Lua 执行失败");"#,
            ),
            ("% 简写", r#"tracing::warn!("吊销失败", %token_hash);"#),
            (
                "折成多行",
                "tracing::warn!(\n    license_key = %cfg.license_key,\n    \"轮换失败\",\n);",
            ),
            (
                "Debug 形态",
                r#"tracing::error!(secret_value = ?v, "读取失败");"#,
            ),
            ("API 密钥", r#"tracing::info!(api_key = %k, "渠道配置");"#),
        ];
        for (tag, src) in caught {
            let hits = identity_log_hits(src);
            let n = hits.len();
            assert_eq!(hits.len(), 1, "{tag} 形状必须被抓（实测 {n} 处）：{src}");
        }
        // 凭证行必须带得上那一行——只报行号不报正文，人得去开文件才知道红在哪（前言 ⑨）
        let first = identity_log_hits(r#"tracing::warn!(token_hash = %token_hash, "x");"#);
        assert_eq!(first[0].0, 1, "行号取的是掩码视图，必须与原文行号一致");
        assert!(
            first[0].1.contains("token_hash"),
            "凭证必须带上那一行，实测 {:?}",
            first[0].1
        );

        // 不得被抓：合法归因字段 / 键构造 / 参数化 SQL / 赋值 / 取模 / 注释与字符串里的同名文本
        let clean: &[(&str, &str)] = &[
            (
                "合法字段（客户端与租户不是会话标识）",
                r#"tracing::warn!(client_id = %client.client_id, tenant_id = binding.tid, "缺 exp_at");"#,
            ),
            (
                "键构造（目的地是存储键，不是日志）",
                r#"let k = format!("blacklist:{token_hash}");"#,
            ),
            (
                "参数化 SQL 的 = ?",
                r#"sqlx::query("UPDATE sys_user SET password_version = ? WHERE user_id = ?")"#,
            ),
            (
                "赋值与函数调用",
                "let token_hash = crate::utils::crypto::token_hash(raw);",
            ),
            ("取模", "let slot = idx % token_count;"),
            (
                "注释里描述被禁形状",
                "// 改造前这里是 warn!(token_hash = %token_hash, …)\nlet revoked = 0u64;",
            ),
            (
                "文档注释里的键名样例",
                "/// 键名形如 `online:{hash}`。\npub fn f() {}",
            ),
            ("比较与 !=", "if a != token_hash && b == ?Sized { }"),
        ];
        for (tag, src) in clean {
            let hits = identity_log_hits(src);
            assert!(hits.is_empty(), "误伤：{tag} ⇒ {src}（实测 {hits:?}）");
        }
    }

    #[test]
    fn session_identifiers_are_never_logged_as_fields() {
        let cfg = crate::common::prod_scan::Scan::default();
        let files = crate::common::prod_scan::prod_files(&cfg);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "标识符日志锁的生产码采集面");

        // 反空转正控：本批改掉的两处站点必须**在这把尺的视野里**。
        // 采集面走不到它们时"0 违规"与"没判"逐字节同形（前言 ⑥）。
        let rels: Vec<&str> = files.iter().map(|f| f.rel.as_str()).collect();
        for rel in [
            "src/service/sys_tenant_service.rs",
            "src/service/sso_service.rs",
            "src/shared_store/local_store.rs",
        ] {
            assert!(
                rels.contains(&rel),
                "采集面里没有 {rel} ⇒ 这把锁对它空转，不得当成通过（先修采集面，再谈结论）"
            );
        }

        let mut problems: Vec<String> = Vec::new();
        for f in &files {
            for (line, excerpt) in identity_log_hits(&f.text()) {
                problems.push(format!("{}:{line}\n    {excerpt}", f.rel));
            }
        }
        assert!(
            problems.is_empty(),
            "会话/凭据标识被当成日志字段打出去（C.9：判据是\"拿到日志的人能推断出什么\"）。\
             标识符是不可逆的，但它是**稳定的**会话标识，落进日志就能把同一条会话跨批次串起来。\
             两条动作，按这一行到底想说什么选：\n\
             ① 改成不含标识符的归因——计数 + 主体（`tenant_id` / `client_id`）+ 原因样张\
             （原因文案本身也不得带键名，见 `shared_store/local_store.rs` 那两支 StoreError）；\n\
             ② 这个值确实可公开（截断尾串、长度、布尔）⇒ 字段名换成不含这些词的名，\
             并在注释写明值的形态——本锁按字段名判定，名字与值同源才判得准。\n\
             不得反过来放宽名字类：那等于承认\"日志面上可以留稳定会话标识\"。\n{}",
            problems.join("\n")
        );
    }

    /// 「已知站点仍在」这一腿：0 违规的锁在有人**整段删掉**被约束的代码时照样绿
    /// （前言 67(c)）。这里钉住本批那两支 `StoreError` 文案既在、也没有把标识符塞回去。
    #[test]
    fn local_store_retry_exhaustion_messages_stay_identifier_free() {
        let view = crate::common::prod_scan::squeezed_prod_view("src/shared_store/local_store.rs");
        for needle in [
            "incr_with_ttl 并发冲突重试耗尽",
            "revoke_session 并发冲突重试耗尽",
        ] {
            let mut hits = view.match_indices(needle);
            let (at, _) = hits.next().unwrap_or_else(|| {
                panic!(
                    "已知站点消失了：{needle} —— 改名或整段删除都让这把锁失去对象，不得读成\"通过\""
                )
            });
            assert!(
                hits.next().is_none(),
                "{needle} 在视图里出现多次 ⇒ 先看清是哪两处，登记要逐条对账"
            );
            // 文案必须是**闭合的**字面量：紧跟右引号。中间一旦再接别的东西，
            // 最可能就是 `format!("…: {{key}}")` 那种把标识符塞回错误串的旧形状
            // （调用方把这枚 StoreError 原样 `%e` 打进日志）。
            let tail = &view[at + needle.len()..];
            let head = tail.chars().next().unwrap_or_default();
            assert_eq!(
                head, '"',
                "{needle} 之后必须紧跟字符串右引号，现在接的是 {head:?} —— \
                 错误文案里塞回键名/哈希等于把标识符交给上层 %e 打进日志（C.9）"
            );
        }
    }
}
