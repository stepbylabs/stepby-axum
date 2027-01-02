// stepby-axum/src/common/mod.rs

// 进程级优雅停机信号（b324）：WS 升级连接不被 hyper 的 graceful_shutdown 收敛，
// 必须由应用层广播信号让 WS 循环自行退出——机制与立案见该模块文档。
pub mod shutdown;
// 审计快照序列化的唯一出口：`to_value(..).unwrap_or(Value::Null)` 那 31 处的替代——
// 序列化失败可以降级成 null，但必须留痕点名是哪个站点（立案理由见该模块文档）。
pub mod atomic_write;
pub mod audit_snapshot;
pub mod audit_tables;
pub mod background;
// 有界扫描与截断判定的单一事实源（b710）：`len > cap` 才算截断 + 需过滤视必须全量扫描
pub mod capped_scan;
// 服务器对服务器 Bearer 凭据校验（SCIM / Alertmanager receiver 共用；b662）
pub mod bearer_auth;
// 异步任务取消的进程内加速通知（b640）：权威事实源仍是 sys_task 状态机，
// 本模块只唤醒当前实例上排队取闸的 worker；必须在首个 #[cfg(test)] 之前声明。
pub mod async_task_cancel;
// 批量操作入参归一（去重保序的唯一实现；重复 id 不得被判成"不存在"）
pub mod batch_ids;
// 「按时间区间清理」判据的单一事实源（b419）：空白串不得被当成区间模式，
// 单侧/倒置一律 400——否则 `delete_by_time_range(None, None)` 会清空整表。
pub mod cleanup_range;
// 「存活行」判据的单一事实源（b326）：ORM 谓词与 SCIM 裸 SQL 片段由同一个宏派生
pub mod alive;
pub mod clear_fields;
// 策略类配置键（强改密闸门 / 口令有效期 / 登录 IP 名单 / 告警阈值）读取结局的单一通道：
// 「读出来了有值 / 读出来了没这行 / 读不出来」三态不得折叠，抖动时沿用最后一次成功读取的
// 策略而不是悄悄落回默认档（立案理由见该模块文档）。
pub mod config_policy;
pub mod constants;
pub mod contact;
pub mod cron_compat;
pub mod custom_scope;
pub mod yn_status;
// 看板/用户统计各读点的结局通道（`Err` 不得折成 0 / 空集合；逐点 Option + 计数 + 首告 +
// `/metrics` 同源，见该模块文档的立案理由）。
pub mod dashboard_outcome;
pub mod data_scope;
pub mod dataset_scope;
pub mod dataset_sql;
// SQL 危险函数/子句的**单一事实源**（AI 问数面与报表数据集面共用，见模块文档）
pub mod datetime;
pub mod db_error;
/// 落盘类操作的磁盘余量判据（b420：备份前检查，fail-open）
pub mod disk_space;
pub mod double_opt;
pub mod sql_funcs;
// SQL 引号边界跨方言歧义守卫（b549：dataset_sql / ai::sql_guard 共用，见模块文档）
pub(crate) mod sql_quotes;
// 数据外带出口（整库/全量审计/合规归档的 GET 下载导出）的审计留痕单一实现（b137）
pub mod egress_audit;
pub mod encrypted_value;
pub mod error;
pub mod excel;
pub mod extract;
pub mod features;
pub mod flow_graph;
// 请求路径已持有锁的 RAII 守卫（显式释放优先，Drop 兜底；handler future 可被丢弃）
pub mod held_lock;
// b184：已抢占的幂等槽位 RAII 守卫（成功保留 / 失败删除 / 取消 Drop 兜底删除）
pub mod http_download;
// 出站 HTTP 响应体的有界流式读取单一实现（b544）
pub mod http_body_limit;
pub mod http_status;
pub mod i18n;
pub mod idempotency_slot;
pub mod image;
// 序列化出「一段 JSON 文本」这一步失败的单一通道（脱敏出口绝不交原文、落库空载荷必须点名）
pub mod json_text;
// 出站 HTTP 客户端构造的单一事实源（系统信任库缺失时回落内嵌根证书，构造期绝不 panic）
pub mod outbound_client;
// 出站错误响应体的读取/遮蔽/截断单一通道（"读不到"不得折成空串）
pub mod outbound_error_body;
// 排序号边界的单一事实源（单条编辑 garde 与批量排序入口共用同一上限，见模块文档）
pub mod log_file;
// `host:port` 文本拼接（IPv6 方括号）的单一实现（b538）
pub mod net_addr;
pub mod order_num;
pub mod page;
// 权限键格式的单一事实源（菜单写面与种子契约测试共用）
pub mod perm_format;
// `perm:user:*` 缓存失效的唯一实现（四条触发路径同源，见该模块文档的"四份实现"立案）
pub mod perm_cache;
pub mod pwd_policy;
// 查询串/表单体「空值归一」的单一事实源（b431：值为空 ⇒ 视同未提交，见模块文档）
pub mod query_norm;
// 裸 SQL 单元格解码口径（`Err` 不得折成 0 / NULL；SCIM 分页契约与租户投影都靠它）
pub mod raw_cell;
// 共享态读写的结局三态通道（`Err` 不得读成「未命中 / 未抢占」；计数 + 首告 + `/metrics` 同源）
//
// ⚠ 声明位置在测试专属模块**之前**：它是生产模块，必须落在默认口径的生产视图里
// （`every_site_label_is_wired_in_production_code` 与各形状锁的采集面都靠接线反查它，
// 排到刀口之后 = 整个模块对采集面消失，而报告长得和"干净"一模一样）。
pub mod store_outcome;
// SSO / 租户踢线的**绑定判定结局**通道（"解不开绑定"不得折成"不是它的令牌"；
// 五档结局 + 逐档计数 + 首告 + `/metrics` 同源，立案理由与"判不了为何不删也不报错"
// 的取舍都写在该模块文档里，并由前提锁 `unreadable_bindings_are_inert_on_every_consumer_path`
// 钉住该取舍的前提仍然成立）。
//
// ⚠ 与 `store_outcome` / `ws_queue` 同侧（排在下面那批 `#[cfg(test)]` 声明**之前**）：
// 本文件的生产视图刀口取第一个 `#[cfg(test)]` 行，落到它之后 = 这条声明从读
// `common/mod.rs` 的接线反查里消失（㉓「锁的输入非空且形状对」与「写了没接线＝没写」同源）。
// 有界文本列（`VARCHAR(n)`）写入的**唯一钳制实现**：按字符截断 + 省略号计入上限。
//
// b417 立案：四张日志表的失败原因列宽 1000，而写入的是 `format!("{e}")` / SMTP 错误链 /
// CLI stderr（长度不受控）。SQLite 不校验 `VARCHAR(n)` ⇒ 本仓测试环境看不见；MySQL 严格
// 模式与 PG 会拒绝写入，后果是任务永久 running / 失败留痕丢失。同族第二层缺陷见
// `sys_backup_service`：钳制常量 4000 **大于**列宽 1000 —— 钳制存在但越界。
pub mod text_limit;
pub mod token_binding;
// WebSocket 每连接定向队列的背压与结局观测（有界容量 + 三档计数 + 首告 + `/metrics` 三条量，
// 见该模块文档的立案理由）。
//
// ⚠ 与 `store_outcome` 同侧（排在下面那批 `#[cfg(test)]` 声明**之前**）：本文件的生产视图
// 刀口取第一个 `#[cfg(test)]` 行，落到它之后 = 这条声明从读 `common/mod.rs` 的判据眼里消失。
pub mod ws_queue;
pub mod ws_realtime_metrics;
// 形状锁共用的生产码采集器：**只在测试构建存在**（`pub(crate)` 供各锁模块的 tests 使用）。
// 采集口径（`#[cfg(test)]` 截断、注释行处理、自豁免、体量下限）收在这一个文件里，
// 理由与六份旧实现的口径对照见该模块文档。
#[cfg(test)]
pub(crate) mod prod_scan;
// 「失败被折成正常值」的共用判据实现（三份私有谓词的最严并集，见该模块文档的立项理由）。
// **只在测试构建存在**：它不产出任何运行期行为，只被形状锁消费。
//
// ⚠ 测试专属模块的声明必须排在**第一个** `#[cfg(test)]` 聚集处（默认口径的刀口取第一个
// 逐字符等于 `#[cfg(test)]` 的行，其后的生产声明一并看不见——把这条插在 `flow_graph` 与
// `held_lock` 之间，`outbound_client` 之后的所有模块立刻从十余把形状锁的采集面消失，
// 由 `prod_scan::first_attribute_wins_limitation_is_pinned` 当场判红，本批实测踩过）。
#[cfg(test)]
pub(crate) mod fold_scan;
pub mod redact;
pub mod response;
pub mod risk_control;
// 旧会话租户归属回查的**结局类型**（读失败不得折成 tenant_id=0；列表/强退/在线数三站点共用）
pub(crate) mod session_owner;
// 重资源入口的全局并发闸门（AGENTS 工程基线 A-2「资源硬上限 + 背压」）
pub mod resource_gate;
// 软删释放唯一键的单一实现（列宽感知的 `{原名}_deleted_{id}`）
pub mod soft_delete_key;
// 软删「删除时刻」的单一写入物（b456：此前整条链从不写 update_time，
// 回收站/自动清理只能拿 create_time 顶替 ⇒ 保留期形同虚设）
pub mod soft_delete_time;
// 软删唯一键策略登记表（仅测试期：schema 驱动双向对账 + 锚点活性）
#[cfg(test)]
pub(crate) mod soft_delete_policy;
pub mod sort;
pub mod sql_dialect;
pub mod ssrf;
pub mod tenant;
// Office 文档（docx/xlsx/pptx）在线预览解析（b629）：硬上限 + 纯 Rust OOXML 解析
pub mod office_preview;
pub mod upload;
pub mod upload_chunk;
pub mod upload_scan;
// 绝对 HTTP(S) URL / WebAuthn origin 语法校验的单一事实源（b524）
pub mod url_check;
// 「读-判断-写」的跨方言互斥闸（唯一实现；行锁在 SQLite 方言不生效，见模块文档）
pub mod webhook;
pub mod write_guard;

pub mod breaker;

#[cfg(test)]
pub mod fuzz_invariants;

pub use error::{AppError, ServiceError};
pub use extract::ValidatedJson;
pub use page::PageDomain;
pub use response::{
    AffectedVo, AjaxResult, ClearedVo, CountVo, EmptyVo, NoData, ReportedVo, TableDataInfo,
    TreeSelectVo,
};
pub use upload::{
    delete_upload_file, gen_uuid_filename, resolve_kind_dir, resolve_upload_dir,
    resolve_upload_root, resolve_upload_roots, resolve_upload_roots_async, write_upload_file,
};

/// 为实现了 `Serialize` 的类型自动实现 `IntoResponse`，
/// 返回 `(StatusCode::OK, Json(self))`（P1-13）。
///
/// 消除 handler 层重复的 `impl IntoResponse` 样板代码。
///
/// # 示例
/// ```ignore
/// pub struct CaptchaResult { ... }
/// crate::impl_into_response!(CaptchaResult);
/// ```
#[macro_export]
macro_rules! impl_into_response {
    ($($t:ty),* $(,)?) => {
        $(
            impl axum::response::IntoResponse for $t {
                fn into_response(self) -> axum::response::Response {
                    (axum::http::StatusCode::OK, axum::Json(self)).into_response()
                }
            }
        )*
    };
}

/// LIKE 转义符的**单一取值**（`LIKE ... ESCAPE '!'` 的唯一来源）
///
/// 为什么不是反斜杠（那是 MySQL/PG 的默认转义符，看起来"不用声明"）：
/// - **裸 SQL 里没法写出可移植的反斜杠**：MySQL 的 `ESCAPE '\'` 会把闭合引号吃掉
///   （`\'` 是转义引号）⇒ 语句直接语法错误；SQLite/PG 下 `'\'` 才是单字符。
///   同一段 SQL 文本在三种方言里必须写成三种形态，而写成 `'\\'` 又只在 MySQL 成立。
/// - `!` 在三种方言里都是普通字符，`ESCAPE '!'` 到哪都是同一个字节，无引号转义问题。
/// - sea-query 的 `escape(char)` 对反斜杠本身是安全的（PG 渲染成 `E'\\'`、MySQL `'\\'`，
///   都表示单字符），但裸 SQL 路径无法复用那层处理 —— 保留两套转义符就是保留两套判据。
pub const LIKE_ESCAPE_CHAR: char = '!';

/// 把用户输入转成「字面量包含」语义的 LIKE 模式**片段**（不含两侧 `%`）
///
/// 转义 `%` `_`（通配符）与 `!`（转义符自身）。`!` 必须**先**转，否则后面补的转义符
/// 会被二次转义（顺序反了是 `a!!b` → `a!!!b` 这类静默错误，测试钉住）。
///
/// 反斜杠**不转义**：`ESCAPE '!'` 下它是普通字符，所以搜 `C:\Users` 现在能按字面命中
/// （旧实现把 `\` 转成 `\\` 却没声明 ESCAPE，SQLite 下搜的是一串带反斜杠的字面量）。
///
/// 所有 `.like(...)` 调用必须用 [`like_contains`]（它把 ESCAPE 一起声明）；
/// 只有裸 SQL 路径（如 `gen_table` 的 `information_schema` 探测）才直接用本函数，
/// 此时 SQL 文本必须写 `ESCAPE '!'` 并与 [`LIKE_ESCAPE_CHAR`] 同源。
pub fn like_escape(input: &str) -> String {
    // W9（NL2SQL v4 升格项）：LIKE 模式长度上限 —— 全站单点防护。
    // 超长 LIKE 模式会让无索引的 LIKE 查询逐行回溯（CPU 消耗型 DoS；
    // MAX_PAGE_SIZE 只限制返回行数，不限制扫描行数）。正常搜索远低于此长度，
    // 截断对真实用户无感；这是除 sys_user_service 的业务级 50 字符约束之外的全站兜底。
    // 截断在转义**之前**：转义后长度会膨胀，若先转义再截断可能切出半个转义对
    // （末尾留一个孤立 `!` ⇒ PG/SQLite 报 "pattern must not end with escape character"）。
    const MAX_LIKE_PATTERN_LEN: usize = 100;
    let input = if input.len() > MAX_LIKE_PATTERN_LEN {
        &input[..input.floor_char_boundary(MAX_LIKE_PATTERN_LEN)]
    } else {
        input
    };
    input
        .replace(LIKE_ESCAPE_CHAR, "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

/// 生成 `%word%` 的 LIKE 表达式，并**同时**声明 `ESCAPE '!'`
///
/// 这是生产码里唯一允许的模糊匹配构造方式（形状锁
/// `fuzzy_search_must_go_through_like_contains_across_layers` 扫 `.like(` 实参）。
///
/// 为什么必须成对：SQLite 的 LIKE **没有**默认转义符，只转义不声明 ESCAPE 时
/// `!%` 会被当成"字面 `!` + 任意串"——比不转义更糟（搜 `50%` 命中不到、搜 `!` 直接搜不到）。
/// 三种方言的渲染由 `like_contains_renders_escape_in_all_dialects` 钉住。
pub fn like_contains(input: &str) -> sea_orm::sea_query::LikeExpr {
    sea_orm::sea_query::LikeExpr::new(format!("%{}%", like_escape(input))).escape(LIKE_ESCAPE_CHAR)
}

#[cfg(test)]
mod like_escape_tests {
    use super::{LIKE_ESCAPE_CHAR, like_contains, like_escape};

    #[test]
    fn escapes_wildcards_and_escape_char() {
        assert_eq!(like_escape("a%b"), "a!%b");
        assert_eq!(like_escape("a_b"), "a!_b");
        assert_eq!(like_escape("a!b"), "a!!b");
        // 顺序陷阱：`!` 必须先转，否则 `%` 补出来的 `!` 会被二次转义
        assert_eq!(like_escape("!%"), "!!!%");
    }

    #[test]
    fn backslash_is_literal_under_bang_escape() {
        // ESCAPE '!' 下反斜杠无特殊含义 ⇒ 按字面保留（旧实现会转义它，SQLite 下反而搜不到）
        assert_eq!(like_escape("C:\\temp"), "C:\\temp");
    }

    #[test]
    fn keeps_normal_search_untouched() {
        assert_eq!(like_escape("admin"), "admin");
        assert_eq!(like_escape("用户名"), "用户名");
    }

    #[test]
    fn truncates_overlong_pattern() {
        let long = "x".repeat(500);
        let escaped = like_escape(&long);
        assert_eq!(escaped.len(), 100); // 100 个 x（无转义字符，长度即上限）
    }

    #[test]
    fn truncation_respects_char_boundary() {
        // 中文字符（3 字节）跨在 100 字节边界上时不得 panic、不得切出非法 UTF-8
        let long = "汉".repeat(80); // 240 字节
        let escaped = like_escape(&long);
        assert!(escaped.len() <= 102); // ≤ 上限 + 一个多字节字符余量
        assert!(escaped.chars().all(|ch| ch == '汉'));
    }

    /// b462 形状锁：用了 `transaction::<` / `.begin()` 的 service 必须导入
    /// `TransactionTrait`。
    ///
    /// 立的案：同一个编译错误在**三轮里各撞一次**（b459 `sys_pat_service` /
    /// b461 `webauthn_service` / b462 `sys_rate_limit_service`）：
    ///
    /// ```text
    /// error[E0599]: no method named `transaction` found for struct
    ///               `sea_orm::DatabaseConnection`
    /// ```
    ///
    /// 根因都是 `use sea_orm::{DatabaseConnection, Set};` 缺 `TransactionTrait`。
    ///
    /// 为什么值得做判据：这个错误消息**不提示缺 trait**，只报"方法不存在"，
    /// 三次都先被误判成"方法被移除/版本不对"；而修复只有一行，
    /// **发现成本远高于修复成本**。它也是结构性事实：
    /// "我要用事务" ⇒ "我必须导入 TransactionTrait"，可以机械检查。
    #[test]
    fn services_using_transactions_import_transaction_trait() {
        use std::fs;
        use std::path::Path;

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
        let mut checked = 0usize;
        let mut missing: Vec<String> = Vec::new();

        let mut entries: Vec<_> = fs::read_dir(&dir)
            .expect("src/service 必须可读")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .collect();
        entries.sort();

        for path in entries {
            let raw = fs::read_to_string(&path).expect("源文件必须可读");
            // 只看生产段（测试里用事务不需要 import 到生产代码也能编译，
            // 但为保持口径一致，剥掉测试段避免误报/漏报）
            let prod = match raw.find("\n#[cfg(test)]\nmod tests {") {
                Some(i) => &raw[..i],
                None => raw.as_str(),
            };
            let uses_tx = prod.contains("transaction::<") || prod.contains(".begin()");
            if !uses_tx {
                continue;
            }
            checked += 1;
            // ⚠ 不能只取**第一处** `use sea_orm`：本仓常见多行分散形态，例如
            //     use sea_orm::DatabaseConnection;
            //     use sea_orm::Set;
            //     use sea_orm::TransactionTrait;      ← 第三行才有
            // 首版判据只看第一处，8 个文件全部误报（它们都能正常编译）。
            // 这里改成扫**全部** `use sea_orm` 语句的并集。
            let mut stmts = String::new();
            let mut cursor = 0usize;
            while let Some(rel) = prod[cursor..].find("use sea_orm") {
                let at = cursor + rel;
                let end = prod[at..].find(';').map(|i| at + i).unwrap_or(prod.len());
                stmts.push_str(&prod[at..end]);
                stmts.push('\n');
                cursor = end;
            }
            if stmts.is_empty() {
                missing.push(format!(
                    "{}: 用了事务但没有 use sea_orm 导入",
                    path.file_name().unwrap().to_string_lossy()
                ));
                continue;
            }
            if !stmts.contains("TransactionTrait") && !stmts.contains("sea_orm::*") {
                missing.push(format!(
                    "{}: 用了事务但没有导入 TransactionTrait（会报 no method named transaction）",
                    path.file_name().unwrap().to_string_lossy()
                ));
            }
        }

        assert!(
            checked >= 5,
            "采集面塌陷：只扫到 {checked} 个用事务的 service 文件（下限 5）\
             ——不是「全部合规」"
        );
        assert!(
            missing.is_empty(),
            "用事务的 service 必须导入 TransactionTrait：\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn truncation_never_leaves_dangling_escape_char() {
        // 恰好在 100 字节处截断且末字符是 `!`：转义后必须是 `!!`（不是孤立 `!`）
        let long = format!("{}!{}", "x".repeat(99), "y".repeat(50));
        let escaped = like_escape(&long);
        assert!(escaped.ends_with("!!"), "末位转义符必须成对：{escaped:?}");
    }

    /// 跨方言渲染锁：`ESCAPE` 必须出现，且转义符在三种方言里都是同一个单字符字面量。
    ///
    /// 立的案（b309）：全仓 62 处 `.like(like_contains(x))` 转义了模式却
    /// **从不声明 ESCAPE**。MySQL/PG 恰好默认转义符就是 `\` 所以"看起来正常"，
    /// 而默认部署档 SQLite **没有默认转义符** ⇒ `\%` 被当成"字面反斜杠 + 任意串"，
    /// 搜 `50%` 一条都命中不到、搜 `sys_user` 命中 `sysXuser`（`_` 是单字符通配符）。
    #[test]
    fn like_contains_renders_escape_in_all_dialects() {
        use sea_orm::sea_query::{
            Alias, ExprTrait, IntoColumnRef, MysqlQueryBuilder, PostgresQueryBuilder, Query,
            SqliteQueryBuilder,
        };
        let make = || {
            Query::select()
                .column((Alias::new("t"), Alias::new("c")))
                .from(Alias::new("t"))
                .and_where(
                    (Alias::new("t"), Alias::new("c"))
                        .into_column_ref()
                        .like(like_contains("50%")),
                )
                .to_owned()
        };
        let sqlite = make().to_string(SqliteQueryBuilder);
        let pg = make().to_string(PostgresQueryBuilder);
        let mysql = make().to_string(MysqlQueryBuilder);

        for (dialect, sql) in [("sqlite", &sqlite), ("postgres", &pg), ("mysql", &mysql)] {
            assert!(
                sql.contains("ESCAPE '"),
                "{dialect} 渲染缺 ESCAPE 子句（这正是 b309 前的形态）：{sql}"
            );
            // 转义符必须是单字符 `!`，不得是反斜杠（裸 SQL 不可移植）或其它
            assert!(
                sql.contains(&format!("ESCAPE '{LIKE_ESCAPE_CHAR}'")),
                "{dialect} 的 ESCAPE 不是单字符 `{LIKE_ESCAPE_CHAR}`：{sql}"
            );
            assert!(
                !sql.contains("ESCAPE E'") && !sql.contains("ESCAPE '\\\\"),
                "{dialect} 用了反斜杠转义（裸 SQL 路径无法复用）：{sql}"
            );
        }

        // 模式本身：`%50!%%`（两侧通配 + 转义后的字面 %）
        for sql in [&sqlite, &pg, &mysql] {
            assert!(
                sql.contains("%50!%%"),
                "模式两侧 % 与字面转义必须同时正确：{sql}"
            );
        }
    }

    /// 运行态锁（SQLite，**默认部署档**）：字面 `%` / `_` 必须按字面命中。
    ///
    /// 这是"只转义不声明 ESCAPE"唯一能被证伪的地方——MySQL/PG 默认转义符恰好是 `\`，
    /// 那两档上旧实现照样能过，所以旧测试全绿而缺陷真实存在。
    #[tokio::test]
    async fn literal_wildcards_match_only_themselves_on_sqlite() {
        use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};

        let db = Database::connect("sqlite::memory:").await.expect("内存库");
        db.execute_unprepared("CREATE TABLE t (c TEXT NOT NULL)")
            .await
            .expect("建表");
        db.execute_unprepared(
            "INSERT INTO t (c) VALUES ('50%'), ('500'), ('sys_user'), ('sysXuser'), ('sys!user')",
        )
        .await
        .expect("插种子");

        let hits = |pattern: String| {
            let db = &db;
            async move {
                let rows = db
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT c FROM t WHERE c LIKE ? ESCAPE '!' ORDER BY c",
                        vec![pattern.into()],
                    ))
                    .await
                    .expect("查询失败");
                rows.iter()
                    .map(|r| r.try_get::<String>("", "c").expect("取值"))
                    .collect::<Vec<_>>()
            }
        };

        // `%` 是字面量：只命中 `50%`，不得命中 `500`
        assert_eq!(
            hits(format!("%{}%", like_escape("50%"))).await,
            vec!["50%".to_string()],
            "搜 `50%` 必须按字面命中，且不得把 `%` 当通配符吃成 `50*`"
        );
        // `_` 是字面量：只命中 `sys_user`，不得命中 `sysXuser`
        assert_eq!(
            hits(format!("%{}%", like_escape("sys_user"))).await,
            vec!["sys_user".to_string()],
            "下划线命名必须能搜到自己，且不得把 `_` 当单字符通配符"
        );
        // 转义符自身：`!` 必须能按字面搜到
        assert_eq!(
            hits(format!("%{}%", like_escape("sys!user"))).await,
            vec!["sys!user".to_string()],
            "转义符自身必须可被字面搜索"
        );
        // 反证：若去掉 ESCAPE 子句，上面第一条会命中 0 行（证明判据不是恒真）
        let without_escape = db
            .query_all_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT c FROM t WHERE c LIKE ?",
                vec![format!("%{}%", like_escape("50%")).into()],
            ))
            .await
            .expect("查询失败");
        assert!(
            without_escape.is_empty(),
            "反证失败：无 ESCAPE 子句竟然也命中了 ⇒ 本用例测不出缺陷"
        );
    }
}
