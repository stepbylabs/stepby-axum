// stepby-axum/migration/src/migrations/m20261201_000001_user_phone_canonicalize.rs
//! 账号手机号存量归一（b430）：`sys_user.phonenumber` 只存**国内号码**、`country_code` 存 ISO alpha-2。
//!
//! ## 立案事实（b430 真机取证）
//!
//! `sys_user.phonenumber` 是 `varchar(11)`（按国内号码定的列宽），但读写两侧都按
//! "国际写法"放行：
//!
//! - 个人中心把 `+86 138 0013 8000` 归一成 `+8613800138000`（14 字）后提交，
//!   后端只做"合法吗"校验就原样写库 ⇒ 真机 200 且完整落库（SQLite 动态类型不拦，
//!   MySQL 1406 / PG 22001 会在 INSERT 上 500）。
//! - 租户初始化把管理员手机号原样写入，并把 `country_code` **写死 `"86"`**——
//!   该列语义是 ISO 3166-1 alpha-2，`"86".parse::<country::Id>()` 必然失败、
//!   正则分流表也没有这个键 ⇒ 该管理员**此后带手机号保存个人资料必 400**。
//!
//! 代码侧已修（`common::contact::normalize_phone_update` 成为唯一写入口径 +
//! `canonical_region` 兼容历史脏值）。本文件负责**存量**。
//!
//! ## 两条执行路径共用同一份语句（否则必然漂移）
//!
//! 本仓架构约定**存量库启动不跑 `Migrator::up`**（见 `initialize/mod.rs` 三态判据），
//! 因此同一条数据修复必须有两个入口：
//!
//! 1. 全新库：本迁移 `up()`（`Migrator::up` 逐条执行）；
//! 2. 存量库：`initialize::schema::ensure_user_phone_canonicalized`（启动期幂等兜底）。
//!
//! 两者都调 [`backfill_statements`]——DDL/DML 只在**这一处**定义。这正是
//! `initialize/ledger.rs` 头注释写的纪律（"建表 SQL / 索引清单 / 种子数据全部抽在
//! 各迁移文件导出，本侧仅引用，漂移物理不可能"）。
//!
//! ## 归一规则（确定性、不依赖 crate）
//!
//! 1. 去掉空白与 `+ - ( ) .` 分隔符。
//! 2. `country_code` 是拨号前缀（`86/852/853/886/1/44/81`）⇒ 映射成 alpha-2。
//! 3. 若数字串以该地区的拨号前缀开头、且**去掉后非空且 ≤ 11 位** ⇒ 存去前缀的国内号码。
//!    不满足就保持原样（**不猜、不截断**——截断会得到一个能拨通别人号码的错误值，
//!    比留着超宽行危险得多）。
//!
//! 剩下的超宽行由 `scripts/db_state_audit.py` 的列宽腿如实报 CRIT，交人工判断。
//!
//! 幂等：归一后的值再跑一遍不会变化（前缀已剥、区码已是 alpha-2）；`down()` 为空操作
//! （原值不可逆：`+8613800138000` 与 `13800138000` 归一后无法区分，且反向写回会
//! 重新制造超宽行）。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::Statement;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261201_000001_user_phone_canonicalize"
    }
}

/// 拨号前缀 → ISO alpha-2（与 `common::contact::canonical_region` 同一张表）。
pub const REGIONS: &[(&str, &str)] = &[
    ("86", "CN"),
    ("852", "HK"),
    ("853", "MO"),
    ("886", "TW"),
    ("1", "US"),
    ("44", "GB"),
    ("81", "JP"),
];

/// 归一化后的国内号码上限（`sys_user.phonenumber` 列宽 11）。
pub const MAX_NATIONAL: usize = 11;

/// **存量归一语句（唯一事实源）**：迁移与启动兜底都执行这一份。
///
/// 顺序不可调换：先去分隔符（否则 `+86 138…` 的 `+` 与空格会让后面的
/// `LIKE '86%'` 失配），再映射区码（否则 `'86'` 不会被认成 CN），最后才剥前缀。
pub fn backfill_statements() -> Vec<String> {
    let mut out = Vec::new();

    // 1) 去掉分隔符（含 `+`）。嵌套 replace 是三方言的最小公共写法。
    out.push(
        "UPDATE sys_user SET phonenumber = \
         replace(replace(replace(replace(replace(replace(phonenumber,\
         ' ',''),'-',''),'(',''),')',''),'.',''),'+','') \
         WHERE phonenumber IS NOT NULL"
            .to_string(),
    );

    // 2) 区码：拨号前缀 → alpha-2（`'86'` 是历史上被写错的形态）
    for (prefix, region) in REGIONS {
        out.push(format!(
            "UPDATE sys_user SET country_code = '{region}' WHERE country_code = '{prefix}'"
        ));
    }

    // 3) 剥前缀：仅当去掉后**非空且不超过列宽**（长度条件即"不猜"的边界）
    for (prefix, region) in REGIONS {
        let cut = prefix.len() + 1; // SQL 的 substr 从 1 开始
        let min_len = prefix.len() + 1; // 至少留下 1 位
        let max_len = prefix.len() + MAX_NATIONAL;
        out.push(format!(
            "UPDATE sys_user SET phonenumber = substr(phonenumber, {cut}) \
             WHERE country_code = '{region}' AND phonenumber LIKE '{prefix}%' \
             AND length(phonenumber) BETWEEN {min_len} AND {max_len}"
        ));
    }

    // 4) 没有号码的行：区码无意义，一并清空（避免"有区码没号码"的半截状态）
    out.push(
        "UPDATE sys_user SET country_code = NULL \
         WHERE (phonenumber IS NULL OR phonenumber = '') AND country_code IS NOT NULL"
            .to_string(),
    );

    out
}

/// **是否需要修**的廉价探针：只数"显然该归一"的行。
///
/// 启动兜底用它避免每次启动都跑 19 条 UPDATE（虽然都是 no-op 扫描，但 `sys_user`
/// 没有 `country_code` 索引，全表扫 19 次没必要）。判据故意**宽于**归一条件
/// （宁可真跑一次，也不能漏）：
/// - `country_code` 非 alpha-2 大写两字母（含 `'86'`、空串、小写）
/// - `phonenumber` 含非数字字符（`+`、空格、连字符等）
pub const NEEDS_FIX_PROBE: &str = "\
SELECT COUNT(*) AS n FROM sys_user WHERE \
 (country_code IS NOT NULL AND country_code <> '' AND \
  (length(country_code) <> 2 OR country_code <> upper(country_code))) \
 OR (phonenumber IS NOT NULL AND phonenumber <> '' AND \
  replace(replace(replace(replace(replace(replace(phonenumber,\
  ' ',''),'-',''),'(',''),')',''),'.',''),'+','') <> phonenumber)";

/// 是否需要归一（**跨迁移唯一的计数读取通道** `crate::probe_count`）。
///
/// 读不出来（无行 / 解码失败）一律上抛，不得折成 `0`：`0` 会被读成
/// 「没有要修的行」⇒ 一次探测故障变成"修复静默跳过"，而这正是本迁移存在的理由。
pub async fn needs_backfill<C>(conn: &C) -> Result<bool, DbErr>
where
    C: ConnectionTrait,
{
    let row = conn
        .query_one_raw(Statement::from_string(
            conn.get_database_backend(),
            NEEDS_FIX_PROBE,
        ))
        .await?;
    Ok(crate::probe_count(row, "n")? > 0)
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        // 新库是空的：没有要修的行就整段跳过（`sys_user` 上这两列无索引，别做无谓全表扫）
        if !needs_backfill(conn).await? {
            return Ok(());
        }
        for sql in backfill_statements() {
            conn.execute_unprepared(&sql).await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 不可逆：归一后无法还原"原来是否带国家码"；反向写回只会重新制造超宽行。
        Ok(())
    }
}
