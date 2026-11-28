// stepby-axum/migration/src/migrations/m20261129_000001_order_num_clamp.rs
//! 排序号存量数据钳回产品口径 0..=999（b374）
//!
//! 立案：排序号边界自 b373 收口为全仓单一口径（`common::order_num::ORDER_NUM_MAX`
//! = 999），但 b373 的横向检索按"已有 `range(0..=999)` 判据"找同类，漏掉了
//! **同语义但判据更弱或缺失**的通道——`dict_sort` / `post_sort`（只有下界）、
//! 租户 `order_num` / OAuth `display_order` / 租户导航 `order_num`（完全没有
//! 判据，租户的值实际落到根部门 `sys_dept.order_num`）。b374 把这些入口的
//! **写侧**收紧到 999 之后，存量库里历史写入的超界值（旧接口能存任意 i32）会让
//! "编辑存量行"变成死局：表单回显 5000 → 原样提交 → 被新判据 400 拒绝，用户
//! 必须先改排序号才能保存任何其它字段（前端 `:max="999"` 让用户连"原样带回"
//! 都做不到，必须手动改数）。
//!
//! 因此本迁移把相关表的存量值钳回 `[0, 999]`（`>999 → 999`、`<0 → 0`）。
//! 钳制是**有损的**（超界值的相对顺序会坍缩到同值），但被钳的数据本身就是旧
//! 口径下的无界噪声——四位以上的排序号没有产品语义（见 `common::order_num`
//! 模块文档）。注意钳的是**列**：租户行自身没有排序列（其 order_num 即根部门
//! 的 order_num），故 `sys_dept` / `sys_menu` 一并钳制——它们正是 b373 已收口
//! 入口的存量来源，只收写侧不归存量同样是半个修复。
//!
//! **按表探测存在性**（schema 等价性总锁实测判红）：存量库兜底的最小 harness 库
//! 只含各兜底自建的表子集——`sys_oauth_provider` / `sys_tenant_menu` 这类后纪元
//! 表可能不存在；兜底与迁移共用同一入口，因此逐表探测，缺表跳过（由迁移/初始化
//! 建表路径负责），不做就等于把存量库启动变成一次必炸的 SQL。
//!
//! 存量库兜底：AppInitializer 启动不跑 Migrator::up，等价钳制在
//! `initialize::schema::ensure_order_num_clamped`（幂等 UPDATE，每次启动执行）。
//!
//! down() 不恢复：钳掉的信息无法还原，降级只能回到"旧数据 + 新判据拒绝"的死局。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261129_000001_order_num_clamp"
    }
}

/// 钳制语句（迁移与存量库兜底共用同一份 SQL——单一事实源），按表分组。
///
/// 只 UPDATE 越界行：天然幂等，重复执行零伤害；命中 0 行时各后端都返回 Ok。
pub const CLAMP_TABLES: &[(&str, &[&str])] = &[
    (
        "sys_dict_data",
        &[
            "UPDATE sys_dict_data SET dict_sort = 999 WHERE dict_sort > 999",
            "UPDATE sys_dict_data SET dict_sort = 0 WHERE dict_sort < 0",
        ],
    ),
    (
        "sys_post",
        &[
            "UPDATE sys_post SET post_sort = 999 WHERE post_sort > 999",
            "UPDATE sys_post SET post_sort = 0 WHERE post_sort < 0",
        ],
    ),
    // dept/menu：b373 已收口写侧，这里归一存量（租户的 order_num 也落 sys_dept）
    (
        "sys_dept",
        &[
            "UPDATE sys_dept SET order_num = 999 WHERE order_num > 999",
            "UPDATE sys_dept SET order_num = 0 WHERE order_num < 0",
        ],
    ),
    (
        "sys_menu",
        &[
            "UPDATE sys_menu SET order_num = 999 WHERE order_num > 999",
            "UPDATE sys_menu SET order_num = 0 WHERE order_num < 0",
        ],
    ),
    (
        "sys_oauth_provider",
        &[
            "UPDATE sys_oauth_provider SET display_order = 999 WHERE display_order > 999",
            "UPDATE sys_oauth_provider SET display_order = 0 WHERE display_order < 0",
        ],
    ),
    // 租户导航覆盖行（sys_tenant_menu.order_num，入口无判据的存量来源）
    (
        "sys_tenant_menu",
        &[
            "UPDATE sys_tenant_menu SET order_num = 999 WHERE order_num > 999",
            "UPDATE sys_tenant_menu SET order_num = 0 WHERE order_num < 0",
        ],
    ),
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        clamp_order_nums(manager.get_connection()).await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 钳掉的信息无法还原（见模块文档）；down 仅解除迁移登记，不回写数据
        Ok(())
    }
}

/// 存量库兜底入口（等价迁移；`initialize::schema` 直接调用）。
/// `Migration::up` 与这里共用同一份 [`CLAMP_TABLES`]——单一事实源。
/// 缺表跳过（最小 harness 库 / 极早期存量库没有后纪元表；由建表路径负责）。
/// 泛型入参：`SchemaManager::get_connection()` 的执行器与 `&DatabaseConnection`
/// 都实现 `ConnectionTrait`，迁移 up 与兜底共用同一实现。
pub async fn clamp_order_nums<C>(db: &C) -> Result<(), DbErr>
where
    C: sea_orm_migration::sea_orm::ConnectionTrait,
{
    for (table, statements) in CLAMP_TABLES {
        if !table_exists(db, table).await? {
            continue;
        }
        for sql in *statements {
            db.execute_unprepared(sql).await?;
        }
    }
    Ok(())
}

/// 表存在性探测（三方言最小实现；与 `initialize::schema::sso_table_exists` 同判据）
async fn table_exists<C>(db: &C, table: &str) -> Result<bool, DbErr>
where
    C: sea_orm_migration::sea_orm::ConnectionTrait,
{
    let backend = db.get_database_backend();
    let sql = match backend {
        sea_orm::DatabaseBackend::Sqlite => {
            format!("SELECT 1 FROM sqlite_master WHERE type='table' AND name='{table}'")
        }
        sea_orm::DatabaseBackend::MySql => {
            format!("SELECT 1 FROM information_schema.tables WHERE table_name='{table}' AND table_schema=DATABASE()")
        }
        sea_orm::DatabaseBackend::Postgres => {
            format!("SELECT 1 FROM information_schema.tables WHERE table_name='{table}' AND table_schema=current_schema()")
        }
        backend => return Err(DbErr::Custom(format!("unknown backend: {backend:?}"))),
    };
    let rows = db
        .query_all_raw(sea_orm::Statement::from_string(backend, sql))
        .await?;
    Ok(!rows.is_empty())
}
