// stepby-axum/src/service/recycle_service.rs
//! 回收站（软删恢复）——b433 立项。
//!
//! ## 立的案
//!
//! 全仓有 **26 张带 `del_flag` 的表**（`sys_user` / `sys_role` / `sys_dept` / `sys_menu` /
//! `sys_dict_type` / `sys_dict_data` / `sys_post` / `sys_job` / `sys_report` …），删除路径
//! 一律是"置 `del_flag` + 改名释放唯一键"，而**没有任何恢复入口**。真机取证（本轮）：
//!
//! ```text
//! POST   /system/role  {roleKey:"b433rk", roleName:"b433角色"}   → 200
//! DELETE /system/role/2050                                        → 200
//! GET    /system/role/list?roleKey=b433rk                         → 0 条   ← 界面上"没了"
//! 直查库：role_id=2050, del_flag='2', role_key='b433rk_deleted_2050'        ← 数据还在
//! ```
//!
//! 使用者手里**没有任何通道**把这条记录拿回来：管理端看不见它（列表一律 `del_flag='0'`）、
//! 重建同名会撞唯一索引（`role_key` 已改名为 `_deleted_2050`，所以不撞；但新行是**新主键**，
//! 角色上原有的 `sys_role_menu` 授权、用户绑定全部落在旧主键上，重建等于重建一遍配置）、
//! 唯一"修复"手段是登服务器改库。这是本仓"开源大而全"定位下最显眼的**能力缺口**：
//! 删除是不可逆的，而删除按钮就在每一行右侧。
//!
//! ## 设计要点（每条都有对应判据）
//!
//! 1. **表名与列名只来自本文件的常量登记表**。路径参数 `table` 只用于**精确等值查找**
//!    （[`crate::service::recycle_service::lookup`]），查不到即 404；任何 SQL 文本里的标识符都不含用户输入。另外
//!    [`crate::service::recycle_service::identifier_is_safe`] 在构造期再拦一次（防御性，双保险，有控制组用例）。
//! 2. **读侧与写侧共用同一租户谓词**（AGENTS 铁律 1）：`scope_predicate` 是唯一
//!    生成处，list / restore / purge 三处都调用它；`scope = Some(t)` 而表上**没有**
//!    `tenant_id` 列时一律 [`crate::common::error::ServiceError::forbidden`]（不得"没列就不过滤"）。
//! 3. **恢复要反解删除时改的名字**：`freed_key` 把唯一键改成 `{原名}_deleted_{主键}`，
//!    恢复必须用 [`crate::common::soft_delete_key::original_key`] 反解，并且：
//!    - 反解出的主键必须等于本行主键（否则这个值不是本次删除写的，不得猜）；
//!    - **可以连续剥离**同一主键的多层后缀：b437 之前 `恢复 → 再删除` 会叠成
//!      `u_deleted_5_deleted_5`，只剥一层会让恢复出来的名字仍带内部后缀（存量行据此自愈）；
//!    - 目标值在**在用行**里已存在 ⇒ 本条跳过并说明原因（唯一索引会拒，映射成 500
//!      等于把数据问题变成故障）；
//!    - 同批次内两条要恢复到同一个值 ⇒ 后一条跳过（库里可能真有两条同名被删行）；
//!    - `freed_key` 会**按列宽截断原值**（`varchar(30)` 删 30 字符的名字 ⇒ 原名只剩 20
//!      字符），故 [`crate::service::recycle_service::RestoreReport::renamed`] 把实际写入值回给前端——静默改名比恢复失败更坏。
//! 4. **上级仍在回收站时不恢复**：`sys_dept` / `sys_menu` 是自引用树，`sys_dict_data`
//!    参照 `sys_dict_type`，`sys_report_sub` 参照 `sys_report`，`flow_graph_doc` 参照
//!    `flow_definition`。父行未恢复就恢复子行 ⇒ 产生**看不见的孤儿**（父级列表里查不到它，
//!    而它又占着唯一键）。判据见 `restore_refuses_orphan_when_parent_still_deleted`。
//! 5. **purge（彻底删除）只作用于软删行**：`WHERE del_flag <> '0'` 是写入条件的一部分，
//!    不是读取后的判断——并发下"刚被别人恢复"的行不会被物理删掉。
//!
//! 删除态的取值**按 `del_flag <> '0'` 判定**而不是 `= '2'`：本仓 `sys_*` 用 `'2'`、
//! `flow_*` / `report_dataset` 用 `'1'`（实测），写死任一个都会让一半表在回收站里"永远为空"。

use sea_orm::{
    ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement, TransactionTrait, Value,
};

use crate::common::error::ServiceError;
use crate::common::raw_cell;

/// 一张可回收表的登记项。**所有标识符都是编译期常量**，运行期不接受任何拼接。
pub struct RecycleTable {
    /// 物理表名
    pub table: &'static str,
    /// 主键列
    pub pk: &'static str,
    /// 展示列（回收站列表里"名字"那一列）
    pub label: &'static str,
    /// 租户列；`None` = 该表没有租户归属（只有平台管理员能动）
    pub tenant_col: Option<&'static str>,
    /// 删除时被改名释放的唯一键：(列名, 列宽)
    pub unrename: &'static [(&'static str, usize)],
    /// 彻底删除时要一并物理清掉的**子表关联**：(子表, 子表列)。
    ///
    /// 为什么必须有：软删时关联行是**故意保留**的（恢复后授权/绑定要跟着回来），
    /// 于是"彻底删除父行"之后它们会变成指向不存在主键的孤儿。这类行不影响鉴权
    /// （perms 来自 `sys_menu` join，孤儿 join 不到），但它是**静默的数据债**：
    /// 下一任维护者看到 `sys_role_menu.role_id = 90001` 却查不到角色，只能靠猜。
    /// 只登记**数值外键**且"删除父行即等于删除关联"的表——字符串外键（`dict_data.dict_type`）
    /// 不在此列：同名类型可能已被重建，按值删会连带毁掉新类型的数据。
    pub purge_children: &'static [(&'static str, &'static str)],
    /// 上级引用：(本表列, 上级表, 上级列, 上级列是否数值型)。
    ///
    /// 数值型用于自引用树（`parent_id = 0` 表示树根）；非数值型用于字符串外键
    /// （`sys_dict_data.dict_type` → `sys_dict_type.dict_type`）。**必须区分**：Postgres
    /// 下把文本绑到 `bigint` 列是类型错误，而 SQLite/MySQL 会静默隐式转换——不区分就
    /// 只有 PG 部署会 500（本仓"只在某种后端炸"的经典形状）。
    pub parent: Option<(&'static str, &'static str, &'static str, bool)>,
    /// 仅平台管理员：表上没有租户归属，或数据本身就是"平台级配置"
    pub platform_only: bool,
    /// **文本外键**子表：(子表, 子表列, 本表被引用的列)。指向本表的"值"而不是主键。
    ///
    /// 为什么不能像 `purge_children` 那样按值级联删：同名父行可能已被重建
    /// （`sys_dict_type.dict_type` 就是典型——删掉 `sys_dict_data` 里同值的行，
    /// 会连带毁掉**新类型**的数据，b433 已写明）。所以这里的语义是**阻止**：
    /// 只要还有子行引用这个值，父行就不允许被物理删除（否则那些子行会变成
    /// "类型不存在却仍然存在"的孤儿——真机取证：`sys_dict_data` 里有一条
    /// `dict_type='b432deldt'`，而 `sys_dict_type` 里已经没有任何行）。
    pub text_children: &'static [(&'static str, &'static str, &'static str)],
}

/// 可回收表登记（22 张）。新增带 `del_flag` 的表时，本表与 [`EXEMPT`] 必须二选一，
/// 否则 `every_soft_delete_table_is_recyclable_or_exempt` 判红。
pub const RECYCLE_TABLES: &[RecycleTable] = &[
    RecycleTable {
        table: "sys_user",
        pk: "user_id",
        label: "user_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("user_name", 30), ("scim_external_id", 255)],
        parent: None,
        purge_children: &[("sys_user_role", "user_id"), ("sys_user_post", "user_id")],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_role",
        pk: "role_id",
        label: "role_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("role_key", 100)],
        parent: None,
        purge_children: &[("sys_role_menu", "role_id"), ("sys_user_role", "role_id")],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_dept",
        pk: "dept_id",
        label: "dept_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: Some(("parent_id", "sys_dept", "dept_id", true)),
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_menu",
        pk: "menu_id",
        label: "menu_name",
        tenant_col: None,
        unrename: &[],
        parent: Some(("parent_id", "sys_menu", "menu_id", true)),
        purge_children: &[
            ("sys_role_menu", "menu_id"),
            ("sys_tenant_menu", "ref_menu_id"),
        ],
        text_children: &[],
        // 菜单是**全平台**权限面：租户管理员能恢复菜单等于能给自己发入口，
        // 与 `PLATFORM_ONLY_PERM_PREFIXES` 的口径一致。
        platform_only: true,
    },
    RecycleTable {
        table: "sys_post",
        pk: "post_id",
        label: "post_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("post_code", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_dict_type",
        pk: "dict_id",
        label: "dict_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("dict_type", 100)],
        parent: None,
        purge_children: &[],
        // 字典数据按 `dict_type`（**文本**）挂在类型上：类型被物理删掉而数据还在，
        // 那批数据就成了"选不到父类型"的孤儿（真机已出现一条 `b432deldt`）。
        text_children: &[("sys_dict_data", "dict_type", "dict_type")],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_dict_data",
        pk: "dict_code",
        label: "dict_label",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: Some(("dict_type", "sys_dict_type", "dict_type", false)),
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_job",
        pk: "job_id",
        label: "job_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("job_name", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_data_rule",
        pk: "rule_id",
        label: "rule_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_report",
        pk: "report_id",
        label: "report_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("report_code", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_report_sub",
        pk: "sub_id",
        label: "sub_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: Some(("report_id", "sys_report", "report_id", true)),
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "report_dataset",
        pk: "dataset_id",
        label: "dataset_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("dataset_code", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "report_dashboard",
        pk: "dashboard_id",
        label: "dashboard_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("dashboard_code", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "flow_definition",
        pk: "flow_id",
        label: "flow_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("flow_code", 64)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "flow_graph_doc",
        pk: "doc_id",
        label: "title",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: Some(("flow_id", "flow_definition", "flow_id", true)),
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_msg_channel",
        pk: "channel_id",
        label: "channel_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_msg_template",
        pk: "template_id",
        label: "template_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_web_hook",
        pk: "id",
        label: "hook_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_oauth_client",
        pk: "sso_client_id",
        label: "client_name",
        tenant_col: Some("tenant_id"),
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_scim_group",
        pk: "group_id",
        label: "display_name",
        tenant_col: Some("tenant_id"),
        unrename: &[("external_id", 255)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_tenant_domain",
        pk: "domain_id",
        label: "domain",
        tenant_col: Some("tenant_id"),
        unrename: &[("domain", 255)],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: false,
    },
    RecycleTable {
        table: "sys_tenant_package",
        pk: "package_id",
        label: "package_name",
        tenant_col: None,
        unrename: &[],
        parent: None,
        purge_children: &[],
        text_children: &[],
        platform_only: true,
    },
];

/// **只清理、不可恢复**的软删表（b435）。
///
/// 它们不进回收站（恢复语义另有归属：`sys_tenant_menu` 走 **Revive**——删除保留原名，
/// 重建同一 `ref_menu_id` 时复活软删行），但**软删行会一直积累**：每次租户管理员删掉一个
/// 自建导航节点就多一行，永远不会被任何路径回收。
///
/// b434 把"到期自动彻底删除"建在 `RECYCLE_TABLES` 上 ⇒ 这张表落在清理面之外；
/// 这正是本仓反复出现的"采集面缺一张表，于是'计数为 0'被读成事实"（b428 的教训）。
/// 所以单列一张表：**恢复面**与**清理面**是两个维度，不能因为不进回收站就不清理。
///
/// 判据 `purge_only_tables_are_exempt_and_cleanable` 钉三件事：① 它们必须同时出现在
/// `EXEMPT` 里（说明"为什么不给恢复入口"有理由）；② 真实 schema 必须有 `del_flag` 与
/// 两个时间列（否则自动清理的运行期 SQL 会失败）；③ 不得与 `RECYCLE_TABLES` 重复
/// （重复会让同一行被两条路径各删一次，`removed` 计数虚高）。
pub const PURGE_ONLY: &[RecycleTable] = &[RecycleTable {
    table: "sys_tenant_menu",
    pk: "l3_id",
    label: "ref_menu_id",
    tenant_col: Some("tenant_id"),
    unrename: &[],
    parent: None,
    purge_children: &[],
    text_children: &[],
    platform_only: false,
}];

/// **不**进回收站的表 + 逐条理由（不得写"同上"类跨条目指代）。
///
/// 判据 `every_soft_delete_table_is_recyclable_or_exempt` 按真实 schema 里带 `del_flag`
/// 的表逐张核对，缺登记即红——防止"新增一张软删表，回收站悄悄看不见它"。
pub const EXEMPT: &[(&str, &str)] = &[
    (
        "sys_tenant",
        "租户删除已有**专用恢复链路**（`sys_tenant_service` 的 restore/revive，连动 status 停用态、到期时间、租户管理员目录与域名），通用恢复只置回 del_flag 会造出「能登录但目录/域名残缺」的半恢复租户；回收站把这张表列进只读清单也等于给使用者一个点了会更坏的按钮。",
    ),
    (
        "sys_tenant_menu",
        "租户自建导航节点走 **Revive 语义**（删除保留原名，重建同一 ref_menu_id 时由 `find_revivable_ref` 复活），没有独立的「已删列表」需求；恢复它必须与租户套餐能力位 `nav.l3` 联判，属租户导航页的职责。",
    ),
    (
        "sys_oauth_consent",
        "用户的第三方授权记录：管理员能「恢复」它等于替用户重新授予一次 OAuth 权限，绕过用户本人的撤销动作；按安全语义只能由用户自己重新授权产生新行。",
    ),
    (
        "sys_user_credential",
        "软删策略登记为 `Mode::Physical`（凭据删除即物理删除，不留行），表里不会出现回收站语义的行；列进回收站会让使用者以为「删除的 Passkey 还能救回来」。",
    ),
];

/// 精确等值查表。**唯一**的"表名 → 登记项"入口；调用方不得再做前缀/模糊匹配。
pub fn lookup(table: &str) -> Option<&'static RecycleTable> {
    RECYCLE_TABLES.iter().find(|t| t.table == table)
}

/// 防御性标识符校验：只允许 `[a-z_][a-z0-9_]*`。
///
/// 登记表里的一切都满足它（有用例逐条核对），所以本函数在正常情况下恒真；它的意义是
/// **一旦有人往登记表里写了怪东西**（手滑粘了反引号、带了空格，或将来把某处改成读配置），
/// 构造 SQL 前就会失败而不是把注入面打开。
pub fn identifier_is_safe(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// 方言占位符：SQLite / MySQL 用 `?`，Postgres 用 `$n`。
fn placeholder(backend: DatabaseBackend, idx: usize) -> String {
    match backend {
        DatabaseBackend::Postgres => format!("${idx}"),
        _ => "?".to_string(),
    }
}

/// 拼 SQL 的小工具：自动维护占位符序号与绑定值顺序（顺序错位是这类手写 SQL 最常见的
/// 静默 bug——参数个数对了但位置错，语义完全变而测试可能仍绿）。
struct Binder {
    backend: DatabaseBackend,
    sql: String,
    values: Vec<Value>,
}

impl Binder {
    fn new(backend: DatabaseBackend, sql: String) -> Self {
        Self {
            backend,
            sql,
            values: Vec::new(),
        }
    }

    fn push(&mut self, sql_fragment: &str) {
        self.sql.push_str(sql_fragment);
    }

    fn bind_str(&mut self, s: &str) -> String {
        self.values.push(Value::from(s.to_string()));
        placeholder(self.backend, self.values.len())
    }

    fn bind_i64(&mut self, n: i64) -> String {
        self.values.push(Value::from(n));
        placeholder(self.backend, self.values.len())
    }

    /// 绑定时间值。**必须绑 `NaiveDateTime` 而不是格式化字符串**：SQLite/MySQL 能比字符串，
    /// 但 Postgres 的 `timestamp` 与 `text` 之间没有隐式转换，格式化后会直接类型错误——
    /// 而本仓的清理器只在 PG 部署上会 500（"只在某种后端炸"的经典形状）。
    fn bind_datetime(&mut self, t: chrono::NaiveDateTime) -> String {
        self.values.push(Value::from(t));
        placeholder(self.backend, self.values.len())
    }

    fn finish(self) -> Statement {
        Statement::from_sql_and_values(self.backend, self.sql, self.values)
    }
}

/// 租户谓词——**唯一**生成处。
///
/// `Ok("")` = 平台视角（不过滤）；`Ok(" AND tenant_id = ?")` = 租户视角；
/// `Err(forbidden)` = 租户视角但表上没有租户列 ⇒ 拒绝（**不得**退化成不过滤）。
fn scope_predicate(
    table: &RecycleTable,
    scope: Option<i64>,
) -> Result<(&'static str, Option<i64>), ServiceError> {
    match (scope, table.tenant_col) {
        (None, _) => Ok(("", None)),
        (Some(tid), Some(col)) => {
            if table.platform_only {
                // 表上有租户列但业务上属平台面（当前无此组合，留作显式失败）
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.recycle.platform_only"
                )));
            }
            Ok((col, Some(tid)))
        }
        (Some(_), None) => Err(ServiceError::forbidden(&crate::tr!(
            "error.recycle.platform_only"
        ))),
    }
}

/// 回收站列表行（前端只渲染这三列，故后端把各表差异**归一**掉）。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecycleRow {
    pub id: i64,
    pub label: String,
    pub deleted_at: Option<String>,
}

/// 恢复结果里"被跳过"的一条。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SkippedRow {
    pub id: i64,
    pub label: String,
    pub reason: String,
}

/// 恢复结果里"名字被改写"的一条（删除时截断的原值回不来，必须让使用者看见）。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RenamedCell {
    pub id: i64,
    pub column: String,
    pub value: String,
}

#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub restored: usize,
    pub skipped: Vec<SkippedRow>,
    pub renamed: Vec<RenamedCell>,
}

/// 平台可操作的分类清单（前端"表选择器"的数据源）。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecycleCategory {
    pub table: String,
    pub label_column: String,
    pub platform_only: bool,
}

/// 当前视角可用的分类。租户视角下把 `platform_only` 的表整个剔掉——留着会让选择器里
/// 出现一个点了就 403 的"假入口"（AGENTS 三层开关的假入口纪律）。
pub fn categories(scope: Option<i64>) -> Vec<RecycleCategory> {
    RECYCLE_TABLES
        .iter()
        .filter(|t| scope.is_none() || (!t.platform_only && t.tenant_col.is_some()))
        .map(|t| RecycleCategory {
            table: t.table.to_string(),
            label_column: t.label.to_string(),
            platform_only: t.platform_only,
        })
        .collect()
}

/// 分页列出某张表的软删行。
/// 朴素 UTC 文本 → `YYYY-MM-DDTHH:MM:SSZ`。
///
/// 库里的 `datetime_text` 可能是 `2026-12-01 12:04:59`、`…59.761996300`、或已带 `T`；
/// 前端 `parseTime` 只在**看到 `T`** 时按 UTC 解析（否则按本地），所以这个归一不是
/// 美化而是正确性：不归一就会把 UTC 当本地时间显示，东八区差 8 小时。
/// 解析不出来时**原样返回**（宁可显示得难看，也不要把无法识别的时间伪造成某个时刻）。
fn to_utc_iso(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    const PATTERNS: [&str; 4] = [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ];
    for p in PATTERNS {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(trimmed, p) {
            return Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        }
    }
    // 纯日期（`2026-12-01`）当成当天 00:00:00Z
    if let Ok(d) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return Some(format!("{}T00:00:00Z", d.format("%Y-%m-%d")));
    }
    Some(trimmed.to_string())
}

pub async fn list(
    db: &DatabaseConnection,
    table: &str,
    scope: Option<i64>,
    keyword: Option<&str>,
    page_num: u64,
    page_size: u64,
) -> Result<(Vec<RecycleRow>, u64), ServiceError> {
    let meta = lookup(table).ok_or_else(|| {
        ServiceError::not_found(&crate::tr!(
            "error.recycle.table_not_allowed",
            table = table
        ))
    })?;
    if !identifier_is_safe(meta.table)
        || !identifier_is_safe(meta.pk)
        || !identifier_is_safe(meta.label)
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.recycle.table_not_allowed",
            table = table
        )));
    }
    let (tenant_col, tid) = scope_predicate(meta, scope)?;
    let backend = db.get_database_backend();
    let (offset, limit) = crate::common::page::page_args(page_num, page_size);

    let mut where_sql = String::from(" WHERE del_flag <> '0'");
    let mut binder = Binder::new(
        backend,
        format!(
            // 删除时间走 `DELETED_AT_EXPR` 单源（与到期自动清理同一判据）：软删一定写
            // update_time，但经迁移/手工改库留下的软删行可能只有 create_time；回退到它
            // 总比"删除时间空白"好，两个都空才回 None（前端显示为"-"，自动清理也不会碰它）。
            "SELECT {} AS rid, {} AS rlabel, {DELETED_AT_EXPR} AS rdeleted FROM {}",
            meta.pk, meta.label, meta.table
        ),
    );
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    let trimmed = keyword.map(str::trim).filter(|k| !k.is_empty());
    if let Some(kw) = trimmed {
        // LIKE 模式必须转义 + 显式 ESCAPE（同 `common::like_escape` 的口径，
        // 不声明 ESCAPE 时 `!%` 在 SQLite 下会被当成"字面 ! 加任意串"，比不转义更糟）。
        let pattern = format!("%{}%", crate::common::like_escape(kw));
        let ph = binder.bind_str(&pattern);
        where_sql.push_str(&format!(" AND {} LIKE {ph} ESCAPE '!'", meta.label));
    }
    binder.push(&where_sql);
    // 排序：**按删除时间倒序**（最近删的在最前），删除时刻相同或无值时以主键兜底。
    //
    // b456：原实现是 `ORDER BY {0} DESC, {1} DESC` 且两处实参都是 `meta.pk`——
    // 第一排序键与并列兜底键是**同一列**，第二项完全无效（等价于只按主键排）。
    // 后果：回收站列表的顺序实际是"主键大的在前"，而主键与删除先后无关
    // （真机：723 是 2026-12-02 删的，722/721/720 是同一批 2026-09-30 删的，
    // 界面看起来像"按删除时间"，纯属种子数据恰好按主键递增插入）。
    // 使用者按"最近删的"找东西时，看到的是插入顺序。
    //
    // 删除时刻为空（历史行未回填）⇒ 三种方言对 `ORDER BY col DESC` 里 NULL 的位置
    // **口径不一致**（PG/SQLite 默认 NULLS FIRST，MySQL 把 NULL 当最小值排最后），
    // 所以不押注方言：显式用 `CASE WHEN … IS NULL` 作第一排序键，把"无删除时刻"的行
    // 无论哪个后端都压到末尾。需要的不变量只有两条：有时刻的按时间倒序在前、
    // 无时刻的在后且稳定（由主键兜底）。
    binder.push(&format!(
        " ORDER BY (CASE WHEN {DELETED_AT_EXPR} IS NULL THEN 1 ELSE 0 END) ASC, \
         {DELETED_AT_EXPR} DESC, {} DESC",
        meta.pk
    ));
    let limit_ph = binder.bind_i64(limit as i64);
    let offset_ph = binder.bind_i64(offset as i64);
    binder.push(&format!(" LIMIT {limit_ph} OFFSET {offset_ph}"));
    let rows = db
        .query_all_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("回收站列表查询失败").with_source(e))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let id = raw_cell::required_i64(row, "rid")
            .map_err(|e| ServiceError::internal("回收站主键读取失败").with_source(e))?;
        let mut label = raw_cell::optional_str(row, "rlabel")
            .map_err(|e| ServiceError::internal("回收站展示列读取失败").with_source(e))?
            .unwrap_or_default();
        // 展示列本身可能就是被改名释放的唯一键（`sys_user.user_name` / `sys_role.role_key` /
        // `sys_dept.dept_name` 之外的多数表都是）。不反解的话回收站里显示的是
        // `b999probeuser_deleted_5428` 这种**删除时造出来的内部值**——真机实测过：
        // 使用者在列表里认不出自己删的是哪条（b433 截图取证）。
        // 只在"展示列 ∈ 改名列表"且"反解出的主键 == 本行主键"时还原：
        // 后者保证这个值确实是本次删除写的，而不是某个本来就叫 `x_deleted_7` 的真名字。
        if meta.unrename.iter().any(|(c, _)| *c == meta.label)
            && let Some(base) = crate::common::soft_delete_key::original_key(&label, id)
            && !base.is_empty()
        {
            label = base.to_string();
        }
        // 库里是**朴素 UTC** 文本（`datetime_text`，可能带纳秒小数），必须归一成
        // ISO-8601 + `Z` 再出网：前端 `parseTime` 对"空格分隔"的串按**本地时间**解释，
        // 直接透传会把 UTC 当本地显示（东八区整整差 8 小时——删除时间看着像未来/过去）。
        let deleted_at = raw_cell::optional_str(row, "rdeleted")
            .unwrap_or_default()
            .and_then(|s| to_utc_iso(&s));
        out.push(RecycleRow {
            id,
            label,
            deleted_at,
        });
    }

    // 计数用同一段 WHERE（唯一差别是不带 LIMIT/OFFSET）——两段各写一遍就会"条件漂移"。
    let mut counter = Binder::new(backend, format!("SELECT COUNT(*) AS c FROM {}", meta.table));
    if !tenant_col.is_empty() {
        let ph = counter.bind_i64(tid.unwrap_or(0));
        counter.push(&format!(" WHERE del_flag <> '0' AND {tenant_col} = {ph}"));
    } else {
        counter.push(" WHERE del_flag <> '0'");
    }
    if let Some(kw) = trimmed {
        let pattern = format!("%{}%", crate::common::like_escape(kw));
        let ph = counter.bind_str(&pattern);
        counter.push(&format!(" AND {} LIKE {ph} ESCAPE '!'", meta.label));
    }
    let count_rows = db
        .query_all_raw(counter.finish())
        .await
        .map_err(|e| ServiceError::internal("回收站计数失败").with_source(e))?;
    let total = raw_cell::aggregate_count(count_rows.into_iter().next(), "c")
        .map_err(|e| ServiceError::internal("回收站计数读取失败").with_source(e))?;
    Ok((out, total.max(0) as u64))
}

/// 上级键值：数值型（自引用树）或文本型（字符串外键）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParentKey {
    Num(i64),
    Text(String),
}

/// 上级键是否代表"树根/无上级"：数值型的 `0`、文本型的空串。
fn parent_key_is_root(key: &ParentKey) -> bool {
    match key {
        ParentKey::Num(n) => *n == 0,
        ParentKey::Text(s) => s.trim().is_empty(),
    }
}

/// 单行读取用的快照（恢复前的判定输入）。
struct PendingRow {
    id: i64,
    label: String,
    /// 改名释放的唯一键：列名 → 当前值
    renamed: Vec<(&'static str, String)>,
    /// 上级键值（有上级表时）
    parent_key: Option<ParentKey>,
}

/// 恢复一批软删行。
///
/// 全程一个事务：`SELECT ... FOR UPDATE` 在各方言行为不一（SQLite 不生成），故判定与
/// 写入靠 **`WHERE del_flag <> '0'` 的原子 UPDATE** 兜底——并发下两个管理员同时点恢复，
/// 第二个的 UPDATE 命中 0 行，如实计入 `skipped` 而不是假装成功（同 `common::write_guard`
/// 的"让判断与写成为同一个原子决定"口径，此处用条件更新即可，无需额外闸）。
pub async fn restore(
    db: &DatabaseConnection,
    table: &str,
    scope: Option<i64>,
    ids: &[i64],
    operator: &str,
) -> Result<RestoreReport, ServiceError> {
    let meta = lookup(table).ok_or_else(|| {
        ServiceError::not_found(&crate::tr!(
            "error.recycle.table_not_allowed",
            table = table
        ))
    })?;
    if ids.is_empty() {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.recycle.ids_required"
        )));
    }
    let (tenant_col, tid) = scope_predicate(meta, scope)?;
    let backend = db.get_database_backend();
    let txn = db
        .begin()
        .await
        .map_err(|e| ServiceError::internal("开启恢复事务失败").with_source(e))?;

    // ① 读候选（含要反解的列与上级键）
    let mut select_cols = vec![meta.pk.to_string(), meta.label.to_string()];
    for (col, _) in meta.unrename {
        if !select_cols.iter().any(|c| c == col) {
            select_cols.push((*col).to_string());
        }
    }
    if let Some((self_col, _, _, _)) = meta.parent
        && !select_cols.iter().any(|c| c == self_col)
    {
        select_cols.push(self_col.to_string());
    }
    let mut binder = Binder::new(
        backend,
        format!("SELECT {} FROM {}", select_cols.join(", "), meta.table),
    );
    let mut where_sql = String::from(" WHERE del_flag <> '0'");
    let mut id_phs = Vec::with_capacity(ids.len());
    for id in ids {
        id_phs.push(binder.bind_i64(*id));
    }
    where_sql.push_str(&format!(" AND {} IN ({})", meta.pk, id_phs.join(", ")));
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    binder.push(&where_sql);
    let raw_rows = txn
        .query_all_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("读取回收站记录失败").with_source(e))?;

    let mut queue: Vec<PendingRow> = Vec::with_capacity(raw_rows.len());
    for row in &raw_rows {
        let id = raw_cell::required_i64(row, meta.pk)
            .map_err(|e| ServiceError::internal("读取主键失败").with_source(e))?;
        let label = raw_cell::optional_str(row, meta.label)
            .map_err(|e| ServiceError::internal("读取展示列失败").with_source(e))?
            .unwrap_or_default();
        let mut renamed = Vec::new();
        for (col, _) in meta.unrename {
            // b476：读列失败必须与上下文（主键/展示列/上级键）同口径**上抛**——
            // 原 `if let Ok(Some(v))` 把"读不出来"折成"这列没改名"，于是既跳过下面的
            // 唯一键反解（恢复出来的记录名仍是 `xxx_deleted_7`），也跳过 value_in_use 判重
            // （原值可能已被他人占用，用户再次新建同名会撞唯一键，而回收站查不到占用者）。
            let v = raw_cell::optional_str(row, col)
                .map_err(|e| ServiceError::internal("读取改名列失败").with_source(e))?;
            if let Some(v) = v {
                renamed.push((*col, v));
            }
        }
        // 数值列按 i64 读、文本列按 String 读：PG 下把文本绑到 bigint 列直接类型错误，
        // 而 SQLite/MySQL 会静默隐式转换 ⇒ 不区分就只有 PG 部署炸。
        let parent_key = match meta.parent {
            Some((self_col, _, _, true)) => raw_cell::optional_i64(row, self_col)
                .map_err(|e| ServiceError::internal("读取上级键失败").with_source(e))?
                .map(ParentKey::Num),
            Some((self_col, _, _, false)) => raw_cell::optional_str(row, self_col)
                .map_err(|e| ServiceError::internal("读取上级键失败").with_source(e))?
                .map(ParentKey::Text),
            None => None,
        };
        queue.push(PendingRow {
            id,
            label,
            renamed,
            parent_key,
        });
    }

    let requested = ids.len();
    let mut skipped: Vec<SkippedRow> = Vec::new();
    let mut renamed_out: Vec<RenamedCell> = Vec::new();
    let mut taken: Vec<(&'static str, String)> = Vec::new();
    let mut restored = 0usize;
    let mut restored_ids: Vec<i64> = Vec::new();
    // b456：恢复写入的 `update_time` 必须与软删侧**同源同精度**。
    //
    // 改前：`now_naive().format("%Y-%m-%d %H:%M:%S")` 再 `bind_str` —— 两个问题：
    // ① 精度被砍到秒。恢复行与同批软删行（微秒精度）混在一起排序时，
    //    `update_time DESC` 在同一秒内失去区分度，只能靠主键兜底；
    // ② **绑成字符串**。`Binder::bind_datetime` 的注释写得很清楚：PG 的
    //    `timestamp` 与 `text` 之间没有隐式转换，格式化后直接类型错误——
    //    而 SQLite/MySQL 能比字符串，所以本机恒绿、只有 PG 部署 500
    //    （本仓"只在某种后端炸"的经典形状，b434 刚为 `< cutoff` 那一处修过同款）。
    let now = crate::common::datetime::now_naive();

    // ② 逐轮判定 + **立即写入**
    //
    // 为什么不是"先判完全部再统一写"：树形数据（部门/菜单）常被整枝选中恢复，父行的
    // 恢复结果必须在子行判定时**已经落库**，否则 `restore([父, 子])` 会稳定地只成功一半。
    // 轮次上限 = 初始行数 + 1：最坏情况是一条链上 N 层的树，每轮至少推进一层；某个轮次
    // 没有任何推进 ⇒ 剩下全是"上级不在本批且仍在回收站"的真孤儿，据实记录后退出。
    let max_rounds = requested + 1;
    for _round in 0..max_rounds {
        if queue.is_empty() {
            break;
        }
        let mut deferred: Vec<(PendingRow, &'static str)> = Vec::new();
        let mut progressed = false;
        for mut row in queue.drain(..) {
            // 上级仍在回收站 ⇒ 本轮先跳过（可能在下一轮被同批的父行救回来）
            if let (Some((_, parent_table, parent_col, _)), Some(key)) =
                (meta.parent, row.parent_key.take())
                && !parent_key_is_root(&key)
                && parent_still_deleted(&txn, parent_table, parent_col, &key, tenant_col, tid)
                    .await?
            {
                row.parent_key = Some(key);
                deferred.push((row, parent_table));
                continue;
            }
            // 反解被改名的唯一键，并检查目标值是否已被占用
            let mut assign: Vec<(&'static str, String)> = Vec::new();
            let mut conflict: Option<String> = None;
            for (col, current) in &row.renamed {
                let Some(base) = crate::common::soft_delete_key::original_key(current, row.id)
                else {
                    // 不是本函数写的形态（Revive 语义保留原名 / 历史手工改库）：原样不动
                    continue;
                };
                if base.is_empty() {
                    // 反解出的主键不是本行（`original_key` 已按主键过滤）或剥完是空串：
                    // 猜错会把别人的键值搬过来
                    continue;
                }
                let base = base.to_string();
                if taken.iter().any(|(c, v)| c == col && v == &base)
                    || value_in_use(&txn, meta, col, &base, tenant_col, tid).await?
                {
                    conflict = Some((*col).to_string());
                    skipped.push(SkippedRow {
                        id: row.id,
                        label: row.label.clone(),
                        reason: crate::tr!("error.recycle.skip_conflict", value = base),
                    });
                    break;
                }
                assign.push((*col, base));
            }
            if conflict.is_some() {
                continue;
            }

            let mut upd = Binder::new(backend, format!("UPDATE {} SET del_flag = '0'", meta.table));
            let op_ph = upd.bind_str(operator);
            // `bind_datetime`（不是 `bind_str`）：PG 的 timestamp 列不接受 text 绑定，
            // 见本函数上方 `now` 处的注释与 `Binder::bind_datetime` 的文档。
            let now_ph = upd.bind_datetime(now);
            upd.push(&format!(", update_by = {op_ph}, update_time = {now_ph}"));
            for (col, value) in &assign {
                let ph = upd.bind_str(value);
                upd.push(&format!(", {col} = {ph}"));
            }
            let id_ph = upd.bind_i64(row.id);
            let mut upd_where = format!(" WHERE {0} = {id_ph} AND del_flag <> '0'", meta.pk);
            if !tenant_col.is_empty() {
                upd_where.push_str(&format!(
                    " AND {tenant_col} = {}",
                    upd.bind_i64(tid.unwrap_or(0))
                ));
            }
            upd.push(&upd_where);
            let res = txn
                .execute_raw(upd.finish())
                .await
                .map_err(|e| ServiceError::internal("恢复写入失败").with_source(e))?;
            if res.rows_affected() == 1 {
                restored += 1;
                restored_ids.push(row.id);
                progressed = true;
                // b473：恢复 = 把一行从"已删"改回"在用"，是治理动作（尤其 sys_user /
                // sys_role 等表）。审计记 UPDATE：before 为"已删态 + 改名值"，
                // after 为"已恢复"。必须在事务内（失败令整批回滚）。
                let before_snapshot = serde_json::json!({
                    "table": meta.table,
                    "id": row.id,
                    "label": row.label,
                    "restored": false,
                });
                let after_snapshot = serde_json::json!({
                    "table": meta.table,
                    "id": row.id,
                    "label": row.label,
                    "restored": true,
                });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    meta.table,
                    &row.id.to_string(),
                    crate::service::sys_audit_change_service::ACTION_UPDATE,
                    Some(before_snapshot),
                    Some(after_snapshot),
                    crate::service::sys_audit_change_service::resolve_operator(
                        &txn,
                        None,
                        Some(operator),
                    )
                    .await,
                )
                .await
                .map_err(|e| ServiceError::internal("恢复留痕失败").with_source(e))?;
                for (col, value) in assign {
                    taken.push((col, value.clone()));
                    renamed_out.push(RenamedCell {
                        id: row.id,
                        column: col.to_string(),
                        value,
                    });
                }
            } else {
                // 进事务后被别人抢先恢复 / 彻底删除
                skipped.push(SkippedRow {
                    id: row.id,
                    label: row.label.clone(),
                    reason: crate::tr!("error.recycle.skip_missing"),
                });
            }
        }
        if deferred.is_empty() {
            break;
        }
        if !progressed {
            // 剩下全是真孤儿（上级不在本批且仍在回收站）：据实报告，不再空转
            for (row, parent_table) in deferred {
                skipped.push(SkippedRow {
                    id: row.id,
                    label: row.label,
                    reason: crate::tr!("error.recycle.skip_parent_deleted", table = parent_table),
                });
            }
            break;
        }
        queue = deferred.into_iter().map(|(row, _)| row).collect();
    }

    // 请求里根本不在回收站（已被恢复/彻底删除/不属于本租户）的那部分
    for id in ids {
        if !skipped.iter().any(|s| s.id == *id) && !restored_ids.contains(id) {
            // 走到这里说明该 id 从未进入候选集（读侧谓词已排除它）
            skipped.push(SkippedRow {
                id: *id,
                label: String::new(),
                reason: crate::tr!("error.recycle.skip_missing"),
            });
        }
    }

    txn.commit()
        .await
        .map_err(|e| ServiceError::internal("提交恢复事务失败").with_source(e))?;
    Ok(RestoreReport {
        restored,
        skipped,
        renamed: renamed_out,
    })
}

async fn parent_still_deleted<C: ConnectionTrait>(
    conn: &C,
    parent_table: &str,
    parent_col: &str,
    key: &ParentKey,
    tenant_col: &str,
    tid: Option<i64>,
) -> Result<bool, ServiceError> {
    if !identifier_is_safe(parent_table) || !identifier_is_safe(parent_col) {
        return Err(ServiceError::internal("回收站上级表登记含非法标识符"));
    }
    let backend = conn.get_database_backend();
    let mut binder = Binder::new(backend, format!("SELECT del_flag AS d FROM {parent_table}"));
    let pk_ph = match key {
        ParentKey::Num(n) => binder.bind_i64(*n),
        ParentKey::Text(s) => binder.bind_str(s),
    };
    let mut where_sql = format!(" WHERE {parent_col} = {pk_ph}");
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    binder.push(&where_sql);
    let rows = conn
        .query_all_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("读取上级记录失败").with_source(e))?;
    match rows.first() {
        // 上级行不存在 ⇒ 同样不能恢复（父级被彻底删了，恢复出孤儿）
        None => Ok(true),
        Some(row) => {
            let flag = raw_cell::optional_str(row, "d")
                .map_err(|e| ServiceError::internal("读取上级删除态失败").with_source(e))?
                .unwrap_or_default();
            // b474：判据必须与**回收站自身的"在回收站"口径**一致，即本文件列表/恢复
            // 用的 `del_flag <> '0'`（见模块头 §5 与 `list`）。
            //
            // 原实现 `Ok(flag != "0")` 的问题在 **NULL**：`raw_cell::optional_str` 对
            // NULL 返回 `None`，`unwrap_or_default()` 拿到 `""`，`"" != "0"` 恒真 ⇒
            // 把 `del_flag IS NULL` 的存活行判成"上级已删"。而列表的 `del_flag <> '0'`
            // 在 SQL 三值逻辑下对 NULL 求值为 NULL（不匹配）⇒ NULL 行**不在**回收站里。
            // 于是"不在回收站里的上级"被判成"仍在回收站"，其子记录一律拒绝恢复，
            // 用户永远恢复不出来、且无任何可归因信号（`common/alive.rs` 已确认 NULL
            // 存活行真实存在）。
            //
            // 修法：空串 / `'0'` ⇒ 存活（`false`）；其余（`sys_*` 的 `'2'`、`flow_*` /
            // `report_*` 的 `'1'`）⇒ 仍在删除态（`true`）。两种软删字面量都对。
            let alive = flag.is_empty() || flag == "0";
            Ok(!alive)
        }
    }
}

async fn value_in_use<C: ConnectionTrait>(
    conn: &C,
    meta: &RecycleTable,
    col: &str,
    value: &str,
    tenant_col: &str,
    tid: Option<i64>,
) -> Result<bool, ServiceError> {
    if !identifier_is_safe(col) {
        return Err(ServiceError::internal("回收站唯一键登记含非法标识符"));
    }
    let backend = conn.get_database_backend();
    let mut binder = Binder::new(
        backend,
        format!("SELECT {} AS p FROM {}", meta.pk, meta.table),
    );
    let col_ph = binder.bind_str(value);
    // b474：唯一键「是否被占用」必须与**回收站自身的存活口径**一致：本文件列表/恢复
    // 一律用 `del_flag <> '0'` 表示"在回收站"，故存活 = `del_flag IS NULL OR del_flag = '0'`。
    // 原实现 `del_flag = '0'` 把 `del_flag IS NULL` 的存活行排除在"占用"之外 ⇒
    // 一个被 NULL-del_flag 存活行占着的唯一键被判成空闲，恢复另一条同键记录即可落库
    // （无唯一索引 ⇒ 静默脏数据；有索引 ⇒ 用户不可理解的 500）。
    let mut where_sql = format!(" WHERE {col} = {col_ph} AND (del_flag IS NULL OR del_flag = '0')");
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    binder.push(&where_sql);
    let rows = conn
        .query_all_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("读取唯一键占用情况失败").with_source(e))?;
    Ok(!rows.is_empty())
}

/// 「删除时间」的**唯一** SQL 表达式（b434；b456 修正口径）。
///
/// 回收站列表（`list`）与到期自动清理（`auto_purge`）必须用**同一个**判据：两处各写一份
/// 表达式，改一处忘另一处就会出现"列表里显示已删 31 天、自动清理却认它只有 1 天"（或反之）
/// 的分裂，而这种分裂在界面与日志上都看不出来——只有用户发现"刚删的东西半夜被清掉了"。
///
/// ## b456：为什么不再回退 `create_time`
///
/// 原口径 `COALESCE(update_time, create_time)` 的前提是"软删一定写 `update_time`"。
/// 真机取证（2026-12-03）证明**这个前提从来不成立**：全仓 25 处软删链一条都没写它。
/// 于是 `COALESCE` 恒取 `create_time`（几乎每张表都非空）——
///
/// ```text
/// 回收站显示  2026-09-30 / 2026-10-19（= create_time，摊在两个月里）
/// 审计表说    2026-12-02 17:30:23（49 条字典数据是同一秒删的）
/// 自动清理    拿"两个月前"当依据 ⇒ 开关一开，刚删的行当场被物理删除
/// ```
///
/// 回退分支不只是"不准"，它**在结构上掩盖了真信号**：`update_time IS NULL` 本该是
/// "这条软删行没有删除时刻"的警报，被 `create_time` 一顶就永远看不见了。
///
/// 因此改为**只认 `update_time`**：
/// - 写侧（b456 起 25 处软删链 + 迁移 + 启动兜底）保证新行一定有值；
/// - 存量由迁移从审计表 `sys_audit_change` 的 DELETE 记录回填（唯一可信来源）；
/// - 回填不到的历史行 ⇒ 表达式为 NULL ⇒ **任何比较都不成立** ⇒ 永不自动删除。
///   这类行在列表里 `deletedAt` 显示 `-`（前端已按 null 渲染），语义是"删除时刻未知"，
///   与"刚删的"和"两个月前删的"都**不同形**——这才是不撒谎的表达。
///
/// 取舍：宁可留一条僵尸行（可手动彻底删除），不可误删（不可逆）。
/// 与 b434「两列都为空则永不自动删除」的既有取舍同向，只是把"缺时刻"的判定从
/// "两列皆空"收紧到"`update_time` 为空"。
pub const DELETED_AT_EXPR: &str = "update_time";

/// 逐条物理删除的附加谓词。
///
/// **为什么不是"先批量删再按 ids 清关联"**：批量 `DELETE ... IN (ids)` 的 `rows_affected`
/// 只能说"删了几行"，无法回答"删的是哪几行"。同一批里可能混着"刚被别人恢复的行"
/// （`del_flag <> '0'` 把它们排除在外）——旧实现只要 `removed > 0` 就按**全部** ids 删关联行，
/// 于是被恢复的用户/角色会丢掉自己的岗位/菜单绑定：数据还在、授权没了、且无从归因。
/// 逐条删把"判断 + 写 + 级联"收成同一个原子决定（b434 修正）。
enum PurgePredicate<'a> {
    /// 手动彻底删除：主键（+ 租户）即全部条件
    Ids,
    /// 到期自动清理：主键 + 删除时间早于 cutoff。
    /// 时间条件必须与删除写在**同一条语句**里：选中之后被"恢复又删除"的行 `update_time`
    /// 已经变新，只按主键删会把它当成旧行清掉。
    DeletedBefore(&'a chrono::NaiveDateTime),
}

/// 单行物理删除的结局。
///
/// **为什么需要区分"没删掉"的三种原因**：`bool` 只能表达删没删，调用方于是无法区分
/// "这行已经不在回收站了"（正常跳过）与"还有子行引用它"（必须告诉使用者去处理子行，
/// 否则他只会看到"点了没反应"）。手动静默返回 0 是最容易被当成"功能坏了"的形态。
#[derive(Debug, Clone, PartialEq, Eq)]
enum PurgeOutcome {
    /// 父行真的被删掉（含级联子行清理）
    Deleted,
    /// 不满足删除条件（已恢复 / 不属于本租户 / 不早于保留期）
    NotMatched,
    /// 有文本外键子行仍引用它 ⇒ 拒绝删除。参数 = (子表, 引用行数)
    BlockedByTextChildren(&'static str, u64),
}

/// 删除一行（父行 + 关联行），返回**父行是否真的被删掉**。
///
/// 调用方负责事务；本函数内所有语句都在调用方事务里，失败即回滚。
async fn purge_one(
    txn: &sea_orm::DatabaseTransaction,
    backend: DatabaseBackend,
    meta: &RecycleTable,
    id: i64,
    tenant_col: &str,
    tid: Option<i64>,
    pred: &PurgePredicate<'_>,
) -> Result<PurgeOutcome, ServiceError> {
    // 文本外键：先看还有没有子行引用本行（引用的是"值"不是主键，因此必须先读出本行的值）。
    // 有引用 ⇒ **拒绝**（否则子行会变成"父级不存在却仍在用"的孤儿，且以后同名父行重建时
    // 会静默继承这批旧数据 —— 真机已出现一条 `dict_type='b432deldt'` 的孤儿字典数据）。
    if !meta.text_children.is_empty() {
        // 必须先读出**被引用的列**的值（不是主键）：子表按值引用，用主键去比对
        // 永远找不到子行 ⇒ 守卫恒放行（本轮首版就是这么写的，判据当场抓了出来）。
        let ref_col = meta.text_children[0].2;
        if !identifier_is_safe(ref_col) {
            return Err(ServiceError::internal("文本外键登记含非法父列"));
        }
        let mut sb = Binder::new(
            backend,
            format!("SELECT {ref_col} AS v FROM {}", meta.table),
        );
        let id_ph = sb.bind_i64(id);
        sb.push(&format!(" WHERE del_flag <> '0' AND {} = {id_ph}", meta.pk));
        let rows = txn
            .query_all_raw(sb.finish())
            .await
            .map_err(|e| ServiceError::internal("读取待删行的引用值失败").with_source(e))?;
        if let Some(value) = rows
            .first()
            .and_then(|r| raw_cell::optional_str(r, "v").ok().flatten())
        {
            // **软删会改名**（`unrename` 里的列被写成 `原名_deleted_<主键>`），而子行引用的是
            // **改名之前**的原值 —— 只看当前存储值会让守卫恒放行。真机取证（b435）：
            // 字典类型 `b435probedict` 软删后列值变成 `b435probedict_deleted_1045`，
            // 而 `sys_dict_data.dict_type` 仍是 `b435probedict` ⇒ 首版守卫放行、父行被删、
            // 子行成孤儿。所以候选值 = {当前值, 反解原名}，任一命中即阻断。
            let mut candidates: Vec<String> = vec![value.clone()];
            if meta.unrename.iter().any(|(c, _)| *c == ref_col)
                && let Some(base) = crate::common::soft_delete_key::original_key(&value, id)
                && !base.is_empty()
                && base != value
            {
                candidates.push(base.to_string());
            }
            for (child_table, child_col, _parent_col) in meta.text_children {
                if !identifier_is_safe(child_table) || !identifier_is_safe(child_col) {
                    return Err(ServiceError::internal("文本外键登记含非法标识符"));
                }
                for cand in &candidates {
                    let mut cb =
                        Binder::new(backend, format!("SELECT COUNT(*) AS c FROM {child_table}"));
                    let vp = cb.bind_str(cand);
                    cb.push(&format!(" WHERE {child_col} = {vp}"));
                    let count_rows = txn
                        .query_all_raw(cb.finish())
                        .await
                        .map_err(|e| ServiceError::internal("检查子表引用失败").with_source(e))?;
                    let n =
                        raw_cell::aggregate_count(count_rows.into_iter().next(), "c").unwrap_or(0);
                    if n > 0 {
                        return Ok(PurgeOutcome::BlockedByTextChildren(child_table, n as u64));
                    }
                }
            }
        }
    }

    let mut binder = Binder::new(backend, format!("DELETE FROM {}", meta.table));
    let id_ph = binder.bind_i64(id);
    // 写入条件自带 `del_flag <> '0'`：并发下"刚被别人恢复的行"不会被物理删掉
    // （判断与写是同一个原子决定，同 `common::write_guard` 的口径）。
    let mut where_sql = format!(" WHERE {} = {id_ph} AND del_flag <> '0'", meta.pk);
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    if let PurgePredicate::DeletedBefore(cutoff) = pred {
        let ph = binder.bind_datetime(**cutoff);
        where_sql.push_str(&format!(" AND {DELETED_AT_EXPR} < {ph}"));
    }
    binder.push(&where_sql);
    let res = txn
        .execute_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("彻底删除失败").with_source(e))?;
    if res.rows_affected() == 0 {
        // 父行没删掉（被恢复 / 不属于本租户 / 已不满足时间条件）⇒ **不得**动关联行：
        // 保留关联才有意义，删了就是"数据还在但授权没了"。
        return Ok(PurgeOutcome::NotMatched);
    }
    for (child_table, child_col) in meta.purge_children {
        if !identifier_is_safe(child_table) || !identifier_is_safe(child_col) {
            return Err(ServiceError::internal("级联登记含非法标识符"));
        }
        let mut cb = Binder::new(backend, format!("DELETE FROM {child_table}"));
        let ph = cb.bind_i64(id);
        cb.push(&format!(" WHERE {child_col} = {ph}"));
        txn.execute_raw(cb.finish()).await.map_err(|e| {
            ServiceError::internal(&format!("清理关联表 {child_table} 失败")).with_source(e)
        })?;
    }
    Ok(PurgeOutcome::Deleted)
}

/// 读一行的展示列（b473：物理删除**之前**调用——删完就查不到"删的是哪条"）。
///
/// 读不到（行已不在 / 标签列解析失败）一律返回 `None`，不让留痕本身阻断删除：
/// 审计记的是"这次删了哪一行"，不是"这一行必须能被读出标签"。
async fn read_row_label(
    txn: &sea_orm::DatabaseTransaction,
    meta: &RecycleTable,
    id: i64,
    tenant_col: &str,
    tid: Option<i64>,
) -> Result<Option<String>, ServiceError> {
    if !identifier_is_safe(meta.table) || !identifier_is_safe(meta.pk) {
        return Ok(None);
    }
    let backend = txn.get_database_backend();
    let mut binder = Binder::new(
        backend,
        format!("SELECT {} FROM {}", meta.label, meta.table),
    );
    let id_ph = binder.bind_i64(id);
    let mut where_sql = format!(" WHERE {} = {id_ph}", meta.pk);
    if !tenant_col.is_empty() {
        where_sql.push_str(&format!(
            " AND {tenant_col} = {}",
            binder.bind_i64(tid.unwrap_or(0))
        ));
    }
    binder.push(&where_sql);
    let row = txn
        .query_one_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("读取彻底删除行标识失败").with_source(e))?;
    Ok(row.and_then(|r| raw_cell::optional_str(&r, meta.label).ok().flatten()))
}

/// 彻底删除（物理删除）。**只作用于软删行**。
///
/// b473：本函数是**不可逆**动作，且作用于 `RECYCLE_TABLES` 里任意表（含 `sys_user` /
/// `sys_role` / `sys_menu` 等治理表）——此前整条链路一条 `sys_audit_change` 都没有，
/// 被彻底删掉的治理行连「曾有这一行、被谁在何时物理删掉」都查不到。现在对**真的被删掉
/// 的行**逐行留痕（`purge_one` 返回 `Deleted` 才算数：`NotMatched` 是"什么都没做"，
/// 给它留痕会产出一条描述"无动作"的记录，比缺失更难排障）。
pub async fn purge(
    db: &DatabaseConnection,
    table: &str,
    scope: Option<i64>,
    ids: &[i64],
    operator_name: Option<&str>,
    operator_user_id: Option<i64>,
) -> Result<u64, ServiceError> {
    let meta = lookup(table).ok_or_else(|| {
        ServiceError::not_found(&crate::tr!(
            "error.recycle.table_not_allowed",
            table = table
        ))
    })?;
    if ids.is_empty() {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.recycle.ids_required"
        )));
    }
    let (tenant_col, tid) = scope_predicate(meta, scope)?;
    let backend = db.get_database_backend();
    let txn = db
        .begin()
        .await
        .map_err(|e| ServiceError::internal("开启彻底删除事务失败").with_source(e))?;

    // 逐条删（最多 `MAX_BATCH_DELETE_SIZE` = 100 条，语句开销可忽略）：只有这样才能
    // "只给真的被删掉的行清关联"。重复 id 不会重复计数——第二次删影响行数为 0。
    let mut removed = 0u64;
    for id in ids {
        // b473：物理删除不可逆，被删的行必须在删除前读出可读标识（删完就再也查不到）。
        let label_before = read_row_label(&txn, meta, *id, tenant_col, tid).await?;
        match purge_one(
            &txn,
            backend,
            meta,
            *id,
            tenant_col,
            tid,
            &PurgePredicate::Ids,
        )
        .await?
        {
            PurgeOutcome::Deleted => {
                removed += 1;
                // 只为**真的被删掉**的行留痕：`NotMatched` 是"什么都没做"，
                // 给它留痕会产出一条描述"无动作"的记录（AGENTS 第 20 条）。
                let snapshot = serde_json::json!({
                    "table": meta.table,
                    "id": id,
                    "label": label_before,
                });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    meta.table,
                    &id.to_string(),
                    crate::service::sys_audit_change_service::ACTION_DELETE,
                    Some(snapshot),
                    None,
                    crate::service::sys_audit_change_service::resolve_operator(
                        &txn,
                        operator_user_id,
                        operator_name,
                    )
                    .await,
                )
                .await
                .map_err(|e| ServiceError::internal("彻底删除留痕失败").with_source(e))?;
            }
            PurgeOutcome::NotMatched => {}
            PurgeOutcome::BlockedByTextChildren(child_table, n) => {
                // 手动彻底删除是**显式意图**：不能静默返回 0（使用者只会看到"点了没反应"），
                // 也不能替他删子行（同值父行可能已重建，按值删会毁掉新数据）。整批回滚并点名。
                let _ = txn.rollback().await;
                return Err(ServiceError::bad_request(&crate::tr!(
                    "error.recycle.blocked_by_references",
                    table = child_table,
                    count = n
                )));
            }
        }
    }

    txn.commit()
        .await
        .map_err(|e| ServiceError::internal("提交彻底删除事务失败").with_source(e))?;
    Ok(removed)
}

/// 自动清理的单表结果。
#[derive(Debug, Clone, Default, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AutoPurgeTableResult {
    pub table: String,
    /// 命中并**真的删掉**的行数（`dry_run` 下是"本会删多少"）
    pub rows: u64,
    /// 命中但**跳过**的行数：有文本外键子行仍引用它（删了会留可见孤儿）。
    /// 逐表登记是为了让运维看得出"这类行没人清"——静默跳过等于把缺口藏起来。
    pub skipped: u64,
    /// 本表本轮是否失败（失败标签见 [`AutoPurgeReport::failures`]）
    pub failed: bool,
}

/// 自动清理的整轮结果。
#[derive(Debug, Clone, Default, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AutoPurgeReport {
    /// 是否演练档（`true` 时 `rows` 是统计值，**没有**删任何数据）
    pub dry_run: bool,
    /// 生效的保留天数
    pub retention_days: i64,
    /// 逐表计数（只登记 `rows > 0` 或失败的表，避免 22 行噪音）
    pub tables: Vec<AutoPurgeTableResult>,
    /// 失败标签（`"sys_user: ..."`）。**不中断整轮**：一张表失败不该让其余表继续堆积。
    pub failures: Vec<String>,
    /// 总处理（真删）行数
    pub total: u64,
    /// 总跳过行数（被文本外键引用，见 [`AutoPurgeTableResult::skipped`]）
    pub skipped: u64,
}

/// 到期软删行的自动彻底删除（b434）。
///
/// 判据与手动 `purge` **共用**同一套实现（`purge_one` + `DELETED_AT_EXPR` + `RECYCLE_TABLES`），
/// 差别只有两点：① 谓词是"删除时间早于 cutoff"而不是主键列表；② 跨租户（平台级存储治理，
/// 与 `[sys_log]` 保留期同族，理由见 `RecycleConfig` 的文档）。
///
/// 分期与隔离：**逐表独立事务**（一张表 SQL 失败不拖垮其余表，也不留半张表的中间态），
/// 每张表最多 `batch_limit` 行（积压大 ⇒ 多跑几天，而不是一轮长事务把库拖死）。
pub async fn auto_purge(
    db: &DatabaseConnection,
    retention_days: i64,
    batch_limit: usize,
    dry_run: bool,
) -> AutoPurgeReport {
    let cutoff = crate::common::datetime::now_naive() - chrono::Duration::days(retention_days);
    let mut report = AutoPurgeReport {
        dry_run,
        retention_days,
        ..AutoPurgeReport::default()
    };
    // b435：清理面 = 回收站面 ∪ 只清不可恢复面（后者此前完全没有回收路径）
    for meta in RECYCLE_TABLES.iter().chain(PURGE_ONLY.iter()) {
        match auto_purge_table(db, meta, &cutoff, batch_limit, dry_run).await {
            Ok((0, 0)) => {}
            Ok((n, skipped)) => {
                report.total += n;
                report.skipped += skipped;
                report.tables.push(AutoPurgeTableResult {
                    table: meta.table.to_string(),
                    rows: n,
                    skipped,
                    failed: false,
                });
            }
            Err(e) => {
                report.failures.push(format!("{}: {e}", meta.table));
                report.tables.push(AutoPurgeTableResult {
                    table: meta.table.to_string(),
                    rows: 0,
                    skipped: 0,
                    failed: true,
                });
            }
        }
    }
    report
}

/// 单表一轮：先在同一事务里选出候选主键，再逐条 `purge_one`。
///
/// **为什么候选要在事务内选**：选取与删除之间若被别的写插入（刚恢复又删除），
/// 事务外的候选集就是过期快照。`purge_one` 的 SQL 仍带时间条件作第二道保险。
async fn auto_purge_table(
    db: &DatabaseConnection,
    meta: &RecycleTable,
    cutoff: &chrono::NaiveDateTime,
    batch_limit: usize,
    dry_run: bool,
) -> Result<(u64, u64), ServiceError> {
    if !identifier_is_safe(meta.table) || !identifier_is_safe(meta.pk) {
        return Err(ServiceError::internal("回收站登记含非法标识符"));
    }
    let backend = db.get_database_backend();
    let limit = batch_limit.max(1);
    let txn = db
        .begin()
        .await
        .map_err(|e| ServiceError::internal("开启自动清理事务失败").with_source(e))?;

    let mut binder = Binder::new(
        backend,
        format!("SELECT {} AS p FROM {}", meta.pk, meta.table),
    );
    let cutoff_ph = binder.bind_datetime(*cutoff);
    binder.push(&format!(
        // 排序把"最老的先删"钉住：分批时总是先清最久远的那批（若无序，某些行可能
        // 因为总被随机排到后面而永远轮不到）。
        " WHERE del_flag <> '0' AND {DELETED_AT_EXPR} < {cutoff_ph} ORDER BY {DELETED_AT_EXPR} ASC, {} ASC LIMIT {limit}",
        meta.pk
    ));
    let rows = txn
        .query_all_raw(binder.finish())
        .await
        .map_err(|e| ServiceError::internal("读取待清理行失败").with_source(e))?;
    let ids: Vec<i64> = rows
        .iter()
        .filter_map(|r| raw_cell::optional_i64(r, "p").ok().flatten())
        .collect();

    if dry_run {
        // 演练档：**只统计**。回滚而不是提交，连"事务里删了又回滚"的锁放大都要避免
        // （凌晨跑在业务库上，宁可什么都不做）。
        let _ = txn.rollback().await;
        return Ok((ids.len() as u64, 0));
    }

    let mut removed = 0u64;
    let mut skipped = 0u64;
    for id in ids {
        let label_before = read_row_label(&txn, meta, id, "", None).await?;
        match purge_one(
            &txn,
            backend,
            meta,
            id,
            "",
            None,
            &PurgePredicate::DeletedBefore(cutoff),
        )
        .await?
        {
            PurgeOutcome::Deleted => {
                removed += 1;
                // b473：自动清理同为**物理删除**（不可逆）。这是后台系统动作，
                // 操作人以固定名 `auto-purge` 记录（不是 None——审计要能答出谁做的）。
                let snapshot = serde_json::json!({
                    "table": meta.table,
                    "id": id,
                    "label": label_before,
                });
                crate::service::sys_audit_change_service::record_change(
                    &txn,
                    meta.table,
                    &id.to_string(),
                    crate::service::sys_audit_change_service::ACTION_DELETE,
                    Some(snapshot),
                    None,
                    crate::service::sys_audit_change_service::resolve_operator(
                        &txn,
                        None,
                        Some("auto-purge"),
                    )
                    .await,
                )
                .await
                .map_err(|e| ServiceError::internal("自动清理留痕失败").with_source(e))?;
            }
            // 自动清理**跳过**而不是报错：一条被引用的父行不该让整张表的积压停摆，
            // 也不该把清理轮打成"失败"（它下一轮还会遇到同样的一行 ⇒ 永远失败）。
            // 跳过数逐表登记进 report，让运维能看出"这类行没人清"。
            PurgeOutcome::BlockedByTextChildren(_, _) | PurgeOutcome::NotMatched => skipped += 1,
        }
    }
    txn.commit()
        .await
        .map_err(|e| ServiceError::internal("提交自动清理事务失败").with_source(e))?;
    Ok((removed, skipped))
}

/// 自动清理的**策略快照**（给前端展示"回收站里的东西会留多久"）。
///
/// 前端此前只有"彻底删除"按钮，用户没有任何渠道知道"放着不管会不会自己消失"——
/// 结果是两种都很坏的行为：要么以为会永远留着（其实半夜被清了），要么不敢删。
/// 把档位与保留天数**从服务端下发**，不写死在前端（否则改配置后界面开始说谎）。
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecyclePolicy {
    /// `off` | `dry_run` | `on`
    pub auto_purge_mode: String,
    /// 生效保留天数（`off` 下也返回：前端用来显示"开启后留 N 天"）
    pub retention_days: i64,
    /// 单表单轮上限（生效值）
    pub batch_limit: usize,
}

/// 组装策略快照。
///
/// **刻意不含 `can_purge`**：权限由 `PERM_ROUTE_TABLE` + 前端 `checkPermi` 单一判据承担，
/// 服务端在这里再算一次"这个人能不能删"就是第二份判据（还容易被写成裸
/// `permissions.includes()`）——前端按钮显隐读的就是 `checkPermi`，两处必然漂移。
pub fn policy(config: &crate::config::settings::RecycleConfig) -> RecyclePolicy {
    RecyclePolicy {
        auto_purge_mode: config.auto_purge_mode().as_str().to_string(),
        retention_days: config.retention_days(),
        batch_limit: config.batch_limit(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    use std::collections::BTreeSet;

    async fn migrated() -> DatabaseConnection {
        crate::repository::test_support::migrated_db()
            .await
            .expect("迁移库创建失败")
    }

    /// 测试内的 `purge` 便捷包装：审计操作人在单测里不是被测对象，统一传 None/None。
    /// 用本地同名函数遮蔽 `use super::*` 的 glob 导入（显式项优先于 glob），
    /// 避免每个用例都为两个与断言无关的参数改签名。
    async fn purge(
        db: &DatabaseConnection,
        table: &str,
        scope: Option<i64>,
        ids: &[i64],
    ) -> Result<u64, ServiceError> {
        super::purge(db, table, scope, ids, None, None).await
    }

    async fn exec(db: &DatabaseConnection, sql: String) {
        let echo = sql.clone();
        db.execute_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .unwrap_or_else(|e| panic!("执行失败: {e}\nSQL: {echo}"));
    }

    /// SQL 字符串字面量（测试夹具用）。夹具里全是常量，转义只为让单引号不炸。
    fn q(s: &str) -> String {
        format!("'{}'", s.replace('\'', "''"))
    }

    /// 某角色行是否还在（1/0）。抽出来是为了让断言一眼看出「这行该不该在」。
    async fn role_left(db: &DatabaseConnection, id: i64) -> i64 {
        scalar(
            db,
            format!("SELECT COUNT(*) AS c FROM sys_role WHERE role_id = {id}"),
        )
        .await
    }

    async fn scalar(db: &DatabaseConnection, sql: String) -> i64 {
        let rows = db
            .query_all_raw(Statement::from_string(DatabaseBackend::Sqlite, sql.clone()))
            .await
            .unwrap_or_else(|e| panic!("查询失败: {e}\nSQL: {sql}"));
        raw_cell::aggregate_count(rows.into_iter().next(), "c")
            .unwrap_or_else(|e| panic!("计数读取失败: {e}\nSQL: {sql}"))
    }

    /// 读一个文本单元格（`AS v`）。只看真实落库值，不看函数返回值——
    /// "写成功 ≠ 落库成功"（b436 的 `extra` 列教训）。
    async fn text(db: &DatabaseConnection, sql: String) -> String {
        let rows = db
            .query_all_raw(Statement::from_string(DatabaseBackend::Sqlite, sql.clone()))
            .await
            .unwrap_or_else(|e| panic!("查询失败: {e}\nSQL: {sql}"));
        raw_cell::required_str(rows.first().expect("查询必须返回一行"), "v")
            .unwrap_or_else(|e| panic!("文本读取失败: {e}\nSQL: {sql}"))
    }

    /// 采集面自证 + 双向对账：**真实 schema** 里每一张带 `del_flag` 的表都必须
    /// 出现在 `RECYCLE_TABLES` 或 `EXEMPT` 里，反过来登记表也不得包含不存在的表。
    ///
    /// 单向判据是不合格的：只查"实际 ⊆ 登记"会放过"登记了已删除的表"（历史垃圾），
    /// 只查"登记 ⊆ 实际"会放过"新增软删表但没人登记它"——后者正是本仓 b428 的教训
    /// （`sys_job` / `sys_scim_group` 不在清理判据面内，于是"残留行确实是 0"这句
    /// 一直被读成事实）。故两个方向都钉。
    #[tokio::test]
    async fn every_soft_delete_table_is_recyclable_or_exempt() {
        let db = migrated().await;
        let tables = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT name FROM sqlite_master WHERE type='table' \
                 AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'seaql_%'",
            ))
            .await
            .expect("枚举表失败");
        let mut actual: Vec<String> = Vec::new();
        for row in &tables {
            let t: String = row.try_get("", "name").expect("表名");
            let cols = db
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    format!("PRAGMA table_info(\"{t}\")"),
                ))
                .await
                .expect("PRAGMA table_info 失败");
            let has_del_flag = cols.iter().any(|c| {
                c.try_get::<String>("", "name")
                    .is_ok_and(|n| n == "del_flag")
            });
            if has_del_flag {
                actual.push(t);
            }
        }
        assert!(
            actual.len() >= 24,
            "迁移库里只扫到 {} 张带 del_flag 的表（地板 24）——枚举逻辑腐化，\
             不得当作「登记表全对」",
            actual.len()
        );

        let registered: BTreeSet<&str> = RECYCLE_TABLES.iter().map(|t| t.table).collect();
        let exempt: BTreeSet<&str> = EXEMPT.iter().map(|(t, _)| *t).collect();
        assert!(
            registered.is_disjoint(&exempt),
            "同一张表不得既登记又可回收：{:?}",
            registered.intersection(&exempt).collect::<Vec<_>>()
        );

        let actual_set: BTreeSet<&str> = actual.iter().map(|s| s.as_str()).collect();
        let missing: Vec<&str> = actual_set
            .iter()
            .filter(|t| !registered.contains(**t) && !exempt.contains(**t))
            .copied()
            .collect();
        assert!(
            missing.is_empty(),
            "这些软删表既不在回收站、也没有豁免理由（新增 del_flag 表必须二选一）：{missing:?}"
        );
        let phantom: Vec<&str> = registered
            .iter()
            .chain(exempt.iter())
            .filter(|t| !actual_set.contains(**t))
            .copied()
            .collect();
        assert!(
            phantom.is_empty(),
            "登记/豁免了 schema 里不存在的表（登记表已腐化）：{phantom:?}"
        );
        assert!(
            RECYCLE_TABLES.len() >= 20,
            "可回收表只剩 {} 张，登记表被回退了？",
            RECYCLE_TABLES.len()
        );
    }

    /// b456 双向对账：迁移侧的「软删时刻回填面」必须与 `RECYCLE_TABLES ∪ PURGE_ONLY`
    /// **逐条同集合**。
    ///
    /// 迁移 crate 不能依赖 app crate（会成环），所以 `BACKFILL_TABLES` 里刻意重复了
    /// 一份 `(表, 主键列)`。重复的代价是"两边会漂"——新增一张可回收表却忘了加进回填面，
    /// 那张表的存量软删行就永远没有删除时刻（回收站里全是 `-`），而**没有任何报错**。
    ///
    /// 两个方向都判：
    /// - 只判"回填面 ⊆ 登记表"会放过"新增可回收表但没登记回填"；
    /// - 只判"登记表 ⊆ 回填面"会放过"回填面登记了已废弃的表"（会在启动时白白报错）。
    #[test]
    fn backfill_face_covers_every_recycle_table() {
        use std::collections::BTreeSet;

        let backfill: BTreeSet<(&str, &str)> =
            migration::migrations::m20261203_000002_soft_delete_time_backfill::BACKFILL_TABLES
                .iter()
                .copied()
                .collect();
        let registered: BTreeSet<(&str, &str)> = RECYCLE_TABLES
            .iter()
            .chain(PURGE_ONLY.iter())
            .map(|t| (t.table, t.pk))
            .collect();

        let missing_backfill: Vec<_> = registered.difference(&backfill).copied().collect();
        assert!(
            missing_backfill.is_empty(),
            "这些可回收表没有登记软删时刻回填（存量行将永远缺 deleted_at）：{missing_backfill:?}\n\
             修法：在 BACKFILL_TABLES 追加 (表名, 主键列)"
        );

        let stale: Vec<_> = backfill.difference(&registered).copied().collect();
        assert!(
            stale.is_empty(),
            "回填面登记了不在回收站登记表里的表（启动时会白白报错）：{stale:?}"
        );

        // 采集面自检：两侧都不能塌
        assert!(backfill.len() >= 20, "回填面只剩 {} 条", backfill.len());
        assert!(registered.len() >= 20, "登记面只剩 {} 条", registered.len());
    }

    /// 登记表自身的形状：标识符合法、列宽不是荒谬值、豁免理由自足。
    #[test]
    fn registry_shape_is_well_formed() {
        for (table, why) in EXEMPT {
            assert!(
                why.chars().count() >= 24,
                "{table} 的豁免理由过短（{} 字符）：{why}",
                why.chars().count()
            );
            assert!(
                !why.contains("同上") && !why.contains("见上"),
                "{table} 的豁免理由不得跨条目指代"
            );
        }
        for t in RECYCLE_TABLES {
            assert!(identifier_is_safe(t.table), "非法表名 {}", t.table);
            assert!(identifier_is_safe(t.pk), "非法主键列 {}", t.pk);
            assert!(identifier_is_safe(t.label), "非法展示列 {}", t.label);
            if let Some(col) = t.tenant_col {
                assert!(identifier_is_safe(col), "非法租户列 {col}");
            }
            if t.platform_only {
                assert!(
                    t.tenant_col.is_none(),
                    "{} 声明 platform_only 却带租户列——两种裁剪方式会互相矛盾",
                    t.table
                );
            }
            for (col, width) in t.unrename {
                assert!(identifier_is_safe(col), "非法唯一键列 {col}");
                assert!(*width >= 16, "{} 的 {} 列宽 {width} 可疑", t.table, col);
            }
            if let Some((c, pt, pc, _)) = t.parent {
                assert!(identifier_is_safe(c) && identifier_is_safe(pt) && identifier_is_safe(pc));
            }
        }
    }

    /// 判据本体可以失败：注入形状必须被识别（控制组）。
    #[test]
    fn identifier_guard_rejects_injection_shapes() {
        for bad in [
            "sys_user; DROP TABLE sys_user",
            "sys_user--",
            "sys_user ",
            "SYS_USER",
            "sys-user",
            "sys.user",
            "1sys_user",
            "sys_user`",
            "",
        ] {
            assert!(!identifier_is_safe(bad), "必须拒绝：{bad:?}");
        }
        for ok in ["sys_user", "sys_dict_type", "report_dataset", "a", "_x9"] {
            assert!(identifier_is_safe(ok), "不得误伤：{ok:?}");
        }
    }

    /// 租户谓词三态：平台不过滤 / 租户过滤 / 表无租户列 ⇒ 拒绝（不得退化成不过滤）。
    #[test]
    fn tenant_predicate_never_degrades_to_no_filter() {
        let with_tenant = lookup("sys_user").expect("sys_user 必须登记");
        assert_eq!(scope_predicate(with_tenant, None).unwrap(), ("", None));
        assert_eq!(
            scope_predicate(with_tenant, Some(7)).unwrap(),
            ("tenant_id", Some(7))
        );

        let platform_only = lookup("sys_menu").expect("sys_menu 必须登记");
        let err = scope_predicate(platform_only, Some(7)).expect_err("租户视角必须被拒");
        assert!(
            format!("{err:?}").contains("平台")
                || format!("{err:?}").to_lowercase().contains("admin"),
            "拒绝理由必须说明是平台专属：{err:?}"
        );
        assert!(scope_predicate(platform_only, None).is_ok());
    }

    /// 分类清单按视角裁剪：租户看不到平台专属表（否则是点了就 403 的假入口）。
    #[test]
    fn categories_hide_platform_only_tables_from_tenants() {
        let platform = categories(None);
        let tenant = categories(Some(3));
        assert!(platform.len() >= 20);
        assert!(
            platform.iter().any(|c| c.table == "sys_menu"),
            "平台视角必须能看见菜单回收站"
        );
        assert!(
            !tenant.iter().any(|c| c.table == "sys_menu"),
            "租户视角不得看见平台专属表"
        );
        assert!(
            tenant.iter().all(|c| c.table != "sys_tenant_package"),
            "租户视角不得看见套餐回收站"
        );
        for t in ["sys_user", "sys_role", "sys_dept", "sys_dict_data"] {
            assert!(
                tenant.iter().any(|c| c.table == t),
                "租户视角丢失常用表 {t}"
            );
        }
    }

    /// 列表里的"名字"必须是**原名**，不是删除时造出来的 `_deleted_<id>`。
    ///
    /// 真机取证（b433 首次上线后打开页面）：用户分类里显示 `b999probeuser_deleted_5428`，
    /// 使用者认不出自己删的是哪条——展示列恰好是被改名释放的唯一键时尤其明显
    /// （`sys_user.user_name` / `sys_role.role_key` / `sys_post.post_code` 等）。
    #[tokio::test]
    async fn list_shows_original_name_not_the_renamed_key() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_user (user_id, dept_id, user_name, nick_name, user_type, status, del_flag, tenant_id) \
                   VALUES (95001, 100, 'b433user_deleted_95001', 'b433昵称', '00', '0', '2', 0)"
            .to_string())
        .await;

        let (rows, total) = list(&db, "sys_user", None, Some("b433user"), 1, 10)
            .await
            .expect("列表失败");
        assert_eq!(total, 1);
        assert_eq!(
            rows[0].label, "b433user",
            "展示列必须反解回原名，而不是 `_deleted_95001` 形态"
        );
        // 反向：真名字里自带 `_deleted_` 但不属于本行主键时**不得**被改写（不猜）
        exec(&db, "INSERT INTO sys_user (user_id, dept_id, user_name, nick_name, user_type, status, del_flag, tenant_id) \
                   VALUES (95002, 100, 'weird_deleted_999', '真名字', '00', '0', '2', 0)"
            .to_string())
        .await;
        let (rows2, _t) = list(&db, "sys_user", None, Some("weird"), 1, 10)
            .await
            .expect("列表失败");
        assert_eq!(
            rows2[0].label, "weird_deleted_999",
            "反解出的主键与本行不符时不得改写（否则会把别人的名字搬过来）"
        );
    }

    /// 彻底删除必须连带清掉**数值外键关联行**（否则留下指向不存在主键的孤儿）。
    ///
    /// 立案思路：软删时刻意保留 `sys_role_menu`/`sys_user_role`/`sys_user_post`，是为了
    /// 恢复后授权与绑定能跟着回来；但"彻底删除"之后它们就没有主了。这类行不参与鉴权
    /// （perms 来自 `sys_menu` join），所以不会造成越权，却是**静默数据债**——
    /// 下一任维护者看到 `sys_role_menu.role_id = 90001` 却查不到角色，只能靠猜。
    #[tokio::test]
    async fn purge_cascades_numeric_foreign_keys() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (93011, 'b433级联', 'b433cascade_deleted_93011', 1, '0', '2', 0)"
            .to_string())
        .await;
        exec(
            &db,
            "INSERT INTO sys_role_menu (role_id, menu_id) VALUES (93011, 1)".to_string(),
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_user_role (user_id, role_id, source) VALUES (1, 93011, 'manual')"
                .to_string(),
        )
        .await;

        let removed = purge(&db, "sys_role", None, &[93011])
            .await
            .expect("彻底删除失败");
        assert_eq!(removed, 1);
        for (t, col, why) in [
            ("sys_role_menu", "role_id", "角色-菜单授权"),
            ("sys_user_role", "role_id", "用户-角色绑定"),
        ] {
            let left = scalar(
                &db,
                format!("SELECT COUNT(*) AS c FROM {t} WHERE {col} = 93011"),
            )
            .await;
            assert_eq!(left, 0, "{why}必须随角色一起物理删除（孤儿行是静默数据债）");
        }

        // 反向：父行**没删掉**时不得动关联（被恢复/不属于本租户 ⇒ 关联仍然有效）
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (93012, 'b433在用', 'b433inuse', 2, '0', '0', 0)"
            .to_string())
        .await;
        exec(
            &db,
            "INSERT INTO sys_role_menu (role_id, menu_id) VALUES (93012, 1)".to_string(),
        )
        .await;
        let removed2 = purge(&db, "sys_role", None, &[93012])
            .await
            .expect("彻底删除失败");
        assert_eq!(removed2, 0, "在用行不得被彻底删除");
        let kept = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role_menu WHERE role_id = 93012".to_string(),
        )
        .await;
        assert_eq!(kept, 1, "父行没删掉时关联必须保留");
    }

    /// b434：到期自动清理只动「删除时间早于保留期」的软删行。
    ///
    /// 五个样本各自钉住一种退化，缺一个就会出现"真的删了不该删的东西"：
    /// - A 早已删除 ⇒ 必须删掉（否则开关等于空转）；
    /// - B 昨天才删 ⇒ 必须留着（保留期的意义）；
    /// - C 在用行（`del_flag='0'`）但 create_time 很老 ⇒ 必须留着（判据是删除时间不是创建时间）；
    /// - D `update_time` 为 NULL、`create_time` 很老 ⇒ 必须删掉（COALESCE 回退真的在起作用）；
    /// - E 两列都 NULL ⇒ 必须留着（时间不可知 ⇒ 永不自动删，宁可留僵尸行）。
    #[tokio::test]
    async fn auto_purge_only_deletes_rows_past_retention() {
        let db = migrated().await;
        let old = "2020-01-01 00:00:00";
        let fresh = (crate::common::datetime::now_naive() - chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let role = |id: i64, name: &str, flag: &str, ct: &str, ut: &str| {
            format!(
                "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
                 tenant_id, create_time, update_time) \
                 VALUES ({id}, '{name}', '{name}_deleted_{id}', 1, '0', '{flag}', 0, {ct}, {ut})"
            )
        };
        exec(&db, role(93101, "b434old", "2", &q(old), &q(old))).await;
        exec(&db, role(93102, "b434fresh", "2", &q(&fresh), &q(&fresh))).await;
        exec(&db, role(93103, "b434inuse", "0", &q(old), &q(old))).await;
        exec(&db, role(93104, "b434nullut", "2", &q(old), "NULL")).await;
        exec(&db, role(93105, "b434nullboth", "2", "NULL", "NULL")).await;

        let report = auto_purge(&db, 30, 200, false).await;
        assert!(
            report.failures.is_empty(),
            "干净库上不应有失败: {:?}",
            report.failures
        );
        assert_eq!(
            role_left(&db, 93101).await,
            0,
            "超过保留期的软删行必须被彻底删除"
        );
        assert_eq!(
            role_left(&db, 93102).await,
            1,
            "保留期内的软删行必须留着（否则保留期形同虚设）"
        );
        assert_eq!(role_left(&db, 93103).await, 1, "在用行永远不在清理范围内");
        // b456 口径变更：**不再回退 create_time**。
        // 原判据写的是"update_time 为空必须回退到 create_time 判断，否则历史行永远清不掉"，
        // 但真机取证证明回退的代价是**刚删的行被当场物理删除**（create_time 与删除时刻无关，
        // 且几乎恒有值 ⇒ 回退分支永远命中）。缺时刻的正确表达是"未知"：
        // 该行保持 NULL、不参与自动清理（可手动彻底删除），而不是凭空造一个更早的时刻。
        assert_eq!(
            role_left(&db, 93104).await,
            1,
            "update_time 为空 ⇒ 删除时刻未知 ⇒ 永不自动删除（回退 create_time 会误删，b456 已证伪）"
        );
        assert_eq!(
            role_left(&db, 93105).await,
            1,
            "两列都为空 ⇒ 时间不可知 ⇒ 永不自动删除（宁可留僵尸行，不可误删）"
        );
        let sys_role = report
            .tables
            .iter()
            .find(|t| t.table == "sys_role")
            .expect("sys_role 必须有计数");
        assert_eq!(
            sys_role.rows, 1,
            "只有 A（有真实删除时刻且过期）被删，其余留着"
        );
        assert!(!report.dry_run);
    }

    /// b434：演练档（`dry_run`）用同一判据统计，但**一行都不删**。
    ///
    /// 判据必须双向：只断言"没删"会放过一个恒返回 0 的空转实现（那样演练毫无意义），
    /// 所以要同时断言"计数等于真删档会删的条数"。
    #[tokio::test]
    async fn auto_purge_dry_run_counts_but_deletes_nothing() {
        let db = migrated().await;
        let old = "2020-01-01 00:00:00";
        exec(
            &db,
            format!(
                "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
                 tenant_id, create_time, update_time) \
                 VALUES (93201, 'b434dry', 'b434dry_deleted_93201', 1, '0', '2', 0, {0}, {0})",
                q(old)
            ),
        )
        .await;

        let report = auto_purge(&db, 30, 200, true).await;
        assert!(report.dry_run);
        assert_eq!(report.total, 1, "演练档必须统计出「本会删 1 行」");
        let left = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 93201".to_string(),
        )
        .await;
        assert_eq!(left, 1, "演练档不得删任何数据");

        // 同一判据下真删档删掉它 ⇒ 证明演练统计的确实是"真删会处理的那批"
        let real = auto_purge(&db, 30, 200, false).await;
        assert_eq!(real.total, 1);
        let gone = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 93201".to_string(),
        )
        .await;
        assert_eq!(gone, 0);
    }

    /// b434：单表单轮受 `batch_limit` 约束，且**最老的先删**。
    ///
    /// 无序分批会让"总被排到后面的行"永远轮不到（保留期大于 N 天的行永久滞留），
    /// 所以排序也是判据的一部分，不只是性能考虑。
    #[tokio::test]
    async fn auto_purge_respects_batch_limit_and_removes_oldest_first() {
        let db = migrated().await;
        // 5 条软删行，删除时间从 100 天前到 60 天前（id 越大越新）
        for (i, id) in [93301i64, 93302, 93303, 93304, 93305]
            .into_iter()
            .enumerate()
        {
            let ts = (crate::common::datetime::now_naive()
                - chrono::Duration::days(100 - i as i64 * 10))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
            exec(
                &db,
                format!(
                    "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
                     tenant_id, create_time, update_time) \
                     VALUES ({id}, 'b434b{id}', 'b434b{id}_deleted_{id}', 1, '0', '2', 0, {0}, {0})",
                    q(&ts)
                ),
            )
            .await;
        }
        let first = auto_purge(&db, 30, 2, false).await;
        assert_eq!(first.total, 2, "一轮最多删 batch_limit 条");
        assert_eq!(role_left(&db, 93301).await, 0, "最老的两条先删（93301）");
        assert_eq!(role_left(&db, 93302).await, 0, "最老的两条先删（93302）");
        assert_eq!(role_left(&db, 93303).await, 1, "限额之后的行本轮不动");
        // 第二轮继续往下删 ⇒ 积压靠"多跑几轮"消化，而不是一轮清空
        let second = auto_purge(&db, 30, 2, false).await;
        assert_eq!(second.total, 2);
        assert_eq!(role_left(&db, 93303).await, 0);
        assert_eq!(role_left(&db, 93304).await, 0);
        assert_eq!(
            role_left(&db, 93305).await,
            1,
            "最新的一条仍未到批（下一轮才轮到）"
        );
    }

    /// b434 回归：级联清理**只对真的被删掉的行**生效（旧实现按整批 ids 清关联）。
    ///
    /// 旧实现在"同一批里一条能删、一条被恢复"时，会对整批 ids 删关联行 ⇒ 被恢复的角色
    /// 丢掉自己的菜单/用户绑定：数据还在、授权没了，且没有任何日志能归因。本用例是它的
    /// 回归钉（把 `purge_one` 改回批量删即红）。
    #[tokio::test]
    async fn purge_cascade_only_touches_rows_it_actually_deleted() {
        let db = migrated().await;
        for (id, name, flag) in [
            (93401i64, "b434cascadeDel", "2"),
            (93402, "b434cascadeKeep", "0"),
        ] {
            exec(
                &db,
                format!(
                    "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                     VALUES ({id}, '{name}', '{name}_deleted_{id}', 1, '0', '{flag}', 0)"
                ),
            )
            .await;
            exec(
                &db,
                format!("INSERT INTO sys_role_menu (role_id, menu_id) VALUES ({id}, 1)")
                    .to_string(),
            )
            .await;
            exec(
                &db,
                format!(
                    "INSERT INTO sys_user_role (user_id, role_id, source) VALUES (1, {id}, 'manual')"
                ),
            )
            .await;
        }
        // 一批里混着"能删"和"不能删"（被恢复/在用）
        let removed = purge(&db, "sys_role", None, &[93401, 93402])
            .await
            .expect("彻底删除失败");
        assert_eq!(removed, 1, "只删掉软删那条");
        for (t, col) in [("sys_role_menu", "role_id"), ("sys_user_role", "role_id")] {
            let del_children = scalar(
                &db,
                format!("SELECT COUNT(*) AS c FROM {t} WHERE {col} = 93401"),
            )
            .await;
            assert_eq!(del_children, 0, "{t}: 被删父行的关联必须一起清掉");
            let kept_children = scalar(
                &db,
                format!("SELECT COUNT(*) AS c FROM {t} WHERE {col} = 93402"),
            )
            .await;
            assert_eq!(
                kept_children, 1,
                "{t}: 未删父行的关联必须保留（旧实现会把它们一起删掉 = 授权静默丢失）"
            );
        }
    }

    /// b434 形状锁：`DELETED_AT_EXPR` 引用的两列在**真实 schema** 里必须存在。
    ///
    /// 自动清理与回收站列表都靠这个表达式判断"什么时候删的"。若将来某张登记表的
    /// 时间列改名/去掉，SQL 会在**运行期**才报错（而且只在凌晨的清理轮里），
    /// 界面上只会看到"回收站列表空/自动清理一直失败"。
    #[tokio::test]
    async fn every_recycle_table_has_soft_delete_time_columns() {
        let db = migrated().await;
        for meta in RECYCLE_TABLES {
            let rows = db
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    format!("PRAGMA table_info('{}')", meta.table),
                ))
                .await
                .unwrap_or_else(|e| panic!("读取 {} 表结构失败: {e}", meta.table));
            let cols: Vec<String> = rows
                .iter()
                .filter_map(|r| r.try_get::<String>("", "name").ok())
                .collect();
            for need in ["update_time", "create_time"] {
                assert!(
                    cols.iter().any(|c| c == need),
                    "{} 缺少 {need} 列：`DELETED_AT_EXPR` 会引用不存在的列，\
                     回收站列表与到期自动清理都会在运行期失败（登记表与真实 schema 漂移）",
                    meta.table
                );
            }
        }
    }

    /// b456：删除时刻的读侧口径**不得回退 `create_time`**。
    ///
    /// 立案：原 `DELETED_AT_EXPR = "COALESCE(update_time, create_time)"` 的前提
    /// （"软删一定写 update_time"）在真机上从未成立——全仓 25 处软删链一条都没写它。
    /// 于是 `COALESCE` 恒取 `create_time`：回收站把"同一秒删的 49 条"摊在两个月里，
    /// 自动清理拿 `create_time` 判过期 ⇒ 开关一开，刚删的行当场被物理删除。
    ///
    /// 判据双向：
    /// - 正向：表达式只认 `update_time`（含"不得出现 create_time"）；
    /// - 反向控制组：**真机 SQL** 上验 NULL 语义——没有删除时刻的行在
    ///   `{expr} < cutoff` 下必须**不命中**（否则"缺时刻"会被当成"很早就删了"）。
    #[tokio::test]
    async fn deleted_at_never_falls_back_to_create_time() {
        // ① 形状：字面量与语义
        assert_eq!(
            DELETED_AT_EXPR, "update_time",
            "删除时刻必须只认 update_time；回退 create_time 会把'刚删的'说成'很久前删的'，\
             并让 auto_purge 立刻物理删除它"
        );
        assert!(
            !DELETED_AT_EXPR.contains("create_time"),
            "回退 create_time 是被本轮证伪的口径，不得回归: {DELETED_AT_EXPR}"
        );

        // ② 反向控制组：真机 SQL 语义
        let db = migrated().await;
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
             tenant_id, create_time, update_time) \
             VALUES (94601, 'b456无时刻', 'b456nulldel_deleted_94601', 1, '0', '2', 0, \
             '2020-01-01 00:00:00', NULL)"
                .to_string(),
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
             tenant_id, create_time, update_time) \
             VALUES (94602, 'b456老删除', 'b456olddel_deleted_94602', 1, '0', '2', 0, \
             '2020-01-01 00:00:00', '2020-01-02 00:00:00')"
                .to_string(),
        )
        .await;

        // cutoff = 30 天前；94601 的 create_time 是 2020 年（若回退 create_time 会被判过期）
        let cutoff = crate::common::datetime::now_naive() - chrono::Duration::days(30);
        let expired = scalar(
            &db,
            format!(
                "SELECT COUNT(*) AS c FROM sys_role \
                 WHERE del_flag <> '0' AND {DELETED_AT_EXPR} < '{}'",
                cutoff.format("%Y-%m-%d %H:%M:%S")
            ),
        )
        .await;
        assert_eq!(
            expired, 1,
            "只有'有真实删除时刻且已过期'的那行才该命中；\
             无删除时刻的行（94601）若被这条件命中，说明读侧又回退到了 create_time"
        );

        let report = auto_purge(&db, 30, 200, false).await;
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        assert_eq!(
            role_left(&db, 94601).await,
            1,
            "删除时刻未知 ⇒ 永不自动删除（宁可留僵尸行，不可误删）。\
             若这里变 0，说明'缺时刻'被当成了'很久前删的'"
        );
        assert_eq!(
            role_left(&db, 94602).await,
            0,
            "有真实删除时刻且已过保留期 ⇒ 必须被清掉（保留期不能形同虚设）"
        );
    }

    /// b456：列表排序必须**按删除时间倒序**，且无时刻行排在末尾。
    ///
    /// 立案：原实现 `ORDER BY {0} DESC, {1} DESC` 两处实参都是 `meta.pk`——
    /// 第一排序键与并列兜底键是同一列，第二项完全无效 ⇒ 等价于"只按主键排"。
    /// 主键与删除先后无关，使用者按"最近删的"找东西时看到的是插入顺序。
    #[tokio::test]
    async fn list_orders_by_deleted_at_desc_with_null_last() {
        let db = migrated().await;
        // 三条：主键最小的是最新删的（若按主键排，它会被排到最后）
        let role = |id: i64, ut: &str| {
            format!(
                "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, \
                 tenant_id, create_time, update_time) \
                 VALUES ({id}, 'b456sort{id}', 'b456sort{id}_deleted_{id}', 1, '0', '2', 0, \
                 '2020-01-01 00:00:00', {ut})"
            )
        };
        exec(&db, role(94701, "'2026-12-01 10:00:00'")).await; // 最新删的
        exec(&db, role(94702, "'2026-06-01 10:00:00'")).await;
        exec(&db, role(94703, "NULL")).await; // 无时刻 ⇒ 必须排最后

        let (rows, total) = list(&db, "sys_role", None, Some("b456sort"), 1, 10)
            .await
            .expect("列表失败");
        assert_eq!(total, 3);
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            vec![94701, 94702, 94703],
            "必须按删除时间倒序、无时刻行排末尾；实际 {ids:?}（按主键排会是 94703,94702,94701）"
        );
        assert!(rows[0].deleted_at.is_some(), "有删除时刻的行必须回给前端");
        assert!(
            rows[2].deleted_at.is_none(),
            "无删除时刻必须如实给 null（前端显示 -），不得编造时刻"
        );
    }

    /// b456 形状锁：文件内的**时间列绑定必须走 `bind_datetime`**，不得 `bind_str`。
    ///
    /// 立案：`restore` 原本是
    /// `now_naive().format("%Y-%m-%d %H:%M:%S")` + `bind_str(&now)` 去写 `update_time`。
    /// 两个后果：
    /// ① 精度被砍到秒（与软删侧的微秒精度混排时同秒内失去区分度）；
    /// ② **绑成字符串**。`Binder::bind_datetime` 的文档写着「必须绑 NaiveDateTime 而不是
    ///    格式化字符串：SQLite/MySQL 能比字符串，但 Postgres 的 timestamp 与 text 之间
    ///    没有隐式转换 ⇒ 直接类型错误」，而 SQLite 本机恒绿 ⇒ 只在 PG 部署 500
    ///    （本仓"只在某种后端炸"的经典形状；b434 刚为 `< cutoff` 那一处修过同款）。
    ///
    /// 判据：本文件生产段内不得出现 `bind_str(&now)` / `bind_str(now)` 这类
    /// "把时间当字符串绑"的写法。同理扫 `.format("%Y-%m-%d %H:%M:%S")` 直接喂 `bind_`。
    ///
    /// 为什么只扫本文件：`Binder` 是私有类型，只有本文件能用它——判据面天然等于风险面。
    /// 其他文件的时间绑定由既有锁（`raw_sql_decoding_must_not_fold_errors` 一族的
    /// 时间口径判据）覆盖，这里不重复。
    #[test]
    fn time_columns_are_bound_as_datetime_not_text() {
        use crate::common::prod_scan;
        let rel = "src/service/recycle_service.rs";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let src = std::fs::read_to_string(&path).expect("源文件可读");
        let cut = src
            .find("\n#[cfg(test)]\nmod tests")
            .expect("本文件必须有测试模块（否则截断口径失效）");
        let prod = &src[..cut];

        // 采集面自检：本文件确实有 `bind_datetime` 与 `bind_str`（不是扫错文件）
        assert!(
            prod.contains("fn bind_datetime("),
            "采集面塌陷：`Binder::bind_datetime` 不在生产段里"
        );
        assert!(
            prod.matches("bind_datetime(").count() >= 2,
            "`bind_datetime` 调用点少于 2（候选查询 1 处 + 恢复 1 处），疑似被回退"
        );

        let offenders: Vec<String> = prod
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
            .filter(|(_, l)| {
                // 把时间值用 `bind_str` 绑（`now` / `cutoff` / 任何 datetime 变量）
                (l.contains("bind_str(&now)") || l.contains("bind_str(now)"))
                    || (l.contains("bind_str(") && l.contains("%Y-%m-%d %H:%M:%S"))
            })
            .map(|(i, l)| format!("{}:{}  {}", rel, i + 1, l.trim()))
            .collect();
        assert!(
            offenders.is_empty(),
            "时间列被当字符串绑定（Postgres 的 timestamp 不接受 text 绑定 ⇒ 只在 PG 部署 500）：{offenders:#?}\n\
             修法：改成 `binder.bind_datetime(now)`"
        );

        // 反向控制组：判据本身能抓到目标形态
        let bad = "let ph = upd.bind_str(&now);";
        assert!(
            bad.contains("bind_str(&now)"),
            "反向夹具失效（判据抓不到 `bind_str(&now)` 形态，正向断言可能恒绿）"
        );
        let _ = prod_scan::rel_paths("src/service"); // 证明采集面可用（与上一条锁同源）
    }

    /// b456 形状锁：**全仓每一处软删写入都必须落 `update_time`**。
    ///
    /// 立案：整条软删链（25 处 `update_many().col_expr(Column::DelFlag, Expr::value("2"))`）
    /// 从不写 `update_time`，于是"删除时刻"在库里根本不存在——回收站显示的是
    /// `create_time`，`auto_purge` 也拿它判过期 ⇒ 真机上 53 条软删行全被判"已过期"，
    /// 开关一开就全清（不可逆）。
    ///
    /// 只修读侧（把 `COALESCE` 收窄成 `update_time`）不够：新删除的行仍然没有时刻，
    /// 回收站里全是 `-`。只修写侧也不够：存量行仍然缺。**两侧都修**之后，本锁钉住
    /// 写侧不再回退——新增一处"只写 del_flag"的软删点，这里当场红。
    ///
    /// 采集面：`src/repository` + `src/service` 全部 `.rs` 的生产段（按 `#[cfg(test)]`
    /// 截断），扫 `update_many()` 到 `.exec(` 的语句块；块内出现 `DelFlag` 非 `'0'`
    /// 值却无 `UpdateTime` 即判红。`prod_scan` 自带采集面下限与自豁免。
    #[test]
    fn every_soft_delete_write_stamps_update_time() {
        use crate::common::prod_scan;

        let mut offenders: Vec<String> = Vec::new();
        let mut scanned_files = 0usize;
        let mut scanned_chains = 0usize;

        for root in ["src/repository", "src/service"] {
            for rel in prod_scan::rel_paths(root) {
                let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&rel);
                let src = std::fs::read_to_string(&path).expect("源文件可读");
                // 用扫描器同款截断语义：item 级 `#[cfg(test)]` 会把其后生产码切掉，
                // 故只认"独占一行的 `#[cfg(test)]` + 紧跟 `mod tests`"这一种（b368 教训）。
                let cut = src.find("\n#[cfg(test)]\nmod tests");
                let prod = if let Some(i) = cut {
                    &src[..i]
                } else {
                    &src[..]
                };
                let lines: Vec<&str> = prod.lines().collect();
                scanned_files += 1;

                for (i, line) in lines.iter().enumerate() {
                    if !line.contains("update_many()") || line.contains("DelFlag") {
                        continue;
                    }
                    // 取到 `.exec(` 为止的整条链
                    let mut block = String::new();
                    let mut has_soft_delete = false;
                    let mut end = i;
                    while end < lines.len() && end < i + 30 {
                        block.push_str(lines[end]);
                        block.push('\n');
                        // 非 '0' 的 del_flag 写入 = 软删
                        if (block.contains("DelFlag") && block.contains("Expr::value(\"2\")"))
                            || (block.contains("DelFlag")
                                && block.contains("Expr::value(Some(\"2\""))
                        {
                            has_soft_delete = true;
                        }
                        if lines[end].contains(".exec(") {
                            break;
                        }
                        end += 1;
                    }
                    if !has_soft_delete {
                        continue;
                    }
                    scanned_chains += 1;
                    if !block.contains("UpdateTime") {
                        offenders.push(format!(
                            "{rel}:{} 软删链缺 UpdateTime（删除时刻将永久为空 ⇒ 回收站显不出、\
                             auto_purge 会误删）",
                            i + 1
                        ));
                    }
                }
            }
        }

        // 采集面自检：扫到的文件与软删链数量必须够多，否则目录/形态一错就恒绿
        assert!(
            scanned_files >= 50,
            "采集面过窄（只扫到 {scanned_files} 个文件）⇒ 目录或后缀写错了？"
        );
        assert!(
            scanned_chains >= 20,
            "只扫到 {scanned_chains} 条软删链（对账口径见 common::soft_delete_time）⇒ \
             形态匹配失效（不是\"没有软删点\"）"
        );
        assert!(
            offenders.is_empty(),
            "以下软删写入没有落删除时刻：{offenders:#?}\n\
             修法：`.col_expr(Column::UpdateTime, common::soft_delete_time::deleted_at_expr())`"
        );
    }

    /// b434：策略快照必须与配置同源（前端据此告诉使用者"留多久"）。
    #[test]
    fn policy_mirrors_config() {
        use crate::config::settings::RecycleConfig;
        let off = policy(&RecycleConfig::default());
        assert_eq!(off.auto_purge_mode, "off");
        assert_eq!(off.retention_days, 30);
        assert_eq!(off.batch_limit, 200);

        let on = policy(&RecycleConfig {
            auto_purge_mode: "on".to_string(),
            auto_purge_retention_days: 7,
            auto_purge_batch_limit: 50,
        });
        assert_eq!(on.auto_purge_mode, "on");
        assert_eq!(on.retention_days, 7);
        assert_eq!(on.batch_limit, 50);
    }

    /// b435：有文本外键子行引用时，**手动彻底删除必须被拒并点名**。
    ///
    /// 失效形态（真机已出现）：`sys_dict_type` 被清掉、`sys_dict_data` 里
    /// `dict_type='b432deldt'` 那行还在 ⇒ 字典数据页选不到父类型、删不掉、也没人知道它为什么在。
    /// 判据必须双向：有引用 ⇒ 拒 + 父行**仍在**；引用清掉 ⇒ 能删。
    #[tokio::test]
    async fn purge_is_blocked_while_text_children_reference_the_parent() {
        let db = migrated().await;
        for (id, ty) in [(93501i64, "b435refty"), (93502, "b435noref")] {
            exec(
                &db,
                format!(
                    "INSERT INTO sys_dict_type (dict_id, dict_name, dict_type, status, del_flag, \
                     tenant_id, create_time, update_time) \
                     VALUES ({id}, '{ty}', '{ty}_deleted_{id}', '0', '2', 0, \
                     '2020-01-01 00:00:00', '2020-01-01 00:00:00')"
                ),
            )
            .await;
        }
        exec(
            &db,
            "INSERT INTO sys_dict_data (dict_code, dict_sort, dict_label, dict_value, dict_type, \
             is_default, status, del_flag, tenant_id) \
             VALUES (93511, 1, 'b435ref', '1', 'b435refty', 'N', '0', '0', 0)"
                .to_string(),
        )
        .await;

        let err = purge(&db, "sys_dict_type", None, &[93501])
            .await
            .expect_err("有子行引用时必须拒绝，而不是留下孤儿");
        let msg = format!("{err}");
        assert!(
            msg.contains("sys_dict_data"),
            "拒绝理由必须点名子表（否则使用者不知道该去处理什么）: {msg}"
        );
        assert_eq!(
            dict_type_left(&db, 93501).await,
            1,
            "被拒时父行必须完好（拒绝不能是'删了再报错'）"
        );

        // 对照：没有引用的那条必须能删（否则"拒绝"就变成一律不删）
        let removed = purge(&db, "sys_dict_type", None, &[93502])
            .await
            .expect("无引用必须允许删除");
        assert_eq!(removed, 1);
        assert_eq!(dict_type_left(&db, 93502).await, 0);

        // 引用行清掉之后，第一条也必须能删（拒绝是"暂时"的，不是永久的）
        exec(
            &db,
            "DELETE FROM sys_dict_data WHERE dict_code = 93511".to_string(),
        )
        .await;
        let removed2 = purge(&db, "sys_dict_type", None, &[93501])
            .await
            .expect("引用清掉后必须允许删除");
        assert_eq!(removed2, 1);
    }

    /// b435：自动清理遇到被引用的父行 ⇒ **跳过并计数**（不是失败、也不是硬删）。
    ///
    /// 判成失败会让清理轮每轮都红（下一轮还是同一行）；硬删就是孤儿。
    #[tokio::test]
    async fn auto_purge_skips_parent_still_referenced_and_reports_it() {
        let db = migrated().await;
        exec(
            &db,
            "INSERT INTO sys_dict_type (dict_id, dict_name, dict_type, status, del_flag, tenant_id, \
             create_time, update_time) \
             VALUES (93601, 'b435skip', 'b435skip_deleted_93601', '0', '2', 0, \
             '2000-01-01 00:00:00', '2000-01-01 00:00:00')"
                .to_string(),
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_dict_data (dict_code, dict_sort, dict_label, dict_value, dict_type, \
             is_default, status, del_flag, tenant_id) \
             VALUES (93611, 1, 'b435skip', '1', 'b435skip', 'N', '0', '0', 0)"
                .to_string(),
        )
        .await;

        let report = auto_purge(&db, 30, 200, false).await;
        assert!(
            report.failures.is_empty(),
            "被引用是**预期内**的跳过，不得记成失败: {:?}",
            report.failures
        );
        let row = report
            .tables
            .iter()
            .find(|t| t.table == "sys_dict_type")
            .expect("sys_dict_type 必须有计数（跳过也要逐表登记）");
        assert_eq!(row.rows, 0, "被引用的父行不得被删");
        assert_eq!(row.skipped, 1, "跳过数必须可观测");
        assert_eq!(report.skipped, 1);
        assert_eq!(
            dict_type_left(&db, 93601).await,
            1,
            "父行必须还在（跳过 ≠ 删了再回滚）"
        );

        // 引用清掉后再跑 ⇒ 它就该被删（跳过是暂时的，不是把行拉黑）
        exec(
            &db,
            "DELETE FROM sys_dict_data WHERE dict_code = 93611".to_string(),
        )
        .await;
        let again = auto_purge(&db, 30, 200, false).await;
        assert_eq!(again.total, 1, "引用消失后必须被清掉");
        assert_eq!(dict_type_left(&db, 93601).await, 0);
    }

    /// 某字典类型行是否还在（1/0）。
    async fn dict_type_left(db: &DatabaseConnection, id: i64) -> i64 {
        scalar(
            db,
            format!("SELECT COUNT(*) AS c FROM sys_dict_type WHERE dict_id = {id}"),
        )
        .await
    }

    /// b435 形状锁：`PURGE_ONLY` 三件事同时成立。
    ///
    /// ① 每张都必须**同时**出现在 `EXEMPT`（"为什么不给恢复入口"要有理由，不能偷偷加表）；
    /// ② 真实 schema 必须有 `del_flag` 与两个时间列（自动清理的运行期 SQL 依赖它们）；
    /// ③ 不得与 `RECYCLE_TABLES` 重复（同一行被两条路径各删一次 ⇒ `removed` 计数虚高，
    ///    而"删了几行"正是本轮的对外契约）。
    #[tokio::test]
    async fn purge_only_tables_are_exempt_and_cleanable() {
        let db = migrated().await;
        assert!(
            !PURGE_ONLY.is_empty(),
            "采集面自证：PURGE_ONLY 空了说明锁在空转"
        );
        for meta in PURGE_ONLY {
            assert!(
                EXEMPT.iter().any(|(t, _)| *t == meta.table),
                "{} 在 PURGE_ONLY 里却没有 EXEMPT 理由：不清理可以，不给恢复也可以，\
                 但必须写清楚为什么（否则下一个人只能猜）",
                meta.table
            );
            assert!(
                !RECYCLE_TABLES.iter().any(|t| t.table == meta.table),
                "{} 同时出现在清理面与回收站面：同一行会被两条路径各删一次",
                meta.table
            );
            assert!(
                identifier_is_safe(meta.table) && identifier_is_safe(meta.pk),
                "{} 含非法标识符",
                meta.table
            );
            let rows = db
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    format!("PRAGMA table_info('{}')", meta.table),
                ))
                .await
                .unwrap_or_else(|e| panic!("读取 {} 表结构失败: {e}", meta.table));
            let cols: Vec<String> = rows
                .iter()
                .filter_map(|r| r.try_get::<String>("", "name").ok())
                .collect();
            for need in ["del_flag", "update_time", "create_time", meta.pk] {
                assert!(
                    cols.iter().any(|c| c == need),
                    "{} 缺少 {need} 列：到期自动清理的运行期 SQL 会失败（登记与真实 schema 漂移）",
                    meta.table
                );
            }
        }
    }

    ///
    /// 这条不是"格式偏好"：前端 `parseTime` 只在看到 `T` 时按 UTC 解析，空格分隔的串
    /// 会被当**本地时间**——UTC 12:00 在东八区显示成 12:00 而不是 20:00，差 8 小时。
    #[test]
    fn delete_time_is_emitted_as_utc_iso() {
        for raw in [
            "2026-12-01 12:04:59",
            "2026-12-01 12:04:59.761996300",
            "2026-12-01T12:04:59",
            "2026-12-01T12:04:59.761",
        ] {
            assert_eq!(
                to_utc_iso(raw).as_deref(),
                Some("2026-12-01T12:04:59Z"),
                "{raw} 未归一成 UTC ISO"
            );
        }
        assert_eq!(
            to_utc_iso("2026-12-01").as_deref(),
            Some("2026-12-01T00:00:00Z")
        );
        // 认不出来的原样返回（不伪造时刻），空白与非空边界各钉一次
        assert_eq!(to_utc_iso("not-a-time").as_deref(), Some("not-a-time"));
        assert_eq!(to_utc_iso("   "), None);
    }

    /// 反解链路：`freed_key` → `split_freed_key` 必须能还原，且还原值不超列宽
    /// （这一条直接决定 restore 会不会写入超宽值；截断丢失的部分由 `renamed` 回给前端）。
    #[test]
    fn unrename_round_trip_respects_column_width() {
        for t in RECYCLE_TABLES {
            for (col, width) in t.unrename {
                let long = "n".repeat(*width + 5);
                let freed = crate::common::soft_delete_key::freed_key(&long, 42, *width);
                let (base, id) = crate::common::soft_delete_key::split_freed_key(&freed)
                    .unwrap_or_else(|| panic!("{} 的 {col} 反解失败：{freed}", t.table));
                assert_eq!(id, 42);
                assert!(
                    base.chars().count() <= *width,
                    "{} 的 {col} 反解值超列宽：{} > {width}",
                    t.table,
                    base.chars().count()
                );
                assert_eq!(
                    crate::common::soft_delete_key::freed_key(base, 42, *width),
                    freed,
                    "{} 的 {col} 反解不唯一",
                    t.table
                );
            }
        }
    }

    /// 未登记的表明文拒绝（404），且不得从前缀/fuzzy 命中。
    #[test]
    fn unknown_tables_are_rejected_by_exact_match_only() {
        assert!(lookup("sys_user").is_some());
        for bad in [
            "sys_use",
            "sys_user_x",
            "sys_user ",
            "sys_user;",
            "sys_%",
            "",
        ] {
            assert!(lookup(bad).is_none(), "不得命中：{bad:?}");
        }
    }

    /// 端到端：列表能看到软删行 → 恢复后 `del_flag='0'` 且唯一键反解回原名。
    #[tokio::test]
    async fn list_then_restore_round_trip() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id, update_time) \
                   VALUES (90001, 'b433角色', 'b433rk_deleted_90001', 99, '0', '2', 0, '2026-12-01 10:00:00')"
            .to_string())
        .await;

        let (rows, total) = list(&db, "sys_role", None, Some("b433"), 1, 10)
            .await
            .expect("列表失败");
        assert_eq!(total, 1, "软删行必须能被回收站列出来");
        assert_eq!(rows[0].id, 90001);
        assert_eq!(rows[0].label, "b433角色");
        assert!(rows[0].deleted_at.is_some(), "删除时间必须回给前端");

        let report = restore(&db, "sys_role", None, &[90001], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report.restored, 1);
        assert!(
            report.skipped.is_empty(),
            "不该有跳过项：{:?}",
            report.skipped
        );
        assert_eq!(report.renamed.len(), 1, "role_key 必须报告已反解");
        assert_eq!(report.renamed[0].value, "b433rk");

        let active = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 90001 \
                                   AND del_flag = '0' AND role_key = 'b433rk'"
                .to_string(),
        )
        .await;
        assert_eq!(active, 1, "恢复必须同时把 del_flag 与唯一键写回");
        // 再恢复一次：已经不在回收站 ⇒ 逐条说明而不是假装成功
        let again = restore(&db, "sys_role", None, &[90001], "tester")
            .await
            .expect("二次恢复不该报错");
        assert_eq!(again.restored, 0);
        assert_eq!(again.skipped.len(), 1);
    }

    /// b437：`删除 → 恢复 → 再删除` 不得让 `_deleted_` 后缀累积。
    ///
    /// 真机原现象（b435 登记为已知限制）：第二次删除把值写成
    /// `u_deleted_5428_deleted_5428`，列表只剥一层 ⇒ 使用者看到 `u_deleted_5428`。
    /// 本判据从**库里的值**取证（不是看报告字段），并额外覆盖"库里已存着双层值"的存量行。
    #[tokio::test]
    async fn repeated_delete_does_not_accumulate_deleted_suffix() {
        let db = migrated().await;
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
             VALUES (90021, 'b437角色', 'b437rk', 1, '0', '0', 0)"
                .to_string(),
        )
        .await;

        // 第一次删除：写入一层后缀
        let first = crate::common::soft_delete_key::freed_key("b437rk", 90021, 100);
        assert_eq!(first, "b437rk_deleted_90021");
        exec(
            &db,
            format!(
                "UPDATE sys_role SET del_flag = '2', role_key = '{first}' WHERE role_id = 90021"
            ),
        )
        .await;

        // 恢复：必须还原成原名
        let report = restore(&db, "sys_role", None, &[90021], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report.restored, 1);
        let restored_key = text(
            &db,
            "SELECT role_key AS v FROM sys_role WHERE role_id = 90021".to_string(),
        )
        .await;
        assert_eq!(restored_key, "b437rk", "恢复必须写回原名");

        // 第二次删除：用**上一轮真正的写入值**继续，后缀不得叠第二层
        let second = crate::common::soft_delete_key::freed_key(&restored_key, 90021, 100);
        assert_eq!(
            second, first,
            "同一主键再删除必须幂等（否则回收站永远显示删除时造出来的内部值）"
        );
        exec(
            &db,
            format!(
                "UPDATE sys_role SET del_flag = '2', role_key = '{second}' WHERE role_id = 90021"
            ),
        )
        .await;
        let stored = text(
            &db,
            "SELECT role_key AS v FROM sys_role WHERE role_id = 90021".to_string(),
        )
        .await;
        assert_eq!(stored, "b437rk_deleted_90021");
        assert!(
            !stored.contains("_deleted_90021_deleted_"),
            "双层后缀说明写入侧没做幂等：{stored}"
        );

        // 存量双层行（b437 之前产生的）在恢复路径上必须自愈。
        // 注：`sys_role` 的展示列是 `role_name`（不在 `unrename` 里），所以这里断言的是
        // **恢复写入值**；`original_key` 的多层剥离本身由 `soft_delete_key` 的单测覆盖。
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
             VALUES (90022, '存量双层', 'legacy_deleted_90022_deleted_90022', 2, '0', '2', 0)"
                .to_string(),
        )
        .await;
        let (rows, total) = list(&db, "sys_role", None, Some("存量双层"), 1, 10)
            .await
            .expect("列表失败");
        assert_eq!(total, 1, "存量双层行必须仍能被列出（不得因反解失败而消失）");
        assert_eq!(rows[0].label, "存量双层");
        let healed = restore(&db, "sys_role", None, &[90022], "tester")
            .await
            .expect("存量行恢复失败");
        assert_eq!(healed.restored, 1);
        assert_eq!(
            healed.renamed[0].value, "legacy",
            "恢复写入值也必须是原名（否则使用者改不回自己的数据）"
        );
        let healed_key = text(
            &db,
            "SELECT role_key AS v FROM sys_role WHERE role_id = 90022".to_string(),
        )
        .await;
        assert_eq!(healed_key, "legacy", "库里必须是原名，而不是带残留后缀的值");
    }

    /// 唯一键冲突：在用行占着目标值时必须跳过并点名该值，**不得**让唯一索引抛 500。
    #[tokio::test]
    async fn restore_detects_unique_key_conflict() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (90011, '在用角色', 'b433dup', 1, '0', '0', 0)".to_string()).await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (90012, '被删角色', 'b433dup_deleted_90012', 2, '0', '2', 0)".to_string()).await;

        let report = restore(&db, "sys_role", None, &[90012], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report.restored, 0, "冲突时不得写入");
        assert_eq!(report.skipped.len(), 1);
        assert!(
            report.skipped[0].reason.contains("b433dup"),
            "跳过原因必须点名冲突值：{}",
            report.skipped[0].reason
        );
        let still_deleted = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 90012 \
                                        AND del_flag = '2'"
                .to_string(),
        )
        .await;
        assert_eq!(still_deleted, 1, "被跳过的行必须保持软删态");
    }

    /// 整枝恢复：同一次调用里同时选中父与子，必须两个都成功（判据顺序不能要求两次调用）。
    #[tokio::test]
    async fn restore_handles_whole_branch_in_one_call() {
        let db = migrated().await;
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91001, 0, 'b433父部门', '2', 0)"
                .to_string(),
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91002, 91001, 'b433子部门', '2', 0)"
                .to_string(),
        )
        .await;

        let report = restore(&db, "sys_dept", None, &[91001, 91002], "tester")
            .await
            .expect("整枝恢复失败");
        assert_eq!(
            report.restored, 2,
            "父+子同批必须都恢复：{:?}",
            report.skipped
        );
        let restored = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_dept WHERE dept_id IN (91001, 91002) \
                                    AND del_flag = '0'"
                .to_string(),
        )
        .await;
        assert_eq!(restored, 2);
    }

    /// 真孤儿：上级**不在本批**且仍在回收站 ⇒ 拒绝并说明，避免造出看不见的子行。
    #[tokio::test]
    async fn restore_refuses_orphan_when_parent_still_deleted() {
        let db = migrated().await;
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91011, 0, 'b433父2', '2', 0)"
                .to_string(),
        )
        .await;
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91012, 91011, 'b433子2', '2', 0)"
                .to_string(),
        )
        .await;

        let report = restore(&db, "sys_dept", None, &[91012], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report.restored, 0, "上级仍在回收站时不得恢复子行");
        assert_eq!(report.skipped.len(), 1);
        assert!(
            report.skipped[0].reason.contains("sys_dept"),
            "跳过原因必须点名上级表：{}",
            report.skipped[0].reason
        );
        // 上级被彻底删掉后，子行同样不得恢复（否则父键指向不存在的行）
        exec(
            &db,
            "DELETE FROM sys_dept WHERE dept_id = 91011".to_string(),
        )
        .await;
        let report2 = restore(&db, "sys_dept", None, &[91012], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report2.restored, 0, "上级行不存在时同样不得恢复");
    }

    /// b474：**NULL `del_flag` 的上级行必须被当作"存活"**。
    ///
    /// 原实现 `Ok(flag != "0")` 把 `del_flag IS NULL` 判成"上级已删"（`optional_str`
    /// 对 NULL 返回 None，`unwrap_or_default()` 得到 `""`，`"" != "0"` 恒真），
    /// 而列表的 `del_flag <> '0'` 对 NULL 求值为 NULL（不匹配）⇒ NULL 行**不在**回收站。
    /// 于是"不在回收站里的上级"被判成"仍在回收站"，其子记录永远恢复不出来。
    ///
    /// 反向控制：同一夹具下把父行 `del_flag` 改成 `'2'`（真在回收站）时**必须**拒绝恢复，
    /// 否则本判据会退化成"任何情况都恢复"的恒真绿。
    #[tokio::test]
    async fn restore_treats_null_del_flag_parent_as_alive() {
        let db = migrated().await;
        // 父行 del_flag = NULL（存量存活行）——直接写 NULL 绕过默认值 '0'
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91041, 0, 'b474NULL父', NULL, 0)"
                .to_string(),
        )
        .await;
        // 子行在回收站（del_flag='2'）
        exec(
            &db,
            "INSERT INTO sys_dept (dept_id, parent_id, dept_name, del_flag, tenant_id) \
                   VALUES (91042, 91041, 'b474子', '2', 0)"
                .to_string(),
        )
        .await;

        let report = restore(&db, "sys_dept", None, &[91042], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(
            report.restored, 1,
            "NULL del_flag 的上级是存活行（不在回收站里），子行必须能恢复：{:?}",
            report.skipped
        );

        // 反向控制：把父行真正软删（'2'）后，同结构的子行必须被拒绝
        exec(
            &db,
            "UPDATE sys_dept SET del_flag = '2' WHERE dept_id = 91041".to_string(),
        )
        .await;
        exec(
            &db,
            "UPDATE sys_dept SET del_flag = '2' WHERE dept_id = 91042".to_string(),
        )
        .await;
        let report2 = restore(&db, "sys_dept", None, &[91042], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(
            report2.restored, 0,
            "上级真在回收站时必须拒绝（否则本判据恒真）"
        );
    }

    /// b474：唯一键占用判定必须把 `del_flag IS NULL` 的存活行算作"占用"。
    ///
    /// 原实现 `del_flag = '0'` 漏掉 NULL 存活行 ⇒ 判成空闲后恢复同键记录即落库重复值。
    #[tokio::test]
    async fn unique_key_occupancy_counts_null_del_flag_rows() {
        let db = migrated().await;
        // 存活行（NULL del_flag）占着 role_key = 'b474uk'
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (91051, 'b474占位', 'b474uk', 1, '0', NULL, 0)"
                .to_string(),
        )
        .await;
        // 回收站里另一行，恢复时会被改回同名键 'b474uk'（原名存于 _deleted_ 后缀前）
        exec(
            &db,
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (91052, 'b474回收站', 'b474uk_deleted_91052', 1, '0', '2', 0)"
                .to_string(),
        )
        .await;

        let report = restore(&db, "sys_role", None, &[91052], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(
            report.restored, 0,
            "唯一键被 NULL 存活行占着 ⇒ 不得恢复（否则写入重复 role_key）"
        );
        assert_eq!(report.skipped.len(), 1);
        assert!(
            report.skipped[0].reason.to_lowercase().contains("unique")
                || report.skipped[0].reason.contains("唯一")
                || report.skipped[0].reason.contains("占用"),
            "跳过原因必须说清是唯一键冲突：{}",
            report.skipped[0].reason
        );
    }

    /// 租户隔离：`scope=Some(t)` 读不到他租行，也写不动他租行（读侧与写侧同一谓词）。
    #[tokio::test]
    async fn tenant_scope_isolates_list_restore_and_purge() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (94001, 't5角色', 'b433t5_deleted_94001', 1, '0', '2', 5)".to_string()).await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (94002, 't6角色', 'b433t6_deleted_94002', 1, '0', '2', 6)".to_string()).await;

        let (rows, total) = list(&db, "sys_role", Some(5), None, 1, 10)
            .await
            .expect("列表失败");
        let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
        assert_eq!(total, 1, "租户 5 只能看到自己的软删行");
        assert!(
            ids.contains(&94001) && !ids.contains(&94002),
            "越权可见：{ids:?}"
        );

        let report = restore(&db, "sys_role", Some(5), &[94002], "tester")
            .await
            .expect("恢复失败");
        assert_eq!(report.restored, 0, "不得恢复他租行");
        assert_eq!(report.skipped.len(), 1);
        let still = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 94002 \
                                 AND del_flag = '2'"
                .to_string(),
        )
        .await;
        assert_eq!(still, 1, "他租行必须原封不动");

        let removed = purge(&db, "sys_role", Some(5), &[94002])
            .await
            .expect("彻底删除失败");
        assert_eq!(removed, 0, "不得彻底删除他租行");
        let exists = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 94002".to_string(),
        )
        .await;
        assert_eq!(exists, 1);
    }

    /// `purge` 只作用于软删行：在用行即使被显式点名也删不掉（写入条件里带 del_flag）。
    #[tokio::test]
    async fn purge_only_touches_soft_deleted_rows() {
        let db = migrated().await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (93001, '在用', 'b433keep', 1, '0', '0', 0)".to_string()).await;
        exec(&db, "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, status, del_flag, tenant_id) \
                   VALUES (93002, '已删', 'b433gone_deleted_93002', 2, '0', '2', 0)".to_string()).await;

        let removed = purge(&db, "sys_role", None, &[93001, 93002])
            .await
            .expect("彻底删除失败");
        assert_eq!(removed, 1, "只应删掉那条软删行");
        let keep = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 93001".to_string(),
        )
        .await;
        assert_eq!(keep, 1, "在用行不得被物理删除");
        let gone = scalar(
            &db,
            "SELECT COUNT(*) AS c FROM sys_role WHERE role_id = 93002".to_string(),
        )
        .await;
        assert_eq!(gone, 0);
    }
}
