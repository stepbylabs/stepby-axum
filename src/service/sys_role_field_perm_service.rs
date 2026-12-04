// stepby-axum/src/service/sys_role_field_perm_service.rs
//! 字段级权限 M2：角色字段级权限服务（三层开关判定链的**单一入口**）
//!
//! # 三层开关判定链（hidden_fields / 矩阵接口共用，顺序收敛）
//!
//! 1. **第一层 · 平台开关**：`sys_config.sys.fieldPerm.enabled`（governance::CONFIGS
//!    登记，Coverage::Locked 平台锁定）。热加载取值经 `SysConfigService`
//!    cache-aside 读取（改配置即时生效）。取值 != "true"（含配置行缺失）⇒ **明确关闭**，
//!    短路为裁剪空集合 / 矩阵接口 403；**权威存储读不出来 ⇒ 拒绝**，不得折成"关闭"——
//!    裁剪面上"关闭"的含义是"不隐藏任何字段"（b155 项 3，见 [`FieldPermSwitch`]）。
//!    **默认 'false' ⇒ 全系统关闭态零行为变化**。
//! 2. **第二层 · 套餐能力位**：`role.field_perm`（governance::FEATURES 登记，
//!    默认 off = 无此位即不可用）。平台操作者（tid==0，无套餐概念）跳过本层；
//!    租户操作者经 `tenant_features_conn`（平台天花板 ∩ 套餐覆盖）判定，
//!    明确 off ⇒ 同上关闭态；读不出来 ⇒ 同上拒绝。
//! 3. **第三层 · 角色授权**：`sys_role_field_perm` 行（hidden 语义）。operator
//!    所有角色的 hidden 行取**并集**（任一角色声明隐藏即隐藏）。
//!
//! # 管理员豁免
//!
//! operator 含超管（user_id==1 或拥有平台超管角色，即 `*:*:*` 的持有来源）⇒
//! hidden_fields **恒空**（管理员不受字段级权限限制，对齐 M1 脱敏的超管口径）。
//!
//! # 关闭态无行为变化（可证伪）
//!
//! 默认部署（config=false、能力位 off、矩阵无行）下 `hidden_fields` 恒返回空集合，
//! 列表 VO 字段全量——由 `tests::hidden_fields_disabled_has_zero_behavior_change`（裁剪链
//! 三层 + 列表 VO）与集成用例
//! `integration_tests::capability_features::test_ui_entry_flags_are_delivered_and_follow_capability`
//! （`getInfo` 的 `showFieldPerm=false`）锁死该契约。

use std::collections::HashSet;

use sea_orm::{DatabaseConnection, TransactionTrait};

use crate::common::constants::SUPER_ADMIN_USER_ID;
use crate::common::error::ServiceError;
use crate::common::features::{FEATURE_OFF, FeatureSet};
use crate::entity::sys_role::Model as SysRoleModel;
use crate::repository::sys_role::SysRoleRepository;
use crate::repository::sys_role_field_perm::SysRoleFieldPermRepository;
use crate::service::sys_config_service::SysConfigService;

/// 字段级权限白名单：(业务表标识, 可控字段清单)。
///
/// 结构支持扩展：新增受控表/字段只需在此追加（矩阵接口与裁剪判定均以本表为
/// 唯一事实源，未登记的 table_key / field_key 一律拒绝，fail-closed）。
/// 首期只开 user 域两字段（与 M1 脱敏字段对齐）。
pub const FIELD_PERM_TABLES: &[(&str, &[&str])] = &[("sys_user", &["phonenumber", "email"])];

/// 第一层平台开关的 `sys_config` 键（迁移侧同名常量见
/// `migration::m20261003_000005_role_field_perm::FIELD_PERM_ENABLED_CONFIG_KEY`）。
///
/// ⚠ "同源"在这里只覆盖**键名**：判定链的求值住在 `SysRoleFieldPermService::enablement`（私有项，
/// 不写文档链接——公有文档链到私有项只在 `--document-private-items` 下才解析，去掉就会断），
/// 而 `getInfo` 的 `showFieldPerm` 是它的**第二份实现**（折叠方向刻意相反，见那里的注释），
/// 按实登记为 N-155-A。常量化避免的是"两处把键名抄成不同字符串"，不是"两处判据一致"。
pub const FIELD_PERM_ENABLED_CONFIG_KEY: &str = "sys.fieldPerm.enabled";
/// 第二层租户能力位键（与 `governance::FEATURES` 登记项逐字一致；同上同源消费）
pub const FIELD_PERM_FEATURE_KEY: &str = "role.field_perm";

/// 开关链的**三态**结局：「关着」与「读不出来」必须是两个值。
///
/// 立项（b155 项 3）是这一族在同一个函数里的第二个断面：b144 A6 把第三、四层（角色行 /
/// 矩阵行）的读失败改成上抛，而第一、二层仍写作 `match … { Ok(Some(v)) => …, _ => false }`
/// ——`sys_config_service::get_config_value_by_key_cached` 的文档注释明确写着
/// "**`Err` 只剩『权威存储读不出来』这一种含义，调用方不得把它折成 `Ok(None)`**"。
///
/// 为什么折成 `false` 在这里是**缺陷**而不是"保守姿态"：`hidden_fields` 里 `false` 的下游
/// 语义是「返回空集合」= 不隐藏任何字段。一次 DB 抖动于是表现得像"这个人没有被隐藏的字段"，
/// 把管理员设为隐藏的手机号/身份证原样发给调用者——**「因为读不到所以空」与「本来就没有」
/// 必须是两种结局**（AGENTS 条目 65 / 69(a) 在**后端裁剪链**上的断面）。
///
/// `Unreadable` 带**层标识**：两层的动作方向不同（配置行缺失要去补种子，套餐能力集坏了要查
/// 租户数据），归因粒度也是判据的一部分（AGENTS 条目 71(f)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldPermSwitch {
    /// 两层都明确通过 ⇒ 裁剪生效
    On,
    /// 任一层明确不满足 ⇒ 关闭态（零行为变化 / 入口不下发）
    Off,
    /// 某一层的权威存储读不出来 ⇒ **不得**读成 `Off`
    Unreadable(&'static str),
}

/// 查白名单：返回业务表的受控字段清单（未登记的 table_key 返回 None）
pub fn field_perm_whitelist(table_key: &str) -> Option<&'static [&'static str]> {
    FIELD_PERM_TABLES
        .iter()
        .find(|(t, _)| *t == table_key)
        .map(|(_, fields)| *fields)
}

/// 字段级权限矩阵项（矩阵接口的行结构：白名单字段 + hidden 态）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FieldPermItem {
    /// 字段标识（白名单内）
    pub field_key: String,
    /// 是否对该角色隐藏
    pub hidden: bool,
}

/// 矩阵保存请求体（全量覆盖式：hiddenFields 即该角色在该表下的完整 hidden 清单）
#[derive(Debug, Clone, serde::Deserialize, garde::Validate, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FieldPermSaveDto {
    /// hidden 字段清单（全量覆盖；只接受白名单字段）
    #[serde(default)]
    #[garde(skip)]
    pub hidden_fields: Vec<String>,
}

/// 角色字段级权限服务
#[derive(Clone)]
pub struct SysRoleFieldPermService {
    db: DatabaseConnection,
    perm_repo: SysRoleFieldPermRepository,
    role_repo: SysRoleRepository,
    config_service: SysConfigService,
    /// 共享态存储（b338：RBAC 关联写闸 `rbac_bind_key`）
    store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
}

impl SysRoleFieldPermService {
    pub fn new(
        db: DatabaseConnection,
        config_service: SysConfigService,
        store: std::sync::Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self {
            perm_repo: SysRoleFieldPermRepository::new(db.clone()),
            role_repo: SysRoleRepository::new(db.clone()),
            config_service,
            store,
            db,
        }
    }

    // ==================== 开关判定链（三层收敛，单一入口） ====================

    /// 第一层：平台开关。`Ok(false)` = **明确**关闭（配置行缺失，或值不是 `true`）；
    /// `Err` = 权威存储读不出来。
    ///
    /// 旧形状 `match … { Ok(Some(v)) => …, _ => false }` 把这两支折成一支，违反
    /// `SysConfigService::get_config_value_by_key_cached` 自己写下的调用方契约。
    async fn platform_switch(&self) -> Result<bool, ServiceError> {
        let stored = self
            .config_service
            .get_config_value_by_key_cached(FIELD_PERM_ENABLED_CONFIG_KEY, None)
            .await?;
        Ok(stored
            .as_deref()
            .is_some_and(|val| val.trim().eq_ignore_ascii_case("true")))
    }

    /// 第二层：套餐能力位。`Ok(false)` = 明确 `off`；`Err` = 能力集读不出来。
    ///
    /// 平台操作者（tid==0，无套餐概念）恒可用（由第一层平台开关统一管平台侧姿态）。
    /// 旧注释写"查询失败 ⇒ 不可用（fail-closed）"——**在裁剪面上「不可用」= 「不裁剪」=
    /// 放开隐藏字段**，那句注释与事实相反（本仓抓到"注释与实现相反"的又一处）；现在
    /// 失败一律上抛，由两个消费者各按自己的方向裁决。
    async fn tenant_capable(&self, operator_tid: i64) -> Result<bool, ServiceError> {
        if operator_tid == 0 {
            return Ok(true);
        }
        let features: FeatureSet = crate::service::sys_tenant_service::tenant_features_conn(
            &self.db,
            operator_tid,
        )
        .await
        .map_err(|e| {
            tracing::warn!(
                tenant_id = operator_tid,
                error = %e,
                "字段级权限能力位判定：租户能力集读不出来（不得折成「不可用」——裁剪面上那一支的含义是放开隐藏字段）"
            );
            ServiceError::internal(&crate::tr!("error.common.db_failed"))
        })?;
        Ok(features.mode(FIELD_PERM_FEATURE_KEY) != FEATURE_OFF)
    }

    /// 开关链的**唯一求值**（两层短路顺序不变：第一层明确关闭时不去读第二层，
    /// 关闭态因此仍然只发生一次配置读）。
    ///
    /// 任一层读不出来 ⇒ `Unreadable(那一层的标识)`；**不得**折算成 `Off`，也不得折成
    /// 一个不带标识的"未知"（两层的补救动作方向相反：查 `sys_config` 行 vs 查租户套餐）。
    pub(crate) async fn enablement(&self, operator_tid: i64) -> FieldPermSwitch {
        match self.platform_switch().await {
            Ok(false) => return FieldPermSwitch::Off,
            Err(_) => return FieldPermSwitch::Unreadable(FIELD_PERM_ENABLED_CONFIG_KEY),
            Ok(true) => {}
        }
        match self.tenant_capable(operator_tid).await {
            Ok(false) => FieldPermSwitch::Off,
            Ok(true) => FieldPermSwitch::On,
            Err(_) => FieldPermSwitch::Unreadable(FIELD_PERM_FEATURE_KEY),
        }
    }

    /// 开关链前置校验（矩阵读写接口共用）。
    ///
    /// 三种结局三种话：`On` 放行 / `Off` ⇒ 403（功能未开通，前端隐藏入口）/
    /// `Unreadable` ⇒ 500 ——把服务故障说成"功能未开通"，用户会去提工单要求开启一个
    /// 本来已经开启的功能（AGENTS 条目 68(f)：读失败不得折算成"能力位关闭"）。
    async fn ensure_enabled(&self, operator_tid: i64) -> Result<(), ServiceError> {
        match self.enablement(operator_tid).await {
            FieldPermSwitch::On => Ok(()),
            FieldPermSwitch::Off => Err(ServiceError::forbidden(&crate::tr!(
                "error.fieldperm.disabled"
            ))),
            FieldPermSwitch::Unreadable(layer) => {
                tracing::warn!(
                    layer,
                    "字段级权限开关链未能判定：权威存储读不出来（拒绝，不说成功也不说未开通）"
                );
                Err(ServiceError::internal(&crate::tr!("error.common.internal")))
            }
        }
    }

    // ==================== 裁剪判定单一入口 ====================

    /// **裁剪判定单一入口**：operator 查看业务表 `table_key` 时应隐藏的字段集合。
    ///
    /// 判定链（**明确**不满足 ⇒ `Ok(空集合)` = 无裁剪 = 关闭态零行为变化）：
    /// 1. table_key 必须在白名单内（未登记表不裁剪）；
    /// 2. 第一层平台开关必须开启（热加载）；
    /// 3. 第二层套餐能力位（租户操作者）必须可用；
    /// 4. operator 含超管 ⇒ 恒空（管理员不受限）；
    /// 5. operator 全部角色的 hidden 行并集。
    ///
    /// `Err` 在**判定所依赖的任一存储读不出来**时发生：开关链两层（b155 项 3 补）+ 角色行 /
    /// 矩阵行（b144 A6 补）。旧实现把这四类失败都折成空集合并把日志写成"fail-closed 返回
    /// 空集合"——**注释与事实相反**：空集合是"什么都不隐藏"，即 fail-**open**，正是这个特性
    /// 会把管理员设为隐藏的手机号/身份证在一次 DB 抖动里原样发给调用者（本仓抓到"注释与
    /// 实现相反"的一处，前几处见 AGENTS 测试门禁 ㉒/㉟ 与台账 b140）。
    ///
    /// 为什么改成拒绝**不新增失败面**：判定与紧随其后的列表读的是同一个连接池，
    /// 存储真故障时那次列表读同样会失败；区别只在于"失败时说了什么"——
    /// 旧形状说的是"给你看全部"，新形状说的是"这次没读出来"。
    ///
    /// `operator_user_id = None` 仍返回 `Ok(空集合)` 并打 warn：那不是存储故障，而是
    /// 内部调用路径没有操作者上下文（无法判定管理员豁免）；裁剪的"误伤"是把别人的
    /// 数据字段整个抹掉，破坏性大于暴露性，故这一支保持保守不裁剪。
    pub async fn hidden_fields(
        &self,
        operator_user_id: Option<i64>,
        operator_tid: i64,
        table_key: &str,
    ) -> Result<HashSet<String>, ServiceError> {
        // 0) 白名单外不裁剪
        if field_perm_whitelist(table_key).is_none() {
            return Ok(HashSet::new());
        }
        let Some(op_uid) = operator_user_id else {
            tracing::warn!(
                table_key = %table_key,
                "字段级权限裁剪：无操作者上下文，保守不裁剪（返回空集合）"
            );
            return Ok(HashSet::new());
        };

        // 1+2) 开关链（唯一求值）：明确关闭 ⇒ 短路（关闭态零行为变化）；
        //      读不出来 ⇒ 拒绝。这一支的方向与 ensure_enabled 相反是**刻意的**：
        //      这里的"不裁剪"是「把隐藏字段原样发出去」，而那里的"不裁剪"是「功能没开」。
        match self.enablement(operator_tid).await {
            FieldPermSwitch::On => {}
            FieldPermSwitch::Off => return Ok(HashSet::new()),
            FieldPermSwitch::Unreadable(layer) => {
                tracing::warn!(
                    layer,
                    operator_user_id = op_uid,
                    table_key = %table_key,
                    "字段级权限裁剪：开关链读不出来，拒绝响应（不放开隐藏字段）"
                );
                return Err(ServiceError::internal(&crate::tr!(
                    "error.common.db_failed"
                )));
            }
        }
        // 3) 管理员豁免：超管（user_id==1 或平台超管角色 = *:*:* 持有来源）恒不受限
        let roles: Vec<SysRoleModel> =
            self.role_repo.find_by_user_id(op_uid).await.map_err(|e| {
                tracing::error!(
                    operator_user_id = op_uid,
                    error = %e,
                    "字段级权限裁剪：查询 operator 角色失败（拒绝响应，不放开隐藏字段）"
                );
                ServiceError::internal(&crate::tr!("error.common.db_failed"))
            })?;
        if op_uid == SUPER_ADMIN_USER_ID || roles.iter().any(|r| r.is_platform_super_admin()) {
            return Ok(HashSet::new());
        }
        // 4) 第三层：角色授权行并集
        let role_ids: Vec<i64> = roles.iter().map(|r| r.role_id).collect();
        let fields = self
            .perm_repo
            .hidden_fields_by_roles(&role_ids, table_key)
            .await
            .map_err(|e| {
                tracing::error!(
                    operator_user_id = op_uid,
                    table_key = %table_key,
                    error = %e,
                    "字段级权限裁剪：查询矩阵行失败（拒绝响应，不放开隐藏字段）"
                );
                ServiceError::internal(&crate::tr!("error.common.db_failed"))
            })?;
        Ok(fields.into_iter().collect())
    }

    // ==================== 矩阵读写接口（服务层） ====================

    /// 校验目标角色存在且属当前操作者租户（安全审查轮 1 修复：矩阵读写此前未校验
    /// role_id 归属，租户管理员可枚举自增 role_id 跨租户读写他租户角色的字段配置）。
    /// 404 语义（不区分不存在/越权，防 role_id 探测）；平台操作者（tid=0）恒放行。
    /// 角色必须存在、未软删，且归属操作者可见租户
    ///
    /// b284：原实现用 `find_by_id`（不过滤 `del_flag`）⇒ 给**已删除角色**保存字段权限矩阵
    /// 照样成功：绑定写进 `sys_role_field_perm`，而角色在管理端已不可见（读侧按 del_flag
    /// 过滤），配置成了一条"看不见也删不掉"的残留；角色行若被复活/主键复用，隐藏字段会
    /// 意外生效。与 `SysRoleRepository::find_by_ids` 共用同一软删判据（单一事实源）。
    async fn ensure_role_tenant_allowed(
        &self,
        role_id: i64,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        let role = self
            .role_repo
            .find_by_ids(&[role_id])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.common.not_found")))?;
        if !crate::common::tenant::tenant_allowed(operator_tid, role.tenant_id) {
            return Err(ServiceError::not_found(&crate::tr!(
                "error.common.not_found"
            )));
        }
        Ok(())
    }

    /// 查询角色在某业务表下的字段权限矩阵：**全白名单字段** + hidden 态。
    ///
    /// 开关链未开启（第一层/第二层任一不满足）⇒ 拒绝（错误码 + i18n key，
    /// 前端隐藏入口由接口数据驱动）；table_key 未登记 ⇒ bad_request。
    pub async fn get_matrix(
        &self,
        role_id: i64,
        operator_tid: i64,
        table_key: &str,
    ) -> Result<Vec<FieldPermItem>, ServiceError> {
        // table_key 合法性先于开关校验：不存在的表没有"拒绝查看"的语义必要
        let fields = field_perm_whitelist(table_key)
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.common.invalid_param")))?;
        // 顺序契约：开关链校验（403）先于角色归属（404）——能力位缺失时
        // 功能未开通，须先 403 短路，不得被资源 404 抢先（契约测试
        // tenant_without_capability_is_blocked 锁死该顺序）
        self.ensure_enabled(operator_tid).await?;
        self.ensure_role_tenant_allowed(role_id, operator_tid)
            .await?;

        let hidden_rows = self
            .perm_repo
            .find_by_role_and_table(role_id, table_key)
            .await?;
        let hidden_set: HashSet<String> = hidden_rows.into_iter().map(|r| r.field_key).collect();
        Ok(fields
            .iter()
            .map(|f| FieldPermItem {
                field_key: (*f).to_string(),
                hidden: hidden_set.contains(*f),
            })
            .collect())
    }

    /// 全量覆盖式保存角色在某业务表下的 hidden 字段清单。
    ///
    /// - 开关链校验同 get_matrix（关闭态拒绝写，fail-safe：不产生"关了还能配"的悬空配置）；
    /// - table_key / field_key 均按白名单校验，未登记项拒绝（防呆，避免写入永远不生效的行）；
    /// - 重复值去重后交 repository 事务覆盖（UNIQUE 约束 + 冲突忽略保证幂等重放）。
    pub async fn save_matrix(
        &self,
        role_id: i64,
        operator_tid: i64,
        operator_user_id: Option<i64>,
        table_key: &str,
        dto: FieldPermSaveDto,
    ) -> Result<(), ServiceError> {
        let fields = field_perm_whitelist(table_key)
            .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.common.invalid_param")))?;
        // b338：字段权限属于「角色/菜单」的子关联，与 `delete_role` / `delete_menu` 共用一把闸。
        // 抢闸早于角色归属校验——那是"父行还存在吗"的读，闸外读到已删角色等于没保护。
        let _rbac_guard = crate::common::write_guard::acquire_rbac_bind(&self.store).await?;
        // 顺序契约同 get_matrix：开关链 403 先行，角色归属 404 在后
        self.ensure_enabled(operator_tid).await?;
        self.ensure_role_tenant_allowed(role_id, operator_tid)
            .await?;

        // 白名单过滤 + 去重（保持请求顺序；重复项幂等合并）
        let mut seen = HashSet::new();
        let mut hidden: Vec<String> = Vec::new();
        for f in &dto.hidden_fields {
            if fields.contains(&f.as_str()) && seen.insert(f.clone()) {
                hidden.push(f.clone());
            }
        }
        // b469：字段权限是**脱敏策略的唯一落点**——`hidden_fields` 决定这个角色
        // 看不看得见手机号/身份证/薪资。整表替换（先删后建）没有"行级 diff"，
        // 所以审计记的是**一次替换的前后集合**：before = 事务内先读，after = 写入后重读。
        // 这样「谁把某个字段从隐藏改成可见」答得出来。
        let txn = self.perm_repo.db().begin().await?;
        let before = self
            .perm_repo
            .find_hidden_fields_conn(&txn, role_id, table_key)
            .await?;
        self.perm_repo
            .replace_role_fields_txn(&txn, role_id, table_key, &hidden)
            .await?;
        let after = self
            .perm_repo
            .find_hidden_fields_conn(&txn, role_id, table_key)
            .await?;
        // 只在**实际变化**时留痕：同值重复保存不留痕。否则每次点保存都产一条空记录，
        // 噪声比缺失更难排障（b462 已立过这条口径）。
        if before != after {
            let operator = crate::service::sys_audit_change_service::resolve_operator(
                &txn,
                operator_user_id,
                None,
            )
            .await;
            crate::service::sys_audit_change_service::record_change(
                &txn,
                "sys_role_field_perm",
                &format!("{role_id}:{table_key}"),
                crate::service::sys_audit_change_service::ACTION_UPDATE,
                Some(serde_json::json!({
                    "roleId": role_id,
                    "tableKey": table_key,
                    "hiddenFields": before,
                })),
                Some(serde_json::json!({
                    "roleId": role_id,
                    "tableKey": table_key,
                    "hiddenFields": after,
                })),
                operator,
            )
            .await?;
        }
        txn.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::sys_user_service::{
        apply_field_perm_and_mask, hidden_field_set_to_omit_columns,
    };
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, EntityTrait, Statement};

    /// b144 A6（形状锁）：`hidden_fields` 的两个存储读点必须**上抛**，不得折成空集合。
    ///
    /// 为什么单独钉这一条：判定链上还有四处"合法的空集合"（白名单外 / 无上下文 /
    /// 平台开关关 / 能力位关），它们与"读不出来"在返回形状上完全相同。把后者折进前者
    /// 就是让一次 DB 抖动表现得像"这个用户没有被隐藏任何字段"。所以判据钉的是
    /// **形状**（`Result` + 两处 `map_err` 上抛 + 注释不得再自称 fail-closed），
    /// 而不是某个用例的输出集合——用例只证一次，形状锁证每一次。
    #[test]
    fn hidden_fields_shape_never_folds_storage_failure_into_no_trimming() {
        use crate::common::prod_scan::{Scan, prod_file};
        let text = prod_file(
            "src/service/sys_role_field_perm_service.rs",
            &Scan::default(),
        )
        .text();

        // 1) 判定入口必须是 Result（返回裸集合就没有"读不出来"这一档）
        assert_eq!(
            text.matches("-> Result<HashSet<String>, ServiceError> {")
                .count(),
            1,
            "裁剪判定必须返回 Result，且只有这一处该形状"
        );
        // 2) 两个存储读点都必须经 map_err 上抛（角色行 / 矩阵行）
        assert_eq!(
            text.matches("find_by_user_id(op_uid)").count(),
            1,
            "operator 角色读点只能有一处"
        );
        assert_eq!(
            text.matches("hidden_fields_by_roles(&role_ids, table_key)")
                .count(),
            1,
            "矩阵行读点只能有一处"
        );
        let raises = text
            .split("map_err(|e| {")
            .skip(1)
            .filter(|w| {
                w.chars()
                    .take(400)
                    .collect::<String>()
                    .contains("不放开隐藏字段")
            })
            .count();
        assert_eq!(
            raises, 2,
            "两处读失败都必须留 error 级痕并上抛，实际 {raises}"
        );

        // 3) "fail-closed 返回空集合"这句自相矛盾的注释必须绝迹（注释与事实相反是本仓第四次）
        assert_eq!(
            text.matches("fail-closed 返回空集合").count(),
            0,
            "空集合 = 不裁剪 = fail-open，注释不得再把它写成 fail-closed"
        );

        // 4) 活性正控：把形状改回缺陷（裸集合 + 折空）必须被 1) 抓到
        let defective = "pub async fn hidden_fields(&self) -> HashSet<String> { HashSet::new() }";
        assert_eq!(
            defective
                .matches("-> Result<HashSet<String>, ServiceError> {")
                .count(),
            0,
            "探针形状确实不带 Result（否则第 1 条是虚锁）"
        );
    }

    /// b155 项 3（形状锁）：开关链两层**不得**把「读不出来」折成「关闭」。
    ///
    /// 为什么行为用例之外还要一把锁：用例只证这一次夹具的结局，而"具体臂 + 一支兜底"这种
    /// 折叠是**新增分支时最容易顺手写回的**形状——b155 立项的成因正是 b144 修了第三、四层
    /// 而把第一、二层留在旧形状里。锁按**函数体区间**取（AGENTS 条目 66(c)/77：按"处"计
    /// 就要给每一处身份，全文计数会把别处的合法形状算进来），读的是 `prod_file` 的
    /// **生产视图**（注释折白、`#[cfg(test)]` 剔除 ⇒ 反向 needle 不会在本文件自己的
    /// 注释或用例里自证，㉔）。
    #[test]
    fn enablement_chain_never_folds_read_failure_into_off() {
        use crate::common::prod_scan::{Scan, fn_body, prod_file};
        let text = prod_file(
            "src/service/sys_role_field_perm_service.rs",
            &Scan::default(),
        )
        .text();

        let body = |sig: &str| -> String {
            fn_body(&text, sig)
                .unwrap_or_else(|| panic!("取不到函数体 ⇒ 签名已改名或形状坏了：{sig}"))
        };

        let platform = body("async fn platform_switch(&self) -> Result<bool, ServiceError>");
        let capable =
            body("async fn tenant_capable(&self, operator_tid: i64) -> Result<bool, ServiceError>");
        let judge =
            body("pub(crate) async fn enablement(&self, operator_tid: i64) -> FieldPermSwitch");
        let gate =
            body("async fn ensure_enabled(&self, operator_tid: i64) -> Result<(), ServiceError>");
        let hidden = body("pub async fn hidden_fields(");

        // 1) 两层的读失败都必须交出去：第一层走 `?`，第二层走 map_err（带留痕）
        assert!(
            platform
                .contains("get_config_value_by_key_cached(FIELD_PERM_ENABLED_CONFIG_KEY, None)"),
            "第一层必须读治理锁定键本身，不得另抄一份键名字符串"
        );
        assert!(
            platform.contains(".await?;"),
            "第一层必须把 Err 原样交出（返回布尔而不返回 Result 就没有「读不出来」这一档）"
        );
        assert!(
            capable.contains("tenant_features_conn(") && capable.contains("map_err"),
            "第二层必须经单一能力集入口，且失败要留痕后上抛"
        );

        // 2) 反向：三处求值体内都不得出现"把一次读失败折算成一个布尔"的兜底臂
        for (name, view) in [
            ("platform_switch", &platform),
            ("tenant_capable", &capable),
            ("enablement", &judge),
        ] {
            assert!(
                !view.contains("_ => false") && !view.contains(".ok()"),
                "{name} 体内出现了把读失败折成布尔的兜底形状（缺陷形状本身，勿放宽本条）"
            );
        }

        // 3) 三态各有裁决，且**两个消费者各写一支**：计数为 2 而不是"出现过一次"
        assert_eq!(
            text.matches("FieldPermSwitch::Unreadable(layer) =>")
                .count(),
            2,
            "矩阵接口与裁剪入口都必须自带 Unreadable 分支（少一支 = 某一侧又被折回关闭态）"
        );
        assert!(
            judge.contains("Unreadable(FIELD_PERM_ENABLED_CONFIG_KEY)")
                && judge.contains("Unreadable(FIELD_PERM_FEATURE_KEY)"),
            "两层必须各自给出层标识（补救动作方向相反，归因粒度也是判据的一部分）"
        );
        assert!(
            gate.contains("Err(ServiceError::internal("),
            "矩阵接口的 Unreadable 必须是 500 而不是 403"
        );
        assert!(
            hidden.contains("FieldPermSwitch::Off => return Ok(HashSet::new())")
                && hidden.contains("FieldPermSwitch::Unreadable(layer) =>"),
            "裁剪入口必须把「明确关闭」与「读不出来」分成两支"
        );

        // 4) 活性正控：缺陷形状（改造前的两层 match）必须被第 2 条的 needle 抓到，
        //    否则 2) 是一条永远打不中的虚锁（AGENTS ⑥）。
        let defective = "match read.await { Ok(Some(v)) => v == \"true\", _ => false }";
        assert!(
            defective.contains("_ => false"),
            "探针确实带兜底臂（第 2 条不是虚锁）"
        );
    }
    use std::sync::Arc;

    use crate::entity::sys_role::{ActiveModel as RoleActiveModel, Entity as SysRole};
    use crate::entity::sys_user::{ActiveModel as UserActiveModel, Entity as SysUser};
    use crate::entity::sys_user_role::{ActiveModel as UserRoleActiveModel, Entity as SysUserRole};
    use crate::repository::sys_role_field_perm::SysRoleFieldPermRepository;
    use crate::repository::test_support::migrated_db;
    use crate::service::sys_config_service::SysConfigService;
    use crate::service::sys_user_service::SysUserService;
    use crate::shared_store::LocalStore;

    /// 隔离测试库（全量迁移建表）+ 字段级权限 M2 兜底
    ///（sys_role_field_perm 表 / sys.fieldPerm.enabled 种子行；幂等，可重复调用）
    async fn test_db() -> DatabaseConnection {
        let db = migrated_db().await.unwrap();
        crate::initialize::ensure_role_field_perm_tables(&db)
            .await
            .unwrap();
        db
    }

    /// 每次新建独立 `LocalStore`。
    ///
    /// ⚠ 它**不**自带内存缓存（`LocalStore` 只有 `db` 一个字段），cache-aside 的缓存行住在
    /// 同一座库的 `sys_shared_kv` 里。所以"新实例 ⇒ 读到新值"只在**这座库还没被读过**时成立
    /// （测试库每例新建 ⇒ 本文件既有用例都成立）；一个用例里先读过、再改配置，第二次读
    /// 仍会命中旧缓存。要打断权威存储请一并清缓存，见 [`break_authority`]。
    fn make_service(db: &DatabaseConnection) -> SysRoleFieldPermService {
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        SysRoleFieldPermService::new(
            db.clone(),
            SysConfigService::new(db.clone(), store.clone()),
            store,
        )
    }

    /// 修改第一层平台开关（测试专用：直接改 DB 行，新 service 实例读到新值）
    async fn set_config_enabled(db: &DatabaseConnection, on: bool) {
        let val = if on { "true" } else { "false" };
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "UPDATE sys_config SET config_value='{val}' WHERE config_key='sys.fieldPerm.enabled'"
            ),
        ))
        .await
        .unwrap();
    }

    /// 直接插入一条矩阵 hidden 行（跳过服务层开关校验，用于构造第三层角色授权态）
    async fn insert_hidden_row(db: &DatabaseConnection, role_id: i64, field: &str) {
        let repo = SysRoleFieldPermRepository::new(db.clone());
        repo.replace_role_fields(role_id, "sys_user", &[field.to_string()])
            .await
            .unwrap();
    }

    /// 构造普通角色（data_scope=1 全部数据，避免 get_user_page 数据范围收窄干扰）
    async fn insert_role(db: &DatabaseConnection, role_id: i64, is_system: bool) {
        SysRole::insert(RoleActiveModel {
            role_id: sea_orm::Set(role_id),
            tenant_id: sea_orm::Set(0),
            role_name: sea_orm::Set(format!("测试角色{role_id}")),
            role_key: sea_orm::Set(format!("role{role_id}")),
            role_sort: sea_orm::Set(1),
            status: sea_orm::Set("0".to_string()),
            data_scope: sea_orm::Set(Some("1".to_string())),
            is_system: sea_orm::Set(is_system),
            del_flag: sea_orm::Set(Some("0".to_string())),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
    }

    /// 绑定 user → role（sys_user_role 仅 user_id/role_id/source 三列，全量指定）
    ///
    /// ⚠ 绑定之前**必须先 `insert_user`**：`sys_user_role` 是无 `tenant_id` 的关联表，
    /// 角色侧的租户一致性要拿「用户行自己的 `tenant_id`」比出来（b153 项 1，
    /// `SysRoleRepository::find_by_user_id`）。用户行不存在时读侧一律 fail-closed 返回空
    /// 角色集 ⇒ 只 bind 不 insert 的夹具会让「取到哪些角色」这条链**结构上没有生效路径**，
    /// 而它恰好会让"hidden 为空"那类断言空跑恒绿（AGENTS ㉓：夹具形状必须等于生产码
    /// 真实产出的形状——真实操作者永远来自一条有 `sys_user` 行的登录态）。
    async fn bind_user_role(db: &DatabaseConnection, user_id: i64, role_id: i64) {
        SysUserRole::insert(UserRoleActiveModel {
            user_id: sea_orm::Set(user_id),
            role_id: sea_orm::Set(role_id),
            source: sea_orm::Set("test".to_string()),
        })
        .exec(db)
        .await
        .unwrap();
    }

    /// 构造带手机号/邮箱的普通用户
    ///
    /// `tenant_id` 不设 ⇒ 走库默认 **0（平台）**，与本文件 `insert_role` 的
    /// `tenant_id: Set(0)` 同侧 ⇒ 租户一致性谓词放行，角色/菜单链照常解析。
    async fn insert_user(db: &DatabaseConnection, user_id: i64) {
        SysUser::insert(UserActiveModel {
            user_id: sea_orm::Set(user_id),
            user_name: sea_orm::Set(format!("u{user_id}")),
            nick_name: sea_orm::Set(format!("用户{user_id}")),
            phonenumber: sea_orm::Set(Some("13800000001".to_string())),
            email: sea_orm::Set(Some("u@example.com".to_string())),
            status: sea_orm::Set(Some("0".to_string())),
            del_flag: sea_orm::Set(Some("0".to_string())),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
    }

    fn empty_hidden() -> HashSet<String> {
        HashSet::new()
    }

    // ==================== 关闭态无行为变化（可证伪核心） ====================

    /// **可证伪回归锁**：默认部署（config='false'）下，
    /// ① 矩阵行存在 → hidden_fields 仍恒空（第一层短路）；
    /// ② 白名单外表恒空；
    /// ③ 无操作者上下文恒空；
    /// ④ 矩阵读写接口拒绝（fail-safe：关闭态不给"能配但不生效"的悬空面）；
    /// ⑤ 列表 VO 字段全量（phonenumber/email 原值保留）。
    #[tokio::test]
    async fn hidden_fields_disabled_has_zero_behavior_change() {
        let db = test_db().await;
        // 第三层先就位：角色 99 对 sys_user 隐藏 phonenumber（若开关链失效，这里会泄漏）
        insert_role(&db, 99, false).await;
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        insert_hidden_row(&db, 99, "phonenumber").await;

        // config 保持种子默认 'false' = 关闭态
        let svc = make_service(&db);
        // 关闭态必须是 **Off**（读到了、值不是 true），不能是 Unreadable：
        // 默认部署若被判成"读不出来"，本批的三态就把零行为变化变成了全站 500。
        assert_eq!(
            svc.enablement(0).await,
            FieldPermSwitch::Off,
            "默认种子（config='false'）必须判明确关闭"
        );

        // ① 关闭态：hidden 恒空
        assert!(
            svc.hidden_fields(Some(55), 0, "sys_user")
                .await
                .unwrap()
                .is_empty(),
            "关闭态下 hidden_fields 必须恒空（第一层平台开关短路），否则默认部署行为变化"
        );
        // ② 白名单外表恒空（即便开关开启，未登记表也不裁剪）
        assert!(
            svc.hidden_fields(Some(55), 0, "sys_dict")
                .await
                .unwrap()
                .is_empty()
        );
        // ③ 无操作者上下文恒空（保守不裁剪）
        assert!(
            svc.hidden_fields(None, 0, "sys_user")
                .await
                .unwrap()
                .is_empty()
        );

        // ④ 矩阵读写接口拒绝（明确 i18n 错误）
        let read_err = svc.get_matrix(99, 0, "sys_user").await.unwrap_err();
        assert_eq!(read_err.code, 403, "关闭态矩阵读必须 403");
        let write_err = svc
            .save_matrix(
                99,
                0,
                None,
                "sys_user",
                FieldPermSaveDto {
                    hidden_fields: vec!["phonenumber".to_string()],
                },
            )
            .await
            .unwrap_err();
        assert_eq!(write_err.code, 403, "关闭态矩阵写必须 403");

        // ⑤ 列表 VO 字段全量：关闭态 + 空隐藏集合 → phonenumber/email 原值保留
        let user_service = {
            let store: Arc<dyn crate::shared_store::SharedStore> =
                Arc::new(LocalStore::new(db.clone()));
            SysUserService::new(db.clone(), store)
        };
        let query: crate::service::sys_user_service::UserQueryDto =
            serde_json::from_value(serde_json::json!({"pageNum": 1, "pageSize": 10})).unwrap();
        let (vos, total) = user_service
            .get_user_page(query, Some(55), None, &empty_hidden())
            .await
            .unwrap();
        assert!(total >= 1, "应至少包含 1 个未删除测试用户");
        // 定位测试用户行（种子库还有 admin 等存量用户，不能按行序断言）
        let me = vos.iter().find(|v| v.user.user_id == 55).unwrap();
        assert_eq!(
            me.user.phonenumber.as_deref(),
            Some("13800000001"),
            "关闭态列表 VO 的 phonenumber 必须全量保留（零行为变化）"
        );
        assert_eq!(
            me.user.email.as_deref(),
            Some("u@example.com"),
            "关闭态列表 VO 的 email 必须全量保留（零行为变化）"
        );
    }

    /// 仓库层关闭态等价锁：omit 空切片走全列 SELECT，行数据完整
    #[tokio::test]
    async fn repository_omit_empty_is_full_select() {
        let db = test_db().await;
        insert_user(&db, 71).await;
        let repo = crate::repository::sys_user::SysUserRepository::new(db.clone());
        let (rows, total) = repo
            .find_page_with_data_scope(
                0,
                10,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
            )
            .await
            .unwrap();
        assert!(total >= 1, "应至少包含种子存量用户与测试用户");
        let row = rows.iter().find(|u| u.user_id == 71).unwrap();
        assert_eq!(row.phonenumber.as_deref(), Some("13800000001"));
        assert_eq!(row.email.as_deref(), Some("u@example.com"));
    }

    // ==================== 开启态：裁剪生效 / 管理员豁免 / 能力位拦截 ====================

    /// 开启态（config='true'）：
    /// ① 普通角色按矩阵行裁剪（hidden 并集 → 列表 VO 对应字段 None，掩码叠加不回填）；
    /// ② 超管（user_id==1）恒不受限；
    /// ③ 平台超管角色持有者恒不受限。
    #[tokio::test]
    async fn hidden_fields_enabled_hides_and_admin_exempt() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;

        insert_role(&db, 99, false).await;
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        insert_hidden_row(&db, 99, "phonenumber").await;
        // user 66：操作者必须有自己的 sys_user 行（见 `bind_user_role` 文档），
        // 否则读侧 fail-closed ⇒ 角色集恒空 ⇒ ③ 的"空"就与超管判定无关了（空跑恒绿）。
        insert_user(&db, 66).await;
        // user 66 绑定平台超管角色（种子 role_id=1：is_system && tenant_id==0）
        bind_user_role(&db, 66, 1).await;
        // user 66 也绑一个隐藏角色：验证超管判定优先于隐藏行
        bind_user_role(&db, 66, 99).await;

        let svc = make_service(&db);

        // ① 普通角色：hidden = 矩阵行集合
        let hidden = svc.hidden_fields(Some(55), 0, "sys_user").await.unwrap();
        assert_eq!(
            hidden,
            HashSet::from(["phonenumber".to_string()]),
            "开启态下 hidden_fields 应等于该 operator 全部角色的矩阵行并集"
        );

        // ② user_id==1 恒空（管理员不受限）
        assert!(
            svc.hidden_fields(Some(1), 0, "sys_user")
                .await
                .unwrap()
                .is_empty(),
            "超管（user_id==1）必须恒不受限"
        );
        // ③ 平台超管角色持有者恒空（*:*:* 来源）
        assert!(
            svc.hidden_fields(Some(66), 0, "sys_user")
                .await
                .unwrap()
                .is_empty(),
            "平台超管角色持有者必须恒不受限"
        );

        // ④ 列表 VO：开启态 + hidden 集合 → phonenumber None（隐藏优先于掩码），
        //    email 未隐藏 → 本人查自己原值（M1 口径 1）
        let user_service = {
            let store: Arc<dyn crate::shared_store::SharedStore> =
                Arc::new(LocalStore::new(db.clone()));
            SysUserService::new(db.clone(), store)
        };
        let query: crate::service::sys_user_service::UserQueryDto =
            serde_json::from_value(serde_json::json!({"pageNum": 1, "pageSize": 10})).unwrap();
        let (vos, _) = user_service
            .get_user_page(query, Some(55), None, &hidden)
            .await
            .unwrap();
        let me = vos.iter().find(|v| v.user.user_id == 55).unwrap();
        assert_eq!(me.user.phonenumber, None, "隐藏字段必须整体不可见");
        assert_eq!(
            me.user.email.as_deref(),
            Some("u@example.com"),
            "未隐藏字段本人查自己应保持原值"
        );
    }

    /// 开启态 + 非本人操作者：未隐藏字段走 M1 掩码叠加（隐藏优先、掩码兜底）
    #[tokio::test]
    async fn enabled_non_self_viewer_gets_mask_not_hidden_value() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;
        insert_role(&db, 99, false).await;
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        // operator 88 只隐藏 email；查 user 55（非本人）
        // 同样必须先有 sys_user 行——否则 hidden 恒空，本用例的两条断言会退化成
        // "未隐藏"分支（email 原值泄漏反而被判绿）。
        insert_user(&db, 88).await;
        bind_user_role(&db, 88, 99).await;
        insert_hidden_row(&db, 99, "email").await;

        let svc = make_service(&db);
        let hidden = svc.hidden_fields(Some(88), 0, "sys_user").await.unwrap();
        assert_eq!(hidden, HashSet::from(["email".to_string()]));

        let user_service = {
            let store: Arc<dyn crate::shared_store::SharedStore> =
                Arc::new(LocalStore::new(db.clone()));
            SysUserService::new(db.clone(), store)
        };
        let query: crate::service::sys_user_service::UserQueryDto =
            serde_json::from_value(serde_json::json!({"pageNum": 1, "pageSize": 10})).unwrap();
        let (vos, _) = user_service
            .get_user_page(query, Some(88), None, &hidden)
            .await
            .unwrap();
        let target = vos.iter().find(|v| v.user.user_id == 55).unwrap();
        assert_eq!(
            target.user.email, None,
            "隐藏字段必须 None（不得以掩码形态回显）"
        );
        assert_eq!(
            target.user.phonenumber.as_deref(),
            Some("138****0001"),
            "未隐藏字段非本人非超管必须走 M1 掩码（不得原值泄漏）"
        );
    }

    /// **套餐能力位缺失被拦**（第二层 fail-closed）：config 开启但租户
    /// （tid=300，无租户/套餐行 ⇒ 有效能力集回落平台默认全 off）⇒
    /// hidden 恒空 + 矩阵读写接口 403。可证伪：若能力位层失效，本用例立即变红。
    #[tokio::test]
    async fn tenant_without_capability_is_blocked() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;
        insert_role(&db, 99, false).await;
        // 操作者行必须在：否则"hidden 恒空"将由**用户行缺失**满足，而不是由能力位拦截
        // 满足——本用例声称的可证伪性（能力位层失效则立即变红）随之消失。
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        insert_hidden_row(&db, 99, "phonenumber").await;

        let svc = make_service(&db);
        // tid=300：无 sys_tenant 行 → tenant_features_conn 回落平台默认（全 off）
        assert_eq!(
            svc.enablement(300).await,
            FieldPermSwitch::Off,
            "读到了、能力位明确 off ⇒ 必须是 Off（与「读不出来」分开；后者见 \
             enablement_layer2_unreadable_refuses_instead_of_off）"
        );
        assert!(
            svc.hidden_fields(Some(55), 300, "sys_user")
                .await
                .unwrap()
                .is_empty(),
            "租户能力位 role.field_perm 缺省（off）时必须拦截裁剪"
        );
        let err = svc.get_matrix(99, 300, "sys_user").await.unwrap_err();
        assert_eq!(err.code, 403, "能力位缺失时矩阵读必须 403");
        let werr = svc
            .save_matrix(
                99,
                300,
                None,
                "sys_user",
                FieldPermSaveDto {
                    hidden_fields: vec![],
                },
            )
            .await
            .unwrap_err();
        assert_eq!(werr.code, 403, "能力位缺失时矩阵写必须 403");
    }

    // ==================== 开关链三态：「读不出来」≠「关闭」（b155 项 3） ====================

    /// 打断判定所依赖的**权威存储**，并同时清空缓存层。
    ///
    /// 为什么必须一起清 `sys_shared_kv`：`local` 档的 `LocalStore` 只带一个 `db` 字段，
    /// cache-aside 的缓存**存在同一座库里**、不存在 service 实例里。本族用例先跑正控读，
    /// 那一层的值于是已经躺在缓存表里；只 DROP 权威表的话下一次读仍命中缓存 ⇒
    /// "读不出来"这一支**结构上打不中**，用例只会空跑恒绿（AGENTS ㉓：夹具的形状必须
    /// 等于生产码真实产出的形状——生产码里"缓存已过期/未命中而权威库坏了"是真实断面）。
    async fn break_authority(db: &DatabaseConnection, table: &str) {
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "DELETE FROM sys_shared_kv".to_string(),
        ))
        .await
        .unwrap();
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!("DROP TABLE {table}"),
        ))
        .await
        .unwrap();
    }

    /// **第一层（平台开关）读不出来 ⇒ 拒绝，而不是"关闭态"**。
    ///
    /// 正控先行：存储完好时这套夹具**必须**裁剪 ⇒ 之后的"不裁剪"只能来自存储故障，
    /// 不能来自夹具本来就没有生效路径（AGENTS ⑥：否定面必须先证明条件确实成立）。
    /// 打断之后三件事同判：① `enablement` 落 `Unreadable(第一层标识)`；
    /// ② 裁剪入口返回 `Err` 而非 `Ok(空集合)`（旧形状在这里把管理员设为隐藏的手机号
    /// 原样发给调用者）；③ 矩阵接口 500 而不是 403（把服务故障说成"功能未开通"，
    /// 用户会去提工单要求开启一个本来已经开启的功能，AGENTS 条目 68(f)）。
    #[tokio::test]
    async fn enablement_layer1_unreadable_refuses_instead_of_off() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;
        insert_role(&db, 99, false).await;
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        insert_hidden_row(&db, 99, "phonenumber").await;

        // 正控：完好存储下这套夹具判 On 且真的裁剪
        let svc = make_service(&db);
        assert_eq!(
            svc.enablement(0).await,
            FieldPermSwitch::On,
            "正控：两层都必须判定通过"
        );
        assert_eq!(
            svc.hidden_fields(Some(55), 0, "sys_user").await.unwrap(),
            HashSet::from(["phonenumber".to_string()]),
            "正控：夹具本身会裁剪（否则下面「必须拒绝」的断言是空跑）"
        );

        break_authority(&db, "sys_config").await;
        let svc = make_service(&db);
        assert_eq!(
            svc.enablement(0).await,
            FieldPermSwitch::Unreadable(FIELD_PERM_ENABLED_CONFIG_KEY),
            "第一层读不出来必须是 Unreadable，不得折成 Off"
        );
        let err = svc
            .hidden_fields(Some(55), 0, "sys_user")
            .await
            .unwrap_err();
        assert_eq!(
            err.code, 500,
            "裁剪入口必须拒绝；旧形状在这一支返回空集合 = 放开隐藏字段"
        );
        let merr = svc.get_matrix(99, 0, "sys_user").await.unwrap_err();
        assert_eq!(
            merr.code, 500,
            "矩阵读不得把存储故障说成「功能未开通」（403）"
        );
        let werr = svc
            .save_matrix(
                99,
                0,
                None,
                "sys_user",
                FieldPermSaveDto {
                    hidden_fields: vec![],
                },
            )
            .await
            .unwrap_err();
        assert_eq!(werr.code, 500, "矩阵写同理");
    }

    /// **第二层（套餐能力位）读不出来 ⇒ 同一形状，但标识必须是第二层**。
    ///
    /// 与 `tenant_without_capability_is_blocked` 是**一对**：同一套夹具、同一个 tid=300，
    /// 只换"sys_tenant 在不在"这一件事——
    /// · 表在（读得到，只是没有该租户的行 ⇒ 平台默认全 off）⇒ `Off` + `Ok(空集合)` + 403；
    /// · 表坏了（读不出来）⇒ `Unreadable(FIELD_PERM_FEATURE_KEY)` + `Err(500)`。
    /// 两条同时成立才把 `Ok(false)` 与 `Err` 真正分成两支；少了前一条，"永远拒绝"也能过；
    /// 少了后一条，"永远折成关闭"也能过。层标识必须不同：两层的补救动作方向相反
    /// （补 `sys_config` 种子行 vs 查租户套餐数据），归因粒度也是判据的一部分（条目 71(f)）。
    #[tokio::test]
    async fn enablement_layer2_unreadable_refuses_instead_of_off() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;
        insert_role(&db, 99, false).await;
        insert_user(&db, 55).await;
        bind_user_role(&db, 55, 99).await;
        insert_hidden_row(&db, 99, "phonenumber").await;

        // 读得到：tid=300 无租户行 ⇒ 平台默认 ⇒ 能力位 off ⇒ 明确关闭
        let svc = make_service(&db);
        assert_eq!(svc.enablement(300).await, FieldPermSwitch::Off);
        assert!(
            svc.hidden_fields(Some(55), 300, "sys_user")
                .await
                .unwrap()
                .is_empty(),
            "读得到且明确 off 时仍走关闭态零行为变化"
        );
        assert_eq!(
            svc.get_matrix(99, 300, "sys_user").await.unwrap_err().code,
            403,
            "能力位缺失（读到了）才是 403"
        );

        break_authority(&db, "sys_tenant").await;
        let svc = make_service(&db);
        assert_eq!(
            svc.enablement(300).await,
            FieldPermSwitch::Unreadable(FIELD_PERM_FEATURE_KEY),
            "第二层读不出来必须带**第二层**标识，不得折成 Off"
        );
        let err = svc
            .hidden_fields(Some(55), 300, "sys_user")
            .await
            .unwrap_err();
        assert_eq!(err.code, 500, "能力集读不出来时不得放开隐藏字段");
        assert_eq!(
            svc.get_matrix(99, 300, "sys_user").await.unwrap_err().code,
            500,
            "同一夹具的 403 与 500 必须由「读得到」与「读不出来」分别决定"
        );
    }

    // ==================== 矩阵 API：保存/回读一致 + UNIQUE 幂等 ====================

    /// 平台操作者（tid=0）+ 开启态：矩阵保存 → 回读全白名单字段与 hidden 态一致；
    /// 全量覆盖式（旧 hidden 行被清掉）；重复保存幂等（UNIQUE 约束 + 冲突忽略）。
    #[tokio::test]
    async fn matrix_save_read_roundtrip_and_unique_idempotent() {
        let db = test_db().await;
        set_config_enabled(&db, true).await;
        insert_role(&db, 99, false).await;

        let svc = make_service(&db);

        // 保存前：全白名单字段 hidden=false
        let matrix = svc.get_matrix(99, 0, "sys_user").await.unwrap();
        assert_eq!(matrix.len(), 2, "矩阵必须返回全白名单字段");
        assert!(matrix.iter().all(|m| !m.hidden), "初始态全部未隐藏");

        // 保存 [phonenumber] → 回读一致
        svc.save_matrix(
            99,
            0,
            None,
            "sys_user",
            FieldPermSaveDto {
                hidden_fields: vec!["phonenumber".to_string()],
            },
        )
        .await
        .unwrap();
        let matrix = svc.get_matrix(99, 0, "sys_user").await.unwrap();
        let phone = matrix
            .iter()
            .find(|m| m.field_key == "phonenumber")
            .unwrap();
        let email = matrix.iter().find(|m| m.field_key == "email").unwrap();
        assert!(phone.hidden, "phonenumber 应为 hidden");
        assert!(!email.hidden, "email 应保持可见");

        // 全量覆盖式：改存 [email] → phonenumber 被清掉
        svc.save_matrix(
            99,
            0,
            None,
            "sys_user",
            FieldPermSaveDto {
                hidden_fields: vec!["email".to_string(), "email".to_string()],
            },
        )
        .await
        .unwrap();
        let matrix = svc.get_matrix(99, 0, "sys_user").await.unwrap();
        assert!(
            !matrix
                .iter()
                .find(|m| m.field_key == "phonenumber")
                .unwrap()
                .hidden,
            "全量覆盖式保存必须清掉未提交的 hidden 行"
        );
        assert!(
            matrix
                .iter()
                .find(|m| m.field_key == "email")
                .unwrap()
                .hidden
        );

        // 重复保存幂等：同内容再存一次不报错、不重复（UNIQUE + 冲突忽略）
        svc.save_matrix(
            99,
            0,
            None,
            "sys_user",
            FieldPermSaveDto {
                hidden_fields: vec!["email".to_string()],
            },
        )
        .await
        .unwrap();
        let matrix = svc.get_matrix(99, 0, "sys_user").await.unwrap();
        assert_eq!(
            matrix.iter().filter(|m| m.hidden).count(),
            1,
            "幂等重放不得产生重复 hidden 行"
        );

        // 白名单外 field 拒绝（不落库）
        let rejected = svc
            .save_matrix(
                99,
                0,
                None,
                "sys_user",
                FieldPermSaveDto {
                    hidden_fields: vec!["password".to_string()],
                },
            )
            .await;
        assert!(
            rejected.is_ok(),
            "白名单外字段应被静默过滤而非拒绝（防呆不阻断）"
        );
        let matrix = svc.get_matrix(99, 0, "sys_user").await.unwrap();
        assert!(
            matrix.iter().all(|m| !m.hidden),
            "白名单外字段过滤后等同空清单：旧 hidden 行被全量覆盖清空"
        );

        // 白名单外 table 拒绝
        assert!(svc.get_matrix(99, 0, "sys_dict").await.is_err());
        assert!(
            svc.save_matrix(
                99,
                0,
                None,
                "sys_dict",
                FieldPermSaveDto {
                    hidden_fields: vec![]
                }
            )
            .await
            .is_err()
        );
    }

    // ==================== 纯函数 ====================

    /// apply_field_perm_and_mask：隐藏优先于掩码；关闭态零变化
    #[test]
    fn apply_field_perm_and_mask_semantics() {
        use crate::entity::sys_user::Model as SysUserModel;
        let mk = || SysUserModel {
            user_id: 1,
            dept_id: None,
            user_name: "u".to_string(),
            nick_name: "n".to_string(),
            user_type: None,
            email: Some("a@example.com".to_string()),
            phonenumber: Some("13812345678".to_string()),
            country_code: None,
            sex: None,
            avatar: None,
            password: None,
            status: None,
            del_flag: None,
            must_change_pwd: None,
            pwd_update_time: None,
            login_ip: None,
            login_date: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            tenant_id: 0,
            scim_external_id: None,
        };

        // 关闭态：空 hidden + 不掩码 ⇒ 零变化
        let mut m = mk();
        apply_field_perm_and_mask(&mut m, &HashSet::new(), false);
        assert_eq!(m.phonenumber.as_deref(), Some("13812345678"));
        assert_eq!(m.email.as_deref(), Some("a@example.com"));

        // 关闭态 + 掩码（M1）：未隐藏字段掩码
        let mut m = mk();
        apply_field_perm_and_mask(&mut m, &HashSet::new(), true);
        assert_eq!(m.phonenumber.as_deref(), Some("138****5678"));

        // 开启态：隐藏字段 None 优先；未隐藏字段仍掩码
        let mut m = mk();
        let hidden = HashSet::from(["phonenumber".to_string()]);
        apply_field_perm_and_mask(&mut m, &hidden, true);
        assert_eq!(m.phonenumber, None, "隐藏字段必须 None（不得掩码形态回显）");
        assert_eq!(m.email.as_deref(), Some("a****@example.com"));

        // hidden_field_set_to_omit_columns：封闭映射，未知字段忽略
        let o = hidden_field_set_to_omit_columns(&HashSet::from([
            "phonenumber".to_string(),
            "bogus".to_string(),
        ]));
        assert_eq!(o.len(), 1);
        assert_eq!(
            o[0],
            crate::repository::sys_user::UserOmitColumn::Phonenumber
        );
        assert!(hidden_field_set_to_omit_columns(&HashSet::new()).is_empty());
    }
}
