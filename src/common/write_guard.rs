// stepby-axum/src/common/write_guard.rs
//! 「读 → 判断 → 写」的跨方言互斥闸（唯一实现）。
//!
//! 立案（b129）：管理类写路径里有多处「先查计数/查父节点，再插入/更新」的形态，中间没有
//! 事务、没有锁、也没有数据库约束兜底 ⇒ 并发两次调用都基于同一份旧快照做判断。四条实测
//! 路径（PAT 每用户配额、部门移动防环、消息重试、租户导航序号）各自的最坏结局见台账 b129 §1。
//!
//! ## 为什么不用 `SELECT … FOR UPDATE`
//!
//! `lock_exclusive()` 只在 MySQL/PG 生效，SQLite 方言不生成 `FOR UPDATE`；而本仓默认部署档
//! 是 SQLite（单文件零依赖），集成测试也跑在 SQLite 上。只靠行锁的修复在测试环境里
//! **无法证伪**——判据会绿着放过同一个缺陷（AGENTS 前言 ⑬「锁的输入必须实测」同族）。
//! `SharedStore::set_nx_ex` 在 local 档是同库表 + 唯一键、redis 档是 SETNX，两档都提供原子
//! 抢占语义，且可以用「预先占键」在串行测试里构造出「另一个请求正在进行」的断面。
//!
//! ## 三条使用约束（缺一即失去意义）
//!
//! 1. **锁必须覆盖整个「读 → 判断 → 写 → 提交」窗口**：抢锁之后才允许读校验用的那一份数据；
//! 2. **释放必须在事务提交之后**：提交前释放 = 另一个请求读不到未提交数据，照旧竞态；
//! 3. **后端不可用一律 fail-closed**：`set_nx_ex` 出错时拒绝本次操作，不得把「抢不到」与
//!    「后端坏了」都当成「可以继续」——后者等于在存储故障时静默关掉保护。
//!
//! TTL 是租约：持锁进程崩溃时锁会自然过期，不会永久锁死该用户/租户的该操作。TTL 只是
//! **止损**，不是互斥窗口的长度依据——正常路径靠显式释放。
//!
//! ## b325（C-1）：fencing token —— 陈旧持锁者不得删掉后继者的锁
//!
//! 旧实现用 `set_nx_ex(key, "1", ttl)` + `HeldKeyLease`（裸 `DEL`）。当持锁方的业务体
//! 耗时**超过 TTL**（慢收件端的大报表订阅、外部 HTTP 重试、匿名化撤权出站等）时：
//! A 的租约到期 → B 抢占同一键成功 → A 完成时裸 `DEL` 把 B 正在持有的锁删掉 →
//! C 再抢占 ⇒ 不可回滚的外部副作用重复（收件人收到多份报表、WebHook 目标收到重放、
//! 下游重复扣款/建单）。`HeldKeyLease` 的 Drop 兜底同样裸删，取消路径亦中招。
//!
//! 现改用共享态已有的 CAS 锁原语：`lock_acquire` 抢占时写入 UUID fencing token，
//! `HeldLock` 的显式/Drop 释放都走 `lock_release(handle)`——**仅 token 匹配才删**。
//! 陈旧持锁者 TTL 过期后释放时 token 已被后继者替换 ⇒ CAS 命不中 ⇒ 后继者的锁完好。
//! 与 `scheduler/cluster.rs::ClusterLock`、`scheduler/mod.rs::JobLockGuard` 同一范式。

use std::future::Future;
use std::sync::Arc;

use crate::common::error::ServiceError;
use crate::common::held_lock::HeldLock;
use crate::shared_store::SharedStore;

/// 锁键的统一前缀。与 Redis 其他键族（`pat:` / `tenant:` / `session:` 等）分开命名，
/// 避免与业务键撞名——`set_nx_ex` 是同一个键空间，撞名会让业务读到一个 `"1"`。
const LOCK_PREFIX: &str = "lock:";

/// PAT 创建闸：同一用户同时只允许一个「查配额 + 插入」。
pub fn pat_create_key(user_id: i64) -> String {
    format!("{LOCK_PREFIX}pat:create:{user_id}")
}

/// PAT 凭据写闸（b576）：按**目标令牌**分片。
///
/// 互斥的是同一枚令牌上的全部凭据写：轮换 SK、吊销 AK/SK、吊销令牌。
/// 此前 rotate_ak/revoke_ak 在事务外读旧行、事务内整行回写；并发吊销与轮换交错时，
/// 旧快照会把 `status='1'` 或已清空的 AK/SK 覆盖回旧值（凭据复活）。
/// 按 pat_id 分片：不同令牌的凭据操作互不阻塞，同一令牌的读-判断-写整窗串行。
pub fn pat_credential_key(pat_id: &str) -> String {
    format!("{LOCK_PREFIX}pat:cred:{pat_id}")
}

/// PAT 凭据写闸 TTL：临界区为一次事务 + 审计，毫秒级；只兜持锁方崩溃止损。
pub const PAT_CREDENTIAL_LOCK_TTL_SECS: u64 = 30;

/// 部门树写闸：按**目标租户**分片（平台代管与租户自管必须落同一条锁，否则两条路径互不互斥）。
pub fn dept_tree_key(tenant_id: i64) -> String {
    format!("{LOCK_PREFIX}dept:tree:{tenant_id}")
}

/// 菜单树写闸（b310）：菜单树是**全局**一棵（无租户维度），键不需要分片。
///
/// 互斥的是「防环校验 → 落库」这个复合决定：`edit_menu` 先查"新父节点不是自己的后代"，
/// 再 UPDATE。两个管理员并发把 A 挂到 B、B 挂到 A 时各自都判无环，提交后成环——
/// 树从根不可达（两个菜单在界面消失），授权/面包屑/可见性全都少一环。
/// 读侧虽有 `MAX_MENU_TREE_DEPTH` 兜底不至于卡死，但"菜单凭空消失"用户无法自查。
pub fn menu_tree_key() -> String {
    format!("{LOCK_PREFIX}menu:tree")
}

/// L3 租户导航树写闸（b337）：按**目标租户**分片。
///
/// 立案：`ensure_parent_valid` 是「读全表 → 内存上溯」的 check-then-act，而 `edit` 的
/// 校验与 `nav_repo.update` 之间没有任何互斥。两个管理员同时把 A 挂到 B、B 挂到 A 时
/// 各自都判"无环"，提交后成环——读侧虽有钳制不至于卡死，但这两行的 L3 覆盖（换父/排序/
/// 显隐）会被**静默回退为平台默认**，且 `remove` 的 `count_children` 会把双方都判成
/// "有子节点"，用户再也删不掉。
///
/// 与 `menu_tree_key`（全局一棵）的差别只在分片键：导航树每租户各一棵。
/// 同一把键还要覆盖 `add` / `remove`——否则「父级校验通过 → 父被删」与
/// 「判无子 → 并发挂上子」各自留下不可达的孤儿行。
pub fn nav_tree_key(tenant_id: i64) -> String {
    format!("{LOCK_PREFIX}nav:tree:{tenant_id}")
}

/// L3 平台级联全局闸（b350）：与**所有租户**的 `nav_tree_key` 写口互斥的单一键。
///
/// 立案：`delete_menu` 的 L3 级联（b341）在事务内按 `ref_menu_id` 软删**任意租户**的
/// `sys_tenant_menu` 行，而导航三写口只持自己租户的 `nav_tree_key(tid)`——分片键
/// 互不互斥 ⇒「add 校验 ref_menu_id 存在 → 级联提交 → add 提交」留下指向已删菜单的
/// 悬空引用行：读侧静默跳过不白屏，但租户的排序/分组/显隐配置成了死数据；将来
/// menu_id 复用时旧配置意外复活（b341 注释已点名）。edit/remove 同窗（换父引用、
/// 判无子后级联删父）。
///
/// 为什么**全局一把**而不是 delete_menu 枚举租户分片：级联影响面是全租户，枚举
/// 分片要先查全租户集合再排序多锁，换来的只是低频管理写的吞吐——与 `rbac_bind_key`
/// 同一取舍。闸序所有方一致：cascade 第一把、tree 第二把（menu_tree / nav_tree
/// 互不嵌套反序），无锁序环。
pub fn nav_cascade_key() -> String {
    format!("{LOCK_PREFIX}nav:cascade")
}

/// 用户偏好读-改-写闸（b350）：按**目标用户**分片。
///
/// 立案：`update` 是「读现有行 → 合并显式字段 → 整行 upsert」，两并发各改不同字段
/// （A 改 email_notify、B 改 dnd_enabled）时都以同一份读到的旧值作合并底稿——后提交者
/// 把先提交者的字段盖回旧值（lost update），用户看到的生效偏好与两次请求的并集不符。
/// 原生 upsert 只消解"行存在性"TOCTOU，管不了合并底稿的竞态 ⇒ 用每用户分片闸把
/// 「读 → 合并 → 写」整窗互斥（与 `nav_tree_key` 同款分片取舍：用户级低频写）。
pub fn user_pref_key(user_id: i64) -> String {
    format!("{LOCK_PREFIX}pref:user:{user_id}")
}

/// RBAC 父子关联写闸（b338）：全局一把，覆盖「父资源软删 ↔ 子关联写入」三类族：
///
/// - 角色 ↔ `sys_user_role` / `sys_role_menu` / `sys_role_field_perm`
/// - 岗位 ↔ `sys_user_post`
/// - 菜单 ↔ `sys_role_menu` / `sys_role_field_perm`
///
/// 立案：删除侧的子关联预检已经在事务内（M-1/R12/C-05 三次修复），但写入侧**不看**同一把
/// 互斥 ⇒ 删除方"查计数=0 → 软删 → 提交"与写入方"插关联"可以交错，留下指向已删父行的
/// 孤儿绑定。孤儿不会提权（父行已不可见），但它**静默改变**用户/角色的实际授权面，
/// 且用户无法自查（界面只显示少了一个岗位/角色）。
///
/// 为什么**全局一把**而不是按租户或按父 id 分片：① 批量删除可跨租户（平台操作者），
/// 按租户分片会让两批操作各持一把键互不互斥；② 写入方只知道"父 id 集合"，删除方也是
/// 集合，按 id 分片要排序多锁才不死锁，管理面低频写换不到吞吐（与 b337 `JOB_SCHED_GATE`
/// 同一取舍）。临界区是一次事务 + 几次内存失效，毫秒级。
pub fn rbac_bind_key() -> String {
    format!("{LOCK_PREFIX}rbac:bind")
}

/// 数据集引用写闸（b338）：`save_dashboard` 的「校验引用 → 写入」与 `remove_dataset` 的
/// 「扫描引用 → 删除」必须互斥。
///
/// `layout_json` 是 JSON，数据库无法用外键表达"图表引用的 datasetId 必须存在"；删除侧虽然
/// 在事务内扫描引用，但那是**非锁定读**：保存方读数据集存在 → 删除方扫不到未提交的看板 →
/// 删除提交 → 保存方插入，终态就是一块"每张图都报数据集不存在"的看板。
///
/// 全局一把：数据集可被**平台看板**引用任意租户的数据行（`dataset_delete_blockers` 的
/// `scan_all` 分支就是为此存在），按租户分片会漏掉跨租户引用。
pub fn report_dataset_refs_key() -> String {
    format!("{LOCK_PREFIX}report:dataset:refs")
}

/// 租户域名写闸（b451）：按**目标租户**分片。
///
/// 立案（b451 真机 8 线程实测，6/8 成功）：`SysTenantDomainService::add` 是
/// 「读同租户主域名 → 判 `is_primary` 该给谁 → 插入」，中间既无事务也无锁。
/// 数据库侧**没有任何约束**能表达"每租户至多一个主域名"：
/// `uk_sys_tenant_domain_domain` 只保证域名全局唯一，`idx_sys_tenant_domain_tid`
/// 是普通索引。于是并发 N 个 add 各自读到 `existing_primary = None`、各自判
/// "我是第一个"、各自写 `is_primary='0'` ⇒ 一个租户出现 N 个主域名。
///
/// 危害不是"多一行数据"：主域名是租户默认入口（host→tid 解析的第一跳），
/// 多个主域名意味着解析结果取决于扫描顺序，租户被随机导向不同站点；
/// 而「设为主域名」接口按 `is_primary='0'` 降级，会把**所有**主域名一起降级
/// ⇒ 用户点一次切换，租户入口整体消失（全部变附加域名，无默认入口）。
///
/// 为什么不加唯一索引：`is_primary` 是 '' /'0'/'1' 三态且软删行（`del_flag='2'`）
/// 同样留在表里；部分唯一索引（`WHERE is_primary='0' AND del_flag='0'`）SQLite 支持、
/// MySQL 不支持（无 filtered index），三方言无法统一表达。闸是唯一可跨方言的收敛点
/// （与 b129 同一条取舍：默认部署档是 SQLite，只靠行锁的修复在测试环境无法证伪）。
///
/// 按租户分片：互斥的是"同一个租户的主域名归属"，跨租户 add 互相无关，不必串行。
pub fn tenant_domain_key(tenant_id: i64) -> String {
    format!("{LOCK_PREFIX}tenant:domain:{tenant_id}")
}

/// 租户域名写闸 TTL：临界区是一次校验 + 一次插入（毫秒级）；TTL 只兜持锁方崩溃。
pub const TENANT_DOMAIN_LOCK_TTL_SECS: u64 = 30;

/// 抢租户域名写闸（b576）：域名管理五个写入口与租户删除/恢复的域名级联共用。
///
/// 返回的 `HeldLock` 必须存活到事务提交之后；占用时退避 3×200ms 后 429，
/// 存储不可用 fail-closed 503（与 [`acquire_named_lock`] 同口径）。
pub async fn acquire_tenant_domain(
    store: &Arc<dyn SharedStore>,
    tenant_id: i64,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &tenant_domain_key(tenant_id),
        TENANT_DOMAIN_LOCK_TTL_SECS,
        "租户域名",
    )
    .await
}

/// RBAC 关联写闸的 TTL：临界区含一次事务 + 关联批量写，最大批次（100 角色）也在秒级；
/// TTL 只是持锁方崩溃时的止损，正常路径靠 `HeldLock` 的显式/Drop 释放。
pub const RBAC_BIND_LOCK_TTL_SECS: u64 = 60;

/// 数据集引用闸 TTL：删除侧要扫描全部看板的 `layout_json`（平台看板数量级百），
/// 仍属秒级；TTL 只兜崩溃。
pub const REPORT_DATASET_REFS_TTL_SECS: u64 = 60;

/// 抢 RBAC 关联写闸（b338）。**必须在任何子关联读写之前调用**，`HeldLock` 存活到函数结束。
///
/// b410：本函数与 [`acquire_report_dataset_refs`] 原先各自内联了一份与
/// [`acquire_named_lock`] 逐行同款的「抢锁 → 退避 3×200ms → 429 / 503」循环。
/// 三份副本意味着退避次数、退避间隔、fail-closed 状态码各有三个严格度——改一处就得记得改三处
/// （AGENTS「同一句规则写两遍就有两个严格度」）。现在只保留 `acquire_named_lock` 一份实现，
/// 另外两个按各自的键/TTL/文案委派过去；三条对外契约（占用 ⇒ 退避后 429、存储不可用 ⇒ 503
/// fail-closed、抢到 ⇒ RAII 持有到作用域结束）由**同一段代码**保证，结构上不可能漂移。
pub async fn acquire_rbac_bind(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &rbac_bind_key(),
        RBAC_BIND_LOCK_TTL_SECS,
        "RBAC 关联",
    )
    .await
}

/// b348：通用形态按键抢 HeldLock——树闸 add/delete 与 edit 的 `with_write_guard`
/// 用同一把键但入口形态不同（edit 整函数在 Fut 里、delete 需要在长函数中途持锁），
/// 按键/TTL 显式传参，三档语义（占用 ⇒ 退避后 429，存储不可用 ⇒ 503 fail-closed，
/// 抢到 ⇒ RAII）是**全仓唯一**一份实现。
pub async fn acquire_named_lock(
    store: &Arc<dyn SharedStore>,
    key: &str,
    ttl_secs: u64,
    label: &str,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    // 退避 3 × 200ms 再 429：`HeldLock` 的释放是 CAS 异步收尾，"删完立刻授"这种正常序列
    // 会撞上一个还在收尾的键（b337 审计链实测同形）。生产语义仍是 429 可重试，不退让；
    // 退避只是把"用户点得快"从失败里摘出去。
    //
    // 约束：**被本闸覆盖的入口不得相互调用**（同一任务二次抢锁会退避后 429）。当前调用面
    // 都是互不嵌套的独立管理入口；新增调用方前先确认调用链，或把内层改为直接调仓储。
    for attempt in 0..3u64 {
        match store.lock_acquire(key, ttl_secs).await {
            Ok(Some(handle)) => return Ok(HeldLock::new(store.clone(), handle)),
            Ok(None) if attempt < 2 => {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Ok(None) => {
                tracing::info!(lock = %key, "{label}写闸被占用，拒绝并发请求");
                // b452：429 必须带 `Retry-After`。
                //
                // 立案：`ServiceError` 早就有 `with_retry_after` 通道（b83 为登录锁定建的），
                // 前端 `useRetryAfterLock` + `common.retryAfterSeconds` 文案也早已就绪，
                // 但写闸这条 429 一直**不发头**——用户只看到"请稍后重试"，不知道是 1 秒
                // 还是 30 秒，多数人会立刻重按（再次 429），或者干脆放弃。
                //
                // 这里能给出**准确的**秒数而不是猜：锁的 `ttl_secs` 就是持锁方崩溃时的
                // 上界，也是本键当前唯一占用的最长剩余时间。语义上等于"最坏情况要等多久"，
                // 与 `ai/gate.rs` 的 Retry-After 同族（那里用实测均值，这里用 TTL 上界——
                // 都是**已知事实**，不是估计）。
                return Err(
                    ServiceError::new(429, crate::tr!("error.common.concurrent_conflict"))
                        .with_retry_after(ttl_secs),
                );
            }
            Err(e) => {
                tracing::error!(lock = %key, error = %e, "{label}写闸不可用（fail-closed）");
                return Err(ServiceError::new(
                    503,
                    crate::tr!("error.common.concurrent_guard_unavailable"),
                ));
            }
        }
    }
    // 循环内三条分支都 return，走到这里只可能是常量被改成 0；不 panic（生产码禁裸兜底臂），
    // 按"闸忙"拒绝，保持与 attempt 用尽同一语义。
    // b452：同样带 `Retry-After`——两条 429 出口必须同契约，否则"带不带头"取决于
    // 走了哪个分支（同一状态两种响应形状，前端要么都处理要么都不处理）。
    Err(
        ServiceError::new(429, crate::tr!("error.common.concurrent_conflict"))
            .with_retry_after(ttl_secs),
    )
}

/// 抢数据集引用闸（b338）：三档语义与 [`acquire_named_lock`] 同口径
/// （占用 ⇒ 退避后 429，存储不可用 ⇒ 503 fail-closed）。
pub async fn acquire_report_dataset_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &report_dataset_refs_key(),
        REPORT_DATASET_REFS_TTL_SECS,
        "数据集引用",
    )
    .await
}

/// 报表配置与订阅引用写闸（b568）：全局一把。
///
/// 立案：`sys_report.report_code` 是全局唯一编码，`add_report`/`edit_report` 的
/// `exists_by_code` 预检与写事务分离，并发同码写会撞唯一索引；`sys_report_sub.report_id`
/// 是应用层引用，`add_sub`/`edit_sub` 的 `validate_sub` 在事务外读目标报表存活，
/// `delete_report` 在另一事务里读存活报表并级联软删订阅 —— 两侧可交错，删方读完后
/// 新订阅/改挂写入并提交，终态留下指向已删报表的存活订阅（孤儿订阅，推送空转）。
///
/// 用全局一把而不是按租户/编码分片：`report_code` 全局唯一；报表删除按 id 集合级联，
/// 订阅改挂可跨报表；管理面写频率低，与 `report_dataset_refs_key`、`msg_channel_ref_key`
/// 同一取舍。临界区是若干次库读 + 单事务，毫秒级；TTL 仅兜持锁方崩溃止损。
pub fn report_config_refs_key() -> String {
    format!("{LOCK_PREFIX}report:config:refs")
}

/// 报表配置与订阅引用写闸 TTL（b568）：只兜持锁方崩溃止损。
pub const REPORT_CONFIG_REFS_TTL_SECS: u64 = 60;

/// 抢报表配置与订阅引用写闸（b568）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_report_config_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &report_config_refs_key(),
        REPORT_CONFIG_REFS_TTL_SECS,
        "报表配置与订阅引用",
    )
    .await
}

/// OAuth 提供商配置与第三方绑定引用写闸（b569）：全局一把。
///
/// 立案：`sys_oauth_provider.provider_code` 是全局唯一编码，也是
/// `sys_oauth_user.provider` 的字符串值引用；`sys_oauth_provider` 是**物理删除**。
/// 原实现存在四段无互斥窗口：
/// 1. `add_provider` / `edit_provider` 的 `exists_by_code` 预检与 INSERT/CAS 更新分离，
///    并发同码写撞唯一索引；
/// 2. `edit_provider` 改码级联 `sys_oauth_user.provider` 与 `update_conn` 无快照 CAS，
///    与并发编辑/删除可静默覆盖或更新 0 行；
/// 3. `delete_providers` 在事务外读 `existing` 生成旧码列表并据此清绑定，事务内又
///    忽略删除影响行数；与改码交错可留下指向已删提供商的绑定（孤儿）或重复 DELETE 审计；
/// 4. 登录回调的 `oauth_callback` / `auto_create_and_bind` / `bind_oauth` 读写绑定，
///    与改码/删除交错可把绑定写到旧码或已删提供商上。
///
/// 用全局一把：provider_code 全局唯一；删除按 id 集合级联绑定；改码级联跨全租户绑定；
/// 管理面写低频，临界区为若干次库读 + 单事务 + 登录回调身份映射段。
/// 锁序：登录回调/自动建号/人工绑定先抢本闸，再抢 `rbac_bind_lock`（`auto_create_and_bind`
/// 内）；提供商管理路径只抢本闸，不存在反向锁序。
pub fn oauth_provider_refs_key() -> String {
    format!("{LOCK_PREFIX}oauth:provider:refs")
}

/// OAuth 提供商配置与绑定引用写闸 TTL（b569）：只兜持锁方崩溃止损。
pub const OAUTH_PROVIDER_REFS_TTL_SECS: u64 = 60;

/// 抢 OAuth 提供商配置与绑定引用写闸（b569）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_oauth_provider_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &oauth_provider_refs_key(),
        OAUTH_PROVIDER_REFS_TTL_SECS,
        "OAuth 提供商配置与绑定引用",
    )
    .await
}

/// 告警规则配置与通知引用写闸（b570）：全局一把。
///
/// 立案：
/// 1. `edit` / `change_enabled` 事务内无条件 `update_conn` 按主键覆盖，并发编辑/启停互相
///    覆盖且审计 before 与真实落库版本可能漂移；并发删除后仍可更新 0 行却写 UPDATE 审计；
/// 2. `remove` 在事务外读 `existing`、事务内先写 DELETE 审计再删行且忽略 `rows_affected`，
///    并发双删会重复审计并“成功”于 0 行；
/// 3. 告警规则通过 `notify_channel_id` / `notify_template_id` 引用消息渠道与模板，但
///    `add` / `edit` 的 `validate_notify_targets` 与消息侧删除/模板换渠道未共享互斥：
///    删除渠道/模板或把模板切走可留下悬空/失配的通知引用；
/// 4. 评估引擎先按快照判定再 `claim_fire`，期间管理员停用/修改/删除规则仍可能按旧快照
///    抢占触发并发送通知。
///
/// 用全局一把：告警规则为平台级低频管理面，临界区为校验 + 单事务；锁序固定
/// `alert_rule -> msg_channel`（`add` / `edit` 需要同时持消息引用闸保护配置期解析与落库）；
/// 消息侧删除/改模板只持 `msg_channel` 或另查告警引用，不再反向抢本闸。
pub fn alert_rule_refs_key() -> String {
    format!("{LOCK_PREFIX}alert:rule:refs")
}

/// 告警规则配置与通知引用写闸 TTL（b570）：只兜持锁方崩溃止损。
pub const ALERT_RULE_REFS_TTL_SECS: u64 = 60;

/// 抢告警规则配置与通知引用写闸（b570）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_alert_rule_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &alert_rule_refs_key(),
        ALERT_RULE_REFS_TTL_SECS,
        "告警规则配置与通知引用",
    )
    .await
}

/// 限流配置写闸（b570）：全局一把。
///
/// 立案：`route_pattern` 全局唯一，`add` / `edit` 的预检与 INSERT/UPDATE 分离——并发同码
/// 写入会撞唯一索引并退化为通用重复错误，并发编辑/删除还可无条件覆盖或更新 0 行并写
/// 不实审计；`remove` 事务外生成 before 快照且忽略删除行数，并发双删重复写 DELETE 审计。
/// 限流配置是全局低频管理面，临界区含唯一性校验 + 单事务 + 缓存失效。
pub fn rate_limit_config_key() -> String {
    format!("{LOCK_PREFIX}rate_limit:config")
}

/// 限流配置写闸 TTL（b570）：只兜持锁方崩溃止损。
pub const RATE_LIMIT_CONFIG_TTL_SECS: u64 = 60;

/// 抢限流配置写闸（b570）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_rate_limit_config(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &rate_limit_config_key(),
        RATE_LIMIT_CONFIG_TTL_SECS,
        "限流配置写操作",
    )
    .await
}

/// 参数配置写闸（b571）：全局一把。
///
/// 立案：`sys_config` 的唯一键是 `(tenant_id, config_key)`，覆盖同一张表的管理面
/// `add_config` / `edit_config` / `delete_configs` 与内部平台键 `set_platform_values`
/// 之间没有互斥：`add_config` 的唯一性预检与 INSERT 之间可并发撞索引（退化为通用重复
/// 错误）；`edit_config` 读旧行、改名预检与 `update_conn` 分处事务内外且无条件覆盖，
/// 并发删除后仍能改写已删行并写 UPDATE 审计，并发编辑静默覆盖先写者；`delete_configs`
/// 忽略 `delete_by_ids_conn` 的影响行数，并发双删重复写 DELETE 审计；内部 upsert 与
/// 管理面编辑/删除交错时也会让存量快照失真。配置是全局/租户共享的高频读元数据，
/// 临界区只含唯一性校验 + 单事务 + 精确缓存失效（毫秒级），统一一把写闸最稳妥。
pub fn config_write_key() -> String {
    format!("{LOCK_PREFIX}config:write")
}

/// 参数配置写闸 TTL（b571）：只兜持锁方崩溃止损。
pub const CONFIG_WRITE_TTL_SECS: u64 = 60;

/// 抢参数配置写闸（b571）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_config_write(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &config_write_key(),
        CONFIG_WRITE_TTL_SECS,
        "参数配置写操作",
    )
    .await
}

/// 通知公告生命周期/已读引用写闸（b572）：全局一把。
///
/// 立案：`sys_notice_read.notice_id` 逻辑引用 `sys_notice.notice_id`（删公告时级联清理已读）。
/// `mark_read` / `mark_read_all` 先在事务外查公告存活与租户，再由另一条连接写已读记录；
/// `delete_notice` 先在事务外查待删公告，再删除公告与已读记录。两侧无互斥时可交错：
/// 读方查得公告存活 → 删方删公告并清已读并提交 → 读方插入已读记录，终态留下指向已删
/// 公告的孤儿已读；同时 `edit_notice` / `delete_notice` 均无 CAS/行数校验，并发编辑覆盖、
/// 并发双删重复写 DELETE 审计。公告增删改与已读标记均为低频用户/管理操作，全局一把闸
/// 临界区只含一次读取/判定 + 单事务，不涉及按租户分片复杂度。
pub fn notice_refs_key() -> String {
    format!("{LOCK_PREFIX}notice:refs")
}

/// 通知公告写闸 TTL（b572）：只兜持锁方崩溃止损。
pub const NOTICE_REFS_TTL_SECS: u64 = 60;

/// 抢通知公告写闸（b572）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_notice_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &notice_refs_key(),
        NOTICE_REFS_TTL_SECS,
        "通知公告写操作",
    )
    .await
}

/// 字典类型-字典数据引用写闸（b572）：全局一把。
///
/// 立案：`sys_dict_data.dict_type` 按 `(tenant_id, dict_type)` 引用 `sys_dict_type`，
/// 表间无外键；字典类型的增改删（含改码级联、删除级联软删）与字典数据的增改删分属多条
/// 独立事务，读校验与写库之间没有共享互斥时可交错：新增/编辑数据先查得类型存活，类型
/// 同时被删除或改码并提交，数据仍按旧 `dict_type` 落库成为孤儿；类型删除忽略重命名软删
/// 的影响行数且重复删除会重复写 DELETE 审计；类型/数据编辑均为无条件 `update_conn`，
/// 并发编辑互相覆盖。字典管理写均为低频后台操作，全局一把闸避免 `(tenant_id, dict_type)`
/// 多键分片与改码跨键的锁序问题。
pub fn dict_refs_key() -> String {
    format!("{LOCK_PREFIX}dict:refs")
}

/// 字典管理写闸 TTL（b572）：只兜持锁方崩溃止损。
pub const DICT_REFS_TTL_SECS: u64 = 60;

/// 抢字典管理写闸（b572）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_dict_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &dict_refs_key(),
        DICT_REFS_TTL_SECS,
        "字典管理写操作",
    )
    .await
}

/// 定时任务管理写闸（b573）：全局一把。
///
/// 立案：`sys_job` 的编辑/删除/启停/新建分属多条独立事务，跨实例之间只靠进程内
/// `JOB_SCHED_GATE` 无法互斥：`edit_job` 整体转 ActiveModel 后无条件 `update_conn`，
/// 可与并发编辑互相覆盖或把已软删任务按旧 `del_flag='0'` 写回；`delete_jobs` 忽略
/// 重命名软删的影响行数，重复/并发删除会重复写 DELETE 审计；`add_job` 查重与插入分开，
/// 并发同名会撞 `uk_sys_job_name_group` 退化为通用错误；`edit_job` 改名为已存在组合时
/// 也无预检。任务管理写为低频后台操作，全局一把闸串行化「读旧态 → 写库 → 同步调度器」，
/// 进程内调度器动作序仍由 `JOB_SCHED_GATE` 保证，两者锁序固定为进程内闸先、共享写闸后。
pub fn job_write_key() -> String {
    format!("{LOCK_PREFIX}job:write")
}

/// 定时任务管理写闸 TTL（b573）：只兜持锁方崩溃止损。
pub const JOB_WRITE_TTL_SECS: u64 = 60;

/// 抢定时任务管理写闸（b573）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_job_write(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &job_write_key(),
        JOB_WRITE_TTL_SECS,
        "定时任务管理写操作",
    )
    .await
}

/// 消息渠道-模板引用写闸（b563）：全局一把。
///
/// 立案：`sys_msg_channel` 与 `sys_msg_template` 通过 `channel_code` 字符串互相引用，
/// 数据库没有外键。`delete_channel` 的占用检查在事务外，`add_template` / `edit_template`
/// / `edit_channel` 校验渠道后各自写行——「删除方查无引用 → 提交删除」与「模板方校验渠道
/// 存在 → 提交模板」可交错，终态留下指向已删渠道的启用模板，通知发送时静默失败。
/// 并发重复删除也会在事务外同时通过存在性检查，写出重复 DELETE 审计。
///
/// 用全局一把而不是按租户/编码分片：渠道编码全局唯一，但一条渠道可同时被同租户模板
/// 引用，改码级联还可能触碰多行；管理面写频率低，与 `report_dataset_refs_key` 同取舍。
pub fn msg_channel_ref_key() -> String {
    format!("{LOCK_PREFIX}msg:channel:ref")
}

/// 消息渠道-模板引用写闸 TTL：临界区含一次事务与改码级联，秒级；只兜崩溃止损。
pub const MSG_CHANNEL_REFS_TTL_SECS: u64 = 60;

/// 抢消息渠道-模板引用写闸（b563）：三档语义与 [`acquire_named_lock`] 同口径。
pub async fn acquire_msg_channel_refs(
    store: &Arc<dyn SharedStore>,
) -> Result<HeldLock<dyn SharedStore>, ServiceError> {
    acquire_named_lock(
        store,
        &msg_channel_ref_key(),
        MSG_CHANNEL_REFS_TTL_SECS,
        "消息渠道引用",
    )
    .await
}

/// 录制回放启动闸：按**录制**分片（`recording_id` 是全局主键，平台代管与租户自管
/// 天然落同一条键）。互斥的是「查 running → 建任务 → 落运行行」这个决定，不是执行段——
/// 运行行落库即释放，后续请求由 `find_running_run_of` 的 409 接管（b174 / N-172-A）。
pub fn recording_replay_key(recording_id: i64) -> String {
    format!("{LOCK_PREFIX}recording:replay:{recording_id}")
}

/// 用户匿名化闸：按**目标用户**分片（同一用户的重复/并发 anonymize 必须落同一条键）。
/// 互斥的是"读目标 → 判幂等 → 撤权（含全量 SSO token 吊销出站）→ 字段置换事务提交"
/// 整段——不做互斥时两个并发请求会各自通过 `is_anonymized` 判断，重复执行撤权外部副作用
/// 与审计留痕（结果幂等但副作用有界重复，b204 P2-1）。平台代管场景没有租户维度，
/// 锁键只按全局主键 user_id，天然覆盖所有调用路径。
pub fn erasure_key(user_id: i64) -> String {
    format!("{LOCK_PREFIX}erasure:{user_id}")
}

/// 分片合并闸：按**会话**分片（同一 session 的重复/并发 complete 必须落同一条键）。
/// 互斥的是"读会话 → 拼接 → 整对象扫描 → 落最终存储 → 删会话键"这一整段——
/// 与 PAT/部门树同族「读-判断-写」，只是键的粒度是上传会话（b197）。
/// 平台代管与租户自管天然落不同 tid（会话键本就含 tid），不共享同一会话。
pub fn chunk_complete_key(tenant_id: i64, session_id: &str) -> String {
    format!("{LOCK_PREFIX}chunk:complete:{tenant_id}:{session_id}")
}

/// 报表订阅推送闸：按**订阅**分片（sub_id 是全局主键，手动 `sub_run` 与定时
/// `run_due_subscriptions` 必须落同一条键，否则两路互不互斥）。
/// b232：互斥的是"读 sub → 判到期 → 生成快照 → 邮件/站内信投递（不可回滚外部副作用）
/// → 写 last_run_time"整窗。原实现在 1288 行投递后才裸写 last_run_time，
/// 定时×手动 / 手动×手动并发会用同一旧快照各自完整投递一次 ⇒ 收件人收到两份报表。
/// 用独立锁键而非把 last_run_time 当 CAS 版本号，是为了保留"全部投递失败不推进
/// last_run_time"的既有语义（b98）——版本号 CAS 会把失败轮也记成已执行。
pub fn report_sub_push_key(sub_id: i64) -> String {
    format!("{LOCK_PREFIX}report:sub:push:{sub_id}")
}

/// WebHook 失败日志重试闸：按**日志主键**分片（同一 log 的两次手动重试必须落同一条键）。
/// b232：`retry_logs` 读失败日志后逐条 `deliver_body`（外部 HTTP，不可回滚），
/// 原日志状态始终为 '1'、没有 CAS 认领 ⇒ 两次并发重试各发一次 HTTP，
/// 目标端点收到两份相同签名的重放。锁覆盖"读 → 原样重发 → 写新日志行"整窗。
pub fn webhook_retry_key(log_id: i64) -> String {
    format!("{LOCK_PREFIX}webhook:retry:{log_id}")
}

/// 消息发送日志重试闸：按**日志主键**分片（b331）。
///
/// `claim_retry` 只以 retry_count 做 CAS 认领，认领后 status 仍为 '2'、dispatch 在途
/// 期间新快照（retry_count+1）可被第二次重试再次认领 ⇒ 同一条短信/邮件被投递两次
/// （外部事实不可撤回）；成功/失败结局还会按主键覆盖互相冲掉。锁覆盖
/// "认领 → dispatch → 回写"整窗：抢不到闸 = 另一路正在重试本行 ⇒ 跳过该行。
/// 与 `webhook_retry_key` 同构（都是不可回滚出站事实），但键空间分开，互不阻塞。
pub fn msg_retry_key(log_id: i64) -> String {
    format!("{LOCK_PREFIX}msg:retry:{log_id}")
}

/// 流程审批写闸的键：按**单据**分片（租户 + 业务键 + 轮次）。
///
/// 为什么按单据而不是按任务行：会签/或签/加权的聚合判定是「读同节点全部行 →
/// 判节点是否完成 → 写单据投影」。两个审批人**各自的 task 行不同**，按行分片等于
/// 没有互斥：两人同时通过时，各自都读不到对方刚写的那行 approved ⇒ 都判"节点未完成"
/// ⇒ 节点永不收敛、单据停在 pending 且无待办（W-9 巡检只告警不回写，不可自愈）。
/// 同一单据的所有审批动作（approve/reject/减签）必须互相串行，不同单据互不影响。
pub fn flow_act_key(tenant_id: i64, biz_type: &str, biz_id: i64, round_no: i64) -> String {
    format!("{LOCK_PREFIX}flow:act:{tenant_id}:{biz_type}:{biz_id}:{round_no}")
}

/// b642：导出定时订阅单条执行闸（按用户 + 订阅 id 分片）。
///
/// 手动「立即运行」与调度器 `run_due_subscriptions` 共用同一条闸：同一订阅并发触发时
/// 只允许一路真正创建导出任务，另一路 429/跳过，避免重复生成两份大文件。
pub fn export_sub_run_key(user_id: i64, sub_id: &str) -> String {
    format!("{LOCK_PREFIX}export:sub:{user_id}:{sub_id}")
}

/// b643：导出定时订阅结果通知闸（按用户 + 订阅 + 任务分片）。
///
/// 任务 worker 终态回调与调度器每分钟补偿扫描可能同时看到同一条终态任务；
/// 该闸保证同一订阅的同一任务只真正投递一次（站内信/邮件/WebHook 事件）。
/// 按任务分片而不是按订阅：旧任务通知与新一轮触发的通知互不阻塞。
pub fn export_sub_notify_key(user_id: i64, sub_id: &str, task_id: i64) -> String {
    format!("{LOCK_PREFIX}export:sub-notify:{user_id}:{sub_id}:{task_id}")
}

/// 抢闸 → 执行 → 释放。`on_busy` 在闸已被占用时构造错误（调用方决定 409/429 与文案）。
///
/// `fut` 是惰性的：抢闸失败时它**不会**被执行，所以不要在外面先做有副作用的准备动作。
///
/// **释放的正确性（b184 + b325）**：闸用 `HeldLock` RAII 守卫持有——显式 `release().await`
/// 在业务 await 返回后 CAS 删除并 disarm；若 `fut` 被丢弃（客户端断开 / router 120s 止损 /
/// 进程收尾），Drop 兜底 spawn 一次后台 CAS 删除。b325 把释放从裸 `DEL` 升级为 fencing CAS：
/// 业务体超过 TTL 时，陈旧持锁者的释放因 token 不匹配删不掉后继者新抢到的锁。
pub async fn with_write_guard<T, Fut, B>(
    store: &Arc<dyn SharedStore>,
    key: &str,
    ttl_secs: u64,
    on_busy: B,
    fut: Fut,
) -> Result<T, ServiceError>
where
    B: FnOnce() -> ServiceError,
    Fut: Future<Output = Result<T, ServiceError>>,
{
    let handle = store.lock_acquire(key, ttl_secs).await.map_err(|e| {
        // fail-closed：存储不可用时拒绝，而不是放行。放行等于在故障期静默关闭保护，
        // 与 AGENTS A.2「限流/信号量不可用时拒绝而非放行」同口径。
        tracing::error!(lock = key, error = %e, "写路径互斥闸不可用（fail-closed 拒绝本次操作）");
        ServiceError::new(503, crate::tr!("error.common.concurrent_guard_unavailable"))
    })?;
    let Some(handle) = handle else {
        tracing::info!(lock = key, "写路径互斥闸已被占用，拒绝并发请求");
        // b452：`Retry-After` 在**唯一收敛点**统一附加，不交给各调用方的 `on_busy` 闭包。
        //
        // 立案：`on_busy` 由调用方构造错误，全仓 8 个调用点各写一遍
        // `ServiceError::new(429, ...)`（sys_dept / op_recording_replay / 上传分片 / 数据集引用 …），
        // 没有一处带 `Retry-After`。这属于 AGENTS「同一句规则写两遍就有两个严格度」的
        // 典型案例——要求每个新调用方都记得加，等于把契约押在人的记性上。
        //
        // 收敛到这里的语义依据：**只有本函数知道 `ttl_secs`**（调用方闭包拿不到），
        // 而 TTL 正是"最坏情况要等多久"的已知上界。调用方仍可自行 `.with_retry_after(x)`
        // 覆盖成更精确的值（后者生效），但"有没有这个头"不再取决于谁写的闭包。
        let mut err = on_busy();
        if err.retry_after.is_none() {
            err = err.with_retry_after(ttl_secs);
        }
        return Err(err);
    };

    // HeldLock 持有 fencing token：显式 release 与 Drop 兜底都是 CAS（仅匹配才删），
    // 覆盖整个 await 窗口且不会误删后继者的锁。
    let mut guard = HeldLock::new(store.clone(), handle);
    let result = fut.await;
    // 显式释放（best-effort：CAS 删除失败只告警、TTL 兜底）——disarm 后 Drop 不再重复释放。
    // 写闸无论业务成功/失败都必须释放，因此这里无条件 release（不像幂等槽成功时 keep）。
    guard.release().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_store::local_store::LocalStore;

    async fn test_store() -> std::sync::Arc<dyn SharedStore> {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        std::sync::Arc::new(LocalStore::new(db))
    }

    /// b184：future 在业务 await 点被丢弃（客户端断开 / 120s 止损 / 进程收尾）时，
    /// 闸必须由 Drop 兜底释放——否则该键挂满 TTL，期间所有写操作收到假 409。
    /// 这是本批修复的核心证据：旧写法在 `fut.await` 之后才手写 `del`，被丢弃时永不执行。
    #[tokio::test]
    async fn cancelled_future_releases_guard_via_drop() {
        let store = test_store().await;
        let key = pat_create_key(99);

        // 构造一个"抢到闸后停在 await 点永不返回"的 future，用 select! 在它占闸后主动丢弃。
        // 用一个 oneshot 通知"业务体已进入"确保闸确实已被抢占，再 drop 整个 with_write_guard future。
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (never_tx, never_rx) = tokio::sync::oneshot::channel::<()>();
        let _never_tx_keep = never_tx; // 保持 sender 存活 ⇒ never_rx.await 永不完成
        {
            let guard_future = with_write_guard(
                &store,
                &key,
                30,
                || ServiceError::new(429, "busy"),
                async move {
                    let _ = entered_tx.send(());
                    let _ = never_rx.await; // 永远停在 await 点
                    Ok::<_, ServiceError>(())
                },
            );
            let pin = std::pin::pin!(guard_future);
            // 驱动到"业务体已进入" ⇒ 闸已被抢，此时 drop
            // 两个分支都产出 unit（pin 分支为 !），无需 `let _ =` 包一层——
            // clippy::let_unit_value 在 --all-targets 门禁下会把它判成错误。
            tokio::select! {
                _ = pin => unreachable!("never_rx 不该完成"),
                _ = entered_rx => {},
            }
            // pin 在此离开作用域被 drop ⇒ 内部 guard 的 Drop spawn 后台删除
        }

        // 轮询重抢（不用固定 sleep）：Drop 兜底的后台删除完成后必须能立刻再抢到。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut reacquired = false;
        while tokio::time::Instant::now() < deadline {
            if store.lock_acquire(&key, 30).await.unwrap().is_some() {
                reacquired = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            reacquired,
            "future 被丢弃后闸必须由 Drop 兜底释放，否则该键在 TTL 内被假 409 锁死"
        );
    }

    /// 抢到闸时闭包被执行，且执行后闸被释放（同一键可以再次抢到）。
    #[tokio::test]
    async fn guard_runs_body_and_releases_afterwards() {
        let store = test_store().await;
        let key = pat_create_key(7);
        let value = with_write_guard(
            &store,
            &key,
            30,
            || ServiceError::bad_request("busy"),
            async { Ok::<_, ServiceError>(41) },
        )
        .await
        .expect("首次应抢到闸");
        assert_eq!(value, 41);
        assert!(
            store.lock_acquire(&key, 30).await.unwrap().is_some(),
            "执行结束后闸必须已释放（否则下一次操作会被永久拒绝）"
        );
    }

    /// 闸已被占用时：闭包**一次都不执行**，返回 on_busy 的错误。
    #[tokio::test]
    async fn busy_guard_never_runs_the_body() {
        let store = test_store().await;
        let key = dept_tree_key(3);
        assert!(
            store.lock_acquire(&key, 30).await.unwrap().is_some(),
            "预占必须成功"
        );

        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_in_body = ran.clone();
        let err = with_write_guard(
            &store,
            &key,
            30,
            || ServiceError::new(429, "busy"),
            async move {
                ran_in_body.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, ServiceError>(())
            },
        )
        .await
        .expect_err("闸已占用时必须拒绝");
        assert_eq!(err.code, 429);
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "闸已占用时业务闭包不得执行——否则保护等于不存在"
        );
        // b452：闸忙的 429 **必须带 Retry-After**，且值等于传入的 TTL。
        //
        // 立案：`on_busy` 闭包由调用方写、全仓 8 个调用点各写一遍
        // `ServiceError::new(429, ...)`，没有一处带这个头；而前端
        // `parseRetryAfterSeconds` / `useRetryAfterLock` / `common.retryAfterSeconds`
        // 文案早已就绪 ⇒ 用户只看到"请稍后重试"，不知道是 1 秒还是 30 秒。
        // 收敛点设在 `with_write_guard`（只有它知道 ttl_secs），本断言钉住这个契约。
        assert_eq!(
            err.retry_after,
            Some(30),
            "闸忙 429 必须带 Retry-After=TTL（否则客户端只能盲重试），实际 {:?}",
            err.retry_after
        );
    }

    /// b452：`Retry-After` 由收敛点填默认值，但**调用方可覆盖**成更精确的值。
    ///
    /// 为什么需要这条：`ttl_secs` 是"持锁方崩溃"的上界，某些入口知道更准的剩余时间
    /// （如登录锁定有真实的剩余次数窗口）。若收敛点强行覆写，调用方的精确值会被
    /// 静默丢弃——正是本项目「同一字段两处赋值，后写覆盖前写」的老形状。
    #[tokio::test]
    async fn caller_may_override_retry_after() {
        let store = test_store().await;
        let key = dept_tree_key(4);
        assert!(
            store.lock_acquire(&key, 30).await.unwrap().is_some(),
            "预占必须成功"
        );
        let err = with_write_guard(
            &store,
            &key,
            30,
            || ServiceError::new(429, "busy").with_retry_after(7),
            async { Ok::<_, ServiceError>(()) },
        )
        .await
        .expect_err("闸已占用时必须拒绝");
        assert_eq!(
            err.retry_after,
            Some(7),
            "调用方显式给出的精确值不得被 TTL 默认值覆盖"
        );
    }

    /// 闸键必须按用户/租户分片：不同用户、不同租户之间不得互相阻塞。
    #[tokio::test]
    async fn keys_are_scoped_by_user_and_tenant() {
        assert_ne!(pat_create_key(1), pat_create_key(2));
        assert_ne!(dept_tree_key(1), dept_tree_key(2));
        assert!(pat_create_key(9).starts_with(LOCK_PREFIX));
        assert!(dept_tree_key(9).starts_with(LOCK_PREFIX));
    }

    /// b331：消息重试闸按日志主键分片，且与 WebHook 重试分属不同键空间——
    /// 同一 log 的两次重试必须互斥，不同 log 与另一族投递不得互相阻塞。
    #[test]
    fn msg_retry_key_is_per_log_and_separate_from_webhook() {
        assert_eq!(
            msg_retry_key(7),
            msg_retry_key(7),
            "同一 log 必须落同一把锁"
        );
        assert_ne!(msg_retry_key(7), msg_retry_key(8), "不同 log 不得互相阻塞");
        assert_ne!(
            msg_retry_key(7),
            webhook_retry_key(7),
            "消息与 WebHook 重试是两族不可回滚投递，键空间必须分开"
        );
        assert!(msg_retry_key(7).starts_with(LOCK_PREFIX));
    }

    /// b197：分片合并闸必须按会话分片——同一会话的重复 complete 落同一把锁（互斥成立），
    /// 不同会话/不同租户互不阻塞（不得用全局单锁把并发上传串行化）。
    #[test]
    fn chunk_complete_key_is_scoped_by_tenant_and_session() {
        assert_eq!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(3, "sess-A"),
            "同一会话必须落同一把锁，否则重复 complete 不互斥"
        );
        assert_ne!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(3, "sess-B")
        );
        assert_ne!(
            chunk_complete_key(3, "sess-A"),
            chunk_complete_key(4, "sess-A")
        );
        assert!(chunk_complete_key(9, "s").starts_with(LOCK_PREFIX));
    }
    /// 业务闭包返回错误时闸也必须释放：否则一次普通校验失败会把该用户锁到 TTL 到期。
    #[tokio::test]
    async fn guard_releases_after_body_error() {
        let store = test_store().await;
        let key = pat_create_key(11);
        let err = with_write_guard(&store, &key, 30, || ServiceError::new(429, "busy"), async {
            Err::<i32, _>(ServiceError::bad_request("body failed"))
        })
        .await
        .expect_err("闭包错误必须原样上抛");
        assert_eq!(err.code, 400, "上抛的必须是业务闭包自己的错误");
        assert!(
            store.lock_acquire(&key, 30).await.unwrap().is_some(),
            "业务失败后闸必须已释放（否则失败一次要等 TTL 才能重试）"
        );
    }

    /// 后端不可用必须 fail-closed（503）且闭包不执行；不得把「存储坏了」当成「可以继续」。
    ///
    /// 用**已关闭的连接池**注入故障：这是真实的 store 失败路径，不是桩。
    #[tokio::test]
    async fn guard_is_fail_closed_when_the_store_is_unavailable() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        // `DatabaseConnection` 是克隆共享同一连接池：关掉克隆即关掉整池，
        // 后续任何查询都会失败 —— 这就是真实的「存储不可用」断面。
        db.clone().close().await.expect("关闭连接池失败");
        let store: Arc<dyn SharedStore> = std::sync::Arc::new(LocalStore::new(db));

        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_in_body = ran.clone();
        let err = with_write_guard(
            &store,
            "lock:test:store_down",
            30,
            || ServiceError::new(429, "busy"),
            async move {
                ran_in_body.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<_, ServiceError>(())
            },
        )
        .await
        .expect_err("存储不可用时必须拒绝本次操作");
        assert_eq!(err.code, 503, "存储故障必须映射成 503，而不是放行或 500");
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "闸不可用时业务闭包不得执行"
        );
        assert!(
            !err.message.is_empty(),
            "必须带可读文案（error.common.concurrent_guard_unavailable）"
        );
    }

    /// b325（C-1）：fencing token —— 业务体超过 TTL 后，陈旧持锁者的显式释放
    /// **不得删掉后继者已抢到的锁**。旧实现用裸 `DEL`，此断言必红；CAS 后必绿。
    ///
    /// 断面：A 以 ttl=1 抢锁 → 业务体内等到 TTL 过期 → B 抢同一键成功 →
    /// A 的 fut 返回、显式 release → 断言 B 的锁仍在（B 自己 lock_renew 成功）。
    #[tokio::test]
    async fn stale_holder_release_does_not_delete_successor_lock() {
        let store = test_store().await;
        let key = dept_tree_key(4242);
        let ttl = 1u64;

        // A 抢锁（ttl=1），业务体内等到过期，再让 B 抢同键。
        let (b_took_tx, b_took_rx) = tokio::sync::oneshot::channel::<()>();
        let (a_done_tx, a_done_rx) = tokio::sync::oneshot::channel::<()>();
        let b_handle = std::sync::Arc::new(tokio::sync::Mutex::new(None));

        // spawn 要求 'static：把 store/key/ttl 的 owned 值 move 进外层 async 块，
        // 在内层对它们取引用传给 with_write_guard。
        let store_for_a = store.clone();
        let key_for_a = key.clone();
        let b_handle_for_a = b_handle.clone();
        let a_future = async move {
            let store = store_for_a;
            let key = key_for_a;
            let store_for_b = store.clone();
            let key_for_b = key.clone();
            let b_handle = b_handle_for_a;
            with_write_guard(
                &store,
                &key,
                ttl,
                || ServiceError::new(429, "busy"),
                async move {
                    // 等租约真实过期（1.2s 略大于 1s TTL）——这是"业务体超过 TTL"的断面。
                    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                    // B 在 A 已过期期间抢同键，必须成功。
                    let b = store_for_b
                        .lock_acquire(&key_for_b, 30)
                        .await
                        .unwrap()
                        .expect("TTL 过期后 B 必须能抢占");
                    *b_handle.lock().await = Some(b);
                    let _ = b_took_tx.send(());
                    // A 等 B 抢占完成后结束业务体，随后 with_write_guard 会显式 release。
                    let _ = a_done_rx.await;
                    Ok::<_, ServiceError>(())
                },
            )
            .await
        };

        // 驱动 A 到"B 已抢占"断面。
        let a_task = tokio::spawn(a_future);
        tokio::time::timeout(std::time::Duration::from_secs(5), b_took_rx)
            .await
            .expect("A 业务体必须在 TTL 过期后放行 B 抢占")
            .expect("b_took channel 不该关闭");

        // A 的业务体即将返回 ⇒ 随即触发 A 的显式 release（陈旧释放）。
        let _ = a_done_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(5), a_task)
            .await
            .expect("A 必须结束")
            .expect("A 任务不该 panic")
            .expect("A 业务体返回 Ok");

        // 关键断言：B 的锁必须仍在——用 B 的 handle 续期成功来证明它没被 A 误删。
        let b = b_handle.lock().await.take().expect("B 必须已抢到锁");
        assert!(
            store.lock_renew(&b, 30).await.expect("lock_renew 不该报错"),
            "陈旧持锁者 A 的 release 不得删掉后继者 B 的锁（fencing token 必须生效）"
        );
    }

    /// b309：审批闸的键必须按**单据**分片——同一单据的所有动作同键（互斥），
    /// 不同租户/业务键/轮次必须不同键（否则会把无关单据串行掉，审批互相阻塞）。
    #[test]
    fn flow_act_key_is_scoped_by_document_not_by_task() {
        let base = flow_act_key(7, "leave", 100, 1);
        assert_eq!(
            base,
            flow_act_key(7, "leave", 100, 1),
            "同一单据的任意两次审批必须落到同一个键"
        );
        for other in [
            flow_act_key(8, "leave", 100, 1),
            flow_act_key(7, "expense", 100, 1),
            flow_act_key(7, "leave", 101, 1),
            flow_act_key(7, "leave", 100, 2),
        ] {
            assert_ne!(base, other, "不同单据/租户/轮次不得共用一把闸");
        }
        assert!(
            base.contains("leave") && base.contains("100"),
            "键必须可读（排障时要能看出是哪张单据）：{base}"
        );
    }

    /// b410：抢锁三档语义（退避次数 / 退避间隔 / 429 与 503 的取舍）**全仓只能有一份实现**。
    ///
    /// 立案：`acquire_rbac_bind` 与 `acquire_report_dataset_refs` 原先各自内联了一份与
    /// `acquire_named_lock` 逐行同款的循环 —— 三份副本三个严格度，改一处必漏两处。
    /// 判据取"文件里 `for attempt in 0..3u64` 恰出现 1 次"，并逐个点名三个入口**不得**
    /// 自带该循环；只断言"函数存在"会让副本重新长回来时照样绿。
    ///
    /// 变异实证：把任一入口改回内联循环 ⇒ 计数变 2 / 点名命中，双红。
    #[test]
    fn lock_acquire_semantics_have_a_single_implementation() {
        let text = crate::common::prod_scan::prod_file(
            "src/common/write_guard.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            text.matches("for attempt in 0..3u64").count(),
            1,
            "退避/429/503 三档语义只允许一份实现（副本 = 两个严格度）"
        );
        for fname in [
            "acquire_rbac_bind",
            "acquire_report_dataset_refs",
            "acquire_report_config_refs",
            "acquire_oauth_provider_refs",
            "acquire_alert_rule_refs",
            "acquire_rate_limit_config",
            "acquire_config_write",
            "acquire_notice_refs",
            "acquire_dict_refs",
            "acquire_job_write",
        ] {
            let body = crate::common::prod_scan::fn_body(&text, &format!("pub async fn {fname}("))
                .unwrap_or_else(|| panic!("{fname} 必须存在且花括号闭合"));
            assert!(
                !body.contains("for attempt in"),
                "{fname} 不得自带抢锁循环——它必须委派给 acquire_named_lock"
            );
            assert!(
                body.contains("acquire_named_lock("),
                "{fname} 必须委派给 acquire_named_lock"
            );
        }
    }

    /// b568：报表配置/订阅引用写闸必须是独立键空间（不得与数据集引用闸或消息引用闸
    /// 混用，否则无关管理操作互相 429），且键可读便于排障。
    #[test]
    fn report_config_refs_key_is_distinct_and_readable() {
        let key = report_config_refs_key();
        assert!(key.starts_with("lock:"), "锁键必须带统一前缀: {key}");
        assert!(
            key.contains("report") && key.contains("config"),
            "键应可读: {key}"
        );
        assert_ne!(key, report_dataset_refs_key(), "不得复用数据集引用闸键");
        assert_ne!(key, msg_channel_ref_key(), "不得复用消息引用闸键");
    }

    /// b569：OAuth 提供商配置/绑定引用写闸必须是独立键空间（与报表配置、消息渠道、
    /// 数据集引用等闸互不重叠，避免无关管理操作互相 429），且键可读。
    #[test]
    fn oauth_provider_refs_key_is_distinct_and_readable() {
        let key = oauth_provider_refs_key();
        assert!(key.starts_with("lock:"), "锁键必须带统一前缀: {key}");
        assert!(
            key.contains("oauth") && key.contains("provider"),
            "键应可读: {key}"
        );
        for other in [
            report_dataset_refs_key(),
            report_config_refs_key(),
            msg_channel_ref_key(),
        ] {
            assert_ne!(key, other, "不得复用其它引用/配置闸键: {other}");
        }
    }

    /// b570：告警规则与限流配置写闸必须各自独立且可读，不与既有引用/配置闸撞键。
    #[test]
    fn alert_rule_and_rate_limit_keys_are_distinct_and_readable() {
        let alert_key = alert_rule_refs_key();
        let rate_key = rate_limit_config_key();
        assert!(
            alert_key.starts_with("lock:"),
            "锁键必须带统一前缀: {alert_key}"
        );
        assert!(
            rate_key.starts_with("lock:"),
            "锁键必须带统一前缀: {rate_key}"
        );
        assert!(
            alert_key.contains("alert") && alert_key.contains("rule"),
            "告警键应可读: {alert_key}"
        );
        assert!(
            rate_key.contains("rate_limit") && rate_key.contains("config"),
            "限流键应可读: {rate_key}"
        );
        assert_ne!(alert_key, rate_key, "告警与限流不得共用写闸");
        for other in [
            report_dataset_refs_key(),
            report_config_refs_key(),
            oauth_provider_refs_key(),
            msg_channel_ref_key(),
        ] {
            assert_ne!(alert_key, other, "告警闸不得复用其它闸键: {other}");
            assert_ne!(rate_key, other, "限流闸不得复用其它闸键: {other}");
        }
    }

    /// b571：参数配置写闸必须是独立键空间（不得与告警、限流、报表、消息、OAuth 等
    /// 管理闸混用，否则无关管理操作互相 429），且键可读便于排障。
    #[test]
    fn config_write_key_is_distinct_and_readable() {
        let key = config_write_key();
        assert!(key.starts_with("lock:"), "锁键必须带统一前缀: {key}");
        assert!(
            key.contains("config") && key.contains("write"),
            "键应可读: {key}"
        );
        for other in [
            alert_rule_refs_key(),
            rate_limit_config_key(),
            report_dataset_refs_key(),
            report_config_refs_key(),
            oauth_provider_refs_key(),
            msg_channel_ref_key(),
            rbac_bind_key(),
        ] {
            assert_ne!(key, other, "参数配置闸不得复用其它闸键: {other}");
        }
    }

    /// b572：通知公告与字典管理写闸必须各自独立可读，不得与既有管理闸串键。
    #[test]
    fn notice_and_dict_refs_keys_are_distinct_and_readable() {
        let notice_key = notice_refs_key();
        let dict_key = dict_refs_key();
        assert!(notice_key.starts_with("lock:") && notice_key.contains("notice"));
        assert!(notice_key.contains("refs"), "键应可读: {notice_key}");
        assert!(dict_key.starts_with("lock:") && dict_key.contains("dict"));
        assert!(dict_key.contains("refs"), "键应可读: {dict_key}");
        assert_ne!(notice_key, dict_key);
        for other in [
            config_write_key(),
            alert_rule_refs_key(),
            rate_limit_config_key(),
            report_dataset_refs_key(),
            report_config_refs_key(),
            oauth_provider_refs_key(),
            msg_channel_ref_key(),
            rbac_bind_key(),
        ] {
            assert_ne!(notice_key, other, "公告闸不得复用其它闸键: {other}");
            assert_ne!(dict_key, other, "字典闸不得复用其它闸键: {other}");
        }
    }

    /// b573：定时任务管理写闸必须独立可读，不得与既有管理闸串键。
    #[test]
    fn job_write_key_is_distinct_and_readable() {
        let job_key = job_write_key();
        assert!(job_key.starts_with("lock:") && job_key.contains("job"));
        assert!(job_key.contains("write"), "键应可读: {job_key}");
        for other in [
            config_write_key(),
            alert_rule_refs_key(),
            rate_limit_config_key(),
            report_dataset_refs_key(),
            report_config_refs_key(),
            oauth_provider_refs_key(),
            msg_channel_ref_key(),
            rbac_bind_key(),
            notice_refs_key(),
            dict_refs_key(),
        ] {
            assert_ne!(job_key, other, "任务管理闸不得复用其它闸键: {other}");
        }
    }
}
