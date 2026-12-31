// stepby-axum/src/state.rs
//! 应用全局共享状态。
//! 共享态存储双档改造：`redis: ConnectionManager` 字段切换为
//! `store: Arc<dyn SharedStore>`（`[cache].mode = local | redis`，
//! 方案 docs/optimization/ZERO-DEPENDENCY-DEPLOYMENT-PLAN-2026-10-01.md），
//! 调用点通过 trait 方法读写共享态，不再感知具体档位。

use crate::common::ws_queue;
use crate::common::ws_realtime_metrics::{self, FanoutQueueOutcome};
use crate::config::Settings;
use crate::handler::ws_handler::WsMessage;
use crate::observability::Observability;
use crate::repository::sys_logininfor::SysLogininforRepository;
use crate::scheduler::JobScheduler;
use crate::service::{
    AuthService, GenTableService, IpLocationService, MailerService, SsoService, SysAlertService,
    SysBackupService, SysConfigService, SysDeptService, SysDictService, SysFlowService,
    SysFrontendErrorService, SysHttpDebugService, SysJobService, SysLogininforService,
    SysMenuService, SysMsgService, SysNoticeService, SysOauthService, SysOperLogService,
    SysPatService, SysPostService, SysRateLimitService, SysReportService, SysRoleService,
    SysTaskService, SysTenantDomainService, SysTenantNavService, SysTenantService,
    SysUserPrefService, SysUserService, SysWebHookService, UserErasureService, WebauthnService,
};
use crate::utils::ip_location::IpLocator;
use sea_orm::DatabaseConnection;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::{broadcast, mpsc};

/// 一条活跃 WebSocket 连接的登记项
///
/// `tenant_id` 取握手 JWT 的 `tid`（与请求期租户判定同源）。公告类消息按它过滤：
/// 平台操作者（tid=0）与租户用户各自只收到本租户的公告；跨租户推送在本仓
/// 结构上不成立（b100 立，配套集成测试 `ws_broadcast_to_tenant_is_scoped`）。
///
/// `tx` 是**有界**发送端（容量 = `ws_queue::USER_QUEUE_CAPACITY`，b156 收 N-155-E）：
/// 此前写成 `UnboundedSender`，于是"客户端消费不过来"这件事在结构上不可能发生，
/// 队列长度只由内存决定，而 `MAX_WS_CONN_PER_USER` 限的是连接数不是排队字节数。
pub struct WsConn {
    pub tenant_id: i64,
    pub tx: mpsc::Sender<WsMessage>,
}

/// 跨实例 WebSocket 推送总线的 Redis Pub/Sub 频道（b680）
///
/// 所有实例订阅同一频道；帧内带 `origin` 实例标识用于跳过本实例（本地投递已在调用点完成，
/// 不重复入队）。
pub const WS_REALTIME_CHANNEL: &str = "stepby:ws:fanout";

/// 跨实例推送本地待发布队列容量（b680）
///
/// 有界队列 + 非阻塞 `try_send`：Redis 故障/积压时最多丢失提示帧，不拖慢业务请求；
/// 提示帧本就要求客户端回源刷新，丢弃不造成状态不一致。
pub const WS_REALTIME_QUEUE_CAPACITY: usize = 1024;

/// 跨实例推送单帧最大字节数（防御被污染的频道消息占用内存）
pub const WS_REALTIME_MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// 跨实例 WebSocket 推送帧（b680）
///
/// 只承载"投给谁的哪类提示帧"：`origin` = 发布实例标识（接收端据此跳过自身，防回环重复），
/// `scope` = `"user"` | `"tenant"`，`target_id` 对应 `user_id` / `tenant_id`。
/// 帧内容与本地 `WsHub::broadcast_to_user/tenant` 的 `msg_type + data` 完全同形。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RealtimeFanoutFrame {
    pub origin: String,
    pub scope: String,
    pub target_id: i64,
    pub msg_type: String,
    pub data: serde_json::Value,
}

/// 跨实例推送帧目标合法性唯一判据（b680）
///
/// 用户 scope 目标必须为正（`user_id > 0`）；租户 scope 允许 `0`（平台租户，平台公告
/// 发给 `tid=0` 的在线操作者），只拒绝负数。未知 scope 一律非法。解析校验与远端投递
/// 共用本函数，避免两端各写一份规则漂移。
pub fn realtime_target_is_valid(scope: &str, target_id: i64) -> bool {
    match scope {
        "user" => target_id > 0,
        "tenant" => target_id >= 0,
        _ => false,
    }
}

/// 进程内 WebSocket 连接注册表与定向投递入口（b679 从 `AppState` 抽出）
///
/// 消息/告警/报表/流程/调度器等后台 Service 需要向在线用户的 WebSocket 连接推送提示，
/// 但它们的构造过程拿不到完整的 `AppState`。把连接注册表做成可共享的 `Arc<WsHub>`，
/// 由启动引导创建同一份实例并注入 `AppState` 与调度器，所有发送路径消费同一注册表，
/// 不需要为推送再引入全局静态或第二套连接表。
///
/// 多实例部署语义（b680）：本地注册表只覆盖**当前进程**的连接；Redis 共享态档由
/// `with_realtime_bus` 注入有界发布队列，`broadcast_to_user/tenant` 在完成本地投递的
/// 同时把同一帧广播到跨实例总线，其它实例的订阅 worker 收到后只投本地连接（按 `origin`
/// 跳过发布者自己）。local 档无总线（单进程语义，`realtime_tx = None`）。
pub struct WsHub {
    users: RwLock<HashMap<i64, Vec<WsConn>>>,
    /// 本实例唯一标识（跨实例总线去重判据；单测/单机 `default()` 也生成独立值）
    instance_id: String,
    /// 跨实例发布队列发送端（`None` = 不启用跨实例扇出）
    realtime_tx: Option<mpsc::Sender<RealtimeFanoutFrame>>,
}

impl Default for WsHub {
    fn default() -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
            instance_id: new_instance_id(),
            realtime_tx: None,
        }
    }
}

/// 生成实例唯一标识（UUID v4；日志/总线帧内只用于同源去重，不承载业务语义）
fn new_instance_id() -> String {
    format!("inst-{}", uuid::Uuid::new_v4().simple())
}

impl WsHub {
    /// 以共享态存储构造带跨实例总线的 WsHub（b680）
    ///
    /// 返回 `(hub, publisher_rx)`：`publisher_rx = Some` 时调用方必须启动发布/订阅 worker
    /// （`service::ws_realtime_service::start_realtime_workers`），否则帧只进队列无人发布。
    /// 存储不支持实时总线（local 档 / 未注入 PubSub 客户端的 RedisStore）时
    /// 返回 `(默认 WsHub, None)` —— 单进程语义，调用点零分支。
    pub fn with_realtime_bus(
        store: &Arc<dyn crate::shared_store::SharedStore>,
    ) -> (Self, Option<mpsc::Receiver<RealtimeFanoutFrame>>) {
        if !store.supports_realtime_bus() {
            return (Self::default(), None);
        }
        let (tx, rx) = mpsc::channel(WS_REALTIME_QUEUE_CAPACITY);
        (
            Self {
                users: RwLock::new(HashMap::new()),
                instance_id: new_instance_id(),
                realtime_tx: Some(tx),
            },
            Some(rx),
        )
    }

    /// 本实例标识（测试/诊断用；跨实例去重判据）
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 测试专用：构造一条内存跨实例发布队列（不依赖真实 Redis）
    #[cfg(test)]
    pub(crate) fn for_test_with_fanout() -> (Self, mpsc::Receiver<RealtimeFanoutFrame>) {
        let (tx, rx) = mpsc::channel(WS_REALTIME_QUEUE_CAPACITY);
        (
            Self {
                users: RwLock::new(HashMap::new()),
                instance_id: new_instance_id(),
                realtime_tx: Some(tx),
            },
            rx,
        )
    }

    /// 把一帧提示消息放入跨实例发布队列（非阻塞有界；本方法不直接触碰 Redis）
    fn enqueue_fanout(
        &self,
        scope: &'static str,
        target_id: i64,
        msg_type: &str,
        data: &serde_json::Value,
    ) {
        let Some(tx) = self.realtime_tx.as_ref() else {
            return;
        };
        let frame = RealtimeFanoutFrame {
            origin: self.instance_id.clone(),
            scope: scope.to_string(),
            target_id,
            msg_type: msg_type.to_string(),
            data: data.clone(),
        };
        match tx.try_send(frame) {
            Ok(()) => {
                ws_realtime_metrics::record_queue(FanoutQueueOutcome::Enqueued);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                ws_realtime_metrics::record_queue(FanoutQueueOutcome::DroppedFull);
                tracing::warn!(
                    scope,
                    target_id,
                    msg_type,
                    "跨实例 WS 推送队列已满，已丢弃该帧（提示通道，客户端可回源刷新）"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                ws_realtime_metrics::record_queue(FanoutQueueOutcome::Closed);
                tracing::debug!(scope, target_id, msg_type, "跨实例 WS 发布 worker 已停止");
            }
        }
    }

    /// 应用来自跨实例总线的一帧（只投本地连接，不再入发布队列）
    ///
    /// 同 `origin` 直接跳过：发布实例在调用点已完成本地投递，回环再投会让本机在线用户
    /// 重复收到同一提示。非法 scope/非正目标 id 丢弃并留痕（防御脏消息）。
    pub fn apply_remote_frame(&self, frame: &RealtimeFanoutFrame) {
        if frame.origin == self.instance_id {
            ws_realtime_metrics::record_remote_frame(
                ws_realtime_metrics::RemoteFrameOutcome::LoopbackSkipped,
            );
            return;
        }
        // 目标 id 合法性按 scope 区分（唯一判据见 realtime_target_is_valid）。
        if !realtime_target_is_valid(&frame.scope, frame.target_id) {
            ws_realtime_metrics::record_remote_frame(
                ws_realtime_metrics::RemoteFrameOutcome::Rejected,
            );
            tracing::warn!(
                origin = %frame.origin,
                scope = %frame.scope,
                target_id = frame.target_id,
                "跨实例 WS 帧目标 id 非法，已丢弃"
            );
            return;
        }
        ws_realtime_metrics::record_remote_frame(ws_realtime_metrics::RemoteFrameOutcome::Applied);
        let msg = WsMessage::new(&frame.msg_type, frame.data.clone());
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        match frame.scope.as_str() {
            "user" => {
                if let Some(conns) = users.get(&frame.target_id) {
                    for conn in conns {
                        let outcome =
                            ws_queue::deliver(ws_queue::Scope::User, &conn.tx, msg.clone());
                        ws_realtime_metrics::record_remote_delivery("user", outcome);
                        if outcome != ws_queue::QueueOutcome::Delivered {
                            tracing::debug!(
                                user_id = frame.target_id,
                                msg_type = %frame.msg_type,
                                "跨实例 WS 定向投递未入队（结局见 /metrics 的 stepby_ws_realtime_remote_deliveries_total 与 stepby_ws_queue_total）"
                            );
                        }
                    }
                }
            }
            "tenant" => {
                for conns in users.values() {
                    for conn in conns.iter().filter(|c| c.tenant_id == frame.target_id) {
                        let outcome =
                            ws_queue::deliver(ws_queue::Scope::Tenant, &conn.tx, msg.clone());
                        ws_realtime_metrics::record_remote_delivery("tenant", outcome);
                        if outcome != ws_queue::QueueOutcome::Delivered {
                            tracing::debug!(
                                tenant_id = frame.target_id,
                                msg_type = %frame.msg_type,
                                "跨实例 WS 租户广播未入队（结局见 /metrics 的 stepby_ws_realtime_remote_deliveries_total 与 stepby_ws_queue_total）"
                            );
                        }
                    }
                }
            }
            other => {
                // realtime_target_is_valid 已拦下未知 scope，这里仅作防御性留痕；
                // 非法帧的 rejected 计数已在函数入口统一记过一次，不重复记账。
                tracing::warn!(scope = other, "跨实例 WS 帧 scope 非法，已丢弃");
            }
        }
    }
    /// 注册一个用户的 WebSocket 连接发送端（连接建立时调用）
    pub fn register(&self, user_id: i64, tenant_id: i64, tx: mpsc::Sender<WsMessage>) {
        let mut users = self.users.write().unwrap_or_else(|e| e.into_inner());
        users
            .entry(user_id)
            .or_default()
            .push(WsConn { tenant_id, tx });
    }

    /// 注销一个用户的 WebSocket 连接发送端（连接关闭时调用）
    pub fn unregister(&self, user_id: i64, tx: &mpsc::Sender<WsMessage>) {
        let mut users = self.users.write().unwrap_or_else(|e| e.into_inner());
        if let Some(conns) = users.get_mut(&user_id) {
            conns.retain(|c| !c.tx.same_channel(tx));
            if conns.is_empty() {
                users.remove(&user_id);
            }
        }
    }

    /// 定向推送消息到指定用户的全部活跃 WebSocket 连接（P0-2）
    ///
    /// 队列满时丢这一帧并计数（见 [`crate::common::ws_queue`]）；帧是提示通道，
    /// 客户端收到后应回源读取权威状态。
    pub fn broadcast_to_user(&self, user_id: i64, msg_type: &str, data: serde_json::Value) {
        // b680：先入跨实例发布队列（非阻塞有界 try_send），再做本地投递；无总线时为 no-op。
        self.enqueue_fanout("user", user_id, msg_type, &data);
        let msg = WsMessage::new(msg_type, data);
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        if let Some(conns) = users.get(&user_id) {
            for conn in conns {
                if ws_queue::deliver(ws_queue::Scope::User, &conn.tx, msg.clone())
                    != ws_queue::QueueOutcome::Delivered
                {
                    tracing::debug!(
                        user_id,
                        msg_type,
                        "WebSocket 定向投递未入队（结局与规模见 /metrics 的 stepby_ws_queue_total）"
                    );
                }
            }
        }
    }

    /// 向指定租户的全部活跃连接推送消息（公告实时链路，b100）
    pub fn broadcast_to_tenant(
        &self,
        tenant_id: i64,
        msg_type: &str,
        data: serde_json::Value,
    ) -> usize {
        // b680：与定向推送同一口径——本地广播 + 跨实例队列，其它实例的订阅 worker 只投本地连接。
        self.enqueue_fanout("tenant", tenant_id, msg_type, &data);
        let msg = WsMessage::new(msg_type, data);
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        let mut delivered = 0usize;
        for conns in users.values() {
            for conn in conns.iter().filter(|c| c.tenant_id == tenant_id) {
                if ws_queue::deliver(ws_queue::Scope::Tenant, &conn.tx, msg.clone())
                    == ws_queue::QueueOutcome::Delivered
                {
                    delivered += 1;
                } else {
                    tracing::debug!(
                        tenant_id,
                        msg_type,
                        "WebSocket 租户广播未入队（结局与规模见 /metrics 的 stepby_ws_queue_total）"
                    );
                }
            }
        }
        delivered
    }

    /// 定向队列的实时快照（`/metrics` 的"事实"那一栏，b156）
    pub fn ws_queue_snapshot(&self) -> ws_queue::QueueSnapshot {
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        let mut live_connections = 0usize;
        let mut min_remaining_frames: Option<usize> = None;
        for conns in users.values() {
            for conn in conns {
                live_connections += 1;
                let remaining = conn.tx.capacity();
                min_remaining_frames =
                    Some(min_remaining_frames.map_or(remaining, |cur| cur.min(remaining)));
            }
        }
        ws_queue::QueueSnapshot {
            live_connections,
            min_remaining_frames,
        }
    }

    /// 跨实例发布队列的实时快照（`/metrics` 渲染"承诺/事实"；未启用总线时为 0/0）
    pub fn ws_realtime_queue_snapshot(&self) -> ws_realtime_metrics::QueueGauges {
        let Some(tx) = self.realtime_tx.as_ref() else {
            return ws_realtime_metrics::QueueGauges::default();
        };
        let remaining = tx.capacity();
        ws_realtime_metrics::QueueGauges {
            capacity: WS_REALTIME_QUEUE_CAPACITY as u64,
            depth: WS_REALTIME_QUEUE_CAPACITY.saturating_sub(remaining) as u64,
        }
    }
}

/// 应用全局共享状态
/// 通过 Axum `State<Arc<AppState>>` 注入到所有 handler
/// 注：AppState 本身无需 Clone，因始终通过 `Arc<AppState>` 共享
pub struct AppState {
    /// 数据库连接池
    pub db: DatabaseConnection,
    /// 共享态存储（`[cache].mode` 双档：local = 纯 SQL 承载 / redis = 现状 Redis 命令）。
    /// 业务代码经 `SharedStore` trait 方法读写，不直接触碰 Redis 连接。
    pub store: Arc<dyn crate::shared_store::SharedStore>,
    /// 仅供 `[rate_limit].mode = "redis"` 的 Lua 令牌桶使用的原生 Redis 连接。
    /// 该模式与 local 档互斥：local 档（或 Redis 未初始化）时为 None，
    /// 中间件对此 fail-closed（与 Redis 命令失败同口径返回 503）。
    pub redis_conn: Option<crate::db::redis::RedisConnection>,
    /// 全局配置
    pub config: Arc<Settings>,
    /// 用户模块 Service
    pub user_service: SysUserService,
    /// GDPR 被遗忘权 / 用户匿名化 Service（能力位 `privacy.user_erasure` 门控）
    pub user_erasure_service: UserErasureService,
    /// WebAuthn / Passkey Service（能力位 `auth.webauthn` 门控；默认 off ⇒ 端点 404）
    pub webauthn_service: WebauthnService,
    /// 用户消息偏好 / 免打扰 Service
    pub user_pref_service: SysUserPrefService,
    /// 个人访问令牌（PAT）Service（Tier-S #3）
    pub pat_service: SysPatService,
    /// 角色模块 Service
    pub role_service: SysRoleService,
    /// 菜单模块 Service
    pub menu_service: SysMenuService,
    /// 通知公告模块 Service
    pub notice_service: SysNoticeService,
    /// 部门模块 Service
    pub dept_service: SysDeptService,
    pub tenant_service: SysTenantService,
    /// 租户域名绑定 Service（多租户 Phase 3 域名链路：DNS TXT 验证 + host→tid 解析）
    pub tenant_domain_service: SysTenantDomainService,
    /// 租户自建导航 L3 Service（批次 3：能力位 nav.l3 门控的导航结构 CRUD）
    pub tenant_nav_service: SysTenantNavService,
    /// 认证服务
    pub auth_service: AuthService,
    /// 定时任务 Service
    pub job_service: SysJobService,
    /// 字典模块 Service
    pub dict_service: SysDictService,
    /// 参数配置模块 Service
    pub config_service: SysConfigService,
    /// 岗位模块 Service
    pub post_service: SysPostService,
    /// 操作日志 Service
    pub oper_log_service: SysOperLogService,
    /// 审计合规域 Service（数据变更留痕查询 + 导出）
    pub audit_change_service: crate::service::sys_audit_change_service::SysAuditChangeService,
    pub frontend_error_service: SysFrontendErrorService,
    /// API 限流配置 Service
    pub rate_limit_service: SysRateLimitService,
    /// HTTP 响应缓存句柄（b304c：从 route_layer 独立实例收编进 AppState——
    /// 字典类型写路径与备份恢复收尾需要调用 `invalidate_all` 做本进程显式失效，
    /// 独立实例状态下写路径拿不到它；路由挂载处与写路径共享同一实例）
    pub response_cache: crate::middleware::ResponseCache,
    /// 告警规则引擎 Service（指标采集 / 评估 / 通知）
    pub alert_service: SysAlertService,
    /// 字段级权限 M2：角色字段权限矩阵服务（三层开关判定链单一入口）
    pub field_perm_service: crate::service::sys_role_field_perm_service::SysRoleFieldPermService,
    /// 登录日志 Service
    pub logininfor_service: SysLogininforService,
    /// 代码生成模块 Service
    pub gen_table_service: GenTableService,
    /// 数据备份 Service
    pub backup_service: SysBackupService,
    /// 任务进度 Service
    pub task_service: SysTaskService,
    /// 操作录制与回放 Service（录制抬头/步骤/脚本导出）
    pub op_recording_service: crate::service::op_recording::OpRecordingService,
    /// 操作回放执行器（后台回环 HTTP 重放 + 逐步骤结论）
    pub op_recording_replay_service: crate::service::op_recording_replay::OpRecordingReplayService,
    /// 录制快捷命令（个人级配置 + 委托回放执行）
    pub recording_command_service:
        crate::service::recording_command_service::RecordingCommandService,
    /// 消息渠道与模板管理 Service
    pub msg_service: SysMsgService,
    /// 审批工作流 Service（方案 B′）
    /// G-02 M1：可视化流程定义（flow_definition CRUD/发布）
    pub flow_definition_service: crate::service::flow_definition_service::FlowDefinitionService,
    /// G-01 M1：报表数据集与大屏（dataset CRUD/试跑 + dashboard 存取）
    pub report_dataset_service: crate::service::report_dataset_service::ReportDatasetService,
    pub flow_service: SysFlowService,
    /// 第三方登录（OAuth2/OIDC/SSO）Service
    pub oauth_service: SysOauthService,
    /// 单点登录 / OIDC Provider（本系统作为授权服务器）Service（Tier B）
    pub sso_service: SsoService,
    /// v5-D12：SCIM 2.0 用户目录同步 Service（外部 IdP provisioning）
    pub scim_service: crate::service::scim_service::ScimService,
    /// v5-D12 Group：SCIM Group 双映射联动引擎（组→角色集合 / 组→兼职部门）
    pub scim_group_service: crate::service::scim_group_service::ScimGroupService,
    /// 在线 HTTP 调试器 Service（服务端转发 + SSRF 防护）
    pub http_debug_service: SysHttpDebugService,
    /// 报表中心 + 定时订阅推送 Service
    pub report_service: SysReportService,
    /// 报表看板（配置化只读报表 v1；数据源白名单）
    pub report_board_service: crate::service::sys_report_board_service::SysReportBoardService,
    /// WebHook 事件订阅 Service（出站回调配置 + 投递记录 + 事件分发）
    pub web_hook_service: SysWebHookService,
    /// 邮件发送 Service（未启用时降级为 no-op）
    pub mailer_service: MailerService,
    /// 定时任务调度器
    pub job_scheduler: Arc<JobScheduler>,
    /// IP 归属地查询器（mmdb 文件不存在时所有查询返回空字符串）
    /// 通过 Arc 共享，支持后台管理触发热加载（reload 不重启服务）
    pub ip_locator: Arc<IpLocator>,
    /// IP 库管理 Service（下载/解压/校验/热加载/配置加解密）
    pub ip_location_service: IpLocationService,
    /// AI 助手运行时配置 Service（AI-01：sys.ai.* 双源热化 + api_key 信封加密）
    pub ai_config_service: Arc<crate::ai::config_service::AiConfigService>,
    /// G-11：OSS 存储配置运行时服务（sys.upload.s3.* 双源 + 后端指纹缓存）
    pub upload_config_service: Arc<crate::service::upload_config_service::UploadConfigService>,
    /// 文件存储后端（F1：local / s3，按 `upload.backend` 配置切换——启动时构建的出厂档）
    pub storage: Arc<dyn crate::storage::StorageBackend>,
    /// G-11 第二档：backend 档位热切换层（ArcSwap）
    ///
    /// `None` = 未热切换（读走 `storage` 出厂档，行为与改造前逐字节一致）；
    /// `Some(backend)` = 管理页切换后的运行档（读侧无锁 load_full，写侧整指针
    /// 替换，旧 Arc 由最后一名使用者持有到在途请求结束——无撕裂）。切换持久化于
    /// `sys.upload.backend`，重启后由启动恢复逻辑重新装载。
    pub hot_storage: arc_swap::ArcSwapOption<HotStorageBackend>,
    /// WebSocket 全局广播通道（实时通知推送）
    pub ws_broadcast: broadcast::Sender<WsMessage>,
    /// WebSocket 按用户/租户定向通道注册表（b679：由 `WsHub` 统一承载并共享给后台 Service）
    ///
    /// 安全设计（P0-2 越权广播修复）：`forceLogout`、`taskProgress`、`siteMessage` 等
    /// 含用户身份/会话信息的消息不再经全局广播推送给所有在线客户端，而是通过本注册表
    /// **定向**投递到目标用户的连接。全局广播（`broadcast`）仅保留给公告等公开消息。
    ///
    /// 每条连接登记**握手时的租户**（b100）：公告发布/关闭/删除只推给同租户在线客户端。
    pub ws_hub: Arc<WsHub>,
    /// 可插拔消息队列服务句柄（b682；`[mq].provider = off` 默认零动作）
    pub mq_service: Arc<crate::service::mq_service::MqService>,
    /// 应用可观测性句柄（慢请求缓冲 / 错误聚合总线 / Prometheus 指标）
    ///
    /// 由 `observability::Observability::global()` 提供（进程级全局共享），
    /// 与 `/monitor/slow-sql/*`、`/monitor/error-log/*` handler 及 `/metrics` 输出共享同一底层实例。
    pub observability: Arc<Observability>,
}

impl AppState {
    /// 薄封装：向所有 WebSocket 客户端广播消息
    ///
    /// C9：原本 service / handler 层需直接调用 `crate::handler::ws_handler::broadcast(state, ...)`，
    /// 反向依赖 handler 层。这里在 AppState 上提供同名方法，业务层改为 `state.broadcast(...)`，
    /// 仅 1 处新增 + 调用点收敛，避免 service 层对 handler 层的硬依赖。
    ///
    /// 仅用于公开消息（系统公告、通知等）。含用户身份/会话信息的消息必须使用
    /// `broadcast_to_user` 定向投递，防止越权信息泄漏（P0-2）。
    pub fn broadcast(&self, msg_type: &str, data: serde_json::Value) {
        crate::handler::ws_handler::broadcast(self, msg_type, data);
    }

    /// 注册一个用户的 WebSocket 连接发送端（连接建立时调用）
    ///
    /// `tenant_id` 为握手 JWT 的 `tid`；公告推送按它过滤（见 [`WsConn`]）。
    pub fn register_ws_user(&self, user_id: i64, tenant_id: i64, tx: mpsc::Sender<WsMessage>) {
        self.ws_hub.register(user_id, tenant_id, tx);
    }

    /// 注销一个用户的 WebSocket 连接发送端（连接关闭时调用）
    pub fn unregister_ws_user(&self, user_id: i64, tx: &mpsc::Sender<WsMessage>) {
        self.ws_hub.unregister(user_id, tx);
    }

    /// 定向推送消息到指定用户的全部活跃 WebSocket 连接（P0-2）
    ///
    /// 与全局广播不同，仅目标用户的连接收到；用户不在线时静默丢弃。
    /// 用于 forceLogout（含 tokenHash/userId/userName）、taskProgress 与 siteMessage 等
    /// 仅与特定用户相关的消息，杜绝跨用户信息泄漏。
    pub fn broadcast_to_user(&self, user_id: i64, msg_type: &str, data: serde_json::Value) {
        self.ws_hub.broadcast_to_user(user_id, msg_type, data);
    }

    /// 向**指定租户**的全部活跃连接推送消息（公告实时链路，b100）
    ///
    /// 返回投递到的连接数（0 = 该租户无在线用户，属正常路径）。
    /// "投递到"只算**真的入队**的那些连接：队列满与连接收尾都不计入。
    pub fn broadcast_to_tenant(
        &self,
        tenant_id: i64,
        msg_type: &str,
        data: serde_json::Value,
    ) -> usize {
        self.ws_hub.broadcast_to_tenant(tenant_id, msg_type, data)
    }

    /// 定向队列的实时快照（`/metrics` 的"事实"那一栏，b156）。
    ///
    /// 没有在册连接 ⇒ `None`（不是 0、不是容量）：
    /// "没人"与"很空"必须是两个读数（与台账 b149 那条"故障与没有必须可区分"同族）。
    pub fn ws_queue_snapshot(&self) -> ws_queue::QueueSnapshot {
        self.ws_hub.ws_queue_snapshot()
    }

    /// 跨实例发布队列的实时快照（`/metrics` 的 `stepby_ws_realtime_queue_*` 事实栏）
    pub fn ws_realtime_queue_snapshot(&self) -> ws_realtime_metrics::QueueGauges {
        self.ws_hub.ws_realtime_queue_snapshot()
    }

    /// 构建 AppState 时初始化全部 Service
    ///
    /// 保持同步函数签名，调度器在 AppInitializer::run 中提前异步创建后传入
    ///
    /// 修复 P0-R81-014：原本 AuthService::new(db) 内部重复实例化 user/role/menu service，
    /// 导致与 AppState 中的同名实例各自独立（15 个重复 Repository 实例）。
    /// 现在先实例化 user/role/menu service，再 clone 一份传入 AuthService::new，
    /// 同时也实例化 logininfor_repo / config_repo 传入，确保单实例共享。
    pub fn new(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        redis_conn: Option<crate::db::redis::RedisConnection>,
        config: Arc<Settings>,
        job_scheduler: Arc<JobScheduler>,
        ip_locator: Arc<IpLocator>,
        ip_location_service: IpLocationService,
        storage: Arc<dyn crate::storage::StorageBackend>,
    ) -> Self {
        Self::new_with_ws_hub(
            db,
            store,
            redis_conn,
            config,
            job_scheduler,
            ip_locator,
            ip_location_service,
            storage,
            Arc::new(WsHub::default()),
        )
    }

    /// 以调用方共享的 `WsHub` 构造 AppState（b679）
    ///
    /// 启动引导需让调度器内置任务与 AppState 共用同一连接注册表：调度器在
    /// `AppState::new` 之前创建，两者各自 `Arc::new(WsHub)` 会导致后台任务推送只进
    /// 自己的空注册表、在线用户永远收不到。集成测试与单元测试走 `new` 自建即可。
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_ws_hub(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        redis_conn: Option<crate::db::redis::RedisConnection>,
        config: Arc<Settings>,
        job_scheduler: Arc<JobScheduler>,
        ip_locator: Arc<IpLocator>,
        ip_location_service: IpLocationService,
        storage: Arc<dyn crate::storage::StorageBackend>,
        ws_hub: Arc<WsHub>,
    ) -> Self {
        // WebSocket 广播通道（容量 256，超出后旧消息被丢弃；客户端按需订阅）
        let (ws_broadcast, _) = broadcast::channel::<WsMessage>(256);

        // 先实例化 user/role/menu service，再 clone 一份注入 AuthService（共享底层 Repository 实例）
        // 三个 Service 均持有共享态存储句柄，用于权限缓存（cache-aside + 失效）
        let user_service = SysUserService::new(db.clone(), store.clone());
        let role_service = SysRoleService::new(db.clone(), store.clone());
        let menu_service = SysMenuService::new(db.clone(), store.clone());

        // H-4：config_service 提前实例化（持有共享态存储用于 cache-aside 缓存），
        // clone 一份注入 AuthService，使登录/注册流程的验证码开关、注册开关查询走缓存，
        // 减少每次登录 2 次 DB 查询（captchaEnabled + registerUser）。
        let config_service = SysConfigService::new(db.clone(), store.clone());
        // §5.39 AI-01：ai_config_service 需要在 config_service 被 move 进结构体前克隆
        let config_service_for_ai = config_service.clone();
        // G-11：upload_config_service 同样在 move 前克隆
        let config_service_for_upload = config_service.clone();

        // 字段级权限 M2：矩阵服务复用 config_service（第一层平台开关走 cache-aside 热加载）。
        // 提前实例化（Self{} 构造会 move config_service 原值）。
        let field_perm_service =
            crate::service::sys_role_field_perm_service::SysRoleFieldPermService::new(
                db.clone(),
                config_service.clone(),
                store.clone(),
            );

        // 多租户 Phase 3：tenant_service 提前实例化（登录闸门 + 运行时状态键 + 定向踢线），
        // clone 一份注入 AuthService，保证同一实例共享（避免重复 Repository）
        // b682：可插拔 MQ（默认 off 零动作；启用后租户生命周期事件与业务写同事务入 outbox）
        let mq_service = Arc::new(crate::service::mq_service::MqService::new(
            &config.mq,
            &config.redis,
            crate::common::features::FeatureSet::sanitized(config.features.0.clone()),
        ));
        let tenant_service =
            SysTenantService::new(db.clone(), store.clone()).with_mq(mq_service.clone());

        // 多租户 Phase 3 域名链路：域名服务持有独立共享态存储（host 缓存 tenant:host:{domain}）
        // 批次 4：注入 config 以承载 `[acme]` 证书需求输出集成点（默认 off = 不发请求）
        let tenant_domain_service =
            SysTenantDomainService::new(db.clone(), store.clone(), config.clone());

        // 批次 3：L3 租户自建导航服务（能力位 nav.l3 门控；复用 menu_service 的菜单树口径）
        let tenant_nav_service = SysTenantNavService::new(
            db.clone(),
            menu_service.clone(),
            tenant_service.clone(),
            store.clone(),
        );

        // L3 导航仓储（`get_routers` 的加载期重组数据源，与 AuthService 共享同一 db）
        let tenant_menu_repo =
            crate::repository::sys_tenant_menu::SysTenantMenuRepository::new(db.clone());

        // AuthService 复用上述 Service 实例 + 单独实例化 logininfor_repo
        // REGRESS-007 说明：P0-R81-014 已消除 15 个重复 Repository。
        // 剩余 1 个 logininfor_repo 是 AuthService 直接调用 Repository 层 insert 方法，
        // Repository 实例仅持有 Arc<DatabaseConnection>，开销极低，保持当前设计。
        let auth_service = AuthService::new(
            user_service.clone(),
            menu_service.clone(),
            SysLogininforRepository::new(db.clone()),
            config_service.clone(),
            config.clone(),         // P0-4：TOTP secret 加解密需要 config_enc_key
            tenant_service.clone(), // Phase 3：登录闸门（sys_tenant 三态）+ 运行时键同步
            tenant_menu_repo,       // 批次 3：L3 导航加载期重组
        );

        // 用户匿名化 Service（能力位 `privacy.user_erasure` 门控）：
        // 复用同一个 SsoService 实例（`revoke_user_sso_tokens`），保证吊销口径单点。
        // 平台层能力集由 `config [features]` 净化解析（与启动注入同源），支持按实例独立配置。
        let sso_service = SsoService::new(
            db.clone(),
            config.config_enc_key.clone(),
            vec![config.jwt.audience.clone(), config.jwt.issuer.clone()],
        )
        // b478：跨端拉黑的 TTL 必须 ≥ IdP 会话 JWT 的真实寿命上限。
        // 不注入时 SsoService 退化为 24h 常量（默认配置下等价），配大 expire_hours 后
        // 不注入就是 fail-open（登出的会话在 24h 后复活）。派生函数与 online 键 TTL 同源。
        .with_session_ttl_secs(config.jwt.effective_expire_secs());
        let user_erasure_service =
            UserErasureService::new(db.clone(), store.clone(), config.clone());

        // WebAuthn / Passkey Service（能力位 `auth.webauthn` 门控；默认 off ⇒ 端点 404）。
        // 复用同一 tenant_service：passkey 登录的租户闸门与密码登录口径单点。
        let webauthn_service = WebauthnService::new(
            db.clone(),
            store.clone(),
            tenant_service.clone(),
            config.clone(),
        );

        // 全局可观测性句柄：按配置文件注入慢请求阈值 / 缓冲容量（进程内生效）
        // 注意：Observability 为进程级全局单例，这里仅做一次配置；重复初始化以最后一次为准。
        let observability = Observability::global();
        observability
            .slow
            .configure(config.monitor.slow_request_ms, config.monitor.slow_capacity);
        observability
            .error_log
            .set_capacity(config.monitor.error_capacity);

        Self {
            user_service: user_service.clone(),
            user_erasure_service,
            webauthn_service,
            user_pref_service: SysUserPrefService::new(db.clone(), store.clone()),
            pat_service: SysPatService::new(db.clone(), menu_service.clone(), store.clone()),
            role_service,
            menu_service,
            notice_service: SysNoticeService::new(db.clone(), store.clone()),
            dept_service: SysDeptService::new(db.clone(), store.clone()),
            // 多租户 Phase 3：租户服务需要共享态存储（运行时状态键 + 定向会话吊销）
            tenant_service: tenant_service.clone(),
            tenant_domain_service,
            tenant_nav_service,
            auth_service,
            job_service: SysJobService::new(db.clone(), job_scheduler.clone(), store.clone()),
            dict_service: SysDictService::new(db.clone(), store.clone()),
            config_service,
            post_service: SysPostService::new(db.clone(), store.clone()),
            // 操作日志 Service：启用 HMAC 防篡改链（链密钥从 JWT secret 派生，不落盘）
            oper_log_service: SysOperLogService::with_chain(
                db.clone(),
                store.clone(),
                &config.jwt.secret,
            ),
            // 审计合规域：变更留痕 Service
            audit_change_service:
                crate::service::sys_audit_change_service::SysAuditChangeService::new(db.clone()),
            frontend_error_service: SysFrontendErrorService::new(db.clone()),
            rate_limit_service: SysRateLimitService::new(db.clone(), store.clone()),
            // b304c：响应缓存句柄与 route_layer 挂载处共享同一实例（写路径失效需要）
            response_cache: crate::middleware::ResponseCache::default(),
            alert_service: SysAlertService::new(db.clone(), store.clone(), config.clone())
                .with_ws_hub(ws_hub.clone()),
            // 字段级权限 M2：矩阵服务（三层开关判定链单一入口）
            field_perm_service,
            logininfor_service: SysLogininforService::new(db.clone()),
            gen_table_service: GenTableService::new(db.clone()),
            backup_service: SysBackupService::new(db.clone(), config.clone()),
            task_service: SysTaskService::new(db.clone()),
            op_recording_service: crate::service::op_recording::OpRecordingService::new(db.clone()),
            op_recording_replay_service:
                crate::service::op_recording_replay::OpRecordingReplayService::new(db.clone()),
            recording_command_service:
                crate::service::recording_command_service::RecordingCommandService::new(db.clone()),
            msg_service: SysMsgService::new(db.clone(), config.clone(), store.clone())
                .with_ws_hub(ws_hub.clone()),
            flow_service: SysFlowService::new(
                db.clone(),
                config.clone(),
                SysMsgService::new(db.clone(), config.clone(), store.clone())
                    .with_ws_hub(ws_hub.clone()),
                store.clone(),
            ),
            oauth_service: SysOauthService::new(
                db.clone(),
                user_service.clone(),
                store.clone(),
                tenant_service.clone(),
            ),
            flow_definition_service:
                crate::service::flow_definition_service::FlowDefinitionService::new(db.clone()),
            report_dataset_service:
                crate::service::report_dataset_service::ReportDatasetService::new(
                    db.clone(),
                    store.clone(),
                ),
            // v4 §1.3：动态保留字 = 平台 JWT 命名空间（audience/issuer），
            // 与静态 RESERVED_CLIENT_IDS 一并在 add_client 时比对（见上方创建处）
            sso_service,
            scim_service: crate::service::scim_service::ScimService::new(
                db.clone(),
                config.scim.tenant_id,
                store.clone(),
            ),
            scim_group_service: crate::service::scim_group_service::ScimGroupService::new(
                db.clone(),
                config.scim.tenant_id,
                store.clone(),
            ),
            http_debug_service: SysHttpDebugService::default(),
            report_service: SysReportService::new(db.clone(), config.clone(), store.clone())
                .with_ws_hub(ws_hub.clone()),
            report_board_service:
                crate::service::sys_report_board_service::SysReportBoardService::new(
                    db.clone(),
                    store.clone(),
                ),
            web_hook_service: SysWebHookService::new(db.clone(), store.clone()),
            ai_config_service: Arc::new(crate::ai::config_service::AiConfigService::new(
                db.clone().into(),
                config_service_for_ai,
                config.ai.clone(),
                config.config_enc_key.clone(),
            )),
            upload_config_service: Arc::new(
                crate::service::upload_config_service::UploadConfigService::new(
                    db.clone().into(),
                    config_service_for_upload,
                    config.upload.s3.clone(),
                    config.upload.backend.clone(),
                    config.config_enc_key.clone(),
                ),
            ),
            mailer_service: MailerService::new(config.clone()),
            job_scheduler,
            db,
            store,
            redis_conn,
            config,
            ip_locator,
            ip_location_service,
            storage,
            hot_storage: arc_swap::ArcSwapOption::new(None),
            ws_broadcast,
            ws_hub,
            mq_service,
            observability,
        }
    }
}

/// G-11：上传链路存储后端运行时解析（统一入口）
///
/// - config.toml 档位 `local` 或无运行时覆盖 → 启动时构建的 `storage`（零行为变化）；
/// - 档位 `s3` 且 `sys.upload.s3.*` 运行时覆盖生效 → 指纹缓存的运行时后端
///   （配置未变复用实例，变更整实例替换，旧实例 Arc 存活至在途请求结束）。
///
/// 保存/读取/删除链路统一经本方法取后端，避免"写进新配置、删在旧配置"的撕裂。
/// G-11 第二档：热切换运行档的 newtype 包装
///
/// 为何不用裸 `Arc<dyn StorageBackend>`：arc-swap 的 `ArcSwapOption<T>` 要求
/// `T: Sized`（`Arc<T>: RefCnt` 需要 T 定长），trait object 直接作 T 编译不过；
/// newtype 补齐 Sized 约束。内部持有 `Arc<dyn StorageBackend>`（trait 已有
/// Send+Sync supertrait，字段自动满足跨线程要求），并委托实现全部存储方法——
/// `Arc<HotStorageBackend>` 可零成本作为 `Arc<dyn StorageBackend>` 使用。
#[derive(Clone)]
pub struct HotStorageBackend(std::sync::Arc<dyn crate::storage::StorageBackend>);

impl HotStorageBackend {
    /// 包装一个运行档后端
    pub fn new(inner: std::sync::Arc<dyn crate::storage::StorageBackend>) -> Self {
        Self(inner)
    }
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for HotStorageBackend {
    fn kind(&self) -> &'static str {
        self.0.kind()
    }

    fn supports_static(&self) -> bool {
        self.0.supports_static()
    }

    async fn save(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
        url_prefix: &str,
        bytes: &[u8],
    ) -> Result<String, crate::common::AppError> {
        self.0.save(dir, tenant_id, key, url_prefix, bytes).await
    }

    async fn read(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
    ) -> Result<Option<Vec<u8>>, crate::common::AppError> {
        self.0.read(dir, tenant_id, key).await
    }

    async fn read_limited(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::common::AppError> {
        self.0.read_limited(dir, tenant_id, key, max_bytes).await
    }

    async fn delete(
        &self,
        dir: &str,
        tenant_id: i64,
        key: &str,
    ) -> Result<(), crate::common::AppError> {
        self.0.delete(dir, tenant_id, key).await
    }

    async fn list(
        &self,
        dir: &str,
        tenant_id: i64,
        url_prefix: &str,
    ) -> Result<crate::storage::StorageListing, crate::common::AppError> {
        self.0.list(dir, tenant_id, url_prefix).await
    }
}

impl AppState {
    pub async fn resolve_storage(
        &self,
    ) -> Result<std::sync::Arc<dyn crate::storage::StorageBackend>, crate::common::ServiceError>
    {
        // G-11 第二档：已热切换 → 直接用运行档（ArcSwap 读侧无锁；解出后 clone
        // inner Arc，即刻脱离 Guard 生命周期）
        let hot: Option<std::sync::Arc<HotStorageBackend>> = (*self.hot_storage.load()).clone();
        if let Some(h) = hot {
            // HotStorageBackend 实现了 StorageBackend —— Arc<Hot> 直接
            // unsize coercion 为 Arc<dyn StorageBackend>
            return Ok(h);
        }
        // 未热切换：出厂档 + sys.upload.s3.* 凭据覆盖（第一档逻辑）
        self.upload_config_service
            .resolve_s3_backend(&self.storage)
            .await
    }
}
