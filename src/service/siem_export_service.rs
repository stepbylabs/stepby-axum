//! SIEM 安全日志导出服务（b672，`[siem]` 段）。
//!
//! # 定位
//!
//! 平台级、只读出站合规能力：把 `sys_audit_change`（审计变更）/ `sys_logininfor`
//! （登录日志）/ `sys_oper_log`（操作日志）按**自增主键游标**导出到外部 syslog 接收端
//! （Splunk / Elastic / QRadar / rsyslog 等）。**不内置 SIEM、不提供入站 API、无前端页面**；
//! 配置位于 `config.toml`（启动只读），默认 `mode = "off"` ⇒ 不启动 worker、不读表、不建连接。
//!
//! # 报文契约
//!
//! - **RFC5424 syslog 头** + 换行分帧（RFC6587 §3.4.1，一条事件一行、`\n` 结尾）：
//!   `<PRI>1 <occurredAt> <hostname> <app_name> - <msgid> - <payload>\n`。
//! - `format = "json"`：payload 为 JSON 对象；`format = "cef"`：payload 为 ArcSight CEF 行
//!   （`CEF:0|Stepby|Stepby|<version>|<eventType>|<title>|<severity>|... msg=<JSON>`）。
//! - 每条事件带稳定 `eventId`（`<table>:<id>`，跨重试/重启不变）与 UTC RFC3339 `occurredAt`，
//!   SIEM 侧按 `eventId` 去重即可获得幂等。
//! - 单条报文严格不超过 `max_message_bytes`；超限时逐级截断字符串字段并置 `"truncated":true`，
//!   **JSON 始终合法、报文不跨行**（防止截断产生半截 JSON 或被注入伪造 syslog 行）。
//!
//! # 游标与可靠性
//!
//! - 游标存共享态存储 [`SharedStore::set_persistent`]（local 档 `sys_shared_kv.expire_at = NULL`，
//!   redis 档裸 `SET`，无 TTL），键含数据源与租户过滤签名：`siem_export:cursor:<source>:<sig>`。
//! - 游标**损坏/读取失败一律报错并跳过本轮**，不得按"无游标"处理（tail 会漏导、head 会重放）；
//!   表被清空/重建导致最新行主键回退（或同主键时间戳变化）时自动归零重扫新行。
//! - **发送成功后才推进游标**：网络失败/超时/部分写/游标持久化失败 ⇒ 下一轮重发
//!   （at-least-once；稳定 `eventId` 供接收端幂等去重）。`initial_position = "tail"`（默认）
//!   首次无游标时从当前最新位置开始（只导新事件），`"head"` 才从现存最早一行回填。
//! - 多实例部署由 `ClusterLock` 整轮互斥（沿用 `scheduler.cluster_mode` 规则），同一时刻仅一个
//!   实例导出；worker 循环带 `common::shutdown` 停机订阅与指数退避（最多 300 秒），
//!   单轮 DNS/TCP/TLS 握手与写发送均有超时上限。
//! - 出站指标走统一 `OutboundGuard::start("siem")`（`stepby_outbound_requests_total{component="siem"}`）。
//!
//! # 多租户与数据最小化
//!
//! - 配置面在服务器文件（平台管理员权限），不存在租户可改的开启入口。
//! - `tenant_ids = []`（默认）导出全部租户、每条事件带 `tenantId`；非空则三类查询**共用同一过滤值**
//!   （读租户谓词只有一处归一化产物 [`ResolvedSiemConfig::tenant_ids`]），且游标键包含过滤签名，
//!   改过滤后不会沿用旧过滤的游标。
//! - `payload_mode = "summary"`（默认）不导出 `before_data` / `after_data` / 操作参数/结果原文；
//!   `full` 才追加（仍受单条报文长度上限截断）。

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;

use chrono::{NaiveDateTime, SecondsFormat, Utc};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::settings::{
    EgressTlsConfig, EgressTlsMode, ResolvedSiemConfig, Settings, SiemFormat, SiemInitialPosition,
    SiemPayloadMode, SiemProtocol, SiemSource,
};
use crate::entity::{sys_audit_change, sys_logininfor, sys_oper_log};
use crate::observability::metrics::OutboundGuard;
use crate::scheduler::cluster::{ClusterLock, ClusterMode};
use crate::shared_store::SharedStore;

/// 游标键前缀（b672）；后接 `<source>:<租户过滤签名>`。
const CURSOR_KEY_PREFIX: &str = "siem_export:cursor:";
/// 多实例整轮互斥锁键。
const ROUND_LOCK_KEY: &str = "lock:siem_export_round";
/// 整轮锁 TTL（秒）：单轮所有网络操作都有超时，120 秒足够覆盖并留出余量。
const ROUND_LOCK_TTL_SECS: u64 = 120;
/// 失败指数退避上限（秒）。
const MAX_BACKOFF_SECS: u64 = 300;
/// 统一出站指标组件名。
const OUTBOUND_COMPONENT: &str = "siem";
/// CEF 设备厂商/产品。
const CEF_VENDOR: &str = "Stepby";
const CEF_PRODUCT: &str = "Stepby";
/// 游标中 timestamp 换算为 UTC 微秒。
fn naive_ts_us(dt: Option<NaiveDateTime>) -> Option<i64> {
    dt.map(|d| d.and_utc().timestamp_micros())
}

fn format_utc(dt: NaiveDateTime) -> String {
    dt.and_utc().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// 持久化游标：`id` 为已成功发送的最后一行的自增主键；`ts_us` 用于识别"表清空重建后
/// 同主键新行"与"最新行变化"（SQLite 复用主键的边界）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
struct SiemCursor {
    id: i64,
    #[serde(default)]
    ts_us: Option<i64>,
}

/// 一轮导出结果（可观测/测试断言用）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiemRoundReport {
    /// 本轮成功发送的事件数。
    pub sent_events: usize,
    /// 本轮发送的字节数（含每行换行结束符）。
    pub sent_bytes: usize,
    /// 按数据源拆分的事件数（键为 `audit`/`login`/`oper`）。
    pub per_source: BTreeMap<&'static str, usize>,
}

/// 归一化后的事件（JSON/CEF 两种格式共用同一份事实，避免两套字段映射漂移）。
struct NormalizedEvent {
    source: SiemSource,
    event_id: String,
    event_type: &'static str,
    occurred_at: String,
    tenant_id: i64,
    action: String,
    outcome: String,
    actor: Option<String>,
    src_ip: Option<String>,
    /// CEF severity（0..=10）与 syslog severity（0..=7）由同一值派生。
    severity: u8,
    json: Value,
}

/// SIEM 导出器（配置 + 可选 TLS 连接器）。
pub struct SiemExporter {
    cfg: ResolvedSiemConfig,
    tls: Option<TlsConnector>,
    server_name: Option<rustls::pki_types::ServerName<'static>>,
}

impl SiemExporter {
    /// 从完整配置构建导出器：`mode = off` 返回 `Ok(None)`（不校验其余字段、不构建 TLS）。
    pub fn from_settings(settings: &Settings) -> Result<Option<Arc<Self>>, String> {
        let Some(cfg) = settings
            .siem
            .resolved()
            .map_err(|e| format!("[siem] 配置非法：{e}"))?
        else {
            return Ok(None);
        };
        let exporter = Self::new(cfg, &settings.egress_tls)?;
        Ok(Some(Arc::new(exporter)))
    }

    /// 构建导出器。TLS 信任策略复用 `[egress_tls]`（`system` / `custom_ca` / `mtls`）。
    pub fn new(cfg: ResolvedSiemConfig, egress_tls: &EgressTlsConfig) -> Result<Self, String> {
        let (tls, server_name) = if cfg.protocol == SiemProtocol::Tls {
            let mode = egress_tls.parse_mode().ok_or_else(|| {
                "[siem] [egress_tls].mode 取值非法，无法确定 TLS 信任策略".to_string()
            })?;
            let client_cfg = match mode {
                EgressTlsMode::System => crate::utils::tls::build_rustls_client_config("", "", ""),
                EgressTlsMode::CustomCa => {
                    crate::utils::tls::build_rustls_client_config(egress_tls.ca_file.trim(), "", "")
                }
                EgressTlsMode::Mtls => crate::utils::tls::build_rustls_client_config(
                    egress_tls.ca_file.trim(),
                    egress_tls.client_cert_file.trim(),
                    egress_tls.client_key_file.trim(),
                ),
            }
            .map_err(|e| format!("[siem] TLS 客户端配置无效：{e}"))?;
            let server_name = parse_tls_server_name(&cfg.host)?;
            (
                Some(TlsConnector::from(Arc::new(client_cfg))),
                Some(server_name),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            cfg,
            tls,
            server_name,
        })
    }

    /// 运行配置（供启动日志/测试读取）。
    pub fn config(&self) -> &ResolvedSiemConfig {
        &self.cfg
    }

    /// 执行一轮导出：读游标 → 取各源增量 → 建报文 → 发送 → 成功持久化游标。
    ///
    /// 任一读取/游标/渲染/发送错误都返回 `Err` 且**不推进游标**（下一轮重试/重发）。
    pub async fn export_round(
        &self,
        db: &DatabaseConnection,
        store: &dyn SharedStore,
    ) -> Result<SiemRoundReport, String> {
        if self.cfg.sources.is_empty() {
            return Err("SIEM 数据源列表为空（不应到达：resolved 已校验非空）".to_string());
        }

        // 1) 先读全部启用源的游标。读取失败/损坏直接中止整轮（不得按缺失处理）。
        let mut loaded: Vec<(SiemSource, Option<SiemCursor>)> =
            Vec::with_capacity(self.cfg.sources.len());
        for source in &self.cfg.sources {
            let key = cursor_key(&self.cfg, *source);
            let cursor = load_cursor(store, &key).await?;
            loaded.push((*source, cursor));
        }

        // 2) 首次无游标 + tail：记录当前最新位置并持久化，然后跳过该源本轮（只导新事件）。
        //    必须在任何发送之前写完这些初始游标（写失败则整轮不发送，避免"发了但没记住"）。
        let mut to_process: Vec<(SiemSource, SiemCursor)> = Vec::new();
        for (source, cursor_opt) in loaded {
            let key = cursor_key(&self.cfg, source);
            match cursor_opt {
                Some(cursor) => to_process.push((source, cursor)),
                None if self.cfg.initial_position == SiemInitialPosition::Tail => {
                    let latest = latest_cursor_for(source, db, &self.cfg.tenant_ids)
                        .await?
                        .unwrap_or_default();
                    let raw = serde_json::to_string(&latest)
                        .map_err(|e| format!("序列化 SIEM 初始游标失败：{e}"))?;
                    store.set_persistent(&key, &raw).await.map_err(|e| {
                        format!("持久化 SIEM 初始游标 {key} 失败（本轮不导出）：{e}")
                    })?;
                    tracing::info!(
                        source = source.as_str(),
                        cursor_id = latest.id,
                        "SIEM 首次启用（tail）：已记录当前最新位置，只导出后续新事件"
                    );
                }
                None => to_process.push((source, SiemCursor::default())),
            }
        }

        // 3) 按启用源数均分批次配额并从轮转起点遍历（batch_size 小于源数时跨轮公平）。
        //    全部源都在首轮 tail 初始化时没有可处理项（to_process 为空）：本轮直接结束，
        //    不得用 `.max(1)` 伪造一个空槽位再索引（会越界 panic）。
        if to_process.is_empty() {
            return Ok(SiemRoundReport::default());
        }
        let enabled = to_process.len();
        let per_source_quota = (self.cfg.batch_size / enabled).max(1);
        let start = (Utc::now().timestamp().unsigned_abs() as usize) % enabled;

        let mut lines: Vec<u8> = Vec::new();
        let mut per_source: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut cursor_updates: Vec<(String, SiemCursor)> = Vec::new();
        let mut sent_events = 0usize;

        for offset in 0..enabled {
            if sent_events >= self.cfg.batch_size {
                break;
            }
            let (source, mut cursor) = to_process[(start + offset) % enabled];
            let key = cursor_key(&self.cfg, source);

            // 表清空/重建检测：最新行主键回退或同主键时间戳变化 ⇒ 游标归零重扫现存新行。
            if let Some(latest) = latest_cursor_for(source, db, &self.cfg.tenant_ids).await? {
                let table_reset = latest.id < cursor.id
                    || (latest.id == cursor.id && latest.ts_us != cursor.ts_us);
                if table_reset {
                    tracing::warn!(
                        source = source.as_str(),
                        old_cursor_id = cursor.id,
                        latest_id = latest.id,
                        "SIEM 检测到源表清空/重建（最新主键回退或变化），游标归零重扫现存行"
                    );
                    cursor = SiemCursor::default();
                }
            }

            let remaining = self.cfg.batch_size - sent_events;
            let quota = per_source_quota.min(remaining);
            if quota == 0 {
                continue;
            }
            let rows = fetch_rows(source, db, &self.cfg.tenant_ids, cursor.id, quota).await?;
            if rows.is_empty() {
                continue;
            }
            let mut last_cursor = cursor;
            for row in rows {
                let row_cursor = row.cursor();
                if row_cursor.id <= cursor.id {
                    continue;
                }
                let event = row.into_event(self.cfg.payload_mode);
                let line = self.render_event(&event)?;
                lines.extend_from_slice(&line);
                sent_events += 1;
                last_cursor = row_cursor;
                per_source
                    .entry(source.as_str())
                    .and_modify(|n| *n += 1)
                    .or_insert(1);
            }
            if last_cursor != cursor {
                cursor_updates.push((key, last_cursor));
            }
        }

        if sent_events == 0 {
            return Ok(SiemRoundReport::default());
        }

        // 4) 发送（失败直接返回 Err；绝不推进游标）。
        self.send_payload(&lines).await?;

        // 5) 发送成功后才持久化游标；失败留痕（下一轮重发，at-least-once）。
        for (key, cursor) in cursor_updates {
            let raw = serde_json::to_string(&cursor)
                .map_err(|e| format!("序列化 SIEM 游标 {key} 失败：{e}"))?;
            store.set_persistent(&key, &raw).await.map_err(|e| {
                format!(
                    "SIEM 事件已发送但持久化游标 {key} 失败（下一轮将按 at-least-once 重发，接收端按 eventId 去重）：{e}"
                )
            })?;
        }

        Ok(SiemRoundReport {
            sent_events,
            sent_bytes: lines.len(),
            per_source,
        })
    }

    /// 组装单条 syslog 报文（RFC5424 头 + JSON/CEF + `\n`，总长 ≤ `max_message_bytes`）。
    fn render_event(&self, event: &NormalizedEvent) -> Result<Vec<u8>, String> {
        let syslog_severity = syslog_severity_for(event.severity);
        let pri = (self.cfg.facility as u16) * 8 + syslog_severity as u16;
        let header = format!(
            "<{pri}>1 {} {} {} - {} - ",
            event.occurred_at, self.cfg.hostname, self.cfg.app_name, event.event_type
        );
        let max = self.cfg.max_message_bytes;
        if header.len() + 1 >= max {
            return Err(format!(
                "SIEM 报文头已占用 {} 字节，超过 max_message_bytes={max}（配置不应通过校验）",
                header.len()
            ));
        }
        let payload_budget = max - header.len() - 1;
        let payload = match self.cfg.format {
            SiemFormat::Json => fit_json_to_budget(event.json.clone(), payload_budget)?,
            SiemFormat::Cef => self.render_cef(event, payload_budget)?,
        };
        let mut line = Vec::with_capacity(header.len() + payload.len() + 1);
        line.extend_from_slice(header.as_bytes());
        line.extend_from_slice(payload.as_bytes());
        line.push(b'\n');
        if line.len() > max {
            return Err(format!(
                "SIEM 报文超限（{} > {max} 字节），已拒绝发送防止跨行截断",
                line.len()
            ));
        }
        Ok(line)
    }

    fn render_cef(&self, event: &NormalizedEvent, budget: usize) -> Result<String, String> {
        let title = match event.event_type {
            "audit.change" => "Audit Change",
            "auth.login" => "Login Event",
            "audit.operation" => "Operation Audit",
            _ => "Security Event",
        };
        let mut prefix = format!(
            "CEF:0|{}|{}|{}|{}|{}|{}|eventId={} occurredAt={} tenantId={} source={} act={} outcome={}",
            cef_escape_header(CEF_VENDOR),
            cef_escape_header(CEF_PRODUCT),
            cef_escape_header(env!("CARGO_PKG_VERSION")),
            cef_escape_header(event.event_type),
            cef_escape_header(title),
            event.severity.min(10),
            cef_escape_extension(&event.event_id),
            cef_escape_extension(&event.occurred_at),
            event.tenant_id,
            cef_escape_extension(source_table(event.source)),
            cef_escape_extension(&truncate_utf8(&event.action, 200)),
            cef_escape_extension(&event.outcome),
        );
        if let Some(actor) = &event.actor {
            let _ = write!(
                prefix,
                " suser={}",
                cef_escape_extension(&truncate_utf8(actor, 200))
            );
        }
        if let Some(ip) = &event.src_ip {
            let _ = write!(
                prefix,
                " src={}",
                cef_escape_extension(&truncate_utf8(ip, 128))
            );
        }
        prefix.push_str(" msg=");
        if prefix.len() + 1 >= budget {
            return Err(format!(
                "SIEM CEF 前缀占用 {} 字节，超过载荷预算 {budget}",
                prefix.len()
            ));
        }
        let msg_budget = budget - prefix.len();
        // CEF 扩展值必须转义（`\` `=` `|` 换行/制表符），而转义会让 JSON 变长；
        // 因此按"转义后长度"迭代收缩 JSON 预算，保证最终整行 ≤ max_message_bytes 且
        // 接收端 CEF 反解后仍是合法 JSON（JSON 内的 `\n` 不会先被 CEF 层吃掉）。
        let mut raw_budget = msg_budget;
        loop {
            if raw_budget < 32 {
                return Err(format!(
                    "SIEM CEF msg 可用预算不足（{msg_budget} 字节），无法容纳最小安全事件"
                ));
            }
            let raw = fit_json_to_budget(event.json.clone(), raw_budget)?;
            let escaped = cef_escape_extension(&raw);
            if escaped.len() <= msg_budget {
                return Ok(format!("{prefix}{escaped}"));
            }
            let excess = escaped.len() - msg_budget;
            raw_budget = raw_budget
                .saturating_sub(excess.max(raw_budget / 4).max(1))
                .max(32);
        }
    }

    async fn send_payload(&self, bytes: &[u8]) -> Result<(), String> {
        let mut guard = OutboundGuard::start(OUTBOUND_COMPONENT);
        let result = self.send_payload_inner(bytes).await;
        if result.is_ok() {
            guard.succeeded();
        }
        result
    }

    async fn send_payload_inner(&self, bytes: &[u8]) -> Result<(), String> {
        let connect_timeout = Duration::from_secs(self.cfg.connect_timeout_seconds);
        let io_timeout = Duration::from_secs(self.cfg.io_timeout_seconds);
        let deadline = tokio::time::Instant::now() + connect_timeout;

        let addrs = tokio::time::timeout(
            connect_timeout,
            tokio::net::lookup_host((self.cfg.host.as_str(), self.cfg.port)),
        )
        .await
        .map_err(|_| {
            format!(
                "SIEM 目标地址 DNS 解析超时（{} 秒）",
                self.cfg.connect_timeout_seconds
            )
        })?
        .map_err(|e| format!("SIEM 目标地址 DNS 解析失败：{e}"))?
        .collect::<Vec<_>>();
        if addrs.is_empty() {
            return Err(format!(
                "SIEM 目标地址 {} 未解析出任何可用 IP",
                self.cfg.address
            ));
        }

        let mut connected: Option<TcpStream> = None;
        let mut last_err = String::from("SIEM 目标地址不可连接");
        for addr in addrs {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                last_err = format!("SIEM 连接超时（{} 秒）", self.cfg.connect_timeout_seconds);
                break;
            }
            match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    connected = Some(stream);
                    break;
                }
                Ok(Err(e)) => last_err = format!("SIEM 连接失败：{e}"),
                Err(_) => {
                    last_err = format!("SIEM 连接超时（{} 秒）", self.cfg.connect_timeout_seconds);
                    break;
                }
            }
        }
        let tcp = connected.ok_or(last_err)?;

        match self.cfg.protocol {
            SiemProtocol::Tcp => write_all_timed(tcp, bytes, io_timeout).await,
            SiemProtocol::Tls => {
                let connector = self
                    .tls
                    .as_ref()
                    .ok_or_else(|| "SIEM TLS 连接器未初始化".to_string())?;
                let server_name = self
                    .server_name
                    .as_ref()
                    .ok_or_else(|| "SIEM TLS 服务器名未初始化".to_string())?;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(format!(
                        "SIEM TLS 握手超时（连接预算 {} 秒已耗尽）",
                        self.cfg.connect_timeout_seconds
                    ));
                }
                let tls_stream =
                    tokio::time::timeout(remaining, connector.connect(server_name.clone(), tcp))
                        .await
                        .map_err(|_| {
                            format!(
                                "SIEM TLS 握手超时（{} 秒）",
                                self.cfg.connect_timeout_seconds
                            )
                        })?
                        .map_err(|e| format!("SIEM TLS 握手失败：{e}"))?;
                write_all_timed(tls_stream, bytes, io_timeout).await
            }
        }
    }
}

fn parse_tls_server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::from(ip));
    }
    rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("[siem].address 主机名 `{host}` 不是合法 TLS 服务器名：{e}"))
}

async fn write_all_timed<S: AsyncWrite + Unpin>(
    mut stream: S,
    bytes: &[u8],
    io_timeout: Duration,
) -> Result<(), String> {
    let fut = async {
        stream
            .write_all(bytes)
            .await
            .map_err(|e| format!("SIEM 写发送失败：{e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("SIEM 写发送 flush 失败：{e}"))?;
        Ok::<(), String>(())
    };
    match tokio::time::timeout(io_timeout, fut).await {
        Ok(result) => result,
        Err(_) => Err(format!("SIEM 写发送超时（{} 秒）", io_timeout.as_secs())),
    }
}

// ==================== 事件源查询与映射 ====================

enum SourceRow {
    Audit(sys_audit_change::Model),
    Login(sys_logininfor::Model),
    // sys_oper_log::Model 明显大于另两源（464 vs 216 字节），装箱避免每个枚举值都按最大变体分配。
    Oper(Box<sys_oper_log::Model>),
}

impl SourceRow {
    fn cursor(&self) -> SiemCursor {
        match self {
            Self::Audit(row) => SiemCursor {
                id: row.id,
                ts_us: naive_ts_us(Some(row.operated_at)),
            },
            Self::Login(row) => SiemCursor {
                id: row.info_id,
                ts_us: naive_ts_us(row.login_time),
            },
            Self::Oper(row) => SiemCursor {
                id: row.oper_id,
                ts_us: naive_ts_us(row.oper_time),
            },
        }
    }

    fn into_event(self, mode: SiemPayloadMode) -> NormalizedEvent {
        match self {
            Self::Audit(row) => audit_event(&row, mode),
            Self::Login(row) => login_event(&row, mode),
            Self::Oper(row) => oper_event(&row, mode),
        }
    }
}

async fn load_cursor(store: &dyn SharedStore, key: &str) -> Result<Option<SiemCursor>, String> {
    match store
        .get(key)
        .await
        .map_err(|e| format!("读取 SIEM 游标 {key} 失败：{e}"))?
    {
        None => Ok(None),
        Some(raw) => serde_json::from_str::<SiemCursor>(&raw)
            .map(Some)
            .map_err(|e| {
                format!("SIEM 游标 {key} 内容损坏（拒绝按缺失处理，避免 tail 漏导/head 重放）：{e}")
            }),
    }
}

async fn latest_cursor_for(
    source: SiemSource,
    db: &DatabaseConnection,
    tenant_ids: &[i64],
) -> Result<Option<SiemCursor>, String> {
    match source {
        SiemSource::Audit => {
            let mut q = sys_audit_change::Entity::find()
                .order_by_desc(sys_audit_change::Column::Id)
                .limit(1);
            if !tenant_ids.is_empty() {
                q = q.filter(sys_audit_change::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let row = q
                .one(db)
                .await
                .map_err(|e| format!("查询 sys_audit_change 最新游标失败：{e}"))?;
            Ok(row.map(|r| SiemCursor {
                id: r.id,
                ts_us: naive_ts_us(Some(r.operated_at)),
            }))
        }
        SiemSource::Login => {
            let mut q = sys_logininfor::Entity::find()
                .order_by_desc(sys_logininfor::Column::InfoId)
                .limit(1);
            if !tenant_ids.is_empty() {
                q = q.filter(sys_logininfor::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let row = q
                .one(db)
                .await
                .map_err(|e| format!("查询 sys_logininfor 最新游标失败：{e}"))?;
            Ok(row.map(|r| SiemCursor {
                id: r.info_id,
                ts_us: naive_ts_us(r.login_time),
            }))
        }
        SiemSource::Oper => {
            let mut q = sys_oper_log::Entity::find()
                .order_by_desc(sys_oper_log::Column::OperId)
                .limit(1);
            if !tenant_ids.is_empty() {
                q = q.filter(sys_oper_log::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let row = q
                .one(db)
                .await
                .map_err(|e| format!("查询 sys_oper_log 最新游标失败：{e}"))?;
            Ok(row.map(|r| SiemCursor {
                id: r.oper_id,
                ts_us: naive_ts_us(r.oper_time),
            }))
        }
    }
}

async fn fetch_rows(
    source: SiemSource,
    db: &DatabaseConnection,
    tenant_ids: &[i64],
    after_id: i64,
    limit: usize,
) -> Result<Vec<SourceRow>, String> {
    match source {
        SiemSource::Audit => {
            let mut q =
                sys_audit_change::Entity::find().filter(sys_audit_change::Column::Id.gt(after_id));
            if !tenant_ids.is_empty() {
                q = q.filter(sys_audit_change::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let rows = q
                .order_by_asc(sys_audit_change::Column::Id)
                .limit(limit as u64)
                .all(db)
                .await
                .map_err(|e| format!("查询 sys_audit_change 增量失败：{e}"))?;
            Ok(rows.into_iter().map(SourceRow::Audit).collect())
        }
        SiemSource::Login => {
            let mut q =
                sys_logininfor::Entity::find().filter(sys_logininfor::Column::InfoId.gt(after_id));
            if !tenant_ids.is_empty() {
                q = q.filter(sys_logininfor::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let rows = q
                .order_by_asc(sys_logininfor::Column::InfoId)
                .limit(limit as u64)
                .all(db)
                .await
                .map_err(|e| format!("查询 sys_logininfor 增量失败：{e}"))?;
            Ok(rows.into_iter().map(SourceRow::Login).collect())
        }
        SiemSource::Oper => {
            let mut q =
                sys_oper_log::Entity::find().filter(sys_oper_log::Column::OperId.gt(after_id));
            if !tenant_ids.is_empty() {
                q = q.filter(sys_oper_log::Column::TenantId.is_in(tenant_ids.to_vec()));
            }
            let rows = q
                .order_by_asc(sys_oper_log::Column::OperId)
                .limit(limit as u64)
                .all(db)
                .await
                .map_err(|e| format!("查询 sys_oper_log 增量失败：{e}"))?;
            Ok(rows
                .into_iter()
                .map(|m| SourceRow::Oper(Box::new(m)))
                .collect())
        }
    }
}

/// 租户过滤签名：空 = `all`；非空按排序去重后的 ID 做 SHA-256 前 16 位十六进制。
/// 放在游标键里 ⇒ 修改 `tenant_ids` 不会沿用旧过滤的游标。
fn tenant_filter_signature(tenant_ids: &[i64]) -> String {
    if tenant_ids.is_empty() {
        return "all".to_string();
    }
    let mut canonical = String::from("siem-tenant-filter-v1:");
    for id in tenant_ids {
        let _ = write!(canonical, "{id},");
    }
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// 游标键（公开以便运维/测试按数据源与租户过滤定位与排障）。
pub fn cursor_key(cfg: &ResolvedSiemConfig, source: SiemSource) -> String {
    format!(
        "{CURSOR_KEY_PREFIX}{}:{}",
        source.as_str(),
        tenant_filter_signature(&cfg.tenant_ids)
    )
}

fn source_table(source: SiemSource) -> &'static str {
    match source {
        SiemSource::Audit => "sys_audit_change",
        SiemSource::Login => "sys_logininfor",
        SiemSource::Oper => "sys_oper_log",
    }
}

// ==================== 字段映射（JSON / CEF 共用） ====================

fn base_event(
    source: SiemSource,
    id: i64,
    event_type: &'static str,
    occurred: Option<NaiveDateTime>,
    tenant_id: i64,
    action: String,
    outcome: String,
    actor: Option<String>,
    src_ip: Option<String>,
    severity: u8,
) -> NormalizedEvent {
    let dt = occurred.unwrap_or_else(crate::common::datetime::now_naive);
    let occurred_at = format_utc(dt);
    let event_id = format!("{}:{id}", source_table(source));
    let mut map = Map::new();
    map.insert("eventId".to_string(), Value::String(event_id.clone()));
    map.insert(
        "eventType".to_string(),
        Value::String(event_type.to_string()),
    );
    map.insert("occurredAt".to_string(), Value::String(occurred_at.clone()));
    map.insert("tenantId".to_string(), Value::from(tenant_id));
    map.insert(
        "source".to_string(),
        Value::String(source_table(source).to_string()),
    );
    map.insert("action".to_string(), Value::String(action.clone()));
    map.insert("outcome".to_string(), Value::String(outcome.clone()));
    if let Some(actor) = &actor {
        map.insert("actor".to_string(), Value::String(actor.clone()));
    }
    if let Some(ip) = &src_ip {
        map.insert("srcIp".to_string(), Value::String(ip.clone()));
    }
    NormalizedEvent {
        source,
        event_id,
        event_type,
        occurred_at,
        tenant_id,
        action,
        outcome,
        actor,
        src_ip,
        severity,
        json: Value::Object(map),
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        map.insert(key.to_string(), Value::String(value.clone()));
    }
}

fn insert_opt_value(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        map.insert(key.to_string(), value);
    }
}

fn json_or_string(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn opt_json_or_string(raw: &Option<String>) -> Option<Value> {
    raw.as_deref().map(json_or_string)
}

fn audit_event(row: &sys_audit_change::Model, mode: SiemPayloadMode) -> NormalizedEvent {
    let action = row.action.trim().to_ascii_uppercase();
    let severity = match action.as_str() {
        "INSERT" => 3,
        "DELETE" => 7,
        "UPDATE" => 5,
        _ => 5,
    };
    let mut event = base_event(
        SiemSource::Audit,
        row.id,
        "audit.change",
        Some(row.operated_at),
        row.tenant_id,
        action.clone(),
        "success".to_string(),
        row.operator_name.clone(),
        None,
        severity,
    );
    if let Value::Object(map) = &mut event.json {
        map.insert(
            "tableName".to_string(),
            Value::String(row.table_name.clone()),
        );
        map.insert("rowPk".to_string(), Value::String(row.row_pk.clone()));
        map.insert(
            "changedFields".to_string(),
            json_or_string(&row.changed_fields),
        );
        if let Some(operator_id) = row.operator_id {
            map.insert("operatorId".to_string(), Value::from(operator_id));
        }
        insert_opt_str(map, "operatorName", &row.operator_name);
        if mode == SiemPayloadMode::Full {
            insert_opt_value(map, "before", opt_json_or_string(&row.before_data));
            insert_opt_value(map, "after", opt_json_or_string(&row.after_data));
        }
    }
    event
}

fn login_event(row: &sys_logininfor::Model, _mode: SiemPayloadMode) -> NormalizedEvent {
    let status = row.status.as_deref().map(str::trim);
    let (outcome, severity) = match status {
        Some("0") => ("success", 2u8),
        Some(_) => ("failure", 7u8),
        None => ("unknown", 5u8),
    };
    let mut event = base_event(
        SiemSource::Login,
        row.info_id,
        "auth.login",
        row.login_time,
        row.tenant_id,
        "login".to_string(),
        outcome.to_string(),
        row.user_name.clone(),
        row.ipaddr.clone(),
        severity,
    );
    if let Value::Object(map) = &mut event.json {
        map.insert("userId".to_string(), Value::from(row.user_id));
        insert_opt_str(map, "userName", &row.user_name);
        insert_opt_str(map, "ip", &row.ipaddr);
        insert_opt_str(map, "location", &row.login_location);
        insert_opt_str(map, "browser", &row.browser);
        insert_opt_str(map, "os", &row.os);
        insert_opt_str(map, "status", &row.status);
        insert_opt_str(map, "message", &row.msg);
    }
    event
}

fn oper_event(row: &sys_oper_log::Model, mode: SiemPayloadMode) -> NormalizedEvent {
    let status = row.status.as_deref().map(str::trim);
    let (outcome, severity) = match status {
        Some("0") => ("success", 3u8),
        Some(_) => ("failure", 7u8),
        None => ("unknown", 5u8),
    };
    let action = row
        .request_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            row.method
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("operation")
        .to_string();
    let mut event = base_event(
        SiemSource::Oper,
        row.oper_id,
        "audit.operation",
        row.oper_time,
        row.tenant_id,
        action,
        outcome.to_string(),
        row.oper_name.clone(),
        row.oper_ip.clone(),
        severity,
    );
    if let Value::Object(map) = &mut event.json {
        insert_opt_str(map, "title", &row.title);
        if let Some(business_type) = row.business_type {
            map.insert("businessType".to_string(), Value::from(business_type));
        }
        insert_opt_str(map, "method", &row.method);
        insert_opt_str(map, "requestMethod", &row.request_method);
        if let Some(operator_type) = row.operator_type {
            map.insert("operatorType".to_string(), Value::from(operator_type));
        }
        insert_opt_str(map, "operName", &row.oper_name);
        insert_opt_str(map, "deptName", &row.dept_name);
        insert_opt_str(map, "url", &row.oper_url);
        insert_opt_str(map, "ip", &row.oper_ip);
        insert_opt_str(map, "userAgent", &row.user_agent);
        insert_opt_str(map, "location", &row.oper_location);
        if let Some(target_tenant_id) = row.target_tenant_id {
            map.insert("targetTenantId".to_string(), Value::from(target_tenant_id));
        }
        insert_opt_str(map, "status", &row.status);
        insert_opt_str(map, "errorMessage", &row.error_msg);
        if let Some(cost_time) = row.cost_time {
            map.insert("costTimeMs".to_string(), Value::from(cost_time));
        }
        insert_opt_str(map, "chainHash", &row.chain_hash);
        if mode == SiemPayloadMode::Full {
            insert_opt_str(map, "operParam", &row.oper_param);
            insert_opt_value(map, "operBefore", opt_json_or_string(&row.oper_before));
            insert_opt_value(map, "operDiff", opt_json_or_string(&row.oper_diff));
            insert_opt_value(map, "jsonResult", opt_json_or_string(&row.json_result));
        }
    }
    event
}

// ==================== 报文压缩与转义 ====================

fn syslog_severity_for(event_severity: u8) -> u8 {
    if event_severity >= 8 {
        3
    } else if event_severity >= 5 {
        4
    } else {
        6
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn cap_json_strings(value: &mut Value, cap: usize) -> bool {
    match value {
        Value::String(s) => {
            if s.len() > cap {
                *s = truncate_utf8(s, cap);
                true
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= cap_json_strings(item, cap);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for v in map.values_mut() {
                changed |= cap_json_strings(v, cap);
            }
            changed
        }
        _ => false,
    }
}

/// 把 JSON 压进预算：逐级截断字符串并标 `truncated:true`；极端（大量超长键）退化为最小核心字段。
/// 返回的紧凑 JSON 必为合法 JSON 且长度 ≤ `budget`。
fn fit_json_to_budget(value: Value, budget: usize) -> Result<String, String> {
    if budget == 0 {
        return Err("SIEM JSON 载荷预算为 0".to_string());
    }
    let full =
        serde_json::to_string(&value).map_err(|e| format!("序列化 SIEM JSON 载荷失败：{e}"))?;
    if full.len() <= budget {
        return Ok(full);
    }
    let mut cap = budget.max(16);
    loop {
        let mut candidate = value.clone();
        let changed = cap_json_strings(&mut candidate, cap);
        if changed && let Some(map) = candidate.as_object_mut() {
            map.insert("truncated".to_string(), Value::Bool(true));
        }
        let candidate = serde_json::to_string(&candidate)
            .map_err(|e| format!("序列化 SIEM JSON 载荷失败：{e}"))?;
        if candidate.len() <= budget {
            return Ok(candidate);
        }
        if cap > 16 {
            cap /= 2;
            continue;
        }
        // 最小核心字段兜底（例如 before/after 快照里出现大量超长键名）。
        let mut minimal = Map::new();
        for key in ["eventId", "eventType", "occurredAt", "tenantId", "source"] {
            if let Some(field) = value.get(key) {
                let mut field = field.clone();
                let _ = cap_json_strings(&mut field, 128);
                minimal.insert(key.to_string(), field);
            }
        }
        minimal.insert("truncated".to_string(), Value::Bool(true));
        let minimal = serde_json::to_string(&Value::Object(minimal))
            .map_err(|e| format!("序列化 SIEM 最小 JSON 失败：{e}"))?;
        if minimal.len() <= budget {
            return Ok(minimal);
        }
        let event_type = value
            .get("eventType")
            .and_then(Value::as_str)
            .unwrap_or("siem.event");
        let fallback = serde_json::to_string(&serde_json::json!({
            "eventType": truncate_utf8(event_type, 64),
            "truncated": true
        }))
        .map_err(|e| format!("序列化 SIEM 回退 JSON 失败：{e}"))?;
        if fallback.len() <= budget {
            return Ok(fallback);
        }
        return Err(format!(
            "SIEM JSON 载荷无法压缩到预算 {budget} 字节内（最小回退 {} 字节）",
            fallback.len()
        ));
    }
}

fn cef_escape_header(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn cef_escape_extension(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

// ==================== 后台 worker 与启动接线 ====================

/// 从 `AppState` 启动 SIEM 导出 worker（`mode = off` 时零动作返回 `Ok(false)`）。
///
/// 配置/ TLS 构造错误直接返回 `Err` ⇒ 由 `initialize` 向上抛出拒绝启动（fail-closed）；
/// 目标暂时不可达不阻断启动，由 worker 按指数退避持续重试并写日志/指标。
pub async fn start_from_settings(state: &Arc<crate::state::AppState>) -> Result<bool, String> {
    let Some(exporter) = SiemExporter::from_settings(&state.config)? else {
        return Ok(false);
    };
    let cfg = exporter.config();
    tracing::info!(
        protocol = cfg.protocol.as_str(),
        format = cfg.format.as_str(),
        payload_mode = cfg.payload_mode.as_str(),
        target = %cfg.address,
        sources = ?cfg.sources.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        tenant_filter_count = cfg.tenant_ids.len(),
        "SIEM 安全日志导出已启用（后台 worker）"
    );
    let cluster_mode = ClusterMode::parse_or_auto(&state.config.scheduler.cluster_mode);
    let round_lock_needed = cluster_mode.requires_round_lock(true);
    spawn_siem_export_worker(
        exporter,
        state.db.clone(),
        state.store.clone(),
        round_lock_needed,
    );
    Ok(true)
}

fn spawn_siem_export_worker(
    exporter: Arc<SiemExporter>,
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    round_lock_needed: bool,
) {
    // fail_closed_guard EXEMPT：长驻导出 worker（带 shutdown watch 停机 + 单轮所有网络操作超时，
    // 不可套固定总超时截断合法长批次；失败有 ERROR 日志与 OutboundGuard 指标，无业务阻塞）。
    tokio::spawn(async move {
        run_worker(exporter, db, store, round_lock_needed).await;
    });
}

async fn run_worker(
    exporter: Arc<SiemExporter>,
    db: DatabaseConnection,
    store: Arc<dyn SharedStore>,
    round_lock_needed: bool,
) {
    let mut shutdown = crate::common::shutdown::subscribe();
    let base_wait = Duration::from_secs(exporter.config().poll_seconds);
    let mut failure_streak: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let outcome = guard_siem_round(run_locked_round(
            &exporter,
            &db,
            store.clone(),
            round_lock_needed,
        ))
        .await;
        let wait = match outcome {
            Ok(report) => {
                failure_streak = 0;
                if report.sent_events > 0 {
                    tracing::debug!(
                        events = report.sent_events,
                        bytes = report.sent_bytes,
                        per_source = ?report.per_source,
                        "SIEM 安全日志本轮导出完成"
                    );
                }
                base_wait
            }
            Err(error) => {
                failure_streak = failure_streak.saturating_add(1);
                let factor = 1u64 << failure_streak.min(5);
                let backoff = base_wait
                    .mul_f64(factor as f64)
                    .min(Duration::from_secs(MAX_BACKOFF_SECS));
                tracing::error!(
                    attempt = failure_streak,
                    retry_in_secs = backoff.as_secs(),
                    error = %error,
                    "SIEM 安全日志导出失败（游标未推进，下一轮重试；不影响业务请求）"
                );
                backoff
            }
        };
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
    tracing::info!("SIEM 安全日志导出 worker 收到停机信号，已退出");
}

/// 单轮 panic 隔离（b704）：长驻导出 worker 不套固定总超时（避免截断合法长批次），
/// 但单轮内发生 panic 时绝不能把整个 worker 一起带走——捕获后按普通失败轮次返回，
/// 由外层 `failure_streak` 计数、ERROR 留痕并指数退避；游标未推进，下一轮安全重试。
async fn guard_siem_round<F>(round: F) -> Result<SiemRoundReport, String>
where
    F: std::future::Future<Output = Result<SiemRoundReport, String>>,
{
    match AssertUnwindSafe(round).catch_unwind().await {
        Ok(result) => result,
        Err(_) => {
            Err("SIEM 安全日志导出一轮发生 panic（已隔离，游标未推进，下一轮重试）".to_string())
        }
    }
}

async fn run_locked_round(
    exporter: &Arc<SiemExporter>,
    db: &DatabaseConnection,
    store: Arc<dyn SharedStore>,
    round_lock_needed: bool,
) -> Result<SiemRoundReport, String> {
    let Some(lock) = ClusterLock::acquire(
        store.clone(),
        ROUND_LOCK_KEY,
        round_lock_needed,
        ROUND_LOCK_TTL_SECS,
        "siem_export",
    )
    .await
    else {
        // 其他实例持锁，或共享态存储故障（ClusterLock 已记 ERROR）：本轮跳过。
        return Ok(SiemRoundReport::default());
    };
    let result = exporter.export_round(db, store.as_ref()).await;
    lock.release().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings::{SiemConfig, SiemPayloadMode};

    fn test_cfg(
        format: SiemFormat,
        payload_mode: SiemPayloadMode,
        max_message_bytes: usize,
    ) -> ResolvedSiemConfig {
        SiemConfig {
            mode: "syslog".to_string(),
            protocol: "tcp".to_string(),
            format: format.as_str().to_string(),
            address: "127.0.0.1:6514".to_string(),
            facility: 13,
            app_name: "stepby".to_string(),
            hostname: "edge-01".to_string(),
            sources: vec!["audit".to_string()],
            payload_mode: payload_mode.as_str().to_string(),
            initial_position: "head".to_string(),
            max_message_bytes,
            ..SiemConfig::default()
        }
        .resolved()
        .expect("测试配置必须合法")
        .expect("测试配置必须启用")
    }

    fn test_exporter(
        format: SiemFormat,
        payload_mode: SiemPayloadMode,
        max_message_bytes: usize,
    ) -> SiemExporter {
        SiemExporter::new(
            test_cfg(format, payload_mode, max_message_bytes),
            &EgressTlsConfig::default(),
        )
        .expect("TCP 测试导出器构造成功")
    }

    fn sample_audit(before: Option<String>, after: Option<String>) -> sys_audit_change::Model {
        sys_audit_change::Model {
            id: 42,
            tenant_id: 7,
            table_name: "sys_user".to_string(),
            row_pk: "100".to_string(),
            action: "UPDATE".to_string(),
            changed_fields: r#"["status","nick_name"]"#.to_string(),
            before_data: before,
            after_data: after,
            operator_id: Some(3),
            operator_name: Some("alice".to_string()),
            operated_at: chrono::NaiveDateTime::parse_from_str(
                "2026-12-24 01:02:03",
                "%Y-%m-%d %H:%M:%S",
            )
            .unwrap(),
        }
    }

    fn sample_login(status: Option<&str>) -> sys_logininfor::Model {
        sys_logininfor::Model {
            tenant_id: 7,
            user_id: 9,
            info_id: 88,
            user_name: Some("bob".to_string()),
            ipaddr: Some("203.0.113.9".to_string()),
            login_location: Some("广东省深圳市".to_string()),
            browser: Some("Chrome 130".to_string()),
            os: Some("Windows".to_string()),
            status: status.map(str::to_string),
            msg: Some("登录成功".to_string()),
            login_time: Some(
                chrono::NaiveDateTime::parse_from_str("2026-12-24 01:02:04", "%Y-%m-%d %H:%M:%S")
                    .unwrap(),
            ),
        }
    }

    fn sample_oper() -> sys_oper_log::Model {
        sys_oper_log::Model {
            tenant_id: 7,
            target_tenant_id: Some(8),
            oper_id: 77,
            title: Some("删除用户".to_string()),
            business_type: Some(2),
            method: Some("SysUserController.remove".to_string()),
            request_method: Some("DELETE".to_string()),
            operator_type: Some(1),
            oper_name: Some("alice".to_string()),
            dept_name: Some("研发部".to_string()),
            oper_url: Some("/system/user/100".to_string()),
            oper_ip: Some("198.51.100.7".to_string()),
            user_agent: Some("Mozilla/5.0".to_string()),
            oper_location: Some("北京市".to_string()),
            oper_param: Some("{\"id\":100}".to_string()),
            oper_before: Some("{\"status\":\"0\"}".to_string()),
            oper_diff: Some("[{\"field\":\"status\",\"old\":\"0\",\"new\":\"1\"}]".to_string()),
            json_result: Some("{\"code\":200}".to_string()),
            status: Some("0".to_string()),
            error_msg: None,
            oper_time: Some(
                chrono::NaiveDateTime::parse_from_str("2026-12-24 01:02:05", "%Y-%m-%d %H:%M:%S")
                    .unwrap(),
            ),
            cost_time: Some(37),
            chain_hash: Some("deadbeef".to_string()),
        }
    }

    fn parse_line(line: &str) -> (String, String, String, String, String, String) {
        let body = line.strip_suffix('\n').expect("报文必须以换行结尾");
        let parts: Vec<&str> = body.splitn(8, ' ').collect();
        assert_eq!(parts.len(), 8, "RFC5424 报文必须为 8 段：{body}");
        assert_eq!(parts[4], "-", "procid 应为 NILVALUE -");
        assert_eq!(parts[6], "-", "structured data 应为 NILVALUE -");
        assert!(parts[0].ends_with(">1"), "RFC5424 version=1: {}", parts[0]);
        (
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2].to_string(),
            parts[3].to_string(),
            parts[5].to_string(),
            parts[7].to_string(),
        )
    }

    #[test]
    fn audit_json_summary_and_full_mapping() {
        let summary = test_exporter(SiemFormat::Json, SiemPayloadMode::Summary, 8192);
        let row = sample_audit(
            Some(r#"{"status":"0","secret":"***"}"#.to_string()),
            Some(r#"{"status":"1","secret":"***"}"#.to_string()),
        );
        let line = String::from_utf8(
            summary
                .render_event(&audit_event(&row, SiemPayloadMode::Summary))
                .unwrap(),
        )
        .unwrap();
        let (head, ts, host, app, msgid, payload) = parse_line(&line);
        assert_eq!(head, "<108>1", "facility=13 + warning(4) => PRI=108");
        assert_eq!(ts, "2026-12-24T01:02:03Z");
        assert_eq!(host, "edge-01");
        assert_eq!(app, "stepby");
        assert_eq!(msgid, "audit.change");
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["eventId"], "sys_audit_change:42");
        assert_eq!(v["eventType"], "audit.change");
        assert_eq!(v["tenantId"], 7);
        assert_eq!(v["source"], "sys_audit_change");
        assert_eq!(v["tableName"], "sys_user");
        assert_eq!(v["rowPk"], "100");
        assert_eq!(v["action"], "UPDATE");
        assert_eq!(v["actor"], "alice");
        assert_eq!(
            v["changedFields"],
            serde_json::json!(["status", "nick_name"])
        );
        assert!(v.get("before").is_none(), "summary 不得导出 before 快照");
        assert!(v.get("after").is_none(), "summary 不得导出 after 快照");

        let full = test_exporter(SiemFormat::Json, SiemPayloadMode::Full, 8192);
        let line = String::from_utf8(
            full.render_event(&audit_event(&row, SiemPayloadMode::Full))
                .unwrap(),
        )
        .unwrap();
        let (_, _, _, _, _, payload) = parse_line(&line);
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["before"]["status"], "0");
        assert_eq!(v["after"]["status"], "1");
    }

    #[test]
    fn login_and_oper_mapping_and_severity() {
        let exporter = test_exporter(SiemFormat::Json, SiemPayloadMode::Summary, 8192);
        let ok = login_event(&sample_login(Some("0")), SiemPayloadMode::Summary);
        let line = String::from_utf8(exporter.render_event(&ok).unwrap()).unwrap();
        let (head, _ts, _, _, msgid, payload) = parse_line(&line);
        assert_eq!(msgid, "auth.login");
        assert_eq!(head, "<110>1", "success(info=6) => PRI=13*8+6=110");
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["eventId"], "sys_logininfor:88");
        assert_eq!(v["outcome"], "success");
        assert_eq!(v["action"], "login");
        assert_eq!(v["userId"], 9);
        assert_eq!(v["userName"], "bob");
        assert_eq!(v["srcIp"], "203.0.113.9");
        assert_eq!(v["location"], "广东省深圳市");

        let failed = login_event(&sample_login(Some("1")), SiemPayloadMode::Summary);
        let line = String::from_utf8(exporter.render_event(&failed).unwrap()).unwrap();
        let (head, _, _, _, _, payload) = parse_line(&line);
        assert_eq!(head, "<108>1", "failure(warning=4) => PRI=108");
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["outcome"], "failure");

        let unknown = login_event(&sample_login(None), SiemPayloadMode::Summary);
        assert_eq!(unknown.outcome, "unknown");

        let oper_summary = oper_event(&sample_oper(), SiemPayloadMode::Summary);
        let line = String::from_utf8(exporter.render_event(&oper_summary).unwrap()).unwrap();
        let (_head, _, _, _, msgid, payload) = parse_line(&line);
        assert_eq!(msgid, "audit.operation");
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["eventId"], "sys_oper_log:77");
        assert_eq!(v["eventType"], "audit.operation");
        assert_eq!(v["action"], "DELETE");
        assert_eq!(v["outcome"], "success");
        assert_eq!(v["targetTenantId"], 8);
        assert_eq!(v["url"], "/system/user/100");
        assert_eq!(v["chainHash"], "deadbeef");
        assert_eq!(v["costTimeMs"], 37);
        assert!(v.get("operParam").is_none(), "summary 不导出 operParam");
        assert!(v.get("operDiff").is_none(), "summary 不导出 operDiff");
        assert!(v.get("jsonResult").is_none(), "summary 不导出 jsonResult");

        let oper_full = oper_event(&sample_oper(), SiemPayloadMode::Full);
        let line = String::from_utf8(exporter.render_event(&oper_full).unwrap()).unwrap();
        let (_, _, _, _, _, payload) = parse_line(&line);
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["operParam"], "{\"id\":100}");
        assert_eq!(v["operDiff"][0]["field"], "status");
        assert_eq!(v["operBefore"]["status"], "0");
        assert_eq!(v["jsonResult"]["code"], 200);
    }

    #[test]
    fn cef_escapes_header_and_extension_and_keeps_valid_json_msg() {
        let exporter = test_exporter(SiemFormat::Cef, SiemPayloadMode::Full, 8192);
        let mut row = sample_audit(
            Some("{\"blob\":\"line1\\nline2\"}".to_string()),
            Some("{\"blob\":\"a=b|c\\\\d\"}".to_string()),
        );
        row.operator_name = Some("alice|x=1\ninjected\tevil".to_string());
        let event = audit_event(&row, SiemPayloadMode::Full);
        let line = String::from_utf8(exporter.render_event(&event).unwrap()).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "一条事件只能有一个行尾换行");
        assert!(line.ends_with('\n'));
        let body = line.trim_end_matches('\n');
        let (_, _, _, _, msgid, payload) = parse_line(&line);
        assert_eq!(msgid, "audit.change");
        assert!(
            payload.starts_with("CEF:0|Stepby|Stepby|"),
            "CEF 前缀必须合规: {payload}"
        );
        assert!(payload.contains("|audit.change|Audit Change|5|"));
        assert!(
            payload.contains("suser=alice\\|x\\=1\\ninjected\\tevil"),
            "suser 必须转义 `|` `=` 与换行/制表符: {payload}"
        );
        assert!(!body.contains("alice|x=1\n"), "换行不得进入未转义扩展值");
        let msg_start = payload.find(" msg=").expect("CEF 必带 msg 扩展") + " msg=".len();
        let escaped_msg = &payload[msg_start..];
        // 按 CEF 扩展值转义反解（\n/\r/\t/\\/\=/\|）后必须得到合法 JSON。
        let mut unescaped = String::new();
        let mut chars = escaped_msg.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => unescaped.push('\n'),
                    Some('r') => unescaped.push('\r'),
                    Some('t') => unescaped.push('\t'),
                    Some('\\') => unescaped.push('\\'),
                    Some('=') => unescaped.push('='),
                    Some('|') => unescaped.push('|'),
                    Some(other) => {
                        unescaped.push('\\');
                        unescaped.push(other);
                    }
                    None => unescaped.push('\\'),
                }
            } else {
                unescaped.push(ch);
            }
        }
        let v: Value = serde_json::from_str(&unescaped)
            .unwrap_or_else(|e| panic!("CEF msg 反解后不是合法 JSON：{e}\n{unescaped}"));
        assert_eq!(v["eventId"], "sys_audit_change:42");
        assert_eq!(v["before"]["blob"], "line1\nline2");
        assert_eq!(v["after"]["blob"], "a=b|c\\d");
    }

    #[test]
    fn oversized_messages_are_truncated_within_limit_and_stay_one_line() {
        let exporter = test_exporter(SiemFormat::Json, SiemPayloadMode::Full, 1024);
        let huge = serde_json::json!({"blob": "x".repeat(5000)}).to_string();
        let row = sample_audit(Some(huge.clone()), Some(huge));
        let line = exporter
            .render_event(&audit_event(&row, SiemPayloadMode::Full))
            .unwrap();
        assert!(
            line.len() <= 1024,
            "JSON 报文必须 ≤ 1024 字节，实际 {}",
            line.len()
        );
        assert_eq!(
            line.iter().filter(|b| **b == b'\n').count(),
            1,
            "截断后仍须单行"
        );
        let text = String::from_utf8(line).unwrap();
        let (_, _, _, _, _, payload) = parse_line(&text);
        let v: Value = serde_json::from_str(&payload).expect("截断后 JSON 必须仍合法");
        assert_eq!(v["truncated"], true);
        assert_eq!(v["eventId"], "sys_audit_change:42");
        assert_eq!(v["tenantId"], 7);

        let cef = test_exporter(SiemFormat::Cef, SiemPayloadMode::Full, 1024);
        let line = cef
            .render_event(&audit_event(&row, SiemPayloadMode::Full))
            .unwrap();
        assert!(line.len() <= 1024, "CEF 报文必须 ≤ 1024 字节");
        let text = String::from_utf8(line).unwrap();
        assert_eq!(text.matches('\n').count(), 1);
        let (_, _, _, _, _, payload) = parse_line(&text);
        assert!(payload.starts_with("CEF:0|Stepby|Stepby|"));
        assert!(payload.contains("\"truncated\":true"));
    }

    #[test]
    fn minimum_budget_and_huge_key_fallback_never_emit_invalid_json() {
        let exporter = test_exporter(SiemFormat::Json, SiemPayloadMode::Full, 1024);
        // before 里塞大量超长键（字符串截断压不下去）⇒ 触发最小核心字段兜底。
        let mut map = Map::new();
        for i in 0..80 {
            map.insert(format!("{}_{}", "k".repeat(60), i), Value::from(i));
        }
        let row = sample_audit(
            Some(Value::Object(map).to_string()),
            Some(r#"{"status":"1"}"#.to_string()),
        );
        let line = exporter
            .render_event(&audit_event(&row, SiemPayloadMode::Full))
            .unwrap();
        assert!(line.len() <= 1024);
        let text = String::from_utf8(line).unwrap();
        let (_, _, _, _, _, payload) = parse_line(&text);
        let v: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(v["eventId"], "sys_audit_change:42");
    }

    #[test]
    fn tenant_filter_signature_is_stable_and_filter_sensitive() {
        assert_eq!(tenant_filter_signature(&[]), "all");
        let a = tenant_filter_signature(&[2, 9]);
        assert_eq!(a, tenant_filter_signature(&[2, 9]));
        assert_ne!(a, tenant_filter_signature(&[]));
        assert_ne!(a, tenant_filter_signature(&[2]));
        assert_eq!(a.len(), 16);
        let cfg = test_cfg(SiemFormat::Json, SiemPayloadMode::Summary, 8192);
        assert_eq!(
            cursor_key(&cfg, SiemSource::Audit),
            "siem_export:cursor:audit:all"
        );
    }

    /// b704：单轮 panic 被隔离成可重试失败轮次；正常结果（含业务 Err）原样透传。
    #[tokio::test]
    async fn guarded_round_isolates_panic_and_preserves_results() {
        let panicked = guard_siem_round(async {
            if std::hint::black_box(true) {
                panic!("synthetic siem round panic");
            }
            Ok::<SiemRoundReport, String>(SiemRoundReport::default())
        })
        .await;
        assert!(
            matches!(panicked, Err(ref msg) if msg.contains("panic") && msg.contains("游标未推进")),
            "单轮 panic 必须转成可重试的 Err，实际: {panicked:?}"
        );

        let business_err = guard_siem_round(async { Err("cursor corrupt".to_string()) }).await;
        assert_eq!(business_err, Err("cursor corrupt".to_string()));

        let ok = guard_siem_round(async {
            Ok(SiemRoundReport {
                sent_events: 2,
                sent_bytes: 128,
                per_source: BTreeMap::from([("audit", 2)]),
            })
        })
        .await
        .expect("正常轮次必须原样返回");
        assert_eq!(ok.sent_events, 2);
    }
}
