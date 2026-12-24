// stepby-axum/src/integration_tests/siem.rs
//! SIEM 安全日志导出集成测试（`[siem]` 段，b672）。
//!
//! 全部走**真实本地 TCP / TLS syslog 接收端** + 隔离 DB/Redis（`TestContext`），
//! 覆盖：
//! ① TCP + JSON：三源（audit / login / oper）增量导出、RFC5424 头、事件字段、
//!    租户过滤（同租户谓词）、游标成功发送后才推进、无新数据不重发、新增行续传；
//! ② `initial_position = "tail"` 首次只记录当前最新位置、不导出存量；
//! ③ 目标不可达 ⇒ 返回错误且**不推进游标**；换可达地址后重试成功（at-least-once）；
//! ④ 游标损坏 ⇒ fail-closed（返回错误，不按缺失处理）；
//! ⑤ TLS + CEF：自签 CA 下 `[egress_tls].mode = "custom_ca"` 校验成功、`system` 信任库
//!    ⇒ 握手失败且不推进游标；超长 before/after 快照被截断到 `max_message_bytes` 内，
//!    单行合法、`truncated=true`。

use std::net::SocketAddr;
use std::sync::Arc;

use sea_orm::{ActiveModelTrait, NotSet, Set};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::TestContext;
use crate::config::settings::{EgressTlsConfig, SiemConfig, SiemSource};
use crate::entity::{sys_audit_change, sys_logininfor, sys_oper_log};
use crate::service::siem_export_service::{SiemExporter, cursor_key};

const TEST_CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDDDCCAfSgAwIBAgIUXpNmnVThRumcEzxMDBtc/gl6Iq4wDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTc3RlcGJ5LWI2NTktdGVzdC1jYTAeFw0yNjEyMjMwODI1
MDRaFw0zNjEyMjAwODI1MDRaMB4xHDAaBgNVBAMME3N0ZXBieS1iNjU5LXRlc3Qt
Y2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCau8gp+0XBnuWadKQM
3o6WMAS/41ToGYAh9rq7TEzBiGpsVpshs0lI0h6Gn94I1GY2Hq/E+V9QYOU4E2E6
d7/jy/bS+exONBvAPTpcDgX+tpH9iyibti9ZD6cKyPrvFkpMlBRcLgjHFKua0Bjc
+0jmrGv3ThkghPlCloI+xDb64cA7kgr3aWw6DjZG1kvV6oz5KB51O2otWGEg60iX
MnKHyG96Zt8DezZcW3giFaifmyDc3OGnkPlgYeuyFBhd0QeQxr8dZEvVWNu0uLUl
cbiz4UIt+HK83jY/aeLf3hflIv+X3lFO8craX2akpkdRzbLFQx2ZCkMiX3zZjQxI
gPaPAgMBAAGjQjBAMB0GA1UdDgQWBBTLp6r5EG8YrsP/0UezihIuAcC8qDAPBgNV
HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEA
QGq8AjbJHXsHrNMpQun+wB1Hbed6HTaqyZXSzgjhxT8hrCpCXnib7LNrTOz8J7di
K61vSm1SaB8om2I/I8HsXQ//fYcnXJ8rJeIjydSqtc7VGGyJ0vR5Xw51AEojMC4z
WL0aBGFyCdpcRdKIuxFESQjq5YXwqfq6INJOwF1hMbQGVe3/Abz4ypy7IXyylcsT
HLLH8xpbbwWADVMdS/ZfYuzBbCp0N7CCQllO36lZIMWO9qfM8DZqVYFkZzK0SHz6
cKMb3MQ5/X4eYzYGiobK/xeTR9UVYJJQyMrGBiEUCsJCAD+F8iqyemfi0uCoNIww
6ZCAzspGq9Jb7veKGIptCg==
-----END CERTIFICATE-----
"#;
const TEST_SERVER_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIC3jCCAcagAwIBAgIUKVL0opcCEKnUZMIBRiEpEldIU+EwDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTc3RlcGJ5LWI2NTktdGVzdC1jYTAeFw0yNjEyMjMwODI1
MDRaFw0zNjEyMjAwODI1MDRaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAKvcYQx9KIxYIdBrQShjP2Hqy+AqXS7z
vQPduxu3EFbQ5WrC32B94PDovFHzytSjgqQZdVFLmf/fHZ+j6s5ed1Z4sMeQq+yL
ftij5nPzLQ91OgHI3rHTCeg4FSACzhcoOtuKEzMVhVKiqzxKFJsknI++sEuHjnqS
i3CKwMb7i05m5YVM+8KWT9nlluiyYoxTIh3AEUMLpjbrQaVatOBfPdNQbzPjKLRq
L/X0tHp0HWNoaE2AzOFmcQKWQuuGADTMP0tcddUV4CROQ85+Y1Ba5wM5AhgkEqKG
3w5kflgN3/hkEHDWr5HkmtPqKLAJlyQMesGW3LFLibpgyu5AgMWRmosCAwEAAaMe
MBwwGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MA0GCSqGSIb3DQEBCwUAA4IB
AQBQbkgwDhlnFPlJzyt/iJZuqmTnLDxoZpNWxzv/RmkF7nxyUaWC8kRRICaK8BGw
622amHP2Aq+aaPmQE78VJCjTeBCMu+9My6wtQ1zcGhN5Cmt/YpcieNv3huZvdBEc
Zqt1Y7WbPYj8E1CB3Biqf/38pkEG+DR9EABoeerDsiavEsiYiW0rk0ekZGdSYDSo
GrXEm7BLhcLvPr5CrlJnnJ5NlyYt0T/V/AWZaTP4H00gM7O3fC7G6X5Q4iuQzkUN
jXLW/jQ5DqKxD3KLUsATtHlX/o50LIEKlU4SUN4B5DXhOAU4zERgW9eNnHbXogUj
QFWLdPtqr0Of9W5gJTpW1B+s
-----END CERTIFICATE-----
"#;
const TEST_SERVER_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCr3GEMfSiMWCHQ
a0EoYz9h6svgKl0u870D3bsbtxBW0OVqwt9gfeDw6LxR88rUo4KkGXVRS5n/3x2f
o+rOXndWeLDHkKvsi37Yo+Zz8y0PdToByN6x0wnoOBUgAs4XKDrbihMzFYVSoqs8
ShSbJJyPvrBLh456kotwisDG+4tOZuWFTPvClk/Z5ZbosmKMUyIdwBFDC6Y260Gl
WrTgXz3TUG8z4yi0ai/19LR6dB1jaGhNgMzhZnEClkLrhgA0zD9LXHXVFeAkTkPO
fmNQWucDOQIYJBKiht8OZH5YDd/4ZBBw1q+R5JrT6iiwCZckDHrBltyxS4m6YMru
QIDFkZqLAgMBAAECggEARMvG06OEaE3dV1uf7SVxmWZOr5D11VY/mz0W6fzJnx8n
Pyn8Flm9gmKABERVtPIxWTRRuLXNU1aCusV4uJyrI+PTTEfW8q1SnTFbDp5RMudn
zZAVyVRkGl/c4QAOdMmnafunPONIB/DTICK9he9NduNMGigM+ncQN4BrtBu8w6iX
cKd4ISOBLXfa18ZCuPUzyCDvLvAwBhB7Tkwb2tBliXe0k9ys5ywca53msiJ+b38E
H/eiuAWMz2HZhWe0JjUob7MVOusm1x/XC1v3MTraAvJ177bz8B7dfjxlSb4H5qQr
6av+tXqA4tuPiTZnImVRz68++4kULURzIdVm1+7zyQKBgQDlJ0bEX3CFMyu40rQ2
h50Y0PVEMIgtZs30JmuJA6yjAA/WOID0OsDkh0SWJ334PWlYNDFHhmXc8nDKGhe+
/EEb+S9hTq+u66DQ3dt6INGgfU7wdqx1px/VORJmVtq0wx85gIjLPFTOctCQ6J7M
5ANgNFdM4jEo31c+NLe2Foyp0wKBgQC//suirVFlzRcBhraJlkxlr9SSH+cqltbI
KaiflG0plBIkvMhcQruKnncvt7UlO0FCzWZFLLT+UfVnfrGu2X8G1p+IvBWzH70k
r/+S3j2fhPLT8+K2U/5kFxn1tpYEcnJmXEss6mGOS2I9CQvPhsDWeBoRwCSpTnNU
NmsxjP1haQKBgQDdnzHTBBbXzBiSBL4kKt5lvNoom+NoPZAce/fuqG4TqyCl5znY
euZJXwWXTxSGvCYhF0E90p67pIIvBDNJE8CIpGQNcUN6IgsDVj5JDGqRE///klbS
5tJjrnG8Jm4Y+sk9HLGwFWZT0DkknMXQlQkqxxRTmENBK1e+ItA2O/LI3wKBgQCx
i/FKXZahWphEzAvvjjLV8lTUUHZYdybl8UhDUmHkik6A9KcgUoHVvZcgZHU6meJO
4V0K6T3y1V3oOEweEnmanEzpiG1UuSwTSkJA0g4Qf0SDZsynqWLdslNKW2+9awyJ
xh2qypAuo12UbdIjNk0LyALrmVEN1ENog+564xPJyQKBgBRv7azHdZ+h9PcWQlPt
TsRXYl5gcIPDk0t44waNp7BhMJicQRJrKV2JnIiImWN49y7taFSFao9CWdLWsrTJ
3JmjmeRDQUmHJSt+8GqdEZJSKhVmb4BtZP+tP55syBR1ruQ5+DWz/0auEkrir4rr
68ueYlYtRirpfYAFAmb1ec7t
-----END PRIVATE KEY-----
"#;

fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    static CRYPTO_INIT: std::sync::Once = std::sync::Once::new();
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    let cert = CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM.as_bytes())
        .expect("b672 测试服务器证书可解析");
    let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM.as_bytes())
        .expect("b672 测试服务器私钥可解析");
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("b672 测试 TLS ServerConfig 可构建");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

struct SyslogSink {
    addr: SocketAddr,
    rx: mpsc::UnboundedReceiver<String>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Drop for SyslogSink {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

async fn spawn_tcp_sink() -> SyslogSink {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定 TCP 桩");
    let addr = listener.local_addr().expect("取得 TCP 桩地址");
    let (tx, rx) = mpsc::unbounded_channel();
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let _ = tx.send(std::mem::take(&mut line));
                }
            });
        }
    });
    SyslogSink {
        addr,
        rx,
        accept_task,
    }
}

async fn spawn_tls_sink() -> SyslogSink {
    let acceptor = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定 TLS 桩");
    let addr = listener.local_addr().expect("取得 TLS 桩地址");
    let (tx, rx) = mpsc::unbounded_channel();
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let _ = tx.send(std::mem::take(&mut line));
                }
            });
        }
    });
    SyslogSink {
        addr,
        rx,
        accept_task,
    }
}

async fn next_line(sink: &mut SyslogSink) -> String {
    tokio::time::timeout(std::time::Duration::from_secs(5), sink.rx.recv())
        .await
        .expect("等待 syslog 行超时")
        .expect("syslog 接收通道已关闭")
}

fn parse_syslog(line: &str) -> (String, String, String, String, String, String) {
    let body = line.strip_suffix('\n').expect("报文必须以换行结尾");
    let parts: Vec<&str> = body.splitn(8, ' ').collect();
    assert_eq!(parts.len(), 8, "RFC5424 报文必须为 8 段：{body}");
    assert_eq!(parts[4], "-", "procid 应为 NILVALUE -");
    assert_eq!(parts[6], "-", "structured data 应为 NILVALUE -");
    (
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
        parts[3].to_string(),
        parts[5].to_string(),
        parts[7].to_string(),
    )
}

fn cef_unescape(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('=') => out.push('='),
                Some('|') => out.push('|'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn siem_config(address: SocketAddr, tenant_ids: Vec<i64>) -> SiemConfig {
    SiemConfig {
        mode: "syslog".to_string(),
        protocol: "tcp".to_string(),
        format: "json".to_string(),
        address: address.to_string(),
        facility: 13,
        app_name: "stepby".to_string(),
        hostname: "edge-01".to_string(),
        sources: vec!["audit".to_string(), "login".to_string(), "oper".to_string()],
        payload_mode: "summary".to_string(),
        initial_position: "head".to_string(),
        tenant_ids,
        batch_size: 200,
        poll_seconds: 1,
        connect_timeout_seconds: 2,
        io_timeout_seconds: 2,
        max_message_bytes: 8192,
    }
}

async fn insert_audit(ctx: &TestContext, tenant_id: i64, action: &str, operator: &str) -> i64 {
    let model = sys_audit_change::ActiveModel {
        id: NotSet,
        tenant_id: Set(tenant_id),
        table_name: Set("sys_user".to_string()),
        row_pk: Set("100".to_string()),
        action: Set(action.to_string()),
        changed_fields: Set(r#"["status"]"#.to_string()),
        before_data: Set(Some(r#"{"status":"0"}"#.to_string())),
        after_data: Set(Some(r#"{"status":"1"}"#.to_string())),
        operator_id: Set(Some(3)),
        operator_name: Set(Some(operator.to_string())),
        operated_at: Set(crate::common::datetime::now_naive()),
    };
    model.insert(&ctx.state.db).await.expect("插入审计变更").id
}

async fn insert_login(ctx: &TestContext, tenant_id: i64, user_name: &str) -> i64 {
    let model = sys_logininfor::ActiveModel {
        tenant_id: Set(tenant_id),
        user_id: Set(9),
        info_id: NotSet,
        user_name: Set(Some(user_name.to_string())),
        ipaddr: Set(Some("203.0.113.9".to_string())),
        login_location: Set(Some("广东省深圳市".to_string())),
        browser: Set(Some("Chrome 130".to_string())),
        os: Set(Some("Windows".to_string())),
        status: Set(Some("0".to_string())),
        msg: Set(Some("登录成功".to_string())),
        login_time: Set(Some(crate::common::datetime::now_naive())),
    };
    model
        .insert(&ctx.state.db)
        .await
        .expect("插入登录日志")
        .info_id
}

async fn insert_oper(ctx: &TestContext, tenant_id: i64, title: &str) -> i64 {
    let model = sys_oper_log::ActiveModel {
        tenant_id: Set(tenant_id),
        target_tenant_id: Set(None),
        oper_id: NotSet,
        title: Set(Some(title.to_string())),
        business_type: Set(Some(2)),
        method: Set(Some("SysUserController.remove".to_string())),
        request_method: Set(Some("DELETE".to_string())),
        operator_type: Set(Some(1)),
        oper_name: Set(Some("alice".to_string())),
        dept_name: Set(Some("研发部".to_string())),
        oper_url: Set(Some("/system/user/100".to_string())),
        oper_ip: Set(Some("198.51.100.7".to_string())),
        user_agent: Set(Some("Mozilla/5.0".to_string())),
        oper_location: Set(Some("北京市".to_string())),
        oper_param: Set(Some(r#"{"id":100}"#.to_string())),
        oper_before: Set(Some(r#"{"status":"0"}"#.to_string())),
        oper_diff: Set(Some(
            r#"[{"field":"status","old":"0","new":"1"}]"#.to_string(),
        )),
        json_result: Set(Some(r#"{"code":200}"#.to_string())),
        status: Set(Some("0".to_string())),
        error_msg: Set(None),
        oper_time: Set(Some(crate::common::datetime::now_naive())),
        cost_time: Set(Some(37)),
        chain_hash: Set(Some("deadbeef".to_string())),
    };
    model
        .insert(&ctx.state.db)
        .await
        .expect("插入操作日志")
        .oper_id
}

#[tokio::test]
async fn tcp_json_export_round_cursor_tail_retry_and_corrupt_cursor() {
    let mut sink = spawn_tcp_sink().await;
    let tenant = 910_001_i64;
    let tail_tenant = 910_002_i64;
    let retry_tenant = 910_004_i64;
    let corrupt_tenant = 910_005_i64;

    let ctx = TestContext::new_with(&[], |s| {
        s.siem = siem_config(sink.addr, vec![tenant]);
    })
    .await;

    let audit_id = insert_audit(&ctx, tenant, "UPDATE", "alice").await;
    let login_id = insert_login(&ctx, tenant, "bob").await;
    let oper_id = insert_oper(&ctx, tenant, "删除用户").await;

    let exporter = SiemExporter::from_settings(&ctx.state.config)
        .expect("解析 [siem] 配置必须成功")
        .expect("mode=syslog 必须返回导出器");

    // ① 首轮：三源各 1 条，按 RFC5424 + JSON 发出。
    let report = exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("TCP 首轮导出应成功");
    assert_eq!(report.sent_events, 3);
    assert_eq!(report.per_source.get("audit").copied(), Some(1));
    assert_eq!(report.per_source.get("login").copied(), Some(1));
    assert_eq!(report.per_source.get("oper").copied(), Some(1));
    assert!(report.sent_bytes > 0);

    let mut events: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    for _ in 0..3 {
        let line = next_line(&mut sink).await;
        let (head, ts, host, app, msgid, payload) = parse_syslog(&line);
        assert!(head.ends_with(">1"), "RFC5424 版本必须为 1: {head}");
        assert!(ts.ends_with('Z'), "occurredAt 必须为 UTC RFC3339: {ts}");
        assert_eq!(host, "edge-01");
        assert_eq!(app, "stepby");
        assert!(
            msgid == "audit.change" || msgid == "auth.login" || msgid == "audit.operation",
            "意外 msgid: {msgid}"
        );
        let value: serde_json::Value = serde_json::from_str(&payload).expect("JSON 载荷合法");
        assert_eq!(value["tenantId"], tenant, "必须应用租户过滤");
        assert_eq!(value["eventType"], msgid);
        let id = value["eventId"].as_str().expect("eventId").to_string();
        events.insert(id, value);
    }
    assert_eq!(events.len(), 3, "三条事件 eventId 不得重复");

    let audit_event = events
        .get(&format!("sys_audit_change:{audit_id}"))
        .expect("审计事件按 eventId 对应");
    assert_eq!(audit_event["action"], "UPDATE");
    assert_eq!(audit_event["actor"], "alice");
    assert_eq!(audit_event["tableName"], "sys_user");
    assert!(audit_event.get("before").is_none(), "summary 不导出 before");

    let login_event = events
        .get(&format!("sys_logininfor:{login_id}"))
        .expect("登录事件按 eventId 对应");
    assert_eq!(login_event["outcome"], "success");
    assert_eq!(login_event["userName"], "bob");
    assert_eq!(login_event["srcIp"], "203.0.113.9");

    let oper_event = events
        .get(&format!("sys_oper_log:{oper_id}"))
        .expect("操作事件按 eventId 对应");
    assert_eq!(oper_event["action"], "DELETE");
    assert_eq!(oper_event["outcome"], "success");
    assert_eq!(oper_event["title"], "删除用户");
    assert_eq!(oper_event["chainHash"], "deadbeef");
    assert!(
        oper_event.get("operParam").is_none(),
        "summary 不导出 operParam"
    );

    // 游标已持久化到对应主键。
    let cfg = exporter.config();
    for (source, expected_id) in [
        (SiemSource::Audit, audit_id),
        (SiemSource::Login, login_id),
        (SiemSource::Oper, oper_id),
    ] {
        let raw = ctx
            .state
            .store
            .get(&cursor_key(cfg, source))
            .await
            .expect("读取游标")
            .expect("游标必须已持久化");
        let cursor: serde_json::Value = serde_json::from_str(&raw).expect("游标 JSON");
        assert_eq!(cursor["id"].as_i64(), Some(expected_id));
    }

    // ② 无新数据 ⇒ 不发送、不重连。
    let report = exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("无新数据轮应成功");
    assert_eq!(report.sent_events, 0);
    assert!(sink.rx.try_recv().is_err(), "无新数据不得重发");

    // ③ 新增一条审计 ⇒ 只补发这条，不重发旧事件。
    let audit_id2 = insert_audit(&ctx, tenant, "DELETE", "alice").await;
    let report = exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("增量续传应成功");
    assert_eq!(report.sent_events, 1);
    let line = next_line(&mut sink).await;
    let (_, _, _, _, _, payload) = parse_syslog(&line);
    let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(value["eventId"], format!("sys_audit_change:{audit_id2}"));
    assert!(sink.rx.try_recv().is_err(), "旧事件不得重发");

    // ④ initial_position=tail：先记当前最新位置（只导新事件），不导出存量。
    let old_tail_id = insert_login(&ctx, tail_tenant, "old").await;
    insert_login(&ctx, 999_999, "other-tenant").await;
    let mut tail_cfg = siem_config(sink.addr, vec![tail_tenant]);
    tail_cfg.initial_position = "tail".to_string();
    tail_cfg.sources = vec!["login".to_string()];
    let tail_exporter = SiemExporter::new(
        tail_cfg.resolved().expect("tail 配置合法").expect("启用"),
        &EgressTlsConfig::default(),
    )
    .expect("tail 导出器");
    let report = tail_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("tail 首轮初始化应成功");
    assert_eq!(report.sent_events, 0, "tail 首轮不得导出存量");
    assert!(sink.rx.try_recv().is_err());
    let raw = ctx
        .state
        .store
        .get(&cursor_key(tail_exporter.config(), SiemSource::Login))
        .await
        .unwrap()
        .expect("tail 首轮必须持久化当前最新位置");
    let cursor: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        cursor["id"].as_i64(),
        Some(old_tail_id),
        "游标停在本租户当前最新一行"
    );
    let new_tail_id = insert_login(&ctx, tail_tenant, "new").await;
    insert_login(&ctx, 999_999, "other-tenant-2").await;
    let report = tail_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("tail 增量应成功");
    assert_eq!(report.sent_events, 1);
    let line = next_line(&mut sink).await;
    let (_, _, _, _, _, payload) = parse_syslog(&line);
    let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(value["eventId"], format!("sys_logininfor:{new_tail_id}"));
    assert_eq!(value["tenantId"], tail_tenant);

    // ⑤ 目标不可达 ⇒ 返回错误且不推进游标；换可达地址后重试成功。
    let retry_login_id = insert_login(&ctx, retry_tenant, "retry-user").await;
    let mut bad_cfg = siem_config("127.0.0.1:1".parse().expect("地址"), vec![retry_tenant]);
    bad_cfg.sources = vec!["login".to_string()];
    bad_cfg.connect_timeout_seconds = 1;
    bad_cfg.io_timeout_seconds = 1;
    let bad_exporter = SiemExporter::new(
        bad_cfg.resolved().expect("不可达配置合法").expect("启用"),
        &EgressTlsConfig::default(),
    )
    .expect("不可达导出器");
    let err = bad_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect_err("连接被拒必须返回错误");
    assert!(err.contains("SIEM"), "错误文案须点名 SIEM: {err}");
    assert!(
        ctx.state
            .store
            .get(&cursor_key(bad_exporter.config(), SiemSource::Login))
            .await
            .unwrap()
            .is_none(),
        "发送失败绝不得持久化游标"
    );
    let mut good_cfg = siem_config(sink.addr, vec![retry_tenant]);
    good_cfg.sources = vec!["login".to_string()];
    let good_exporter = SiemExporter::new(
        good_cfg.resolved().expect("可达配置合法").expect("启用"),
        &EgressTlsConfig::default(),
    )
    .expect("可达导出器");
    let report = good_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("换可达地址后重试应成功");
    assert_eq!(report.sent_events, 1);
    let line = next_line(&mut sink).await;
    let (_, _, _, _, _, payload) = parse_syslog(&line);
    let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(value["eventId"], format!("sys_logininfor:{retry_login_id}"));

    // ⑥ 游标损坏 ⇒ fail-closed 返回错误，不按缺失处理也不发送。
    let mut corrupt_cfg = siem_config(sink.addr, vec![corrupt_tenant]);
    corrupt_cfg.sources = vec!["audit".to_string()];
    let corrupt_exporter = SiemExporter::new(
        corrupt_cfg
            .resolved()
            .expect("损坏用例配置合法")
            .expect("启用"),
        &EgressTlsConfig::default(),
    )
    .expect("损坏用例导出器");
    let corrupt_key = cursor_key(corrupt_exporter.config(), SiemSource::Audit);
    ctx.state
        .store
        .set_persistent(&corrupt_key, "not-json")
        .await
        .expect("写入损坏游标");
    insert_audit(&ctx, corrupt_tenant, "INSERT", "alice").await;
    let err = corrupt_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect_err("损坏游标必须 fail-closed");
    assert!(err.contains("损坏"), "错误文案须点名游标损坏: {err}");
    assert_eq!(
        ctx.state.store.get(&corrupt_key).await.unwrap().as_deref(),
        Some("not-json"),
        "损坏游标不得被覆盖或重置"
    );
    assert!(sink.rx.try_recv().is_err(), "损坏游标时不得发送任何事件");
}

#[tokio::test]
async fn tls_cef_custom_ca_verification_and_truncation() {
    let mut sink = spawn_tls_sink().await;
    let tenant = 920_001_i64;
    let ca_path = std::env::temp_dir().join(format!(
        "stepby-b672-siem-test-ca-{}.pem",
        std::process::id()
    ));
    std::fs::write(&ca_path, TEST_CA_PEM).expect("写测试 CA 文件");
    let ca_path_str = ca_path.to_string_lossy().to_string();

    let ctx = TestContext::new_with(&[], |s| {
        let mut cfg = siem_config(sink.addr, vec![tenant]);
        cfg.protocol = "tls".to_string();
        cfg.format = "cef".to_string();
        cfg.payload_mode = "full".to_string();
        cfg.sources = vec!["audit".to_string()];
        cfg.hostname = "siem-gw-01".to_string();
        cfg.max_message_bytes = 1024;
        cfg.connect_timeout_seconds = 3;
        cfg.io_timeout_seconds = 3;
        s.siem = cfg;
        s.egress_tls.mode = "custom_ca".to_string();
        s.egress_tls.ca_file = ca_path_str.clone();
    })
    .await;

    let huge = serde_json::json!({"blob": "x".repeat(5000)}).to_string();
    let audit_id = sys_audit_change::ActiveModel {
        id: NotSet,
        tenant_id: Set(tenant),
        table_name: Set("sys_user".to_string()),
        row_pk: Set("100".to_string()),
        action: Set("UPDATE".to_string()),
        changed_fields: Set(r#"["status"]"#.to_string()),
        before_data: Set(Some(huge.clone())),
        after_data: Set(Some(huge)),
        operator_id: Set(Some(3)),
        operator_name: Set(Some("alice".to_string())),
        operated_at: Set(crate::common::datetime::now_naive()),
    }
    .insert(&ctx.state.db)
    .await
    .expect("插入超长快照审计行")
    .id;

    // 先用系统信任库连接自签服务器 ⇒ 握手失败、游标不得推进。
    let mut insecure = (*ctx.state.config).clone();
    insecure.egress_tls.mode = "system".to_string();
    insecure.egress_tls.ca_file.clear();
    let insecure_exporter = SiemExporter::from_settings(&insecure)
        .expect("system 信任策略可构建")
        .expect("启用");
    let err = insecure_exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect_err("系统信任库不得信任自签测试服务器");
    assert!(err.contains("TLS"), "失败文案须点名 TLS 握手：{err}");
    assert!(
        ctx.state
            .store
            .get(&cursor_key(insecure_exporter.config(), SiemSource::Audit))
            .await
            .unwrap()
            .is_none(),
        "TLS 握手失败不得推进游标"
    );

    // 再用 custom_ca（测试 CA 签发的 127.0.0.1 证书）连接 ⇒ 成功，CEF 报文 ≤ 1024 字节。
    let exporter = SiemExporter::from_settings(&ctx.state.config)
        .expect("custom_ca 配置可构建")
        .expect("启用");
    let report = exporter
        .export_round(&ctx.state.db, ctx.state.store.as_ref())
        .await
        .expect("custom_ca 信任链路应完成导出");
    assert_eq!(report.sent_events, 1);
    assert!(report.sent_bytes <= 1024);

    let line = next_line(&mut sink).await;
    assert!(line.len() <= 1024, "CEF 单行不得超过 max_message_bytes");
    assert_eq!(line.matches('\n').count(), 1);
    let (head, _ts, host, app, msgid, payload) = parse_syslog(&line);
    assert_eq!(head, "<108>1", "facility=13 + warning(4) => PRI 108");
    assert_eq!(host, "siem-gw-01");
    assert_eq!(app, "stepby");
    assert_eq!(msgid, "audit.change");
    assert!(
        payload.starts_with("CEF:0|Stepby|Stepby|"),
        "CEF 头不合规: {payload}"
    );
    assert!(payload.contains("|audit.change|Audit Change|5|"));
    let msg_start = payload.find(" msg=").expect("CEF 必带 msg 扩展") + " msg=".len();
    let msg = cef_unescape(&payload[msg_start..]);
    let value: serde_json::Value =
        serde_json::from_str(&msg).unwrap_or_else(|e| panic!("CEF msg 非法 JSON: {e}\n{msg}"));
    assert_eq!(value["eventId"], format!("sys_audit_change:{audit_id}"));
    assert_eq!(value["tenantId"], tenant);
    assert_eq!(value["truncated"], true, "超长快照必须置 truncated=true");
    assert!(
        value["before"]["blob"].as_str().expect("before.blob").len() < 5000,
        "before 快照必须被截断"
    );

    let raw = ctx
        .state
        .store
        .get(&cursor_key(exporter.config(), SiemSource::Audit))
        .await
        .unwrap()
        .expect("TLS 发送成功后游标必须持久化");
    let cursor: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(cursor["id"].as_i64(), Some(audit_id));

    let _ = std::fs::remove_file(&ca_path);
}
