// stepby-axum/src/integration_tests/sys_msg.rs
//! 消息中心模块链路集成测试：
//! - 消息渠道 CRUD（列表/新增/详情/修改/删除 + 异常路径）
//! - 渠道连通性测试 channel/test
//! - 消息模板 CRUD（列表/新增/详情/修改/删除 + 异常路径）
//! - 发送记录生命周期（send → 日志查询 → 导出 xlsx → retry → markPending → retryPending → clean → 删除单条）
//! - markPending 交回队列语义（只认失败终态 + 重算额度，见
//!   `test_msg_mark_pending_requeues_failed_log`）
//!
//! 说明：admin 为超管会短路 permission 中间件，直接经 TestContext 接口即可，无需权限头。
//! 出站一律用 `type=sms` 的渠道，网关指向 `127.0.0.1:1`（必然连接被拒）：**不做任何投递模拟**，
//! 每次真实投递都留下确定结局（失败 ⇒ `status='2'` 待重试），用例因此既能断"有没有被投过"，
//! 也能断"投递结果有没有被如实写回"。

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use std::net::SocketAddr;

use super::TestContext;

/// `retryPending` 与手动 `retry/{ids}` 共用 `HeavyEntry::MsgOutbound`（`permits=1`：
/// 防两个管理员同时触发批量出站重投，b344 起两条入口都接线）。本文件有四个用例
/// 都会打这条闸，并行跑时后到者会收到 429（b93 全量实测过 retryPending 的假失败）。
/// 闸是产品护栏，不因测试放宽；用例侧用同一把锁把这条入口串起来（与既有
/// `CONVENTION_TEST_MUTEX` 同取向）。
static MSG_OUTBOUND_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 构造带鉴权头 + ConnectInfo 的原始请求（用于 send_raw 断言非 200 状态码）。
fn raw_req(
    ctx: &TestContext,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", ctx.token));
    let mut req = match body {
        Some(b) => builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("构造请求失败"),
        None => builder.body(Body::empty()).expect("构造请求失败"),
    };
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

/// 读取某条发送记录的最新行（列表接口按 toAddr 精确过滤，再按 logId 定位）。
/// 找不到即 panic —— 重试状态机的断言必须建立在"行确实存在"之上。
async fn log_row(ctx: &TestContext, to_addr: &str, log_id: i64) -> serde_json::Value {
    let v = ctx
        .get_json(&format!(
            "/system/msg/log/list?toAddr={to_addr}&pageNum=1&pageSize=20"
        ))
        .await;
    v["rows"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|r| r["logId"].as_i64() == Some(log_id))
                .cloned()
        })
        .unwrap_or_else(|| panic!("应查到 logId={log_id} 的发送记录，实际: {v}"))
}

/// 建一个 sms 渠道并返回 channelId（b130 用例共用）。
///
/// 网关指向 `127.0.0.1:1`（必然连接被拒）：用例只关心"有没有被投递过"，
/// 用死端口让每次真实投递都留下确定结局，而不是靠超时抢时序。
async fn create_sms_channel(ctx: &TestContext, code: &str) -> i64 {
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": format!("it_msg_{code}"),
                "channelCode": code,
                "channelType": "sms",
                "configJson": r#"{"gateway_url":"http://127.0.0.1:1/send"}"#,
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    v["data"]["channelId"].as_i64().expect("channelId 应为数字")
}

/// 渠道是否仍存在（详情 200 = 存在，404 = 已删）。
async fn channel_exists(ctx: &TestContext, channel_id: i64) -> bool {
    let (status, body) = ctx
        .send_raw(raw_req(
            ctx,
            Method::GET,
            &format!("/system/msg/channel/{}", channel_id),
            None,
        ))
        .await;
    match status {
        StatusCode::OK => true,
        StatusCode::NOT_FOUND => false,
        other => panic!("详情应回 200/404，实际 {other}：{body}"),
    }
}

/// 运行时唯一后缀：让本文件的用例可重跑、且与残留/并行夹具不撞唯一键。
fn unique_suffix() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("系统时间应晚于 UNIX_EPOCH")
        .as_millis()
        .to_string()
}

/// 消息渠道全链路（分页列表 → 新增 → 详情 → 修改 → 删除）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_channel_crud_chain() {
    let ctx = TestContext::new().await;

    // 1. 分页列表（表无种子渠道，初始为空）
    let v = ctx
        .get_json("/system/msg/channel/list?pageNum=1&pageSize=10")
        .await;
    assert!(v["rows"].is_array(), "rows 应为数组，实际: {v}");

    // 2. 新增渠道（sms 类型模拟投递，it_msg_ 前缀避免冲突）
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_集成测试渠道",
                "channelCode": "it_msg_sms",
                "channelType": "sms",
                "configJson": r#"{"access_key":"x","secret_key":"y"}"#,
                "status": "0",
                "remark": "集成测试"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let channel_id = v["data"]["channelId"].as_i64().expect("channelId 应为数字");

    // 3. 详情
    let v = ctx
        .get_json(&format!("/system/msg/channel/{}", channel_id))
        .await;
    assert_eq!(
        v["data"]["channelId"], channel_id,
        "详情 channelId 应一致，实际: {v}"
    );
    assert_eq!(
        v["data"]["channelCode"].as_str(),
        Some("it_msg_sms"),
        "详情 channelCode 应一致，实际: {v}"
    );

    // 4. 按名称分页查询到新渠道
    let v = ctx
        .get_json("/system/msg/channel/list?channelName=it_msg_")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(!rows.is_empty(), "应查到新渠道，实际: {v}");

    // 5. 修改渠道
    let v = ctx
        .put_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelId": channel_id,
                "channelName": "it_msg_集成测试渠道改",
                "channelCode": "it_msg_sms",
                "channelType": "sms",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json(&format!("/system/msg/channel/{}", channel_id))
        .await;
    assert_eq!(
        v["data"]["channelName"].as_str(),
        Some("it_msg_集成测试渠道改"),
        "修改后的渠道名称应生效，实际: {v}"
    );

    // 6. 删除渠道
    let v = ctx
        .delete_json(&format!("/system/msg/channel/{}", channel_id))
        .await;
    ctx.assert_ok(&v);

    // 7. 删除后详情应 404
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::GET,
            &format!("/system/msg/channel/{}", channel_id),
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除后详情应 404，实际: {status}"
    );
}

/// 消息渠道异常路径（非法 ID / 不存在 / 缺字段 / 超批量上限）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_channel_error_paths() {
    let ctx = TestContext::new().await;

    // 非法 ID 删除（非数字）→ 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            "/system/msg/channel/abc",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法 ID 应 400，实际: {status}"
    );

    // 删除不存在的渠道 → 404
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            "/system/msg/channel/999999",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除不存在应 404，实际: {status}"
    );

    // 缺少渠道名（garde length min=1）→ 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/msg/channel",
            Some(serde_json::json!({
                "channelName": "",
                "channelCode": "it_msg_bad",
                "channelType": "sms"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "缺渠道名应 400，实际: {status}"
    );

    // 批量删除超过上限（101 个 id > MAX_BATCH_DELETE_SIZE=100）→ 400
    let over = (1..=101)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            &format!("/system/msg/channel/{}", over),
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "超批量上限应 400，实际: {status}"
    );

    // 非法渠道类型 → 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/msg/channel",
            Some(serde_json::json!({
                "channelName": "it_msg_坏类型",
                "channelCode": "it_msg_bad_type",
                "channelType": "wechat"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法渠道类型应 400，实际: {status}"
    );
}

/// 渠道连通性测试接口（sms 渠道返回 200）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_channel_test() {
    let ctx = TestContext::new().await;

    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_测试渠道",
                "channelCode": "it_msg_ch_test",
                "channelType": "sms",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let channel_id = v["data"]["channelId"].as_i64().expect("channelId 应为数字");

    // G-07：sms 渠道无 config_json → 连通性测试 fail-closed 400（配置无效）
    let (status, v) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            &format!("/system/msg/channel/test/{}", channel_id),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "无配置 sms 渠道测试应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or_default().contains("配置无效"),
        "错误消息应提示配置无效，实际: {v}"
    );

    // 补全合法 config_json（gateway_url 指向本地不在线端口——probe 仅校验配置形态）
    // → 配置合法即 200
    let v = ctx
        .put_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelId": channel_id,
                "channelName": "it_msg_测试渠道",
                "channelCode": "it_msg_ch_test",
                "channelType": "sms",
                "status": "0",
                "configJson": r#"{"gateway_url":"http://127.0.0.1:1/send"}"#
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json(
            &format!("/system/msg/channel/test/{}", channel_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);

    // 测试不存在的渠道 → 404
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/msg/channel/test/999999",
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "测试不存在渠道应 404，实际: {status}"
    );
}

/// 消息模板全链路（新增 sms 渠道 → 列表 → 新增模板 → 详情 → 修改 → 删除 + 异常路径）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_template_crud_chain() {
    let ctx = TestContext::new().await;

    // 前置：创建 sms 渠道（模板绑定需要渠道存在且启用）
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_模板渠道",
                "channelCode": "it_msg_tpl_ch",
                "channelType": "sms",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 1. 分页列表（空）
    let v = ctx
        .get_json("/system/msg/template/list?pageNum=1&pageSize=10")
        .await;
    assert!(v["rows"].is_array(), "rows 应为数组，实际: {v}");

    // 2. 新增模板（绑定 sms 渠道）
    let v = ctx
        .post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_msg_集成测试模板",
                "templateCode": "it_msg_tpl",
                "channelCode": "it_msg_tpl_ch",
                "templateSubject": "【it_msg】你好 {{name}}",
                "templateContent": "验证码 {{code}}",
                "status": "0",
                "remark": "集成测试"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let template_id = v["data"]["templateId"]
        .as_i64()
        .expect("templateId 应为数字");

    // 3. 详情
    let v = ctx
        .get_json(&format!("/system/msg/template/{}", template_id))
        .await;
    assert_eq!(
        v["data"]["templateId"], template_id,
        "详情 templateId 应一致，实际: {v}"
    );
    assert_eq!(
        v["data"]["templateCode"].as_str(),
        Some("it_msg_tpl"),
        "详情 templateCode 应一致，实际: {v}"
    );

    // 4. 按名称查询到新模板
    let v = ctx
        .get_json("/system/msg/template/list?templateName=it_msg_")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(!rows.is_empty(), "应查到新模板，实际: {v}");

    // 5. 修改模板
    let v = ctx
        .put_json(
            "/system/msg/template",
            serde_json::json!({
                "templateId": template_id,
                "templateName": "it_msg_集成测试模板改",
                "templateCode": "it_msg_tpl",
                "channelCode": "it_msg_tpl_ch",
                "templateSubject": "【it_msg】您好 {{name}}",
                "templateContent": "验证码 {{code}}",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json(&format!("/system/msg/template/{}", template_id))
        .await;
    assert_eq!(
        v["data"]["templateName"].as_str(),
        Some("it_msg_集成测试模板改"),
        "修改后的模板名称应生效，实际: {v}"
    );

    // 6. 删除模板
    let v = ctx
        .delete_json(&format!("/system/msg/template/{}", template_id))
        .await;
    ctx.assert_ok(&v);

    // 7. 删除后详情应 404
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::GET,
            &format!("/system/msg/template/{}", template_id),
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除后详情应 404，实际: {status}"
    );

    // 8. 异常路径：非法 ID 删除 → 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            "/system/msg/template/xyz",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法 ID 应 400，实际: {status}"
    );

    // 9. 异常路径：删除不存在模板 → 404
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            "/system/msg/template/999999",
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除不存在模板应 404，实际: {status}"
    );

    // 10. 异常路径：缺少模板内容（garde length min=1）→ 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/msg/template",
            Some(serde_json::json!({
                "templateName": "it_msg_缺内容",
                "templateCode": "it_msg_tpl_no_content",
                "templateSubject": "主题",
                "templateContent": ""
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "缺模板内容应 400，实际: {status}"
    );
}

/// 发送记录生命周期：send → 查询日志 → 导出 xlsx → retry → markPending → retryPending → clean → 删除单条 + 非法 ID 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_send_log_lifecycle() {
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;

    // 前置：本地短信网关（真实 HTTP listener，验证 G-07 完整投递链）。
    // 服务**两次**请求（第 2 次给步骤 4 的 retry 用），否则 retry 的投递会连不上而
    // 变成待重试态，后续 markPending/retryPending 的判定点就不可预测了。
    // ⚠️ 用共享缓冲而非 `join()` 取回：`join` 会等到第 2 次连接才返回，而那次连接
    //    发生在步骤 4——join 在前就是死锁（本批实测踩到，测试挂死 15 分钟）。
    let gateway = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway_addr = gateway.local_addr().unwrap();
    let gateway_bodies = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    {
        let sink = std::sync::Arc::clone(&gateway_bodies);
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            for _ in 0..2 {
                let (stream, _) = gateway.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                // 读取剩余字节（POST body）
                let mut body = String::new();
                let mut buf = [0u8; 4096];
                if let Ok(n) = std::io::Read::read(&mut reader, &mut buf) {
                    body = String::from_utf8_lossy(&buf[..n]).to_string();
                }
                // 先入账再应答：调用方拿到 2xx 时该次请求体必定已在缓冲里
                sink.lock().unwrap().push_str(&body);
                let resp = "HTTP/1.1 200 OK
Content-Length: 2
Connection: close

ok";
                let mut w = stream;
                w.write_all(resp.as_bytes()).unwrap();
            }
        });
    }

    // 前置：sms 渠道（configJson 带本地网关 URL）+ sms 模板
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_日志渠道",
                "channelCode": "it_msg_log_ch",
                "channelType": "sms",
                "status": "0",
                "configJson": format!("{{\"gateway_url\":\"http://{gateway_addr}/send\"}}")
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_msg_日志模板",
                "templateCode": "it_msg_log_tpl",
                "channelCode": "it_msg_log_ch",
                "templateSubject": "【it_msg】日志 {{name}}",
                "templateContent": "验证码 {{code}}",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 1. 日志列表（空）
    let v = ctx
        .get_json("/system/msg/log/list?pageNum=1&pageSize=10")
        .await;
    assert!(v["rows"].is_array(), "rows 应为数组，实际: {v}");

    // 2. 发送一条记录（sms 模拟投递成功，status='0'）
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": "it_msg_log_tpl",
                "channelCode": "it_msg_log_ch",
                "toAddr": "13800000000",
                "params": { "name": "Alice", "code": "123456" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let log_id = v["data"]["logId"].as_i64().expect("send 应返回 logId");
    assert_eq!(
        v["data"]["status"].as_str(),
        Some("0"),
        "sms 真实投递应成功 status='0'，实际: {v}"
    );
    // 网关应收到真实 POST body（G-07 投递链实证）：应答已发出 ⇒ 缓冲必已入账
    let gateway_body = gateway_bodies.lock().unwrap().clone();
    assert!(
        gateway_body.contains("13800000000"),
        "网关应收到手机号字段，body={gateway_body}"
    );

    // 3. 查询日志（按类型 + toAddr 过滤）
    let v = ctx
        .get_json("/system/msg/log/list?toAddr=13800000000&channelCode=it_msg_log_ch")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(!rows.is_empty(), "应查到发送记录，实际: {v}");

    // 3b. 导出与列表同筛选（b666）：真实 HTTP 表单请求返回 xlsx 附件
    //     （pageNum/pageSize 由 handler 强制为 1/EXPORT_MAX_ROWS，不受表单值影响）
    let mut export_req = Request::builder()
        .method(Method::POST)
        .uri("/system/msg/log/export")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "toAddr=13800000000&channelCode=it_msg_log_ch&status=0&pageNum=9&pageSize=1",
        ))
        .expect("构造导出请求失败");
    export_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let (status, headers, bytes) = ctx.send_binary(export_req).await;
    assert_eq!(status, StatusCode::OK, "导出应 HTTP 200，实际: {status}");
    assert!(
        headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|ct| ct.contains("spreadsheetml.sheet")),
        "导出应返回 xlsx Content-Type，实际: {headers:?}"
    );
    assert!(
        bytes.starts_with(b"PK\x03\x04"),
        "导出响应体应是真实 xlsx（ZIP 魔数 PK），len={}",
        bytes.len()
    );
    assert!(
        headers.get("content-disposition").is_some(),
        "导出应带下载文件名响应头，实际: {headers:?}"
    );

    // 4. 重试（status='0' 记录重发，仍成功）
    let v = ctx
        .post_json(
            &format!("/system/msg/log/retry/{}", log_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(1),
        "retry 应返回处理条数，实际: {v}"
    );
    // 第二次投递确实打到网关（本步之后该行仍是 '0'，步骤 5/6 的判定点才成立）
    let bodies_after_retry = gateway_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies_after_retry.matches("13800000000").count(),
        2,
        "send 与 retry 应各产生一次真实网关请求，实际缓冲={bodies_after_retry}"
    );
    let row_after_retry = log_row(&ctx, "13800000000", log_id).await;
    assert_eq!(
        row_after_retry["status"].as_str(),
        Some("0"),
        "网关应答 2xx 时 retry 后仍应是成功态，实际: {row_after_retry}"
    );

    // 5. 标记待重试：**成功记录不得被交回队列**（批七十六防线，防重复投递）
    let v = ctx
        .post_json(
            &format!("/system/msg/log/markPending/{}", log_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(0),
        "markPending 对 status='0' 成功记录应跳过（返回 0），实际: {v}"
    );
    // 复核：该行仍是成功态
    let v = ctx
        .get_json("/system/msg/log/list?toAddr=13800000000&pageNum=1&pageSize=10")
        .await;
    let row = v["rows"]
        .as_array()
        .and_then(|a| a.iter().find(|r| r["logId"].as_i64() == Some(log_id)))
        .expect("应查到刚发送的记录");
    assert_eq!(
        row["status"].as_str(),
        Some("0"),
        "成功记录不应被 markPending 改判，实际: {row}"
    );

    // 6. retryPending 处理待重试批次：此刻**没有**待重试记录（第 5 步被拦下），
    //    所以必须返回 0——这条断言是第 5 步防线的可证伪对照（若 markPending
    //    仍无条件置 '2'，这里会变成 >=1 并把成功消息重发一遍）。
    //    待重试批次的正向消费在 test_msg_mark_pending_requeues_failed_log 里取证。
    let v = ctx
        .post_json("/system/msg/log/retryPending/10", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(0),
        "无待重试记录时 retryPending 应处理 0 条，实际: {v}"
    );

    // 7. 清空发送记录
    let v = ctx.delete_json("/system/msg/log/clean").await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/msg/log/list?pageNum=1&pageSize=10")
        .await;
    assert!(
        v["rows"].as_array().expect("rows 应为数组").is_empty(),
        "清空后日志应为空，实际: {v}"
    );

    // 8. 再发送一条用于删除单条测试
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": "it_msg_log_tpl",
                "channelCode": "it_msg_log_ch",
                "toAddr": "13900000000",
                "params": { "name": "Bob", "code": "654321" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let del_log_id = v["data"]["logId"].as_i64().expect("send 应返回 logId");

    // 9. 删除单条发送记录
    let v = ctx
        .delete_json(&format!("/system/msg/log/{}", del_log_id))
        .await;
    ctx.assert_ok(&v);

    // 10. 非法 ID 删除日志 → 400
    let (status, _) = ctx
        .send_raw(raw_req(&ctx, Method::DELETE, "/system/msg/log/bad", None))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法 ID 应 400，实际: {status}"
    );

    // 11. 非法 ID 重试 → 400
    let (status, _) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            "/system/msg/log/retry/bad",
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非法 ID 重试应 400，实际: {status}"
    );
}

/// 批七十六：markPending 的交回队列语义（只认失败终态，且必须重算重试额度）。
///
/// 用"端口已关闭"的真实网关让投递必然失败，把行推到耗尽终态，再验三步闭环：
/// - 待重试('2')/成功('0') 行都不被重复标记（`status='1'` 过滤 = 防重复投递防线）；
/// - 失败终态('1') 行被交回：返回 1、状态回到 '2'、**retry_count 归零**
///   （`find_pending_retry` 只取 retry_count<max 的行，不归零就等于把死信换成死循环）；
/// - 交回的行真的被批次消费（retryPending 返回 ≥1），链路闭合可跑通。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_mark_pending_requeues_failed_log() {
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;

    // 死网关：绑定取号后立即 drop → 端口无人监听，dispatch 必然连接被拒（真实失败，非模拟）
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);

    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_死网关渠道",
                "channelCode": "it_msg_dead_ch",
                "channelType": "sms",
                "status": "0",
                "configJson": format!("{{\"gateway_url\":\"http://{dead_addr}/send\"}}")
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_msg_死网关模板",
                "templateCode": "it_msg_dead_tpl",
                "channelCode": "it_msg_dead_ch",
                "templateSubject": "【it_msg】死链 {{name}}",
                "templateContent": "验证码 {{code}}",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    let to_addr = "13711000000";
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": "it_msg_dead_tpl",
                "channelCode": "it_msg_dead_ch",
                "toAddr": to_addr,
                "params": { "name": "Carol", "code": "111111" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let log_id = v["data"]["logId"].as_i64().expect("send 应返回 logId");

    // 1. 投递失败 → 待重试 '2'（retry_count 从 0 起算）
    let row = log_row(&ctx, to_addr, log_id).await;
    assert_eq!(
        row["status"].as_str(),
        Some("2"),
        "死网关首次投递应落待重试，实际: {row}"
    );

    // 2. 待重试行重复标记必须被跳过（幂等：不重算额度、不产生第二条队列）
    let v = ctx
        .post_json(
            &format!("/system/msg/log/markPending/{}", log_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(0),
        "待重试('2')行不应被 markPending 重复标记，实际: {v}"
    );

    // 3. 跑满重试额度 → 失败终态 '1'（DEFAULT_MAX_RETRY=3，逐轮 +1）
    let mut exhausted = false;
    for round in 1..=4 {
        let v = ctx
            .post_json("/system/msg/log/retryPending/10", serde_json::json!({}))
            .await;
        ctx.assert_ok(&v);
        let row = log_row(&ctx, to_addr, log_id).await;
        if row["status"].as_str() == Some("1") {
            exhausted = true;
            assert!(
                row["retryCount"].as_i64().unwrap_or(0) >= 3,
                "进入失败终态应已耗尽额度，实际: {row}"
            );
            break;
        }
        assert!(
            row["retryCount"].as_i64().unwrap_or(0) >= round,
            "每轮 retryPending 应让 retry_count 递增，round={round} 实际: {row}"
        );
    }
    assert!(exhausted, "重试耗尽后应进入失败终态 status='1'");

    // 4. markPending 交回队列：恰 1 条，状态回 '2' 且额度重算
    let v = ctx
        .post_json(
            &format!("/system/msg/log/markPending/{}", log_id),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(1),
        "失败终态行应被交回队列，实际: {v}"
    );
    let row = log_row(&ctx, to_addr, log_id).await;
    assert_eq!(
        row["status"].as_str(),
        Some("2"),
        "交回后应回到待重试，实际: {row}"
    );
    assert_eq!(
        row["retryCount"].as_i64(),
        Some(0),
        "交回后必须重算重试额度（否则调度器永不取它），实际: {row}"
    );

    // 5. 调度侧真的消费得动（闭环可跑通，不是"标了就完"）
    let v = ctx
        .post_json("/system/msg/log/retryPending/10", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert!(
        v["data"].as_u64().unwrap_or(0) >= 1,
        "交回的行应被批次消费，实际: {v}"
    );
}

/// b348 契约反转（原 S-2 契约锁定用例，2026-09-26 拍板「维持关闭」的静默成功就此撤销）：
/// `site` 渠道的**非法 `to_addr`** 现在落 `status='2'` 可归因失败并 400 上抛。
///
/// 反转评估（绊线用例的职责就是迫使改动者做这一步）：
/// - 旧契约的失败序列：管理员手填 to_addr 误填用户名/手机号 ⇒ 200 成功、发送日志
///   `status='0'` 带 send_time，**实际零投递且与真实成功完全同形**（email 渠道格式
///   错误至少投递失败落 '2'）——b325/b331/b332/C-2 的留痕与重试体系成熟后，这条
///   "site 无外部网关所以投递即成功"的决策前提不再成立（投递有明确的可归因失败面）。
/// - 影响面：flow 侧只传字符串化 user_id（`site_to_addr_is_numeric_string_of_user_id`
///   保证）不受影响；管理端 UI 从选择器取 id 不受影响；手工 API 误填正是本修复的目标场景。
/// - 语义对齐：site 与 email（格式错误 → '2'）同口径，假成功形态结构性消失。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_site_illegal_to_addr_is_attributable_failure() {
    let ctx = TestContext::new().await;

    // 前置：site 渠道 + 模板（site 无外部网关，与 flow 站内审计同款）
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_站内渠道",
                "channelCode": "it_msg_site_ch",
                "channelType": "site",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_msg_站内模板",
                "templateCode": "it_msg_site_tpl",
                "channelCode": "it_msg_site_ch",
                "templateSubject": "【it_msg】站内 {{title}}",
                "templateContent": "你有一条待办：{{title}}",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 非法 to_addr（不可解析为 user_id）⇒ dispatch Err：send_resolved 先落 status='2'
    // 可归因行（last_error 非空）并**返回 Ok(model)**（HTTP 200 + 行数据——"投递失败也
    // 记录 status='2'" 的既有语义；Err 仅限前置校验/insert 自身失败）
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": "it_msg_site_tpl",
                "channelCode": "it_msg_site_ch",
                "toAddr": "not-a-user-id",
                "params": { "title": "b348 契约反转" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["status"].as_str(),
        Some("2"),
        "site 渠道非法 to_addr 必须**可归因失败** status='2'（b348 反转静默成功），实际: {v}"
    );
    assert!(
        v["data"]["lastError"].is_string(),
        "可归因失败必须写 lastError（重试链有归因），实际: {v}"
    );

    // 落库核对：记录以 status='2' 持久化，to_addr 原样保留（便于审计定位）
    let v = ctx
        .get_json("/system/msg/log/list?toAddr=not-a-user-id&channelCode=it_msg_site_ch")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "应恰有 1 条记录，实际: {v}");
    assert_eq!(rows[0]["status"].as_str(), Some("2"), "落库状态应为 '2'");
    assert!(
        rows[0]["lastError"].is_string(),
        "可归因失败必须写 lastError，实际: {v}"
    );

    // 清理（保持隔离用例不污染其它用例的日志断言）
    let log_id = rows[0]["logId"].as_i64().expect("应含 logId");
    let v = ctx
        .delete_json(&format!("/system/msg/log/{}", log_id))
        .await;
    ctx.assert_ok(&v);
}

/// b130：批量删除的入参归一（重复 id 是**合法的幂等请求**，混入真缺失仍整批拒绝）。
///
/// 立案取证（台账 b130 §1）：`DELETE /system/msg/channel/735,735` 曾回
/// 404「消息渠道不存在」而该行仍在——存在性校验拿**原始列表长度**跟查回行数比，
/// 同一真实 id 写两遍（前端勾选重复拼参 / 脚本重试 / 幂等重放）就被判成"有行不存在"，
/// 用户无法自行修复（行确实在，只能改客户端）。
///
/// 三条判据各自独立，缺一条这个用例就能被"永远 200"或"永远 404"的实现骗过：
/// ① 重复 id ⇒ 200 且行**真的**被删（正向能力）；
/// ② 真缺失混入 ⇒ 404 且**零删除**（b127 的"整批要么全做、要么一条不做"不得被去重顺手破坏）；
/// ③ 对照组：单 id 删除照常 200（证明 ① 不是"这个入口根本不会拒绝"）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_channel_batch_delete_dedupes_repeated_ids() {
    let ctx = TestContext::new().await;
    let suffix = unique_suffix();

    // ① 重复 id：`735,735` 必须删掉那一行（曾整批拒绝且零删除）
    let dup_id = create_sms_channel(&ctx, &format!("it_bdel_dup_{suffix}")).await;
    let v = ctx
        .delete_json(&format!("/system/msg/channel/{dup_id},{dup_id}"))
        .await;
    ctx.assert_ok(&v);
    assert!(
        !channel_exists(&ctx, dup_id).await,
        "重复 id 的批量删除必须真的删掉（去重后长度一致才过存在性校验）"
    );

    // ② 真缺失混入：整批拒绝且一条都不删
    let keep_id = create_sms_channel(&ctx, &format!("it_bdel_keep_{suffix}")).await;
    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::DELETE,
            &format!("/system/msg/channel/{keep_id},999999999"),
            None,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "批内有真缺失时必须 404，实际 {status}：{body}"
    );
    assert!(
        body["msg"].as_str().unwrap_or_default().contains("不存在"),
        "错误消息应说明渠道不存在，实际：{body}"
    );
    assert!(
        channel_exists(&ctx, keep_id).await,
        "批内混入缺失 id 时**一条都不许删**（去重不得把原子语义改坏）：{body}"
    );

    // ③ 对照组：单 id 删除照常成功（同一入口，证明 ① 的 200 是真删而不是"永远 200"）
    let v = ctx
        .delete_json(&format!("/system/msg/channel/{keep_id}"))
        .await;
    ctx.assert_ok(&v);
    assert!(
        !channel_exists(&ctx, keep_id).await,
        "对照组：单 id 删除必须真的删掉"
    );
}

/// b130（N-129-B）：批量重试的渠道解析必须在**任何认领与投递之前**整批校验。
///
/// 立案取证：`retry_loaded_logs` 把 `find_by_code` 写在投递循环里 `?` 上抛 ⇒
/// 批内第 3 条的渠道已被删除时，前 2 条**已经真实投递出去**（dispatch 不可回滚），
/// 接口却回 404 且不返回 `processed`——用户无法判断哪些真的发出去了。
/// 这是"静默的部分成功"，比整批拒绝坏得多。
///
/// 判据的观察量选 `retry_count`：认领（`claim_retry`）成功即 +1 并写回，
/// 所以 **0 就是"投递循环一次都没进"** 的运行时事实；对照组（单条重试）证明
/// 这个记号在认领发生时确实会动——否则"retry_count=0"也能被"这个字段根本没人写"满足。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_retry_batch_preflights_channels_before_any_delivery() {
    // b344：手动 retry 与 retryPending 现共用 msg:outbound 单闸（permits=1），
    // 并行用例互挡会拿到 429；闸是产品护栏不为测试放宽，用例侧串行这条入口。
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;
    let suffix = unique_suffix();

    // 两条记录都指向死网关（连接被拒 = 真实投递失败，行落 status='2' 待重试）
    let ch_a = format!("it_pf_a_{suffix}");
    let ch_b = format!("it_pf_b_{suffix}");
    let tpl_a = format!("it_pf_a_tpl_{suffix}");
    let tpl_b = format!("it_pf_b_tpl_{suffix}");
    let mut ch_ids = Vec::new();
    let mut tpl_ids = Vec::new();
    for (ch, tpl) in [(&ch_a, &tpl_a), (&ch_b, &tpl_b)] {
        ch_ids.push(create_sms_channel(&ctx, ch).await);
        let v = ctx
            .post_json(
                "/system/msg/template",
                serde_json::json!({
                    "templateName": format!("it_msg_{tpl}"),
                    "templateCode": tpl,
                    "channelCode": ch,
                    "templateSubject": "【it_pf】{{name}}",
                    "templateContent": "内容 {{code}}",
                    "status": "0"
                }),
            )
            .await;
        ctx.assert_ok(&v);
        tpl_ids.push(
            v["data"]["templateId"]
                .as_i64()
                .expect("templateId 应为数字"),
        );
    }
    // id 一律取创建响应，不依赖 list 端点的过滤字段（那是另一个契约，与本判据无关）
    let ch_b_id = ch_ids[1];
    let tpl_b_id = tpl_ids[1];

    let mut log_ids = Vec::new();
    let mut to_addrs = Vec::new();
    for (idx, tpl) in [&tpl_a, &tpl_b].into_iter().enumerate() {
        let to = format!("1380000{:04}", idx);
        let v = ctx
            .post_json(
                "/system/msg/send",
                serde_json::json!({
                    "templateCode": tpl,
                    "toAddr": to,
                    "params": { "name": "pf", "code": "1" }
                }),
            )
            .await;
        ctx.assert_ok(&v);
        assert_eq!(
            v["data"]["status"].as_str(),
            Some("2"),
            "死网关必须投递失败并入待重试，实际：{v}"
        );
        assert_eq!(
            v["data"]["retryCount"].as_i64(),
            Some(0),
            "send 失败只入队、不算一次重试，实际：{v}"
        );
        log_ids.push(v["data"]["logId"].as_i64().expect("send 应返回 logId"));
        to_addrs.push(to);
    }
    let (log_a, log_b) = (log_ids[0], log_ids[1]);

    // 拆掉 B 的渠道：先删模板（否则 channel_in_use 400 拦住），再删渠道
    let v = ctx
        .delete_json(&format!("/system/msg/template/{tpl_b_id}"))
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .delete_json(&format!("/system/msg/channel/{ch_b_id}"))
        .await;
    ctx.assert_ok(&v);

    // 批量重试（批内含一条渠道已消失的记录）⇒ 整批拒绝，且点名是哪条记录
    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            &format!("/system/msg/log/retry/{log_a},{log_b}"),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "渠道缺失的批次必须整批 404，实际 {status}：{body}"
    );
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("渠道不存在"),
        "错误消息应说明渠道不存在，实际：{body}"
    );
    assert!(
        msg.contains(&log_b.to_string()),
        "错误消息应点名是哪条记录的前置条件不成立（{log_b}），实际：{body}"
    );

    // 关键判据：A 一次都没被认领/投递（retry_count 是认领记号，仍是 0）
    let row_a = log_row(&ctx, &to_addrs[0], log_a).await;
    assert_eq!(
        row_a["retryCount"].as_i64(),
        Some(0),
        "前置校验失败时**任何一条都不许被认领**（认领会 +1 并真实投递）：{row_a}"
    );
    assert_eq!(
        row_a["status"].as_str(),
        Some("2"),
        "A 行应保持原待重试态，实际：{row_a}"
    );

    // 对照组：单条重试照常走到投递（死网关 ⇒ 仍失败），认领记号必须真的动
    let v = ctx
        .post_json(
            &format!("/system/msg/log/retry/{log_a}"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(1),
        "对照组的单条重试必须真的处理 1 条，实际：{v}"
    );
    let row_a2 = log_row(&ctx, &to_addrs[0], log_a).await;
    assert_eq!(
        row_a2["retryCount"].as_i64(),
        Some(1),
        "认领必须留下 retry_count+1 的记号——上一条断言（=0）依赖它可证伪：{row_a2}"
    );
    assert_eq!(
        row_a2["status"].as_str(),
        Some("2"),
        "死网关下重试仍失败、仍保持待重试态，实际：{row_a2}"
    );
}

/// b130：调度器自选的待重试批次**不得**被单行前置失效卡死（`RetryPreconditionPolicy::FailRow`）。
///
/// 与上一条用例是同一缺陷的两个相反方向：显式 id 的批次要原子拒绝，而调度器批次若也整批
/// 失败，那一行**永远**投不出去（渠道已删），每轮调度都会在同一行上终止 ⇒ 待重试队列
/// 永不排空。正确语义是该行落终态失败（写明原因，用户补建渠道后可手动交回），其余行照常投递。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_retry_pending_fails_orphan_row_without_blocking_batch() {
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;
    let suffix = unique_suffix();

    let ch_a = format!("it_rp_a_{suffix}");
    let ch_b = format!("it_rp_b_{suffix}");
    let tpl_a = format!("it_rp_a_tpl_{suffix}");
    let tpl_b = format!("it_rp_b_tpl_{suffix}");
    let mut ch_ids = Vec::new();
    let mut tpl_ids = Vec::new();
    for (ch, tpl) in [(&ch_a, &tpl_a), (&ch_b, &tpl_b)] {
        ch_ids.push(create_sms_channel(&ctx, ch).await);
        let v = ctx
            .post_json(
                "/system/msg/template",
                serde_json::json!({
                    "templateName": format!("it_msg_{tpl}"),
                    "templateCode": tpl,
                    "channelCode": ch,
                    "templateSubject": "【it_rp】{{name}}",
                    "templateContent": "内容 {{code}}",
                    "status": "0"
                }),
            )
            .await;
        ctx.assert_ok(&v);
        tpl_ids.push(
            v["data"]["templateId"]
                .as_i64()
                .expect("templateId 应为数字"),
        );
    }

    let mut log_ids = Vec::new();
    let mut to_addrs = Vec::new();
    for (idx, tpl) in [&tpl_a, &tpl_b].into_iter().enumerate() {
        let to = format!("1390000{:04}", idx);
        let v = ctx
            .post_json(
                "/system/msg/send",
                serde_json::json!({
                    "templateCode": tpl,
                    "toAddr": to,
                    "params": { "name": "rp", "code": "1" }
                }),
            )
            .await;
        ctx.assert_ok(&v);
        assert_eq!(
            v["data"]["status"].as_str(),
            Some("2"),
            "死网关必入待重试：{v}"
        );
        log_ids.push(v["data"]["logId"].as_i64().expect("send 应返回 logId"));
        to_addrs.push(to);
    }
    let (log_a, log_b) = (log_ids[0], log_ids[1]);

    // 拆掉 B 的渠道（先删模板，否则 channel_in_use 拦住）
    let v = ctx
        .delete_json(&format!("/system/msg/template/{}", tpl_ids[1]))
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .delete_json(&format!("/system/msg/channel/{}", ch_ids[1]))
        .await;
    ctx.assert_ok(&v);

    // 调度器入口：批内含一条渠道已消失的记录 ⇒ 该行落终态、其余行照常重试
    let v = ctx
        .post_json("/system/msg/log/retryPending/10", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(2),
        "返回值是「本轮处理的条数」= 投递 1 条 + 落终态 1 条，实际：{v}"
    );

    let orphan = log_row(&ctx, &to_addrs[1], log_b).await;
    assert_eq!(
        orphan["status"].as_str(),
        Some("1"),
        "渠道已消失的行必须落**终态失败**（否则队列永不排空），实际：{orphan}"
    );
    assert_eq!(
        orphan["retryCount"].as_i64(),
        Some(1),
        "落终态也要记一次已处理的重试，实际：{orphan}"
    );
    assert!(
        orphan["lastError"]
            .as_str()
            .unwrap_or_default()
            .contains("渠道不存在"),
        "失败原因必须写明渠道不存在（用户据此去补建），实际：{orphan}"
    );

    let delivered = log_row(&ctx, &to_addrs[0], log_a).await;
    assert_eq!(
        delivered["retryCount"].as_i64(),
        Some(1),
        "同一批里渠道正常的行必须照常被认领并投递，实际：{delivered}"
    );
    assert_eq!(
        delivered["status"].as_str(),
        Some("2"),
        "死网关下仍失败、保持待重试（未达上限），实际：{delivered}"
    );
}

/// b157 项 3：建一个**云厂商形态**的 sms 渠道（阿里云模板制）并返回 channelId。
///
/// 为什么不能复用 `create_sms_channel`：generic 网关的投递**从不读** `sms_params`，
/// 坏快照在那条链上根本不构成前置条件——判定宽于消费面就会把"generic 渠道允许参数为空"
/// 这项既有能力砍掉（AGENTS 项目定位）。本用例必须落在真的会消费参数的那一类渠道上。
///
/// 端点同样指向 `127.0.0.1:1`（必然连接被拒）：投递留下确定结局，且不依赖外网与真实签名。
async fn create_cloud_sms_channel(ctx: &TestContext, code: &str) -> i64 {
    let config_json = r#"{"provider":"aliyun","endpoint":"http://127.0.0.1:1/dysms","access_key_id":"AK","access_key_secret":"SK","sign_name":"it签名"}"#;
    let v = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": format!("it_msg_{code}"),
                "channelCode": code,
                "channelType": "sms",
                "configJson": config_json,
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    v["data"]["channelId"].as_i64().expect("channelId 应为数字")
}

/// 建一条**带云端模板编码**的模板（缺这一条 ⇒ `sms_cloud_template_code` 取不到 ⇒ 该行不进门
/// 禁，坏快照也就不可能被判到——它是判定的第二个必要条件，必须显式造出来）。
async fn create_cloud_template(ctx: &TestContext, tpl: &str, ch: &str) -> i64 {
    let v = ctx
        .post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": format!("it_msg_{tpl}"),
                "templateCode": tpl,
                "channelCode": ch,
                "templateSubject": "【it_snap】{{name}}",
                "templateContent": "内容 {{code}}",
                "smsTemplateCode": format!("SMS_{tpl}"),
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    v["data"]["templateId"]
        .as_i64()
        .expect("templateId 应为数字")
}

/// 造出「两条云端短信记录，B 的参数快照被改成读不出来的字节」这一断面。
///
/// 损坏方式取**直写库**而不是 API：没有任何端点会把 `sms_params` 写成残缺 JSON，
/// 而这一列的真实损坏来源正是人工修数据、迁移半途、列宽截断——判据必须建立在
/// "库里就是有这么一行"之上，不能要求先有一个造它的合法入口。
///
/// 返回 `(log_a, log_b, to_a, to_b)`。
async fn two_cloud_sms_logs(ctx: &TestContext, suffix: &str) -> (i64, i64, String, String) {
    let ch_a = format!("it_sn_a_{suffix}");
    let ch_b = format!("it_sn_b_{suffix}");
    let tpl_a = format!("it_sn_a_tpl_{suffix}");
    let tpl_b = format!("it_sn_b_tpl_{suffix}");
    create_cloud_sms_channel(ctx, &ch_a).await;
    create_cloud_sms_channel(ctx, &ch_b).await;
    create_cloud_template(ctx, &tpl_a, &ch_a).await;
    create_cloud_template(ctx, &tpl_b, &ch_b).await;

    let mut log_ids = Vec::new();
    let mut to_addrs = Vec::new();
    for (idx, tpl) in [&tpl_a, &tpl_b].into_iter().enumerate() {
        let to = format!("1370000{:04}", idx);
        let v = ctx
            .post_json(
                "/system/msg/send",
                serde_json::json!({
                    "templateCode": tpl,
                    "toAddr": to,
                    "params": { "name": "snap", "code": "9413" }
                }),
            )
            .await;
        ctx.assert_ok(&v);
        assert_eq!(
            v["data"]["status"].as_str(),
            Some("2"),
            "死端点下首投必须失败并入待重试（否则这条链根本没被走过）：{v}"
        );
        assert_eq!(
            v["data"]["retryCount"].as_i64(),
            Some(0),
            "send 失败只入队、不算一次重试：{v}"
        );
        log_ids.push(v["data"]["logId"].as_i64().expect("send 应返回 logId"));
        to_addrs.push(to);
    }

    // 把 B 的快照改成残缺 JSON：有内容、读不出来 ⇒ 必须走 Err 支（不是 NULL 支）
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE sys_msg_send_log SET sms_params = ? WHERE log_id = ?",
            [Value::from("{\"name\":"), Value::from(log_ids[1])],
        ))
        .await
        .expect("损坏 B 的参数快照必须落库（否则整条用例判的是两条健康记录）");

    (
        log_ids[0],
        log_ids[1],
        to_addrs[0].clone(),
        to_addrs[1].clone(),
    )
}

/// b157 项 3（调度器侧）：参数快照读不出来的行必须**逐行落终态**，批内其余照常排空。
///
/// 与"渠道已被删除"是同一条判据（这一行永远投不出去），因此 b130 的分流方向在这里同样成立：
/// 坏快照重试一万次也一样坏，留在队列里等于每轮把整批钉在同一行上。
///
/// 断言的三件事缺一不可：
/// - `data == 2`：证明"落终态"也算一次处理，而不是悄悄丢掉一行；
/// - B 行 `status='1'` + 原因含「读不出来」：证明走的是 Err 支而不是 NULL 支
///   （NULL 支会把 B 当零参数模板真的投出去，结局是 `status='2'`，这条断言当场红）；
/// - A 行的原因**不含**「读不出来」：证明判定没有连坐到同批的健康行（连坐 = 一条脏行
///   让整批永久失败，正是本批要消除的形状）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_retry_pending_fails_unreadable_snapshot_without_blocking_batch() {
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;
    let suffix = unique_suffix();
    let (log_a, log_b, to_a, to_b) = two_cloud_sms_logs(&ctx, &suffix).await;

    let v = ctx
        .post_json("/system/msg/log/retryPending/10", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(2),
        "本轮处理条数 = 投递 1 条 + 坏快照落终态 1 条，实际：{v}"
    );

    let broken = log_row(&ctx, &to_b, log_b).await;
    assert_eq!(
        broken["status"].as_str(),
        Some("1"),
        "参数读不出来的行必须落**终态失败**（否则待重试队列永不排空），实际：{broken}"
    );
    assert_eq!(
        broken["retryCount"].as_i64(),
        Some(1),
        "落终态同样要记一次已处理（与投递行同一口径），实际：{broken}"
    );
    let broken_reason = broken["lastError"].as_str().unwrap_or_default();
    assert!(
        broken_reason.contains("读不出来"),
        "失败原因必须写明是快照读不出来（用户据此判断「重投不会成功」），实际：{broken}"
    );
    assert!(
        !broken_reason.contains("整批未投递"),
        "行级原因不得复用整批拒绝的文案——同一批的 A 确实投出去了，那句话在这里是假的：{broken}"
    );

    let healthy = log_row(&ctx, &to_a, log_a).await;
    assert_eq!(
        healthy["retryCount"].as_i64(),
        Some(1),
        "同批健康行必须照常被认领并投递，实际：{healthy}"
    );
    assert_eq!(
        healthy["status"].as_str(),
        Some("2"),
        "死端点下仍失败、保持待重试（未达上限），实际：{healthy}"
    );
    assert!(
        !healthy["lastError"]
            .as_str()
            .unwrap_or_default()
            .contains("读不出来"),
        "健康行的原因不得被连坐成快照问题（它的快照是好的），实际：{healthy}"
    );
}

/// b157 项 3（人工侧）：显式点名 id 的批次遇到读不出来的快照必须**整批拒绝、零认领**。
///
/// 方向与上一条**刻意相反**（b130 那条纪律的第二个前置来源）：用户点名了这两条，
/// 部分成功就无从解释；`claim_retry` 是不可回滚的外部副作用，必须排在全部判定之后。
///
/// `retry_count == 0` 是本判据的观察量（认领即 +1）。它必须由对照组证伪：
/// 单条重试 A 时这一记号确实会动 ⇒ "一直是 0"才等于"投递循环一次都没进"，
/// 而不是"这个字段没人写"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_retry_batch_aborts_before_any_claim_on_unreadable_snapshot() {
    // b344：同上——本用例也会打手动 retry，并行时必须让出同一把出站闸。
    let _outbound = MSG_OUTBOUND_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;
    let suffix = unique_suffix();
    let (log_a, log_b, to_a, to_b) = two_cloud_sms_logs(&ctx, &suffix).await;

    let (status, body) = ctx
        .send_raw(raw_req(
            &ctx,
            Method::POST,
            &format!("/system/msg/log/retry/{log_a},{log_b}"),
            Some(serde_json::json!({})),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "坏快照是服务端故障而非用户输入非法，必须 500 且整批拒绝，实际 {status}：{body}"
    );
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("读不出来"),
        "错误消息必须说明是参数快照读不出来（而不是「参数为空」），实际：{body}"
    );
    assert!(
        msg.contains(&log_b.to_string()),
        "错误消息必须点名是哪条记录（{log_b}），否则用户只能逐条试，实际：{body}"
    );

    for (id, to_addr, label) in [
        (log_a, &to_a, "A（健康行）"),
        (log_b, &to_b, "B（坏快照行）"),
    ] {
        let row = log_row(&ctx, to_addr, id).await;
        assert_eq!(
            row["retryCount"].as_i64(),
            Some(0),
            "前置校验失败时 {label} 也不许被认领（认领会 +1 并真实投递）：{row}"
        );
        assert_eq!(
            row["status"].as_str(),
            Some("2"),
            "人工批次必须**零回写**：{label} 既没投递也没落终态，实际：{row}"
        );
    }

    // 对照组：单条重试健康行 A ⇒ 真的走到投递，认领记号必须动
    let v = ctx
        .post_json(
            &format!("/system/msg/log/retry/{log_a}"),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(1),
        "对照组的单条重试必须真的处理 1 条（证明上面那两条 =0 不是「这个字段没人写」），实际：{v}"
    );
    let row_a = log_row(&ctx, &to_a, log_a).await;
    assert_eq!(
        row_a["retryCount"].as_i64(),
        Some(1),
        "认领必须留下 retry_count+1 的记号——上一条断言（=0）依赖它可证伪：{row_a}"
    );
}

/// b144（B1）：渠道连通性测试必须拒绝"永不可用"的网关地址，同时**照常放行**内网网关。
///
/// 两侧都是判据，缺一半都不算证伪：
/// - 只测"元数据段被拒"，实现可以是"任何地址都拒"——那会把自托管形态砍掉
///   （AGENTS 项目定位），而集成测试自己用的 `http://127.0.0.1:{port}` 恰好是这一形态；
/// - 只测"内网被放"，实现可以是"任何地址都放"。
///
/// 第二个断面是这一批顺带修掉的形状错配：`test_channel` 的 sms 分支原先无条件按
/// `SmsChannelConfig`（通用网关形态，必含 `gateway_url`）解析，而云厂商渠道的配置里
/// 没有那个键 ⇒ **合法配置的阿里云/腾讯云渠道，"测试"按钮永远报"配置无效"**。
/// 现在按 `detect_provider_kind` 分流（与 `dispatch` 同一把尺），aliyun 合法配置必须 200。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_msg_channel_test_guards_gateway_address_shape() {
    let ctx = TestContext::new().await;
    let created = ctx
        .post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_msg_b144_网关守卫",
                "channelCode": "it_msg_b144_guard",
                "channelType": "sms",
                "status": "0",
                "configJson": r#"{"gateway_url":"http://127.0.0.1:1/send"}"#
            }),
        )
        .await;
    ctx.assert_ok(&created);
    let channel_id = created["data"]["channelId"]
        .as_i64()
        .expect("channelId 应为数字");

    /// 写入一种配置形态并跑一次"渠道连通性测试"，返回状态码。
    /// 走 HTTP 而不是直插库：这一条链的交付形态就是"管理端点一下测试按钮"。
    async fn step(
        ctx: &TestContext,
        channel_id: i64,
        channel_type: &str,
        config_json: &str,
    ) -> (StatusCode, serde_json::Value) {
        let put = ctx
            .send_raw(raw_req(
                ctx,
                Method::PUT,
                "/system/msg/channel",
                Some(serde_json::json!({
                    "channelId": channel_id,
                    "channelName": "it_msg_b144_网关守卫",
                    "channelCode": "it_msg_b144_guard",
                    "channelType": channel_type,
                    "status": "0",
                    "configJson": config_json,
                })),
            ))
            .await;
        assert_eq!(
            put.0,
            StatusCode::OK,
            "写入测试配置本身必须成功（否则后面的断言判的是上一条配置）：{}",
            put.1
        );
        ctx.send_raw(raw_req(
            ctx,
            Method::POST,
            &format!("/system/msg/channel/test/{channel_id}"),
            Some(serde_json::json!({})),
        ))
        .await
    }

    let cases: [(&str, &str, &str, StatusCode); 8] = [
        (
            "generic 内网网关",
            "sms",
            r#"{"gateway_url":"http://127.0.0.1:1/send"}"#,
            StatusCode::OK,
        ),
        (
            "generic 元数据段",
            "sms",
            r#"{"gateway_url":"http://169.254.169.254/latest/meta-data/"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "generic 非 http(s)",
            "sms",
            r#"{"gateway_url":"ftp://gw.example.com/send"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "aliyun 合法配置",
            "sms",
            r#"{"provider":"aliyun","endpoint":"https://dysmsapi.aliyuncs.com","access_key_id":"AK","access_key_secret":"SK","sign_name":"签名"}"#,
            StatusCode::OK,
        ),
        (
            "aliyun endpoint 指向元数据段",
            "sms",
            r#"{"provider":"aliyun","endpoint":"http://169.254.169.254","access_key_id":"AK","access_key_secret":"SK","sign_name":"签名"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "企微内网 webhook",
            "wecom_robot",
            r#"{"webhookUrl":"http://127.0.0.1:1/hook"}"#,
            StatusCode::OK,
        ),
        (
            "企微链路本地 webhook",
            "wecom_robot",
            r#"{"webhookUrl":"http://[fe80::1]/hook"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "钉钉非 http(s) webhook",
            "dingtalk_robot",
            r#"{"webhookUrl":"ftp://oapi.dingtalk.com/robot/send","secret":"s"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ];
    // 具体原因走日志（`tracing::warn!` 带渠道号），对外只给统一的"配置无效"——
    // 所以判据取状态码这一侧，不把文案当第二判据（那会让 i18n 改动误伤安全断言）。
    let mut verdicts = Vec::new();
    for (name, channel_type, config_json, expected) in cases {
        let (status, body) = step(&ctx, channel_id, channel_type, config_json).await;
        assert_eq!(
            status,
            expected,
            "『{name}』的渠道连通性测试结局应为 {}，实际 {status}：{body}",
            expected.as_u16()
        );
        verdicts.push((name, status.as_u16()));
    }
    // 采集面自证：8 条必须逐条真跑过，且拒绝侧确实出现过（防"循环空转/恒 200"洗成通过）
    assert_eq!(verdicts.len(), 8, "用例集必须完整执行：{verdicts:?}");
    assert_eq!(
        verdicts.iter().filter(|(_, code)| *code == 400).count(),
        5,
        "五个坏形状必须都落到 400：{verdicts:?}"
    );
    assert_eq!(
        verdicts.iter().filter(|(_, code)| *code == 200).count(),
        3,
        "三个合法形态（含自托管内网网关）必须都放行：{verdicts:?}"
    );
}

/// b678：站内信收件人「我的消息」全链路（发送 → 收件箱可见 → 未读数 → 标记已读 → 全部已读
/// → 偏好抑制不可见；并验证他人记录/其它渠道/被抑制行不泄露也不可借 ID 越权标已读）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_my_site_message_inbox_chain() {
    use crate::entity::sys_msg_send_log as log_entity;
    use sea_orm::EntityTrait;
    use sea_orm::Set;

    let ctx = TestContext::new().await;
    let suffix = unique_suffix();
    let channel_code = format!("it_inbox_site_{suffix}");
    let template_code = format!("it_inbox_tpl_{suffix}");
    let admin_id = 1_i64;

    ctx.assert_ok(
        &ctx.post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_inbox_站内渠道",
                "channelCode": channel_code,
                "channelType": "site",
                "status": "0"
            }),
        )
        .await,
    );
    ctx.assert_ok(
        &ctx.post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_inbox_站内模板",
                "templateCode": template_code,
                "channelCode": channel_code,
                "templateSubject": "【收件箱】{{title}}",
                "templateContent": "站内信正文：{{title}}",
                "status": "0"
            }),
        )
        .await,
    );

    let before_unread =
        ctx.get_json("/system/profile/messages/unread-count").await["data"]["unreadCount"]
            .as_u64()
            .expect("未读数应为数字");

    // ① 真实发送两条站内信给 admin（user_id=1）→ 收件箱可见、未读 +2
    let mut delivered_ids = Vec::new();
    for title in ["第一条站内信", "第二条站内信"] {
        let v = ctx
            .post_json(
                "/system/msg/send",
                serde_json::json!({
                    "templateCode": template_code,
                    "channelCode": channel_code,
                    "toAddr": admin_id.to_string(),
                    "params": { "title": title }
                }),
            )
            .await;
        ctx.assert_ok(&v);
        assert_eq!(
            v["data"]["status"].as_str(),
            Some("0"),
            "站内信应落成功: {v}"
        );
        assert!(
            v["data"]["sendTime"].is_string(),
            "真实送达的站内信必须有 sendTime: {v}"
        );
        delivered_ids.push(v["data"]["logId"].as_i64().expect("send 应返回 logId"));
    }

    // ② 噪声行：他人站内信 / 同收件地址的 email 行 / 被偏好抑制（status=0 但无 send_time）行
    let now = crate::common::datetime::now_naive();
    let other_user_log = log_entity::Entity::insert(log_entity::ActiveModel {
        tenant_id: Set(0),
        template_code: Set(Some(template_code.clone())),
        channel_code: Set(Some(channel_code.clone())),
        to_addr: Set("2".to_string()),
        subject: Set(Some("他人消息".to_string())),
        content: Set(Some("other-user-secret".to_string())),
        status: Set(Some("0".to_string())),
        send_time: Set(Some(now)),
        create_time: Set(Some(now)),
        ..Default::default()
    })
    .exec_with_returning(&ctx.state.db)
    .await
    .expect("插入他人站内信行");
    let email_log = log_entity::Entity::insert(log_entity::ActiveModel {
        tenant_id: Set(0),
        template_code: Set(Some(template_code.clone())),
        channel_code: Set(Some("email".to_string())),
        to_addr: Set(admin_id.to_string()),
        subject: Set(Some("数字地址邮件".to_string())),
        content: Set(Some("email-content".to_string())),
        status: Set(Some("0".to_string())),
        send_time: Set(Some(now)),
        create_time: Set(Some(now)),
        ..Default::default()
    })
    .exec_with_returning(&ctx.state.db)
    .await
    .expect("插入 email 行");
    let suppressed_log = log_entity::Entity::insert(log_entity::ActiveModel {
        tenant_id: Set(0),
        template_code: Set(Some(template_code.clone())),
        channel_code: Set(Some(channel_code.clone())),
        to_addr: Set(admin_id.to_string()),
        subject: Set(Some("被抑制消息".to_string())),
        content: Set(Some("suppressed-content".to_string())),
        status: Set(Some("0".to_string())),
        send_time: Set(None),
        create_time: Set(Some(now)),
        ..Default::default()
    })
    .exec_with_returning(&ctx.state.db)
    .await
    .expect("插入被抑制站内信行");

    let list = ctx
        .get_json("/system/profile/messages?pageNum=1&pageSize=20")
        .await;
    let rows = list["rows"].as_array().expect("rows 应为数组");
    let list_ids: Vec<i64> = rows.iter().filter_map(|r| r["logId"].as_i64()).collect();
    for id in &delivered_ids {
        assert!(
            list_ids.contains(id),
            "真实送达的站内信必须出现在收件箱: {list}"
        );
    }
    for noise in [
        other_user_log.log_id,
        email_log.log_id,
        suppressed_log.log_id,
    ] {
        assert!(
            !list_ids.contains(&noise),
            "他人/非 site 渠道/被抑制记录不得出现在我的收件箱（log_id={noise}）: {list}"
        );
    }
    for row in rows.iter().filter(|r| {
        r["logId"]
            .as_i64()
            .is_some_and(|id| delivered_ids.contains(&id))
    }) {
        assert_eq!(row["isRead"], false, "新消息默认未读: {row}");
        assert!(
            row["readTime"].is_null(),
            "未读消息 readTime 必须为空: {row}"
        );
        assert!(
            row["content"]
                .as_str()
                .unwrap_or_default()
                .contains("站内信正文")
        );
    }
    let unread_after_send =
        ctx.get_json("/system/profile/messages/unread-count").await["data"]["unreadCount"]
            .as_u64()
            .expect("未读数应为数字");
    assert_eq!(
        unread_after_send,
        before_unread + 2,
        "两条新站内信后未读数应 +2（噪声行不计）"
    );

    // ③ 标记已读：混入他人 log_id 只能更新自己的那条（1 条），重复标记幂等（0 条）
    let v = ctx
        .post_json(
            &format!(
                "/system/profile/messages/read/{},{}",
                delivered_ids[0], other_user_log.log_id
            ),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(1),
        "只能标记自己的 1 条未读消息: {v}"
    );
    let row_other = log_entity::Entity::find_by_id(other_user_log.log_id)
        .one(&ctx.state.db)
        .await
        .unwrap()
        .expect("他人记录仍在");
    assert!(
        row_other.read_time.is_none(),
        "绝不能让当前用户标已读他人记录"
    );

    let v = ctx
        .post_json(
            &format!("/system/profile/messages/read/{}", delivered_ids[0]),
            serde_json::json!({}),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(0),
        "重复标记同一已读消息应为 0: {v}"
    );

    // 被抑制/非 site 行即使拿到真实 log_id 也不能标已读（谓词与列表同源）
    for excluded in [
        suppressed_log.log_id,
        email_log.log_id,
        other_user_log.log_id,
    ] {
        let v = ctx
            .post_json(
                &format!("/system/profile/messages/read/{excluded}"),
                serde_json::json!({}),
            )
            .await;
        ctx.assert_ok(&v);
        assert_eq!(
            v["data"].as_u64(),
            Some(0),
            "可见集之外的记录标记已读必须 0: {v}"
        );
    }

    let list = ctx
        .get_json("/system/profile/messages?pageNum=1&pageSize=20")
        .await;
    let first = list["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["logId"].as_i64() == Some(delivered_ids[0]))
        .expect("已读消息仍在收件箱");
    assert_eq!(first["isRead"], true, "已标记后 isRead 应为 true: {first}");
    assert!(
        first["readTime"].is_string(),
        "已读消息必须带 readTime: {first}"
    );
    assert_eq!(
        ctx.get_json("/system/profile/messages/unread-count").await["data"]["unreadCount"].as_u64(),
        Some(before_unread + 1),
        "标已读 1 条后未读数应只剩 1 条新增未读"
    );

    // ④ 再发一条 → 全部已读清零
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": template_code,
                "channelCode": channel_code,
                "toAddr": admin_id.to_string(),
                "params": { "title": "第三条站内信" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json("/system/profile/messages/read-all", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert!(
        v["data"].as_u64().unwrap_or(0) >= 2,
        "read-all 应至少标记剩余两条未读: {v}"
    );
    assert_eq!(
        ctx.get_json("/system/profile/messages/unread-count").await["data"]["unreadCount"].as_u64(),
        Some(0),
        "全部已读后未读数必须清零"
    );
    let v = ctx
        .post_json("/system/profile/messages/read-all", serde_json::json!({}))
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"].as_u64(),
        Some(0),
        "再次全部已读应为幂等 0 条: {v}"
    );

    // ⑤ 偏好抑制语义：关闭站内信通知后发送 → status=0 但无 sendTime、不进收件箱、不触发重试
    ctx.assert_ok(
        &ctx.put_json(
            "/system/profile/pref",
            serde_json::json!({ "sysmsgNotify": "0" }),
        )
        .await,
    );
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": template_code,
                "channelCode": channel_code,
                "toAddr": admin_id.to_string(),
                "params": { "title": "偏好关闭期间的消息" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["status"].as_str(),
        Some("0"),
        "抑制是成功处理、不重试: {v}"
    );
    assert!(
        v["data"]["sendTime"].is_null(),
        "被偏好抑制不是真实送达，sendTime 必须为空（与已送达区分）: {v}"
    );
    let suppressed_real_id = v["data"]["logId"].as_i64().expect("send 应返回 logId");
    assert_eq!(
        ctx.get_json("/system/profile/messages/unread-count").await["data"]["unreadCount"].as_u64(),
        Some(0),
        "偏好关闭期间发送的消息不得产生未读"
    );
    let list = ctx
        .get_json("/system/profile/messages?pageNum=1&pageSize=50")
        .await;
    assert!(
        !list["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["logId"].as_i64() == Some(suppressed_real_id)),
        "偏好关闭期间发送的消息不得进收件箱: {list}"
    );

    // 恢复偏好，后续其它用例/发送不受影响
    ctx.assert_ok(
        &ctx.put_json(
            "/system/profile/pref",
            serde_json::json!({ "sysmsgNotify": "1" }),
        )
        .await,
    );
}

/// b679：站内信「真实送达 → WebSocket 定向提醒」全链路。
///
/// 启动真实 HTTP 服务并以生产唯一方式（`Sec-WebSocket-Protocol: bearer.<jwt>`）建立
/// admin 的 WS 连接，验证：
/// 1. `POST /system/msg/send` 站内信真实送达（status=0 + sendTime）→ 立即收到
///    `siteMessage` 帧，载荷带 `action=received` 与对应 `logId`；
/// 2. `retry_pending` 把待重试站内信真实送达 → 同样收到 `siteMessage`（重试路径不漏推）；
/// 3. 投递失败（目标用户不存在，status=2 无 sendTime）→ 不推送（不得把失败提示成新消息）。
type SiteWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// 带超时读取站内信提醒测试的下一帧文本（避免测试挂起）。
async fn recv_site_ws_text(ws: &mut SiteWsStream, label: &str) -> String {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as WsFrame;
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .unwrap_or_else(|_| panic!("{label}: 等待服务端消息超时"))
        .expect("连接意外关闭");
    match frame {
        Ok(WsFrame::Text(text)) => text.to_string(),
        other => panic!("{label}: 期望文本帧，实际: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_site_message_ws_push_chain() {
    use crate::entity::sys_msg_send_log as log_entity;
    use futures_util::StreamExt;
    use sea_orm::{EntityTrait, Set};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let ctx = TestContext::new().await;
    let suffix = unique_suffix();
    let channel_code = format!("it_push_site_{suffix}");
    let template_code = format!("it_push_tpl_{suffix}");
    let admin_id = 1_i64;

    ctx.assert_ok(
        &ctx.post_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelName": "it_push_站内渠道",
                "channelCode": channel_code,
                "channelType": "site",
                "status": "0"
            }),
        )
        .await,
    );
    ctx.assert_ok(
        &ctx.post_json(
            "/system/msg/template",
            serde_json::json!({
                "templateName": "it_push_站内模板",
                "templateCode": template_code,
                "channelCode": channel_code,
                "templateSubject": "【实时提醒】{{title}}",
                "templateContent": "站内信正文：{{title}}",
                "status": "0"
            }),
        )
        .await,
    );

    // 真实 HTTP 服务（含 `/ws` 路由）
    let app = crate::router::build_app(ctx.state.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定测试端口失败");
    let addr = listener.local_addr().expect("获取监听地址失败");
    tokio::spawn(async move {
        let router = app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(e) = axum::serve(listener, router).await {
            eprintln!("测试站内信 WS 服务异常退出: {e}");
        }
    });

    let mut request = format!("ws://{addr}/ws")
        .into_client_request()
        .expect("构造握手请求失败");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        axum::http::HeaderValue::from_str(&format!("bearer.{}", ctx.token))
            .expect("token 可作为合法头部值"),
    );
    let (mut ws, _resp) = tokio_tungstenite::connect_async(request)
        .await
        .expect("WS 握手应成功");

    // 欢迎帧
    let welcome = recv_site_ws_text(&mut ws, "欢迎").await;
    let welcome_json: serde_json::Value =
        serde_json::from_str(&welcome).expect("欢迎消息 JSON 解析失败");
    assert_eq!(welcome_json["type"], "system", "欢迎帧类型应为 system");
    assert_eq!(welcome_json["data"]["kind"], "connected");

    // ① 首投成功 → 定向 siteMessage 帧
    let v = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": template_code,
                "channelCode": channel_code,
                "toAddr": admin_id.to_string(),
                "params": { "title": "实时提醒-首投" }
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let first_log_id = v["data"]["logId"].as_i64().expect("send 应返回 logId");
    assert_eq!(
        v["data"]["status"].as_str(),
        Some("0"),
        "站内信应落成功: {v}"
    );
    let pushed_text = recv_site_ws_text(&mut ws, "首投提醒").await;
    let pushed: serde_json::Value =
        serde_json::from_str(&pushed_text).expect("siteMessage JSON 解析失败");
    assert_eq!(
        pushed["type"], "siteMessage",
        "应收到 siteMessage 帧: {pushed}"
    );
    assert_eq!(pushed["data"]["action"], "received");
    assert_eq!(pushed["data"]["logId"].as_i64(), Some(first_log_id));

    // ② 重试路径：插入待重试站内信 → retry_pending 真实送达 → 同样收到提醒
    let now = crate::common::datetime::now_naive();
    let pending = log_entity::Entity::insert(log_entity::ActiveModel {
        tenant_id: Set(0),
        template_code: Set(Some(template_code.clone())),
        channel_code: Set(Some(channel_code.clone())),
        to_addr: Set(admin_id.to_string()),
        subject: Set(Some("【实时提醒】重试消息".to_string())),
        content: Set(Some("站内信正文：重试".to_string())),
        status: Set(Some("2".to_string())),
        retry_count: Set(Some(0)),
        max_retry_count: Set(Some(2)),
        last_error: Set(Some("首次投递失败".to_string())),
        create_time: Set(Some(now)),
        ..Default::default()
    })
    .exec_with_returning(&ctx.state.db)
    .await
    .expect("插入待重试站内信行");
    let processed = ctx
        .state
        .msg_service
        .retry_pending(10, 0)
        .await
        .expect("retry_pending 应成功");
    assert!(processed >= 1, "刚插入的待重试行应被本轮处理");
    let retry_text = recv_site_ws_text(&mut ws, "重试提醒").await;
    let retry_pushed: serde_json::Value =
        serde_json::from_str(&retry_text).expect("重试 siteMessage JSON 解析失败");
    assert_eq!(retry_pushed["type"], "siteMessage");
    assert_eq!(retry_pushed["data"]["action"], "received");
    assert_eq!(
        retry_pushed["data"]["logId"].as_i64(),
        Some(pending.log_id),
        "重试成功后应推送对应 logId"
    );

    // ③ 投递失败（目标用户不存在）→ 不推送
    let failed = ctx
        .post_json(
            "/system/msg/send",
            serde_json::json!({
                "templateCode": template_code,
                "channelCode": channel_code,
                "toAddr": "999999999",
                "params": { "title": "失败不应提醒" }
            }),
        )
        .await;
    ctx.assert_ok(&failed);
    assert_eq!(
        failed["data"]["status"].as_str(),
        Some("2"),
        "不存在的站内信目标应落待重试失败: {failed}"
    );
    let no_push = tokio::time::timeout(std::time::Duration::from_millis(300), ws.next()).await;
    assert!(
        no_push.is_err(),
        "投递失败不得推送 siteMessage（否则用户会被失败通知误导）"
    );

    let _ = ws.close(None).await;
}

/// b680：跨实例 WebSocket 实时推送端到端（真实 Redis Pub/Sub）
///
/// 两个独立 WsHub（模拟两个后端实例）各自带独立 PubSub 客户端与 worker：
/// ① 实例 A `broadcast_to_user` → A 本机即时收到 + 实例 B 远端连接收到同一帧，且 A 不因
///    总线回环重复收到（origin 去重）；
/// ② 实例 A `broadcast_to_tenant` → 只投递实例 B 上同租户连接，不串租户；
/// ③ 全程走真实 publish/subscribe 与真实握手脚本，不做任何 mock。
/// 拉取测试应用的 `/metrics` 文本（若配置了 metrics_token 则带 Bearer；与 b682 MQ 集成同口径）
async fn fetch_metrics_body(ctx: &TestContext) -> String {
    let mut builder = axum::http::Request::builder().uri("/metrics");
    if !ctx.state.config.monitor.metrics_token.is_empty() {
        builder = builder.header(
            "authorization",
            format!("Bearer {}", ctx.state.config.monitor.metrics_token),
        );
    }
    let req = builder
        .body(axum::body::Body::empty())
        .expect("构造 /metrics 请求失败");
    let resp = tower::ServiceExt::oneshot(ctx.app.clone(), req)
        .await
        .expect("/metrics 请求失败");
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("/metrics 读取体失败");
    String::from_utf8_lossy(&body).to_string()
}

/// 从 `/metrics` 读取某个固定指标行的数值（不存在或非数值直接失败，避免静默读成 0）
fn metrics_value_or_panic(text: &str, prefix: &str) -> u64 {
    let line = text
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("metrics 缺少指标行：{prefix}"));
    line.split_whitespace()
        .last()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("metrics 行无法解析为数值：{line}"))
}

#[tokio::test]
async fn test_ws_realtime_fanout_cross_instance_via_redis() {
    use crate::service::ws_realtime_service;
    use crate::shared_store::{RedisStore, SharedStore};
    use std::sync::Arc;
    use tokio::sync::{mpsc, watch};

    let ctx = TestContext::new().await;
    let url = ctx.state.config.redis.url.clone();
    let client_a = redis::Client::open(url.as_str()).expect("构造实例 A Pub/Sub 客户端失败");
    let client_b = redis::Client::open(url.as_str()).expect("构造实例 B Pub/Sub 客户端失败");
    let store_a: Arc<dyn SharedStore> = Arc::new(
        RedisStore::new(ctx.redis.clone(), ctx.state.db.clone()).with_pubsub_client(client_a),
    );
    let store_b: Arc<dyn SharedStore> = Arc::new(
        RedisStore::new(ctx.redis.clone(), ctx.state.db.clone()).with_pubsub_client(client_b),
    );
    assert!(
        store_a.supports_realtime_bus(),
        "注入 PubSub 客户端后应支持实时总线"
    );

    let (hub_a, rx_a) = ws_realtime_service::new_ws_hub(&store_a);
    let (hub_b, rx_b) = ws_realtime_service::new_ws_hub(&store_b);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    assert!(
        ws_realtime_service::start_realtime_workers_with_shutdown(
            store_a.clone(),
            hub_a.clone(),
            rx_a,
            shutdown_rx.clone(),
        ),
        "实例 A 应启动发布/订阅 worker"
    );
    assert!(
        ws_realtime_service::start_realtime_workers_with_shutdown(
            store_b.clone(),
            hub_b.clone(),
            rx_b,
            shutdown_rx,
        ),
        "实例 B 应启动发布/订阅 worker"
    );

    // 就绪探测：订阅建连是异步的，用同一提示帧反复重试直到远端 B 收到（最多 5 秒）。
    let probe_user = 900_001_i64;
    let (probe_tx, mut probe_rx) = mpsc::channel(8);
    hub_b.register(probe_user, 1, probe_tx);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        hub_a.broadcast_to_user(
            probe_user,
            "siteMessage",
            serde_json::json!({ "action": "received", "logId": 1 }),
        );
        if tokio::time::timeout(std::time::Duration::from_millis(250), probe_rx.recv())
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "等待实例 B 订阅就绪超时（Redis Pub/Sub 链路未打通）"
        );
    }
    while probe_rx.try_recv().is_ok() {}

    // ① 定向推送：A 本机连接 + B 远端连接都应收到，且 A 不重复。
    let user_id = 900_002_i64;
    let (tx_a, mut rx_a_conn) = mpsc::channel(8);
    let (tx_b, mut rx_b_conn) = mpsc::channel(8);
    hub_a.register(user_id, 1, tx_a);
    hub_b.register(user_id, 1, tx_b);
    hub_a.broadcast_to_user(
        user_id,
        "siteMessage",
        serde_json::json!({ "action": "received", "logId": 680_001 }),
    );
    let local = tokio::time::timeout(std::time::Duration::from_secs(2), rx_a_conn.recv())
        .await
        .expect("实例 A 本地推送超时")
        .expect("实例 A 连接通道关闭");
    assert_eq!(local.r#type, "siteMessage");
    assert_eq!(local.data["logId"], 680_001);

    let remote = tokio::time::timeout(std::time::Duration::from_secs(5), rx_b_conn.recv())
        .await
        .expect("实例 B 跨实例推送超时（Redis Pub/Sub 未送达）")
        .expect("实例 B 连接通道关闭");
    assert_eq!(remote.r#type, "siteMessage");
    assert_eq!(remote.data["action"], "received");
    assert_eq!(remote.data["logId"], 680_001);

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), rx_a_conn.recv())
            .await
            .is_err(),
        "发布实例 A 不得因总线回环重复收到同一条提示帧"
    );

    // ② 租户广播：B 上同租户两个连接都收到，其它租户连接不收到。
    let tenant_id = 900_777_i64;
    let (t71, mut r71) = mpsc::channel(8);
    let (t72, mut r72) = mpsc::channel(8);
    let (t8, mut r8) = mpsc::channel(8);
    hub_b.register(900_071, tenant_id, t71);
    hub_b.register(900_072, tenant_id, t72);
    hub_b.register(900_081, 900_778, t8);
    hub_a.broadcast_to_tenant(
        tenant_id,
        "notice",
        serde_json::json!({ "action": "published", "noticeId": 680 }),
    );
    for (label, rx) in [("租户用户1", &mut r71), ("租户用户2", &mut r72)] {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("实例 B {label} 等待跨实例公告超时"))
            .expect("连接通道关闭");
        assert_eq!(msg.r#type, "notice");
        assert_eq!(msg.data["noticeId"], 680);
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), r8.recv())
            .await
            .is_err(),
        "其它租户连接不得收到跨实例租户广播"
    );

    // ③ b683（R2）：真实跨实例链路跑通后，/metrics 必须能看见发布/订阅/远端投递指标。
    let metrics = fetch_metrics_body(&ctx).await;
    for needle in [
        "stepby_ws_realtime_publish_total{scope=\"user\",outcome=\"published\"}",
        "stepby_ws_realtime_publish_total{scope=\"tenant\",outcome=\"published\"}",
        "stepby_ws_realtime_subscribe_total{outcome=\"connected\"}",
        "stepby_ws_realtime_remote_frames_total{outcome=\"applied\"}",
        "stepby_ws_realtime_remote_frames_total{outcome=\"loopback_skipped\"}",
        "stepby_ws_realtime_remote_deliveries_total{scope=\"user\",outcome=\"delivered\"}",
        "stepby_ws_realtime_remote_deliveries_total{scope=\"tenant\",outcome=\"delivered\"}",
        "stepby_ws_realtime_queue_total{outcome=\"enqueued\"}",
        "stepby_ws_realtime_queue_capacity",
        "stepby_ws_realtime_queue_depth",
        "stepby_ws_realtime_publish_subscribers",
        "stepby_ws_realtime_active_subscriptions",
    ] {
        assert!(
            metrics.contains(needle),
            "/metrics 缺少跨实例 WS 指标：{needle}"
        );
    }
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_publish_total{scope=\"user\",outcome=\"published\"} "
        ) >= 1,
        "真实跨实例发布后 user/published 必须 >=1"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_publish_total{scope=\"tenant\",outcome=\"published\"} "
        ) >= 1,
        "真实跨实例发布后 tenant/published 必须 >=1"
    );
    assert!(
        metrics_value_or_panic(&metrics, "stepby_ws_realtime_publish_subscribers ") >= 1,
        "两实例订阅就绪时 PUBLISH 订阅端计数必须 >=1"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_subscribe_total{outcome=\"connected\"} "
        ) >= 2,
        "两个实例订阅成功应至少记 2 次 connected"
    );
    assert!(
        metrics_value_or_panic(&metrics, "stepby_ws_realtime_active_subscriptions ") >= 2,
        "运行期活跃订阅数必须 >=2（两实例各一条订阅 worker）"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_remote_frames_total{outcome=\"applied\"} "
        ) >= 2,
        "远端合法帧累计必须 >=2（首帧探测 + 定向/租户广播）"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_remote_frames_total{outcome=\"loopback_skipped\"} "
        ) >= 1,
        "发布实例收到自身回环帧必须计入 loopback_skipped"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_remote_deliveries_total{scope=\"user\",outcome=\"delivered\"} "
        ) >= 1,
        "远端定向帧必须计到 user/delivered"
    );
    assert!(
        metrics_value_or_panic(
            &metrics,
            "stepby_ws_realtime_remote_deliveries_total{scope=\"tenant\",outcome=\"delivered\"} "
        ) >= 2,
        "远端租户广播必须向两个同租户连接各计一次 delivered"
    );

    // 优雅停止 worker，避免后台任务占用隔离 Redis 槽位；轮询活跃订阅归零，不用固定 sleep。
    let _ = shutdown_tx.send(true);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let after = fetch_metrics_body(&ctx).await;
        let active = metrics_value_or_panic(&after, "stepby_ws_realtime_active_subscriptions ");
        if active == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "停机后跨实例 WS 活跃订阅数应归零，当前 {active}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}
