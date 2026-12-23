// stepby-axum/src/integration_tests/monitor_alert.rs
//! 告警引擎链路集成测试（b71 T1 补测：此前单测仅覆盖 `compare()` 比较器，
//! 集成层 0 覆盖、全靠 e2e F77 兜底）：
//! - 规则 CRUD 全链：add → list（名称过滤）→ detail → edit → changeEnabled → remove → 404
//! - 评估引擎：命中触发（`http_5xx_5m ge 0` 恒命中口径，断言确定性来源）→
//!   静默窗口抑制（立即二次评估 fired=false）→ `silentMinutes=0` 后重新可触发
//! - 参数校验：非法 metric / 非法 comparator → 400
//! - 通知目标引用完整性（b150）：悬空渠道 / 悬空模板 / 只配一半 / 类型发不出的渠道
//!   → 400 **且零落库**；合法配对（add 与 edit 两向）→ 200 且原样回读
//! - 平台专属守卫：租户操作者（tid=5 合成令牌，复用超管主体过 RBAC 层）→ 403
//!
//! 复用全局 `TestContext` harness（隔离 sqlite + 独占 Redis DB + 真实 `build_app` 路由栈）。

use std::net::SocketAddr;

use super::TestContext;
use crate::jwt::JwtUtils;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};

/// 租户操作者合成令牌（与 platform_guard.rs 同构：超管主体短路 RBAC，403 归因到守卫层）
fn token_with_tid(ctx: &TestContext, tid: i64) -> String {
    let (token, _claims) = JwtUtils::generate_token("1", "admin", &ctx.state.config.jwt, 0, tid)
        .expect("签发合成租户令牌失败");
    token
}

/// 带指定 Bearer 令牌的 JSON 请求（与 `TestContext::request` 同构）
fn auth_json(
    ctx: &TestContext,
    token: &str,
    method: Method,
    uri: &str,
    body: serde_json::Value,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

/// 新增恒命中规则（http_5xx_5m ≥ 0 恒真：进程内 5xx 计数下界为 0），返回规则 id。
async fn add_always_firing_rule(ctx: &TestContext, name: &str, silent_minutes: i32) -> i64 {
    let v = ctx
        .post_json(
            "/monitor/alert",
            serde_json::json!({
                "name": name,
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0,
                "silentMinutes": silent_minutes,
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    v["data"]["id"].as_i64().expect("add 响应缺 data.id")
}

/// (1) CRUD 全链：add → list 过滤 → detail → edit → changeEnabled → remove → 404。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_rule_crud_chain() {
    let ctx = TestContext::new().await;
    let name = "it_alert_crud";

    // 1. 新增
    let id = add_always_firing_rule(&ctx, name, 30).await;

    // 2. list 按名称模糊过滤命中且字段回读一致
    let v = ctx
        .get_json("/monitor/alert/list?pageNum=1&pageSize=10&name=it_alert_crud")
        .await;
    ctx.assert_ok(&v);
    let rows = v["rows"].as_array().expect("list 响应缺 rows");
    assert!(
        rows.iter().any(|r| r["id"].as_i64() == Some(id)),
        "list 未包含新建规则 id={id}"
    );

    // 3. 详情回读
    let v = ctx.get_json(&format!("/monitor/alert/{id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["name"].as_str(), Some(name));
    assert_eq!(v["data"]["metric"].as_str(), Some("http_5xx_5m"));
    assert_eq!(v["data"]["comparator"].as_str(), Some("ge"));
    assert_eq!(v["data"]["enabled"].as_str(), Some("1"));

    // 4. edit：改阈值与静默分钟数
    let v = ctx
        .put_json(
            "/monitor/alert",
            serde_json::json!({
                "id": id,
                "name": name,
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 5,
                "silentMinutes": 0,
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/monitor/alert/{id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["threshold"].as_f64(), Some(5.0));
    assert_eq!(v["data"]["silentMinutes"].as_i64(), Some(0));

    // 5. changeEnabled 停用 → 启用往返
    let v = ctx
        .put_json(
            "/monitor/alert/changeEnabled",
            serde_json::json!({ "id": id, "enabled": "0" }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/monitor/alert/{id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["enabled"].as_str(), Some("0"));
    let v = ctx
        .put_json(
            "/monitor/alert/changeEnabled",
            serde_json::json!({ "id": id, "enabled": "1" }),
        )
        .await;
    ctx.assert_ok(&v);

    // 6. 删除 → 详情 404
    let v = ctx.delete_json(&format!("/monitor/alert/{id}")).await;
    ctx.assert_ok(&v);
    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &ctx.token,
            Method::GET,
            &format!("/monitor/alert/{id}"),
            serde_json::json!(null),
        ))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "删除后详情应 404");
}

/// (2) 评估引擎：恒命中规则触发 → 静默窗口抑制 → silentMinutes=0 重新触发。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_evaluate_fire_and_silence_window() {
    let ctx = TestContext::new().await;
    let id = add_always_firing_rule(&ctx, "it_alert_silence", 30).await;

    // 1. 首次评估：http_5xx_5m ge 0 恒命中 → fired=true
    let v = ctx
        .post_json(
            &format!("/monitor/alert/{id}/evaluate"),
            serde_json::json!(null),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["fired"].as_bool(),
        Some(true),
        "恒命中规则首次评估应触发：{v}"
    );
    assert!(v["data"]["metricValue"].as_f64().is_some());

    // 2. 立即二次评估：静默期（silentMinutes=30）内抢占失败 → fired=false
    let v = ctx
        .post_json(
            &format!("/monitor/alert/{id}/evaluate"),
            serde_json::json!(null),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["fired"].as_bool(),
        Some(false),
        "静默期内二次评估应被抑制：{v}"
    );

    // 3. edit 置 silentMinutes=0 → 第三次评估重新可触发
    let v = ctx
        .put_json(
            "/monitor/alert",
            serde_json::json!({
                "id": id,
                "name": "it_alert_silence",
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0,
                "silentMinutes": 0,
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .post_json(
            &format!("/monitor/alert/{id}/evaluate"),
            serde_json::json!(null),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["fired"].as_bool(),
        Some(true),
        "silentMinutes=0 后评估应重新触发：{v}"
    );

    // 清尾：删除规则（有状态用例尾部恢复初态）
    let v = ctx.delete_json(&format!("/monitor/alert/{id}")).await;
    ctx.assert_ok(&v);
}

/// (3) 参数校验：非法 metric / 非法 comparator → 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_add_validates_metric_and_comparator() {
    let ctx = TestContext::new().await;

    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &ctx.token,
            Method::POST,
            "/monitor/alert",
            serde_json::json!({
                "name": "it_alert_bad_metric",
                "metric": "not_a_metric",
                "comparator": "ge",
                "threshold": 0
            }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "非法 metric 应 400");

    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &ctx.token,
            Method::POST,
            "/monitor/alert",
            serde_json::json!({
                "name": "it_alert_bad_cmp",
                "metric": "http_5xx_5m",
                "comparator": "eq",
                "threshold": 0
            }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "非法 comparator 应 400");
}

/// (4) 平台专属守卫：租户操作者（tid=5）→ 403（精确归因 platform_only_guard）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_tenant_operator_forbidden() {
    let ctx = TestContext::new().await;
    let tenant_token = token_with_tid(&ctx, 5);

    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &tenant_token,
            Method::GET,
            "/monitor/alert/list?pageNum=1&pageSize=10",
            serde_json::json!(null),
        ))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "租户操作者访问告警面应 403");

    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &tenant_token,
            Method::POST,
            "/monitor/alert",
            serde_json::json!({
                "name": "it_alert_tenant",
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0
            }),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "租户操作者新增告警规则应 403"
    );
}

/// 以指定令牌 POST 并断言 200，取回 `data.<field>`（新建渠道/模板都用它，判定只此一份）。
async fn post_as(
    ctx: &TestContext,
    token: &str,
    uri: &str,
    body: serde_json::Value,
    field: &str,
) -> i64 {
    let (status, v) = ctx
        .send_raw(auth_json(ctx, token, Method::POST, uri, body))
        .await;
    assert_eq!(status, StatusCode::OK, "{uri} 应 200，实际响应：{v}");
    v["data"][field]
        .as_i64()
        .unwrap_or_else(|| panic!("{uri} 响应缺 data.{field}：{v}"))
}

/// 新建一条**启用**的 site 渠道（不引用任何模板 ⇒ 之后可以合法软删），返回 channelId。
async fn create_site_channel(ctx: &TestContext, token: &str, code: &str) -> i64 {
    post_as(
        ctx,
        token,
        "/system/msg/channel",
        serde_json::json!({
            "channelName": format!("{code}_渠道"),
            "channelCode": code,
            "channelType": "site",
            "status": "0"
        }),
        "channelId",
    )
    .await
}

/// 新建一条**启用**的模板（默认渠道 = `channel_code`），返回 templateId。
async fn create_template(ctx: &TestContext, token: &str, code: &str, channel_code: &str) -> i64 {
    post_as(
        ctx,
        token,
        "/system/msg/template",
        serde_json::json!({
            "templateName": format!("{code}_模板"),
            "templateCode": code,
            "channelCode": channel_code,
            "templateSubject": "【it_alert】告警 {{title}}",
            "templateContent": "指标 {{metric}} 已越限",
            "status": "0"
        }),
        "templateId",
    )
    .await
}

/// 建一对**真的能发出去**的通知目标（site 渠道 + 引用它的模板），返回 (channel_id, template_id)。
///
/// 取 `site` 而不是 `email`：`recipient_for` 的 email 分支要求 admin 邮箱非空，
/// 那是数据态（谁在维护这库），把它当对照组的前提就是让判据结论随环境翻（AGENTS ④）。
async fn create_site_notify_pair(ctx: &TestContext, code: &str) -> (i64, i64) {
    let channel_id = create_site_channel(ctx, &ctx.token, &format!("{code}_ch")).await;
    let template_id = create_template(
        ctx,
        &ctx.token,
        &format!("{code}_tpl"),
        &format!("{code}_ch"),
    )
    .await;
    (channel_id, template_id)
}

/// 按名称回查规则 id（`None` = 库里没有这条 ⇒ 被拒的新增确实零落库）。
async fn find_rule_id_by_name(ctx: &TestContext, name: &str) -> Option<i64> {
    let v = ctx
        .get_json(&format!(
            "/monitor/alert/list?pageNum=1&pageSize=20&name={name}"
        ))
        .await;
    ctx.assert_ok(&v);
    v["rows"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .find(|r| r["name"].as_str() == Some(name))
        .and_then(|r| r["id"].as_i64())
}

/// (5) 通知目标引用完整性（b150 第一批 + 评审 B1）：**任何"发不出"的配对**都必须 400
/// 且零落库，合法配对必须 200（对照组）。
///
/// 立案（第一批）：改造前 `add` / `edit` 完全不校验 `notify_channel_id` 与
/// `notify_template_id`，悬空 ID 照常落库回 200，直到触发才在评估侧打一条 WARN 跳过发送
/// ⇒ 运维界面写着"已配通知"而实际**永久漏通知**（前端 b133 只修了下拉截断，引用完整性没人管）。
///
/// 立案（本批 B1）：上一批补的校验判的是"**这一行存不存在**"（`find_by_id` 连软删都不剔），
/// 而发送侧判的是 `DelFlag='0'` + `status='0'` + **按模板租户**取渠道。两套判定的差集就是
/// 仍然能落库的四种"发不出"形状：软删渠道 / 停用渠道 / 软删模板 / 停用模板 / 跨租户配对。
/// 现在配置期与触发期共用 `SysAlertService::resolve_notify_route`（内部就是发送侧的
/// `SysMsgService::resolve_send_targets`），判定只此一份 ⇒ 差集结构上为空。
///
/// 立案（本批 B1 的第二半，做投递对照组时才暴露）：`notify()` 原先传 `channel_code: None`，
/// 真正投递用的是**模板自带**的默认渠道，规则上的「通知渠道」只决定收件人形状 ⇒ 类型不一致时
/// `dispatch("site")` 把邮箱串 `parse::<i64>()` 失败后 `return Ok(())`（sys_msg_service 的
/// site 分支），发送日志记 status='0'（成功）而没有任何人收到。最后一组断言用**发送记录里的
/// channelCode** 钉住"规则配的那一条才是投递的那一条"（字段存在 ≠ 字段被消费）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_notify_targets_reference_integrity() {
    let ctx = TestContext::new().await;
    let (channel_id, template_id) = create_site_notify_pair(&ctx, "it_alert_ref").await;
    let tenant_token = token_with_tid(&ctx, 7);

    // ===== 准备：把"发不出"的形状**真的**造出来（只拿不存在的 ID 只能证一种形状） =====
    // 软删渠道：行还在库里、del_flag 已置 ⇒ 旧校验的 `find_by_id` 照样查得到、照样 200
    let soft_channel_id = create_site_channel(&ctx, &ctx.token, "it_alert_ref_soft_ch").await;
    ctx.assert_ok(
        &ctx.delete_json(&format!("/system/msg/channel/{soft_channel_id}"))
            .await,
    );

    // 停用渠道：状态 '1' ⇒ 发送侧 `msg_enabled` 判不可用（NULL 同样按不可用，见其文档）
    let off_channel_id = create_site_channel(&ctx, &ctx.token, "it_alert_ref_off_ch").await;
    ctx.assert_ok(
        &ctx.put_json(
            "/system/msg/channel",
            serde_json::json!({
                "channelId": off_channel_id,
                "channelName": "已停用渠道",
                "channelCode": "it_alert_ref_off_ch",
                "channelType": "site",
                "status": "1"
            }),
        )
        .await,
    );

    // 软删模板 / 停用模板：都引用合法渠道，坏在模板自身状态
    let soft_template_id =
        create_template(&ctx, &ctx.token, "it_alert_ref_soft_tpl", "it_alert_ref_ch").await;
    ctx.assert_ok(
        &ctx.delete_json(&format!("/system/msg/template/{soft_template_id}"))
            .await,
    );
    let off_template_id =
        create_template(&ctx, &ctx.token, "it_alert_ref_off_tpl", "it_alert_ref_ch").await;
    ctx.assert_ok(
        &ctx.put_json(
            "/system/msg/template",
            serde_json::json!({
                "templateId": off_template_id,
                "templateName": "已停用模板",
                "templateCode": "it_alert_ref_off_tpl",
                "channelCode": "it_alert_ref_ch",
                "templateSubject": "【it_alert】停用模板",
                "templateContent": "不应被发出",
                "status": "1"
            }),
        )
        .await,
    );

    // 跨租户配对：租 7 的模板 + 平台的渠道。`send` 按 `tenant_scope(模板租户)` 取渠道
    // ⇒ 平台渠道在租 7 范围内找不到 ⇒ 必然 404，保存时就该 400，而不是留一条永久漏通知的规则。
    // 同租户那条渠道**同时**是给"租户模板一律被拒"准备的对照组（见下面的合法配对 ②）。
    let t7_channel_id = create_site_channel(&ctx, &tenant_token, "it_alert_ref_t7_ch").await;
    let t7_template_id = create_template(
        &ctx,
        &tenant_token,
        "it_alert_ref_t7_tpl",
        "it_alert_ref_t7_ch",
    )
    .await;

    // sms 渠道：触发侧本就没有收件人来源（`error.alert.channel_unsupported`）。
    // 写侧就得拒——把"配置错误"推迟成触发期一条 WARN 正是本缺陷的可见形状。
    let sms_channel_id = post_as(
        &ctx,
        &ctx.token,
        "/system/msg/channel",
        serde_json::json!({
            "channelName": "短信渠道",
            "channelCode": "it_alert_ref_sms",
            "channelType": "sms",
            "configJson": r#"{"gateway_url":"http://127.0.0.1:1/send"}"#,
            "status": "0"
        }),
        "channelId",
    )
    .await;

    let base = |name: &str| {
        serde_json::json!({
            "name": name,
            "metric": "http_5xx_5m",
            "comparator": "ge",
            "threshold": 0,
            "enabled": "1"
        })
    };

    // 每支都要"状态码 400"AND"库里没有这条"——只判状态码，实现可以是"先落库再报错"；
    // 只判库里没有，实现可以是"永远拒绝"（AGENTS 前端归一规范 §3 的三判据在这一族的同一形状）。
    let rejected = [
        // 悬空渠道（行都没有）
        (
            "it_alert_ref_dangling_ch",
            serde_json::json!({
            "notifyChannelId": 909_090_901, "notifyTemplateId": template_id }),
        ),
        // 悬空模板
        (
            "it_alert_ref_dangling_tpl",
            serde_json::json!({
            "notifyChannelId": channel_id, "notifyTemplateId": 909_090_902 }),
        ),
        // 只配一半（渠道）：评估侧走「未配置通知渠道」分支 = 用户以为配了、系统认为没配
        (
            "it_alert_ref_half_ch",
            serde_json::json!({
            "notifyChannelId": channel_id }),
        ),
        // 只配一半（模板）
        (
            "it_alert_ref_half_tpl",
            serde_json::json!({
            "notifyTemplateId": template_id }),
        ),
        // 软删渠道：上一批的 `find_by_id` 查得到 ⇒ 200 落库、触发期 send 404（本批新形状）
        (
            "it_alert_ref_soft_channel",
            serde_json::json!({
            "notifyChannelId": soft_channel_id, "notifyTemplateId": template_id }),
        ),
        // 停用渠道
        (
            "it_alert_ref_off_channel",
            serde_json::json!({
            "notifyChannelId": off_channel_id, "notifyTemplateId": template_id }),
        ),
        // 软删模板
        (
            "it_alert_ref_soft_template",
            serde_json::json!({
            "notifyChannelId": channel_id, "notifyTemplateId": soft_template_id }),
        ),
        // 停用模板
        (
            "it_alert_ref_off_template",
            serde_json::json!({
            "notifyChannelId": channel_id, "notifyTemplateId": off_template_id }),
        ),
        // 跨租户配对：平台渠道 + 租 7 模板（send 按模板租户取渠道 ⇒ 找不到）
        (
            "it_alert_ref_cross_tenant",
            serde_json::json!({
            "notifyChannelId": channel_id, "notifyTemplateId": t7_template_id }),
        ),
        // 类型发不出：sms 渠道没有收件人来源
        (
            "it_alert_ref_sms_target",
            serde_json::json!({
            "notifyChannelId": sms_channel_id, "notifyTemplateId": template_id }),
        ),
    ];
    for (name, extra) in rejected {
        let mut body = base(name).as_object().unwrap().clone();
        body.extend(extra.as_object().unwrap().clone());
        let (status, _v) = ctx
            .send_raw(auth_json(
                &ctx,
                &ctx.token,
                Method::POST,
                "/monitor/alert",
                serde_json::Value::Object(body),
            ))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} 应 400");
        assert!(
            find_rule_id_by_name(&ctx, name).await.is_none(),
            "{name} 被拒后不得落库"
        );
    }

    // 对照组 ①：合法配对必须 200 且两个 id 原样回读（否则上面十条可以是"永远拒绝"）
    let ok_name = "it_alert_ref_valid";
    let v = ctx
        .post_json(
            "/monitor/alert",
            serde_json::json!({
                "name": ok_name,
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0,
                "enabled": "1",
                "notifyChannelId": channel_id,
                "notifyTemplateId": template_id
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let rule_id = v["data"]["id"].as_i64().expect("add 响应缺 data.id");
    let v = ctx.get_json(&format!("/monitor/alert/{rule_id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["notifyChannelId"].as_i64(),
        Some(channel_id),
        "合法配对必须落库并可回读：{v}"
    );
    assert_eq!(
        v["data"]["notifyTemplateId"].as_i64(),
        Some(template_id),
        "合法配对必须落库并可回读：{v}"
    );

    // 对照组 ②：edit 侧同一判据（只测新增等于没测编辑）——改成悬空模板必须 400 且**规则一字未改**
    let (status, _v) = ctx
        .send_raw(auth_json(
            &ctx,
            &ctx.token,
            Method::PUT,
            "/monitor/alert",
            serde_json::json!({
                "id": rule_id,
                "name": ok_name,
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 5,
                "silentMinutes": 0,
                "enabled": "1",
                "notifyChannelId": channel_id,
                "notifyTemplateId": 909_090_903
            }),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "edit 悬空模板应 400");
    let v = ctx.get_json(&format!("/monitor/alert/{rule_id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["notifyTemplateId"].as_i64(),
        Some(template_id),
        "被拒的 edit 不得改动通知目标"
    );
    assert_eq!(
        v["data"]["threshold"].as_f64(),
        Some(0.0),
        "被拒的 edit 不得改动任何字段（校验必须排在写库之前，而非写一半再报错）"
    );

    // 对照组 ③：edit 的合法配对照常 200（证明上一条不是"edit 永远拒绝"）
    let v = ctx
        .put_json(
            "/monitor/alert",
            serde_json::json!({
                "id": rule_id,
                "name": ok_name,
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 5,
                "silentMinutes": 0,
                "enabled": "1",
                "notifyChannelId": channel_id,
                "notifyTemplateId": template_id
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx.get_json(&format!("/monitor/alert/{rule_id}")).await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["threshold"].as_f64(), Some(5.0));

    // 对照组 ④：**同租户**的租户模板必须放行——证明上面那条跨租户配对被拒的成因是
    // "send 按模板租户取不到渠道"，不是"租户模板一律不能用"（缺这条，实现可以是
    // "凡 tenant_id≠0 的模板都拒"，而前一条照样绿——AGENTS ⑥「反脆弱必须配正控」）。
    let v = ctx
        .post_json(
            "/monitor/alert",
            serde_json::json!({
                "name": "it_alert_ref_t7_pair",
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0,
                "enabled": "1",
                "notifyChannelId": t7_channel_id,
                "notifyTemplateId": t7_template_id
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let t7_rule_id = v["data"]["id"].as_i64().expect("同租户配对应落库");

    // 对照组 ⑤（本批 B1 第二半的正控）：**投递渠道 = 规则上配的那一条**，
    // 不是模板自带的默认渠道。造一对"渠道 A（模板默认）+ 渠道 B（规则配置）"，
    // 触发后发送记录里的 channelCode 必须是 B。
    //
    // 为什么必须判到发送记录而不是判状态码：改造前这里传 `channel_code: None`，
    // 渠道 B 只被用来推收件人形状，真正投递走 A——两种实现在"保存 200 + 评估 200"
    // 上逐字节同形，只有落库的 channelCode 能区分（字段存在 ≠ 字段被消费）。
    let alt_channel_id = create_site_channel(&ctx, &ctx.token, "it_alert_ref_alt_ch").await;
    let alt_tpl_id =
        create_template(&ctx, &ctx.token, "it_alert_ref_alt_tpl", "it_alert_ref_ch").await;
    let v = ctx
        .post_json(
            "/monitor/alert",
            serde_json::json!({
                "name": "it_alert_ref_delivery_channel",
                "metric": "http_5xx_5m",
                "comparator": "ge",
                "threshold": 0,
                "silentMinutes": 0,
                "enabled": "1",
                "notifyChannelId": alt_channel_id,
                "notifyTemplateId": alt_tpl_id
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let alt_rule_id = v["data"]["id"].as_i64().expect("合法配对（跨渠道）应落库");
    let v = ctx
        .post_json(
            &format!("/monitor/alert/{alt_rule_id}/evaluate"),
            serde_json::json!(null),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["fired"].as_bool(),
        Some(true),
        "恒命中规则首次评估应触发：{v}"
    );
    let v = ctx
        .get_json("/system/msg/log/list?pageNum=1&pageSize=20&templateCode=it_alert_ref_alt_tpl")
        .await;
    ctx.assert_ok(&v);
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    assert!(
        !rows.is_empty(),
        "触发后必须留下一条发送记录（否则「通知已发出」无从取证）"
    );
    assert!(
        rows.iter()
            .any(|r| r["channelCode"].as_str() == Some("it_alert_ref_alt_ch")
                && r["toAddr"].as_str() == Some("1")),
        "投递渠道必须是**规则配置**的那一条（it_alert_ref_alt_ch）且收件人为站内信约定的 \
         管理员 id；实际记录：{rows:?}"
    );

    // 清尾：删除本用例建的规则（有状态用例尾部恢复初态；渠道/模板按既有纪律留给残留清理）
    for id in [rule_id, t7_rule_id, alt_rule_id] {
        ctx.assert_ok(&ctx.delete_json(&format!("/monitor/alert/{id}")).await);
    }
}

/// C-2（b325）：告警触发期调 `send_resolved`，其前置校验（`i18n::validate` /
/// `sms_params_pair`）一旦 `?` 直接上抛，**不会**创建任何发送记录，而 `claim_fire`
/// 已经推进了 `last_fired_at` ⇒ 下一轮评估在静默期内跳过，通知永久丢失。
///
/// 本用例把这条"由消息重试机制兜底"的承诺证伪：非法模板编码让前置校验 Err，
/// 要求 `send_resolved` **先落一条 `status='2'` 待重试行再返回 Err**（重试链才有行可认领）。
/// 同时用合法 DTO 做正控，钉住正常投递仍写 `status='0'` 成功行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_send_resolved_preflight_failure_leaves_retriable_log() {
    use std::collections::HashMap;

    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    use crate::common::encrypted_value::EncryptedString;
    use crate::entity::sys_msg_channel::Model as ChannelModel;
    use crate::entity::sys_msg_send_log::{Column as LogColumn, Entity as LogEntity};
    use crate::entity::sys_msg_template::Model as TemplateModel;
    use crate::service::sys_msg_service::{SendDto, SysMsgService};

    let ctx = TestContext::new().await;
    let db = ctx.state.db.clone();
    // 与生产同参构造（Settings 复用应用实例的，保证协作者口径一致）
    let svc = SysMsgService::new(
        db.clone(),
        ctx.state.config.clone(),
        ctx.state.store.clone(),
    );

    // site 渠道：to_addr 非数字时 dispatch 直接 Ok，零外部副作用
    let channel = ChannelModel {
        tenant_id: 0,
        channel_id: 0,
        channel_name: "c2-site".to_string(),
        channel_code: "c2-site".to_string(),
        channel_type: "site".to_string(),
        config_json: Some(EncryptedString::plaintext("{}")),
        status: Some("0".to_string()),
        create_by: None,
        create_time: None,
        update_by: None,
        update_time: None,
        remark: None,
        del_flag: Some("0".to_string()),
    };
    let template = TemplateModel {
        tenant_id: 0,
        template_id: 0,
        template_name: "c2-tpl".to_string(),
        template_code: "c2-tpl".to_string(),
        channel_code: "c2-site".to_string(),
        template_subject: "s".to_string(),
        template_content: "c".to_string(),
        sms_template_code: None,
        status: Some("0".to_string()),
        create_by: None,
        create_time: None,
        update_by: None,
        update_time: None,
        remark: None,
        del_flag: Some("0".to_string()),
    };

    // 正控：合法 DTO 的正常投递语义不得改变（status='0' 成功行）。
    // b348：site 渠道 to_addr 必须是**存活的数字用户 id**（非法值此前静默假成功已反转
    // 为可归因失败）——对照行的收件人从 marker 串改为种子用户 1。
    let ok_log = svc
        .send_resolved(
            SendDto {
                template_code: "c2-tpl".to_string(),
                channel_code: Some("c2-site".to_string()),
                to_addr: "1".to_string(),
                params: HashMap::new(),
            },
            template.clone(),
            channel.clone(),
            "c2-test",
        )
        .await
        .expect("合法 DTO 必须投递成功");
    assert_eq!(
        ok_log.status.as_deref(),
        Some("0"),
        "正常投递必须仍记 status='0' 成功行：{ok_log:?}"
    );

    // 断面：template_code 空串违反 garde length(min=1)，前置校验在 send_resolved 内 Err
    let err = svc
        .send_resolved(
            SendDto {
                template_code: String::new(),
                channel_code: Some("c2-site".to_string()),
                to_addr: "c2-bad-marker".to_string(),
                params: HashMap::new(),
            },
            template,
            channel,
            "c2-test",
        )
        .await
        .expect_err("非法模板编码必须在 send_resolved 返回 Err");
    assert!(
        err.message.contains("模板编码"),
        "错误必须可归因到失败字段（b482 起显示中文标签，不再透出 snake_case），实际：{}",
        err.message
    );

    // 取证：Err 路径必须在库里留下**且仅留下**一条待重试行（否则 retry_pending 无行可认领）
    let rows = LogEntity::find()
        .filter(LogColumn::ToAddr.eq("c2-bad-marker"))
        .all(&db)
        .await
        .expect("查询发送记录失败");
    assert_eq!(
        rows.len(),
        1,
        "前置校验 Err 必须落且仅落一条可重试行，实际：{rows:?}"
    );
    let row = &rows[0];
    assert_eq!(
        row.status.as_deref(),
        Some("2"),
        "待重试行状态必须是 '2'：{row:?}"
    );
    assert!(row.send_time.is_none(), "未投递不得写 send_time：{row:?}");
    assert_eq!(row.retry_count, Some(0), "待重试行 retry_count 必须为 0");
    assert!(
        row.last_error
            .as_deref()
            .is_some_and(|m| m.contains("模板编码")),
        "待重试行必须记下前置校验失败原因：{row:?}"
    );
    assert!(
        row.max_retry_count.unwrap_or(0) > 0,
        "待重试行必须带重试上限，否则 retry_pending 永不认领：{row:?}"
    );
}

/// b332（b325 C-2 同族）：告警规则命中阈值后，若渠道/模板在 resolve_notify_route 时
/// 已被软删/停用，claim_fire 已推进 last_fired_at 而通知一次未发——Err 臂必须落一条
/// status='2' 待重试行才返回，否则静默期内那次通知永久丢失且无任何记录可归因。
/// 本用例直接验证该落行能力（形状守卫另钉 resolve Err 臂确实调用它）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_alert_unresolved_route_leaves_retriable_log() {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    use crate::entity::sys_msg_send_log::{Column as LogColumn, Entity as LogEntity};
    use crate::service::sys_msg_service::SysMsgService;

    let ctx = TestContext::new().await;
    let db = ctx.state.db.clone();
    let svc = SysMsgService::new(
        db.clone(),
        ctx.state.config.clone(),
        ctx.state.store.clone(),
    );

    let log = svc
        .record_unresolved_failure(
            Some("id:41".to_string()),
            Some("id:7".to_string()),
            "渠道已被停用（解析失败）",
            "alert-engine",
        )
        .await
        .expect("未解析失败必须落一条待重试行");

    assert_eq!(log.status.as_deref(), Some("2"), "必须是待重试状态");
    assert!(log.send_time.is_none(), "未投递不得写 send_time");
    assert_eq!(log.retry_count, Some(0), "retry_count 从 0 起");
    assert!(log.max_retry_count.unwrap_or(0) > 0, "必须带重试上限");
    assert!(
        log.last_error
            .as_deref()
            .is_some_and(|m| m.contains("渠道已被停用")),
        "必须记下可归因的失败原因：{log:?}"
    );
    assert_eq!(log.template_code.as_deref(), Some("id:41"));
    assert_eq!(log.channel_code.as_deref(), Some("id:7"));

    let rows = LogEntity::find()
        .filter(LogColumn::TemplateCode.eq("id:41"))
        .filter(LogColumn::Remark.contains("unresolved"))
        .all(&db)
        .await
        .expect("查询发送记录失败");
    assert_eq!(rows.len(), 1, "必须落且仅落一条未解析失败行");
}
