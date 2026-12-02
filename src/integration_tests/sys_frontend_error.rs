// stepby-axum/src/integration_tests/sys_frontend_error.rs
//! 前端异常与性能监控模块链路集成测试（HTTP 端到端，Tier-S #1）：
//! - 批量上报（异常 + Web Vitals 指标混批）
//! - 分页列表（按名称模糊 / 按来源过滤）
//! - 详情查询
//! - 概览统计（来源分布 + 每日趋势）
//! - 字段归一化（非法 level/source 归一为 info/other）
//! - 删除（批量）+ 清空（按过去时间范围，删 0 条不污染既有数据）
//! - 异常路径：未登录上报 → 401

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use std::net::SocketAddr;

use super::TestContext;

/// 不带鉴权头的 JSON 请求（用于 401 断言）。
fn anonymous_json_request(
    ctx: &TestContext,
    method: Method,
    uri: &str,
    body: serde_json::Value,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

/// 带鉴权头的 JSON 请求（用于 404 等非快乐路径但需登录态的断言）。
fn auth_json_request(
    ctx: &TestContext,
    method: Method,
    uri: &str,
    body: serde_json::Value,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_frontend_error_chain() {
    let ctx = TestContext::new().await;

    // 1. 批量上报：一条 Vue error、一条资源 warning、一条 Web Vitals(info)。
    //    名称统一 it_fe_ 前缀，便于后续模糊过滤且不与既有数据冲突。
    let v = ctx
        .post_json(
            "/monitor/frontendError/report",
            serde_json::json!({
                "items": [
                    {
                        "level": "error",
                        "source": "vue",
                        "name": "it_fe_TypeError",
                        "message": "it_fe_测试异常",
                        "stack": "at Foo.vue:10:1",
                        "pageUrl": "/monitor/frontendError",
                        "userAgent": "itest-ua",
                        "viewWidth": 1280,
                        "viewHeight": 800
                    },
                    {
                        "level": "warning",
                        "source": "resource",
                        "name": "it_fe_img_load",
                        "message": "it_fe_资源加载失败"
                    },
                    {
                        "level": "info",
                        "source": "vital",
                        "name": "it_fe_LCP",
                        "value": 2.34
                    }
                ]
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["reported"].as_i64(),
        Some(3),
        "应上报落库 3 条，实际: {v}"
    );

    // 2. 列表（名称模糊 it_fe_）：应查到全部 3 条
    let v = ctx
        .get_json("/monitor/frontendError/list?name=it_fe_&pageSize=50")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 3, "应查到 3 条 it_fe_ 记录，实际: {v}");

    // 3. 校验 error 行：level/source/stack/value
    let err = rows
        .iter()
        .find(|r| r["source"] == "vue")
        .expect("应存在 vue 来源记录");
    assert_eq!(err["level"], "error");
    assert_eq!(err["name"], "it_fe_TypeError");
    assert_eq!(err["stack"], "at Foo.vue:10:1");
    assert!(err["value"].is_null(), "error 行 value 应为 null");
    // create_time 必须由服务端在批量落库时写入（insert_many 不触发 before_save），
    // 否则按天聚合统计会把记录漏掉。
    assert!(
        err["createTime"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "落库记录 create_time 不应为空，实际: {err}"
    );
    let err_id = err["id"].as_i64().expect("id 应为数字");

    // 4. 校验 vital 行：level=info、value 有值
    let vital = rows
        .iter()
        .find(|r| r["source"] == "vital")
        .expect("应存在 vital 来源记录");
    assert_eq!(vital["level"], "info");
    assert_eq!(vital["value"].as_f64(), Some(2.34));

    // 5. 详情
    let v = ctx
        .get_json(&format!("/monitor/frontendError/{}", err_id))
        .await;
    assert_eq!(v["data"]["id"], err_id, "详情 id 应一致，实际: {v}");

    // 6. 概览统计：来源分布非空，每日趋势长度 == days
    let v = ctx.get_json("/monitor/frontendError/stats?days=7").await;
    ctx.assert_ok(&v);
    assert!(
        v["data"]["bySource"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "bySource 应非空，实际: {v}"
    );
    assert_eq!(
        v["data"]["daily"].as_array().map(|a| a.len()).unwrap_or(0),
        7,
        "daily 长度应为 7，实际: {v}"
    );
    // 今天已上报 1 条 error，每日趋势中今天应 >=1（校验 create_time 与按天聚合链路真正打通）。
    // 时钟口径（b346）：库内 create_time 落 UTC，但**用户可见的日界是本地日**——
    // 趋势分桶与窗口都按本地（`datetime::day_bucket_sql` / `today_local`），
    // 故此处必须用本地日期，否则 +08 部署的凌晨会让「今日」桶漂移到昨天。
    let today = crate::common::datetime::today_local()
        .format("%Y-%m-%d")
        .to_string();
    let today_count = v["data"]["daily"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|d| d["date"].as_str() == Some(today.as_str()))
                .and_then(|d| d["count"].as_i64())
        })
        .unwrap_or(-1);
    assert!(
        today_count >= 1,
        "今日 error 数应 >=1（create_time 落库+按天聚合生效），实际: {today_count}，{v}"
    );

    // 7. 字段归一化：非法 level=critical / source=bogus → 归一为 info / other
    ctx.post_json(
        "/monitor/frontendError/report",
        serde_json::json!({
            "items": [
                { "level": "CRITICAL", "source": "not-a-real-source", "name": "it_fe_norm" }
            ]
        }),
    )
    .await;
    let v = ctx
        .get_json("/monitor/frontendError/list?name=it_fe_norm")
        .await;
    let norm = v["rows"]
        .as_array()
        .and_then(|a| a.first())
        .expect("归一化记录应可查到");
    assert_eq!(norm["level"], "info", "非法 level 应归一为 info");
    assert_eq!(norm["source"], "other", "非法 source 应归一为 other");
    let norm_id = norm["id"].as_i64().unwrap();

    // 8. 批量删除上两步产生的记录（err_id + norm_id）
    let v = ctx
        .delete_json(&format!("/monitor/frontendError/{},{}", err_id, norm_id))
        .await;
    ctx.assert_ok(&v);

    // 9. 删除后详情 404（带 token 的原始请求，绕开 get_json 的 code==200 断言）
    let (status, body) = ctx
        .send_raw(auth_json_request(
            &ctx,
            Method::GET,
            &format!("/monitor/frontendError/{}", err_id),
            serde_json::Value::Null,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除后详情应 404，实际: {status} {body}"
    );

    // 10. 清空（过去时间范围，删 0 条，不污染其它数据）
    let v = ctx
        .delete_json("/monitor/frontendError/clean?beginTime=2000-01-01&endTime=2000-01-02")
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["affected"].as_i64(),
        Some(0),
        "过去范围清理应删 0 条，实际: {v}"
    );

    // 11. 未登录上报 → 401
    let (status, _body) = ctx
        .send_raw(anonymous_json_request(
            &ctx,
            Method::POST,
            "/monitor/frontendError/report",
            serde_json::json!({ "items": [{ "level": "error", "source": "vue" }] }),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "未登录上报应 401，实际: {status} {_body}"
    );
}

/// b132：遥测落库前必须脱敏（查询值遮蔽、凭据键丢弃、message/stack 同口径）。
///
/// 立案证据（开发库实测）：`page_url` 39,039 行带查询串、`userName=` 命中 2,112 行——
/// 列表页按用户名/手机号搜索时的一次 JS 错误就把用户输入持久化进管理端可查的遥测表。
/// 前端已脱敏，但客户端是用户可改的外部输入 ⇒ 这一条钉的是**服务端边界兜底**。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_frontend_error_telemetry_is_sanitized_on_ingest() {
    let ctx = TestContext::new().await;

    let v = ctx
        .post_json(
            "/monitor/frontendError/report",
            serde_json::json!({
                "items": [{
                    "level": "error",
                    "source": "api",
                    "name": "it_fe_pii_sanitize",
                    "message": "GET /system/user/list?phonenumber=13800000000 failed",
                    "stack": "at x (http://h/app.js?token=STACK_SECRET:1:1)",
                    "pageUrl": "http://localhost:8080/system/user?pageNum=1&userName=it_fe_pii&code=SECRET_CODE#frag",
                    "userAgent": "itest-ua"
                }]
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(v["data"]["reported"].as_i64(), Some(1), "上报应成功: {v}");

    let v = ctx
        .get_json("/monitor/frontendError/list?name=it_fe_pii_sanitize&pageSize=10")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "应查到 1 条脱敏记录，实际: {v}");
    let row = &rows[0];

    // 正向：路径保留、参数名保留（排障要知道是哪个页面、哪个参数）
    let page_url = row["pageUrl"].as_str().unwrap_or_default();
    assert_eq!(
        page_url, "http://localhost:8080/system/user?pageNum=***&userName=***",
        "pageUrl 应保留路径与参数名并遮蔽值，实际: {page_url}"
    );

    // 反向：任何原始值都不得残留（含凭据键、hash、搜索词）。
    // 只扫三个会承载外部输入的字段——`name` 是本用例的标记，必须原样保留。
    let whole = format!(
        "{}{}{}",
        page_url,
        row["message"].as_str().unwrap_or_default(),
        row["stack"].as_str().unwrap_or_default()
    );
    for leaked in [
        "it_fe_pii",
        "SECRET_CODE",
        "13800000000",
        "STACK_SECRET",
        "code=",
        "frag",
    ] {
        assert!(
            !whole.contains(leaked),
            "遥测记录仍残留原始值 {leaked}: {whole}"
        );
    }
    // 文本里的查询值同样遮蔽（保留键名，值换 ***）
    assert!(
        row["message"]
            .as_str()
            .unwrap_or_default()
            .contains("phonenumber=***"),
        "message 查询值应被遮蔽，实际: {}",
        row["message"]
    );
    assert!(
        row["stack"]
            .as_str()
            .unwrap_or_default()
            .contains("token=***"),
        "stack 查询值应被遮蔽，实际: {}",
        row["stack"]
    );
}

/// b271：保留期分档清理的**两条 DELETE 必须同事务**。
///
/// 改造前两次 `delete_older_than_sources` 各自提交：第二条失败时第一条已落库，
/// 函数却返回 Err——调度器看到一次失败，下轮重跑只补删其余，`(vitals, others)`
/// 计数与真实清理量不一致，且半次清理无法区分"本来就没有"与"已经删过"。
///
/// 判据用 SQLite 触发器在第二条 DELETE 上**真实制造失败**：若仍是两条独立事务，
/// vital 行会已被删掉（测试红）；同事务则整体回滚（vital 行仍在）。
/// 随后移除触发器重跑 ⇒ 两档都清干净且计数为 (1,1)，证明失败来自事务而不是判据坏死。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_clean_split_vital_is_atomic() {
    use crate::entity::sys_frontend_error;
    use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, PaginatorTrait, Set};

    let ctx = TestContext::new().await;
    let svc = &ctx.state.frontend_error_service;
    let old = crate::common::datetime::now_naive() - chrono::Duration::days(10);
    for (level, source, name) in [("info", "vital", "LCP"), ("error", "vue", "TypeError")] {
        sys_frontend_error::ActiveModel {
            tenant_id: Set(0),
            level: Set(level.to_string()),
            source: Set(source.to_string()),
            name: Set(Some(name.to_string())),
            create_time: Set(Some(old)),
            ..Default::default()
        }
        .insert(&ctx.state.db)
        .await
        .expect("插入前端异常行失败");
    }

    // 第二条 DELETE（source NOT IN ('vital')）真实失败
    ctx.state
        .db
        .execute_unprepared(
            "CREATE TRIGGER it_b271_abort_vue BEFORE DELETE ON sys_frontend_error \
             WHEN OLD.source = 'vue' BEGIN SELECT RAISE(ABORT, 'it_b271 boom'); END;",
        )
        .await
        .expect("创建触发器失败");

    let err = svc
        .clean_split_vital(0, 0, None)
        .await
        .expect_err("第二条 DELETE 失败时整轮必须报错");
    assert_eq!(err.code, 500, "数据库故障属内部错误");

    let remaining = sys_frontend_error::Entity::find()
        .count(&ctx.state.db)
        .await
        .expect("统计前端异常行失败");
    assert_eq!(
        remaining, 2,
        "第一条 DELETE 必须随事务回滚（vital 行不得在失败轮被删掉）"
    );

    // 移除故障注入 ⇒ 同一条判据必须真的能清干净，且两档计数各自正确
    ctx.state
        .db
        .execute_unprepared("DROP TRIGGER it_b271_abort_vue")
        .await
        .expect("删除触发器失败");
    let (vitals, others) = svc
        .clean_split_vital(0, 0, None)
        .await
        .expect("移除故障后清理必须成功");
    assert_eq!((vitals, others), (1, 1), "两档计数必须各自正确");
    assert_eq!(
        sys_frontend_error::Entity::find()
            .count(&ctx.state.db)
            .await
            .expect("统计失败"),
        0
    );
}

/// b338：统计窗口必须**显式跟随**列表的日期筛选，且来源分布与趋势线同窗。
///
/// 原实现的两个缺陷一起钉：① `days` 是前端常量 7，页面筛了 30 天统计还是 7 天；
/// ② `by_source` 不带时间条件（建库以来全量），与旁边的"N 天趋势"讲的是两个窗口——
/// 两个数字互相矛盾时，值班无法判断该信哪一个。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_stats_window_follows_explicit_range_and_by_source_uses_same_window() {
    use sea_orm::ConnectionTrait;

    let ctx = TestContext::new().await;
    // 窗口内 3 条（vue×2 + global×1），窗口外 1 条（用于证明 by_source 不再是全量）
    for (source, ts) in [
        ("vue", "2026-11-01 10:00:00"),
        ("vue", "2026-11-01 12:00:00"),
        ("global", "2026-11-02 09:30:00"),
        ("vue", "2026-10-01 08:00:00"),
    ] {
        ctx.state
            .db
            .execute_unprepared(&format!(
                "INSERT INTO sys_frontend_error (tenant_id, level, source, create_time) \
                 VALUES (0, 'error', '{source}', '{ts}')"
            ))
            .await
            .expect("插入前端错误行");
    }

    // b346：区间端点由**本地自然日**换算成 UTC 瞬时（与页面日期筛选的真实链路一致）——
    // 原先直接塞 UTC 字面量 00:00 / 23:59:59，在 +08 部署下它们的本地日分别是 11-01 与 11-03，
    // 按本地日折算会得到 3 天的日期轴（这正是"只改窗口不改折算"的另一半）。
    let begin = crate::common::datetime::local_day_start_utc(
        chrono::NaiveDate::from_ymd_opt(2026, 11, 1).expect("日期"),
    )
    .expect("本地日界");
    let end = crate::common::datetime::local_day_start_utc(
        chrono::NaiveDate::from_ymd_opt(2026, 11, 3).expect("日期"),
    )
    .expect("本地日界")
        - chrono::Duration::seconds(1);

    let vo = ctx
        .state
        .frontend_error_service
        .get_stats(7, Some((begin, end)), None, None)
        .await
        .expect("区间统计");
    let total: i64 = vo.by_source.iter().map(|s| s.count).sum();
    assert_eq!(
        total, 3,
        "来源分布必须只统计区间内（窗口外那条不得计入）: {vo:?}"
    );
    assert_eq!(
        vo.by_source
            .iter()
            .find(|s| s.source == "vue")
            .map(|s| s.count),
        Some(2),
        "vue 来源计数: {vo:?}"
    );
    assert_eq!(vo.daily.len(), 2, "日期轴必须覆盖区间内每一天: {vo:?}");
    assert_eq!(
        vo.daily.first().map(|d| d.date.as_str()),
        Some("2026-11-01"),
        "{vo:?}"
    );
    assert_eq!(
        vo.daily.last().map(|d| d.date.as_str()),
        Some("2026-11-02"),
        "{vo:?}"
    );

    // 非法区间（倒挂）⇒ 400，不得静默按天数算
    let err = ctx
        .state
        .frontend_error_service
        .get_stats(7, Some((end, begin)), None, None)
        .await
        .expect_err("倒挂区间必须拒");
    assert_eq!(err.code, 400, "{err:?}");

    // 未给区间 ⇒ 最近 7 天（含今天）
    let vo7 = ctx
        .state
        .frontend_error_service
        .get_stats(7, None, None, None)
        .await
        .expect("默认窗口");
    assert_eq!(vo7.daily.len(), 7, "默认窗口必须是 7 天: {vo7:?}");
    assert_eq!(
        vo7.daily.last().map(|d| d.date.clone()),
        Some(
            crate::common::datetime::today_local()
                .format("%Y-%m-%d")
                .to_string()
        ),
        "默认窗口必须包含今天"
    );
}
