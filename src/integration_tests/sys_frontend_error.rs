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

/// 构造间隔统计参数（b707：用完整过滤结构体，避免长位置参数表）。
fn stats_params(
    days: i64,
    range: Option<(chrono::NaiveDateTime, chrono::NaiveDateTime)>,
    source: Option<&str>,
    exclude_source: Option<&str>,
) -> crate::service::sys_frontend_error_service::FrontendErrorStatsParams {
    crate::service::sys_frontend_error_service::FrontendErrorStatsParams {
        days,
        range,
        source: source.map(str::to_string),
        exclude_source: exclude_source.map(str::to_string),
        ..Default::default()
    }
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
    // ActiveModelBehavior 插入时会把 create_time 归一为当前时刻（只追加日志的兜底），
    // 因此这里必须再把两份样本回拨到 10 天前，才能真正构造"超过保留期"的清理输入。
    ctx.state
        .db
        .execute_unprepared(&format!(
            "UPDATE sys_frontend_error SET create_time = '{}'",
            old.format("%Y-%m-%d %H:%M:%S")
        ))
        .await
        .expect("回拨前端异常样本时间失败");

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
        .clean_split_vital(1, 1, None)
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
        .clean_split_vital(1, 1, None)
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
        .get_stats(stats_params(7, Some((begin, end)), None, None), None)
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
        .get_stats(stats_params(7, Some((end, begin)), None, None), None)
        .await
        .expect_err("倒挂区间必须拒");
    assert_eq!(err.code, 400, "{err:?}");

    // 未给区间 ⇒ 最近 7 天（含今天）
    let vo7 = ctx
        .state
        .frontend_error_service
        .get_stats(stats_params(7, None, None, None), None)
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

/// b457：`source` 与 `excludeSource` 的冲突必须在**真实查询**上表现为"包含优先"，
/// 且统计与列表吃同一份裁决。
///
/// 立案（真机取证）：`source=vital&excludeSource=vital` ⇒ `total=0`，而表里 6920 行
/// 全是 vital。两个谓词相与成空集，界面把它显示成「暂无数据」——用户在下拉里选了
/// vital 却看到空白，会以为"这个来源没有数据"。
///
/// 为什么这条必须走**集成测试**而不是纯函数单测：纯函数只能证明
/// `SourceScope::resolve` 的返回值对不对，证不了"仓储真的按这个返回值构造谓词"。
/// 本轮变异实测：M1（两个谓词相与）/ M2（统计不认 source）都是**仓储/SQL 层**的改动，
/// 纯函数判据对它们完全无感（判据选错了测量对象 = 假绿）。
#[tokio::test]
async fn it_source_include_wins_over_exclude_on_real_queries() {
    use sea_orm::ConnectionTrait;

    let ctx = TestContext::new().await;
    // 4 条 vital（采样）+ 2 条 vue（真异常）
    for (source, level) in [
        ("vital", "info"),
        ("vital", "info"),
        ("vital", "info"),
        ("vital", "info"),
        ("vue", "error"),
        ("vue", "error"),
    ] {
        ctx.state
            .db
            .execute_unprepared(&format!(
                "INSERT INTO sys_frontend_error (tenant_id, level, source, create_time) \
                 VALUES (0, '{level}', '{source}', '2026-11-01 10:00:00')"
            ))
            .await
            .expect("插入前端错误行");
    }

    let svc = &ctx.state.frontend_error_service;

    // ---- ① 列表：冲突时返回数据（包含优先）----
    let q = |source: Option<&str>, exclude: Option<&str>| {
        crate::service::sys_frontend_error_service::FrontendErrorQueryDto {
            page_num: 1,
            page_size: 100,
            order_by_column: None,
            is_asc: None,
            level: None,
            source: source.map(str::to_string),
            exclude_source: exclude.map(str::to_string),
            name: None,
            device_type: None,
            begin_time: None,
            end_time: None,
            tenant_id: None,
        }
    };

    let (rows_both, total_both) = svc
        .get_page(q(Some("vital"), Some("vital")), None)
        .await
        .expect("冲突参数查询");
    assert_eq!(
        total_both, 4,
        "`source=vital&excludeSource=vital` 必须返回 4 条 vital（改造前是 0 —— 两个谓词相与成空集，\
         界面显示「暂无数据」而数据明明存在）"
    );
    assert!(
        rows_both.iter().all(|r| r.source == "vital"),
        "冲突时只能返回 vital"
    );

    // ---- ② 反向控制组：只给 exclude 时必须真排除（b450 的默认排除不能被改回去）----
    let (_, total_excl) = svc
        .get_page(q(None, Some("vital")), None)
        .await
        .expect("排除查询");
    assert_eq!(
        total_excl, 2,
        "只给 excludeSource=vital 时必须排除 4 条采样、只剩 2 条 vue"
    );

    // ---- ③ 统计：必须认 source（b450 只修了 excludeSource，漏了这一半）----
    let vo = svc
        .get_stats(
            stats_params(365 * 4, None, Some("vital"), Some("vital")),
            None,
        )
        .await
        .expect("统计（冲突参数）");
    assert_eq!(
        vo.by_source.len(),
        1,
        "统计带 source 时分布只能有一个来源（改造前统计完全不认 source，会画出全量分布）: {vo:?}"
    );
    assert_eq!(vo.by_source[0].source, "vital");
    assert_eq!(
        vo.by_source[0].count, 4,
        "统计计数必须与列表同口径（都是 4 条 vital）: {vo:?}"
    );
    let daily_total: i64 = vo.daily.iter().map(|d| d.count).sum();
    assert_eq!(
        daily_total, 4,
        "趋势线也必须跟随 source 筛选（否则同一张卡片上两条曲线口径不同）: {vo:?}"
    );

    // ---- ④ 反向控制组：统计不带 source 时必须是多来源 ----
    let vo_all = svc
        .get_stats(stats_params(365 * 4, None, None, None), None)
        .await
        .expect("统计（无筛选）");
    let sources: Vec<&str> = vo_all.by_source.iter().map(|s| s.source.as_str()).collect();
    assert!(
        sources.contains(&"vital") && sources.contains(&"vue"),
        "不带 source 时必须列出全部来源（否则 ③ 的断言可能恒真）: {sources:?}"
    );
}

/// b707：统计必须跟随列表的**全部**筛选维度（租户 / 级别 / 设备类型 / 错误名），
/// 且租户可见范围与显式 `tenantId` 仍按相与收敛（租户操作者不能借统计越权探测）。
///
/// 立案：统计此前只认时间 + 来源 + `tenant_scope`；平台管理员在页面上选中某租户、
/// 某级别或某设备后，列表已收窄而统计卡片仍按全量口径画图 —— 同屏两套数字。
/// 这里在真实数据库/真实 SQL 上对账 `list.total == Σ stats.by_source == Σ stats.daily`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_stats_follow_every_list_filter_and_tenant_scope() {
    use crate::service::sys_frontend_error_service::{
        FrontendErrorQueryDto, FrontendErrorStatsParams,
    };
    use sea_orm::ConnectionTrait;

    let ctx = TestContext::new().await;
    // tenant=1：vue/error/mobile/含字面 % (x1)、vue/error/mobile/50X（LIKE 转义对照组）、
    //            vue/warning/desktop（级别+设备对照组）、global/error/mobile 但窗口外；
    // tenant=2：vue/error/mobile/含字面 %（显式租户筛选对照组）。
    for (tenant, level, source, name, device, ts) in [
        (
            1,
            "error",
            "vue",
            "it_707_50%_boom",
            "mobile",
            "2026-06-01 06:00:00",
        ),
        (
            1,
            "error",
            "vue",
            "it_707_50X_boom",
            "mobile",
            "2026-06-01 06:05:00",
        ),
        (
            1,
            "warning",
            "vue",
            "it_707_50%_boom",
            "desktop",
            "2026-06-01 06:10:00",
        ),
        (
            1,
            "error",
            "global",
            "it_707_50%_boom",
            "mobile",
            "2026-05-31 06:00:00",
        ),
        (
            2,
            "error",
            "vue",
            "it_707_50%_boom",
            "mobile",
            "2026-06-01 06:20:00",
        ),
    ] {
        ctx.state
            .db
            .execute_unprepared(&format!(
                "INSERT INTO sys_frontend_error \
                 (tenant_id, level, source, name, device_type, create_time) \
                 VALUES ({tenant}, '{level}', '{source}', '{name}', '{device}', '{ts}')"
            ))
            .await
            .expect("插入前端错误行");
    }

    let svc = &ctx.state.frontend_error_service;
    let list_and_stats = |tenant_id: Option<i64>, tenant_scope: Option<i64>| {
        let svc = svc.clone();
        async move {
            let dto = FrontendErrorQueryDto {
                page_num: 1,
                page_size: 100,
                order_by_column: None,
                is_asc: None,
                level: Some("error".to_string()),
                source: None,
                exclude_source: None,
                name: Some("it_707_50%".to_string()),
                device_type: Some("mobile".to_string()),
                begin_time: Some("2026-06-01 00:00:00".to_string()),
                end_time: Some("2026-06-01 23:59:59".to_string()),
                tenant_id,
            };
            let (_, total) = svc.get_page(dto, tenant_scope).await.expect("列表查询");
            let stats = svc
                .get_stats(
                    FrontendErrorStatsParams {
                        days: 7,
                        range: Some((
                            chrono::NaiveDate::from_ymd_opt(2026, 6, 1)
                                .expect("日期")
                                .and_hms_opt(0, 0, 0)
                                .expect("时刻"),
                            chrono::NaiveDate::from_ymd_opt(2026, 6, 1)
                                .expect("日期")
                                .and_hms_opt(23, 59, 59)
                                .expect("时刻"),
                        )),
                        level: Some("error".to_string()),
                        source: None,
                        exclude_source: None,
                        name: Some("it_707_50%".to_string()),
                        device_type: Some("mobile".to_string()),
                        tenant_id,
                    },
                    tenant_scope,
                )
                .await
                .expect("统计查询");
            let stats_total: i64 = stats.by_source.iter().map(|s| s.count).sum();
            let daily_total: i64 = stats.daily.iter().map(|d| d.count).sum();
            (total, stats_total, daily_total, stats)
        }
    };

    // ① 无租户筛选：命中 tenant1 + tenant2 两条（window 内、error、mobile、含字面 %）
    let (list, by_src, daily, stats) = list_and_stats(None, None).await;
    assert_eq!(
        (list, by_src, daily),
        (2, 2, 2),
        "三处口径必须一致: {stats:?}"
    );
    assert_eq!(
        stats
            .by_source
            .iter()
            .find(|s| s.source == "vue")
            .map(|s| s.count),
        Some(2),
        "LIKE 必须把 % 当字面量（50X 对照组不得计入）: {stats:?}"
    );

    // ② 显式按租户筛选：平台只看 tenant=1 ⇒ 列表与统计都只剩 1 条
    let (list, by_src, daily, _) = list_and_stats(Some(1), None).await;
    assert_eq!(
        (list, by_src, daily),
        (1, 1, 1),
        "显式租户筛选必须同时收窄列表与统计"
    );

    // ③ 租户操作者（scope=1）手工传 tenantId=2 ⇒ 视图与统计都为空，不能越权探测他租户
    let (list, by_src, daily, stats) = list_and_stats(Some(2), Some(1)).await;
    assert_eq!(
        (list, by_src, daily),
        (0, 0, 0),
        "跨租户筛选必须相与为空集: {stats:?}"
    );
    assert!(
        stats.daily.iter().all(|d| d.count == 0),
        "趋势也必须为零: {stats:?}"
    );

    // ④ HTTP 端到端：查询参数必须真的被 handler 接收并下发到同一过滤链
    let v = ctx
        .get_json(
            "/monitor/frontendError/stats?level=error&deviceType=mobile&name=it_707_50%25&tenantId=1\
             &beginTime=2026-06-01%2000:00:00&endTime=2026-06-01%2023:59:59",
        )
        .await;
    ctx.assert_ok(&v);
    let data = &v["data"];
    let http_by_source: i64 = data["bySource"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["count"].as_i64()).sum())
        .unwrap_or(-1);
    let http_daily: i64 = data["daily"]
        .as_array()
        .map(|a| a.iter().filter_map(|d| d["count"].as_i64()).sum())
        .unwrap_or(-1);
    assert_eq!(
        (http_by_source, http_daily),
        (1, 1),
        "HTTP 统计必须按 tenantId/level/deviceType/name 收窄到 1 条: {v}"
    );
}
