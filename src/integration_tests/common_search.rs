// stepby-axum/src/integration_tests/common_search.rs
//! 全局搜索 + 数据库连接池监控链路集成测试：
//! - GET /monitor/db-pool：200 且字段齐全（dbKind 非空、poolSize/numIdle/busy/maxConn 数值）
//! - GET /common/global-search：命中已知记录（q=admin 命中 user 域）、
//!   q 过短空结果、limit 硬顶生效、title/url 非空
//!
//! 数据说明：
//! - 测试库使用 sqlite + 全量迁移种子（admin/admin123 用户必在），dbKind 断言为 "sqlite"；
//! - admin 是超管（`*:*:*`），global-search 逐域权限检查全域放行。

use super::TestContext;

/// GET /monitor/db-pool：200 且字段齐全。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_db_pool_endpoint() {
    let ctx = TestContext::new().await;

    let v = ctx.get_json("/monitor/db-pool").await;
    let data = v["data"].as_object().expect("data 应为对象，实际: {v}");

    // 测试隔离库为 sqlite，dbKind 必须真实反映方言且非空
    let db_kind = data["dbKind"]
        .as_str()
        .expect("dbKind 应为字符串，实际: {v}");
    assert!(!db_kind.is_empty(), "dbKind 不应为空，实际: {v}");
    assert_eq!(db_kind, "sqlite", "测试库为 sqlite，实际: {v}");

    // 数值字段齐全：poolSize / numIdle / busy / maxConn
    assert!(data["poolSize"].is_number(), "poolSize 应为数字，实际: {v}");
    assert!(data["numIdle"].is_number(), "numIdle 应为数字，实际: {v}");
    assert!(data["busy"].is_number(), "busy 应为数字，实际: {v}");
    assert!(data["maxConn"].is_number(), "maxConn 应为数字，实际: {v}");
    assert!(
        data["maxConn"].as_u64().unwrap_or(0) > 0,
        "maxConn 应大于 0（来自 settings.database.max_connections），实际: {v}"
    );
    // 语义一致性：busy = poolSize - numIdle（下溢保护为 0）
    let pool_size = data["poolSize"].as_u64().unwrap_or(0);
    let num_idle = data["numIdle"].as_u64().unwrap_or(0);
    let busy = data["busy"].as_u64().unwrap_or(0);
    assert_eq!(
        busy,
        pool_size.saturating_sub(num_idle),
        "busy 应等于 poolSize - numIdle，实际: {v}"
    );
}

/// GET /common/global-search：命中已知记录 + 过短空结果 + limit 生效 + title/url 非空。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_global_search_chain() {
    let ctx = TestContext::new().await;

    // 1. 命中已知记录：q=admin 应命中 user 域的 admin 用户（前缀命中排前）
    let v = ctx.get_json("/common/global-search?q=admin").await;
    let items = v["data"].as_array().expect("data 应为数组，实际: {v}");
    assert!(
        !items.is_empty(),
        "q=admin 应至少命中 admin 用户，实际: {v}"
    );
    let user_hit = items
        .iter()
        .find(|i| i["type"] == "user")
        .expect("q=admin 应命中 user 域，实际: {v}");
    assert_eq!(
        user_hit["title"].as_str(),
        Some("admin"),
        "应命中 admin 用户名，实际: {v}"
    );

    // 2. 全部结果字段契约：type/id/title/url 齐全且 title/url 非空
    for item in items {
        assert!(
            !item["title"].as_str().unwrap_or("").is_empty(),
            "title 不应为空，实际: {item}"
        );
        assert!(
            !item["url"].as_str().unwrap_or("").is_empty(),
            "url 不应为空，实际: {item}"
        );
        assert!(
            item["url"].as_str().unwrap_or("").starts_with('/'),
            "url 应为前端路由路径（/ 开头），实际: {item}"
        );
        assert!(item["id"].is_i64(), "id 应为整数，实际: {item}");
    }

    // 3. q 过短（1 字符）→ 空结果（不打 DB）
    let v = ctx.get_json("/common/global-search?q=a").await;
    let items = v["data"].as_array().expect("data 应为数组，实际: {v}");
    assert!(items.is_empty(), "q 长度不足 2 字符应返回空结果，实际: {v}");

    // 4. limit 硬顶生效：limit=1 时总条数不超过 1
    let v = ctx.get_json("/common/global-search?q=admin&limit=1").await;
    let items = v["data"].as_array().expect("data 应为数组，实际: {v}");
    assert!(items.len() <= 1, "limit=1 时总条数应不超过 1，实际: {v}");
    assert!(
        !items.is_empty(),
        "q=admin&limit=1 仍应命中至少 1 条，实际: {v}"
    );

    // 5. limit 缺省默认 10 且不超过 20：limit=100 超额请求被钳制
    let v = ctx
        .get_json("/common/global-search?q=admin&limit=100")
        .await;
    let items = v["data"].as_array().expect("data 应为数组，实际: {v}");
    assert!(items.len() <= 20, "limit 硬顶 20，实际: {v}");
}

/// b271：配置域的搜索可见面必须等于**配置列表的生效视图**。
///
/// 改造前 `search_config` 对租户只查 `tenant_id = tid`：平台下放行
/// （`visible_to_tenant='1'`）在 `/system/config/list` 里看得见、在全局搜索里搜不到；
/// 同 key 还可能出现租户行/平台行两份。本用例判四件事：
/// - 本租户行命中；
/// - 平台 `visible_to_tenant='1'` 行命中（改造前必漏）；
/// - 平台 `visible_to_tenant='0'` 行**不得**命中（不能借搜索绕过可见性）；
/// - 同 key 的平台行被租户行覆盖，结果里只出现租户那一份。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_global_search_config_matches_effective_view() {
    use crate::entity::sys_config;
    use crate::service::global_search_service::{SearchDomain, global_search};
    use sea_orm::{ActiveModelTrait, Set};

    const TID: i64 = 9095;
    let ctx = TestContext::new().await;

    let now = crate::common::datetime::now_naive();
    let mk = |tid: i64, key: &str, name: &str, visible: &str| sys_config::ActiveModel {
        tenant_id: Set(tid),
        config_key: Set(key.to_string()),
        config_name: Set(Some(name.to_string())),
        config_value: Set(Some("1".to_string())),
        visible_to_tenant: Set(Some(visible.to_string())),
        create_time: Set(Some(now)),
        update_time: Set(Some(now)),
        ..Default::default()
    };
    let tenant_row = mk(TID, "it_b271_tenant_key", "租户自有配置", "0")
        .insert(&ctx.state.db)
        .await
        .expect("插入租户配置失败");
    mk(0, "it_b271_visible_key", "平台下放配置", "1")
        .insert(&ctx.state.db)
        .await
        .expect("插入平台可见配置失败");
    mk(0, "it_b271_hidden_key", "平台私有配置", "0")
        .insert(&ctx.state.db)
        .await
        .expect("插入平台私有配置失败");
    // 同 key：平台行 + 租户行，租户行必须覆盖平台行
    mk(0, "it_b271_shared_key", "平台同名配置", "1")
        .insert(&ctx.state.db)
        .await
        .expect("插入平台同名配置失败");
    let shared_tenant = mk(TID, "it_b271_shared_key", "租户同名配置", "0")
        .insert(&ctx.state.db)
        .await
        .expect("插入租户同名配置失败");
    // b711：同 key 被租户覆盖后，平台旧名不得再被搜出来（覆盖判据取本租户全部 key，
    // 不能只看本次命中的 own 行）。
    mk(0, "it_b711_shadow_key", "b711 独有平台旧名", "1")
        .insert(&ctx.state.db)
        .await
        .expect("插入平台被覆盖旧名配置失败");
    mk(TID, "it_b711_shadow_key", "b711 租户新显示名", "0")
        .insert(&ctx.state.db)
        .await
        .expect("插入租户覆盖配置失败");

    let shadowed = global_search(
        &ctx.state.db,
        &[SearchDomain::Config],
        Some(TID),
        "独有平台旧名",
    )
    .await
    .expect("被覆盖旧名搜索失败");
    assert!(
        shadowed.is_empty(),
        "被租户覆盖的平台旧名不得出现在租户搜索结果，实际: {:?}",
        shadowed
            .iter()
            .map(|i| i.title.as_str())
            .collect::<Vec<_>>()
    );

    let items = global_search(&ctx.state.db, &[SearchDomain::Config], Some(TID), "it_b271")
        .await
        .expect("配置域搜索失败");

    let keys: Vec<&str> = items.iter().map(|i| i.title.as_str()).collect();
    assert!(
        keys.contains(&"it_b271_tenant_key"),
        "本租户配置必须命中，实际: {keys:?}"
    );
    assert!(
        keys.contains(&"it_b271_visible_key"),
        "平台下放（visible_to_tenant=1）配置必须命中——列表里有、搜不到正是本项缺陷，实际: {keys:?}"
    );
    assert!(
        !keys.contains(&"it_b271_hidden_key"),
        "平台私有（visible_to_tenant=0）配置不得被搜索绕过可见性，实际: {keys:?}"
    );
    let shared: Vec<&crate::service::global_search_service::GlobalSearchItem> = items
        .iter()
        .filter(|i| i.title == "it_b271_shared_key")
        .collect();
    assert_eq!(shared.len(), 1, "同 key 只能出现一份（租户行覆盖平台行）");
    assert_eq!(
        shared[0].id, shared_tenant.config_id,
        "同 key 必须保留租户行而不是平台行"
    );

    // 反向对照：平台操作者（None）仍看全量——平台私有行必须出现，
    // 证明上一条的"不命中"来自租户可见性判据，不是这行根本没写进去。
    let platform_items = global_search(&ctx.state.db, &[SearchDomain::Config], None, "it_b271")
        .await
        .expect("平台配置域搜索失败");
    let platform_keys: Vec<&str> = platform_items.iter().map(|i| i.title.as_str()).collect();
    assert!(
        platform_keys.contains(&"it_b271_hidden_key"),
        "平台操作者必须能看到平台私有配置，实际: {platform_keys:?}"
    );
    assert!(
        platform_keys.contains(&"it_b271_tenant_key"),
        "平台操作者看全量（含租户行，与既有 tenant_scope=None 口径一致），实际: {platform_keys:?}"
    );
    let _ = tenant_row;
}

/// b320 PAT 读侧收口：超管属主的 PAT 不得借 global-search 检索 scope 之外的域。
/// 旧实现 has_perm 只查用户权限串（超管 `*:*:*` 全域放行），本用例对旧实现可证伪：
/// scope 为空 ⇒ 逐域判定全部拒绝 ⇒ 空结果（而非超管属主带来的全域命中）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_global_search_pat_scope_limits_domains() {
    let ctx = TestContext::new().await;
    let pat = super::pat_token_for(&ctx, "1", &[]);
    let (status, v) = ctx
        .send_raw_with_token(
            axum::http::Method::GET,
            "/common/global-search?q=admin",
            &pat,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "仅登录路径应 200: {v}");
    let items = v["data"].as_array().expect("data 应为数组");
    assert!(
        items.is_empty(),
        "空 scope 的 PAT 不得借超管属主检索任何域，实际: {v}"
    );

    // 正向对照：同查询、JWT 超管会话 → 非空（证明"空"来自 PAT scope 判定而非无数据）
    let jwt = ctx.get_json("/common/global-search?q=admin").await;
    assert!(
        !jwt["data"].as_array().expect("data 数组").is_empty(),
        "JWT 超管仍应命中 admin 用户，实际: {jwt}"
    );

    // 半开对照：scope 只含 user 域 ⇒ 命中项全部落在 user 域（域收敛而非全开）
    let pat_user = super::pat_token_for(&ctx, "1", &["system:user:list"]);
    let (status, v) = ctx
        .send_raw_with_token(
            axum::http::Method::GET,
            "/common/global-search?q=admin",
            &pat_user,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{v}");
    let items = v["data"].as_array().expect("data 应为数组");
    assert!(
        items.iter().all(|i| i["type"] == "user"),
        "scope 仅 user 的 PAT 命中项必须全部是 user 域，实际: {v}"
    );
}
