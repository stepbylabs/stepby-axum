//! b223：租户数据集的**行级作用域**（解 b217/b219/b220 挂账的 P1 跨租读）。
//!
//! 威胁面：`report_dataset.sql_template` 是设计器作者写的任意 SELECT，租户作者建的数据集
//! 以该租户身份执行；模板不含租户谓词时 `SELECT user_name, password FROM sys_user`
//! 会把**所有租户**的行返回给租户。判据与实现见 `common::dataset_scope`。
//!
//! 本文件与 `report_dataset.rs` 分开：那边是"数据集功能链"，这边只钉**作用域判据**，
//! 便于按"安全面"单独跑（`cargo test --lib integration_tests::report_dataset_scope`）。
//!
//! **为什么用"平台操作者 + 租户归属行"驱动**：`ensure_designer_write` 对租户操作者还要过
//! 能力位（`report.designer` 需 full），而平台层能力位是**进程级 OnceLock**（首个
//! `TestContext` 注入即定型，并行测试下不可按用例翻档——`initialize::helpers` 的
//! `init_platform_features` 只保留首次）。作用域判据的输入是**行归属租户**
//! （`report_dataset.tenant_id`），与"谁来点"无关；平台操作者代管租户数据集走的正是同一条
//! `enforce` 调用。租户侧的 403 能力位闸门由
//! `flow_definition.rs::test_report_designer_tenant_gating` 单独钉住，两者互补。

use super::TestContext;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use crate::service::report_dataset_service::{
    DatasetPreviewDto, DatasetUpsertDto, ReportDatasetService,
};

const TENANT: i64 = 9053;

fn upsert(code: &str, sql: &str) -> DatasetUpsertDto {
    upsert_with(code, sql, None)
}

/// b224 起：模板里的占位符必须在 `params_schema` 声明（否则界面上没有输入框可填），
/// 所以带 `:param` 的用例要多带一份 schema
fn upsert_with(code: &str, sql: &str, schema: Option<serde_json::Value>) -> DatasetUpsertDto {
    DatasetUpsertDto {
        dataset_id: None,
        dataset_code: code.to_string(),
        dataset_name: "b223".to_string(),
        sql_template: sql.to_string(),
        params_schema: schema,
        status: None,
        remark: None,
    }
}

fn code_schema() -> Option<serde_json::Value> {
    Some(serde_json::json!([{ "name": "code", "type": "string", "required": true }]))
}

/// 直接落一行**租户归属**的数据集（不走保存侧）——既用于构造"存量模板"，
/// 也用于把"保存侧会拒绝的形态"喂给执行侧以证明兜底面真的在。
async fn insert_tenant_dataset(ctx: &TestContext, code: &str, sql: &str) -> i64 {
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO report_dataset (tenant_id, dataset_code, dataset_name, sql_template, status, del_flag) \
             VALUES (?, ?, ?, ?, '0', '0')",
            [
                TENANT.into(),
                code.into(),
                format!("b223-{code}").into(),
                sql.into(),
            ],
        ))
        .await
        .expect("插入租户数据集失败");
    ctx.state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT dataset_id FROM report_dataset WHERE tenant_id = ? AND dataset_code = ?",
            [TENANT.into(), code.into()],
        ))
        .await
        .expect("回查租户数据集失败")
        .expect("租户数据集应存在")
        .try_get("", "dataset_id")
        .expect("dataset_id 应为整数")
}

/// b223 主判据：租户数据集的行级作用域。
///
/// 判据十段（四组判据 + 存量兜底 + 多表 + 聚合 + LIMIT + 列名探针 + 视图/缺表）：
/// 1. 平台数据集（tenant_id=0）无谓词可建可跑，且**看得见全部租户**的行
///    （b183/b186/b206 的跨租统计能力不得被这次收口误伤）；
/// 2. 租户归属行无谓词 ⇒ 保存侧（`edit_dataset`）400 点名 `tenant_id`；
/// 3. 租户归属行无谓词 ⇒ **执行侧**（`preview_dataset`）400（绕过保存侧的存量模板兜底）；
/// 4. 带 `tenant_id = :__scope_tid` ⇒ 只回本租行；
/// 5. 客户端同名传值（`__scope_tid = 9054`）被服务端覆盖 ⇒ 仍只回本租行；
/// 6. 字面量伪作用域（`tenant_id = 9054`）⇒ 400（写死别人的租户等于不设防）；
/// 7. 两表 JOIN 各自带谓词 ⇒ 200（多表链路不被误杀）；
/// 8. 聚合 `COUNT(*)` ⇒ 200 且列名取别名（b223 放行函数括号后的能力面）；
/// 9. 模板自带 `LIMIT` ⇒ 400（否则试跑拼成 `LIMIT 5 LIMIT 100` 永久 500）；
/// 10. 参数化 `SELECT *` ⇒ 列名走真实探针而非 `col1`；
/// 11. 视图：带 `tenant_id` 列按普通关系要求过滤，不带则 fail-closed；表名写错 ⇒ 400 而非 500。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b223_tenant_dataset_row_scope() {
    let ctx = TestContext::new().await;
    let svc = ReportDatasetService::new(ctx.state.db.clone(), ctx.state.store.clone());
    let preview = |id: i64, params: serde_json::Value, tid: i64| {
        let svc = svc.clone();
        async move {
            svc.preview_dataset(
                DatasetPreviewDto {
                    dataset_id: id,
                    params: serde_json::from_value(params).expect("params 应为对象"),
                },
                tid,
            )
            .await
        }
    };

    // 探针面：三个租户各一行同 code 的数据集行（唯一键含 tenant_id，同 code 可共存）
    // —— 这样"只回本租行"与"看得见全部行"能用同一个 code 直接对照。
    let probe_code = "it_b223_probe";
    for tid in [0_i64, TENANT, 9054] {
        ctx.state
            .db
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO report_dataset (tenant_id, dataset_code, dataset_name, sql_template, status, del_flag) \
                 VALUES (?, ?, ?, 'SELECT 1', '0', '0')",
                [tid.into(), probe_code.into(), format!("probe-{tid}").into()],
            ))
            .await
            .expect("插入探针行失败");
    }

    // ---- 1) 平台数据集无谓词：可建可跑，且跨租可见 ----
    let plat = svc
        .add_dataset(
            upsert_with(
                "it_b223_platform",
                "SELECT dataset_code, tenant_id FROM report_dataset WHERE dataset_code = :code",
                code_schema(),
            ),
            "tester",
            0,
        )
        .await
        .expect("平台数据集无谓词必须可建（跨租统计能力保留）");
    let pv = preview(
        plat.dataset_id,
        serde_json::json!({ "code": probe_code }),
        0,
    )
    .await
    .expect("平台数据集无谓词必须可试跑");
    assert_eq!(
        pv.rows.len(),
        3,
        "平台数据集必须看得见全部三个租户的探针行，实际: {:?}",
        pv.rows
    );

    // ---- 2) 租户归属行无谓词：保存侧（代管编辑）400 ----
    let unscoped_id = insert_tenant_dataset(
        &ctx,
        "it_b223_unscoped",
        "SELECT dataset_code FROM report_dataset WHERE dataset_code = :code",
    )
    .await;
    let err = svc
        .edit_dataset(
            DatasetUpsertDto {
                dataset_id: Some(unscoped_id),
                dataset_code: "it_b223_unscoped".to_string(),
                dataset_name: "b223-edit".to_string(),
                sql_template: "SELECT dataset_code FROM report_dataset WHERE dataset_code = :code"
                    .to_string(),
                params_schema: None,
                status: None,
                remark: None,
            },
            "tester",
            0,
        )
        .await
        .expect_err("租户归属行缺 tenant_id 过滤，保存侧必须拒");
    assert_eq!(err.code, 400, "应为 400 fail-closed: {err:?}");
    assert!(
        format!("{err:?}").contains("tenant_id"),
        "错误必须点名缺的租户谓词: {err:?}"
    );

    // ---- 3) 同一条存量行：执行侧同样 400（保存侧不是唯一防线）----
    let err = preview(unscoped_id, serde_json::json!({ "code": probe_code }), 0)
        .await
        .expect_err("执行侧必须拦住无谓词的租户数据集");
    assert_eq!(err.code, 400, "{err:?}");

    // ---- 4) 带 scope：只回本租行 ----
    let scoped_id = insert_tenant_dataset(
        &ctx,
        "it_b223_scoped",
        "SELECT dataset_code, tenant_id FROM report_dataset WHERE tenant_id = :__scope_tid",
    )
    .await;
    let pv = preview(scoped_id, serde_json::json!({}), 0)
        .await
        .expect("带 scope 的租户数据集应可试跑");
    assert!(!pv.rows.is_empty(), "本租有行，不该返回空集: {:?}", pv.rows);
    assert!(
        pv.rows
            .iter()
            .all(|r| r["tenant_id"].as_i64() == Some(TENANT)),
        "每一行的 tenant_id 都必须是本租 {TENANT}（他租行一律不可见），实际: {:?}",
        pv.rows
    );

    // ---- 5) 客户端伪造作用域值：服务端覆盖 ----
    let pv = preview(scoped_id, serde_json::json!({ "__scope_tid": 9054 }), 0)
        .await
        .expect("客户端多传保留参数不应报错");
    assert!(
        !pv.rows.is_empty()
            && pv
                .rows
                .iter()
                .all(|r| r["tenant_id"].as_i64() == Some(TENANT)),
        "客户端传 __scope_tid=9054 必须被服务端覆盖（否则等于把作用域交给调用方），实际: {:?}",
        pv.rows
    );

    // ---- 6) 字面量伪作用域：400 ----
    let literal_id = insert_tenant_dataset(
        &ctx,
        "it_b223_literal",
        "SELECT dataset_code FROM report_dataset WHERE tenant_id = 9054",
    )
    .await;
    let err = preview(literal_id, serde_json::json!({}), 0)
        .await
        .expect_err("写死他人 tenant_id 字面量必须被拒");
    assert_eq!(err.code, 400, "{err:?}");

    // ---- 7) 两表 JOIN：各自带谓词 ⇒ 200 ----
    let joined_id = insert_tenant_dataset(
        &ctx,
        "it_b223_join",
        "SELECT d.dataset_code, b.dashboard_code FROM report_dataset d \
         JOIN report_dashboard b ON d.tenant_id = b.tenant_id \
         WHERE d.tenant_id = :__scope_tid AND b.tenant_id = :__scope_tid",
    )
    .await;
    preview(joined_id, serde_json::json!({}), 0)
        .await
        .expect("两表 JOIN 应可试跑");

    // ---- 8) 聚合：函数括号放行（b223 能力面），列名取别名 ----
    let agg_id = insert_tenant_dataset(
        &ctx,
        "it_b223_agg",
        "SELECT COUNT(*) AS cnt FROM report_dataset WHERE tenant_id = :__scope_tid",
    )
    .await;
    let pv = preview(agg_id, serde_json::json!({}), 0)
        .await
        .expect("聚合模板应可试跑");
    assert_eq!(
        pv.columns,
        vec!["cnt".to_string()],
        "列名取别名: {:?}",
        pv.columns
    );
    assert_eq!(pv.rows.len(), 1, "聚合恒返回一行");

    // ---- 9) 自带 LIMIT：保存侧 400 ----
    let err = svc
        .add_dataset(
            upsert(
                "it_b223_limit",
                "SELECT dataset_id FROM report_dataset LIMIT 5",
            ),
            "tester",
            0,
        )
        .await
        .expect_err("模板自带 LIMIT 必须被拒");
    assert_eq!(err.code, 400, "{err:?}");

    // ---- 10) 参数化 `SELECT *`：列名走真实探针 ----
    let star = svc
        .add_dataset(
            upsert_with(
                "it_b223_star",
                "SELECT * FROM report_dataset WHERE dataset_code = :code",
                code_schema(),
            ),
            "tester",
            0,
        )
        .await
        .expect("参数化 SELECT * 应可建");
    let pv = preview(
        star.dataset_id,
        serde_json::json!({ "code": probe_code }),
        0,
    )
    .await
    .expect("参数化 SELECT * 应可试跑");
    assert!(
        pv.columns.iter().any(|c| c == "dataset_id"),
        "参数化模板也必须取到真实列名（此前探针带参数必然失败 ⇒ 退化成 col1），实际: {:?}",
        pv.columns
    );

    // ---- 11a) 视图不带 tenant_id 列：fail-closed ----
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE VIEW it_b223_v_no_tid AS SELECT dataset_code FROM report_dataset".to_string(),
        ))
        .await
        .expect("建视图失败");
    let v_id = insert_tenant_dataset(
        &ctx,
        "it_b223_view_no_tid",
        "SELECT dataset_code FROM it_b223_v_no_tid WHERE tenant_id = :__scope_tid",
    )
    .await;
    let err = preview(v_id, serde_json::json!({}), 0)
        .await
        .expect_err("不含 tenant_id 列的视图必须 fail-closed");
    assert_eq!(err.code, 400, "{err:?}");
    assert!(
        format!("{err:?}").contains("视图"),
        "错误文案应点名视图: {err:?}"
    );

    // ---- 11b) 视图带 tenant_id 列：按普通关系要求过滤（可跑通）----
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE VIEW it_b223_v_tid AS SELECT dataset_code, tenant_id FROM report_dataset"
                .to_string(),
        ))
        .await
        .expect("建视图失败");
    let v2_id = insert_tenant_dataset(
        &ctx,
        "it_b223_view_tid",
        "SELECT dataset_code, tenant_id FROM it_b223_v_tid WHERE tenant_id = :__scope_tid",
    )
    .await;
    let pv = preview(v2_id, serde_json::json!({}), 0)
        .await
        .expect("带 tenant_id 列的视图应可试跑");
    assert!(
        !pv.rows.is_empty()
            && pv
                .rows
                .iter()
                .all(|r| r["tenant_id"].as_i64() == Some(TENANT)),
        "视图也必须只回本租行: {:?}",
        pv.rows
    );

    // ---- 11c) 表名写错：400（此前是执行期 500「数据库操作失败」）----
    let typo_id = insert_tenant_dataset(
        &ctx,
        "it_b223_typo",
        "SELECT user_id FROM sys_usre WHERE tenant_id = :__scope_tid",
    )
    .await;
    let err = preview(typo_id, serde_json::json!({}), 0)
        .await
        .expect_err("表名不存在必须 fail-closed");
    assert_eq!(err.code, 400, "缺表应是 400 而不是 500: {err:?}");
    assert!(
        format!("{err:?}").contains("不存在"),
        "错误文案应点名表不存在: {err:?}"
    );

    // ---- 11d) b248 P0：!= 不得被 tokenizer 洗成 = 而通过作用域校验 ----
    // tenant_id != :__scope_tid 若当成合法 scope，执行期会返回**除本租外的所有行**
    // （跨租越权）。保存侧与执行侧都必须 fail-closed 400。
    let ne_id = insert_tenant_dataset(
        &ctx,
        "it_b248_ne_scope",
        "SELECT dataset_code, tenant_id FROM report_dataset WHERE tenant_id != :__scope_tid",
    )
    .await;
    let err = preview(ne_id, serde_json::json!({}), 0)
        .await
        .expect_err("!= 作用域不得通过执行侧校验（跨租越权）");
    assert_eq!(err.code, 400, "!= 必须是 400 fail-closed: {err:?}");

    let err = svc
        .edit_dataset(
            DatasetUpsertDto {
                dataset_id: Some(ne_id),
                dataset_code: "it_b248_ne_scope".to_string(),
                dataset_name: "b248-ne".to_string(),
                sql_template:
                    "SELECT dataset_code, tenant_id FROM report_dataset WHERE tenant_id != :__scope_tid"
                        .to_string(),
                params_schema: None,
                status: None,
                remark: None,
            },
            "tester",
            0,
        )
        .await
        .expect_err("!= 作用域不得通过保存侧校验");
    assert_eq!(err.code, 400, "!= 保存侧必须是 400 fail-closed: {err:?}");
}
