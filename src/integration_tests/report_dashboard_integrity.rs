//! b224：大屏 → 数据集的**引用完整性**（保存期校验 + 删除期守卫）。
//!
//! 缺陷面（两条同源）：
//! 1. `save_dashboard` 对 `layout_json.charts[].datasetId` 从不校验 ⇒ 保存"成功"，
//!    运行态每张图永久报"数据集不存在/已停用/无权限"，作者在保存那一刻看不到任何提示；
//! 2. `remove_dataset` 不查引用 ⇒ 删掉被大屏引用的数据集，大屏静默坏掉（同族的报表删除
//!    `sys_report_service::delete_report` 走级联软删订阅，数据集侧此前两者都没有）。
//!
//! 判据：保存期拦"存不进去"，删除期拦"删不掉"并点名看板，两处都要求**一行都不改**。
//!
//! 夹具说明：能力位是进程级 OnceLock（见 `report_dataset_scope.rs` 抬头），这里用平台操作者
//! （tid=0，不受 `report.designer` 限制）驱动；跨租户 403 判据在
//! `service::report_dataset_service::tests::validate_chart_refs_*` 里以纯函数钉住。

use super::TestContext;

use crate::service::report_dataset_service::{
    DashboardUpsertDto, DatasetUpsertDto, ReportDatasetService,
};

fn dataset_dto(code: &str, sql: &str, schema: Option<serde_json::Value>) -> DatasetUpsertDto {
    DatasetUpsertDto {
        dataset_id: None,
        dataset_code: code.to_string(),
        dataset_name: format!("b224-{code}"),
        sql_template: sql.to_string(),
        params_schema: schema,
        status: None,
        remark: None,
    }
}

fn board_dto(
    dashboard_id: Option<i64>,
    code: &str,
    charts: serde_json::Value,
) -> DashboardUpsertDto {
    DashboardUpsertDto {
        dashboard_id,
        dashboard_code: code.to_string(),
        dashboard_name: format!("b224-{code}"),
        layout_json: serde_json::json!({ "schemaVersion": 2, "charts": charts }),
        status: None,
        remark: None,
    }
}

fn chart(chart_id: &str, dataset_id: i64) -> serde_json::Value {
    serde_json::json!({
        "chartId": chart_id,
        "chartType": "bar",
        "datasetId": dataset_id,
        "title": chart_id,
        "span": 12
    })
}

/// b224 主判据：保存期四条 + 删除期守卫 + 参数落库往返
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b224_dashboard_dataset_reference_integrity() {
    let ctx = TestContext::new().await;
    let svc = ReportDatasetService::new(ctx.state.db.clone(), ctx.state.store.clone());

    let ds = svc
        .add_dataset(
            dataset_dto("it_b224_ds", "SELECT 1 AS one, 2 AS two", None),
            "tester",
            0,
        )
        .await
        .expect("建数据集");
    let ds_id = ds.dataset_id;

    // ---- 1) 引用不存在的数据集：400 且点名 chartId ----
    let err = svc
        .save_dashboard(
            board_dto(
                None,
                "it_b224_missing",
                serde_json::json!([chart("c_missing", 9_999_999)]),
            ),
            "tester",
            0,
        )
        .await
        .expect_err("引用不存在的数据集必须拒");
    assert_eq!(err.code, 400, "{err:?}");
    assert!(
        format!("{err:?}").contains("c_missing"),
        "错误必须点名是哪张图: {err:?}"
    );

    // ---- 2) 引用已停用的数据集：400 ----
    let mut disabled = dataset_dto("it_b224_off", "SELECT 1 AS one", None);
    disabled.status = Some("1".to_string());
    let off = svc
        .add_dataset(disabled, "tester", 0)
        .await
        .expect("停用数据集本身可建（作者先建后停用是正常流程）");
    let err = svc
        .save_dashboard(
            board_dto(
                None,
                "it_b224_off",
                serde_json::json!([chart("c_off", off.dataset_id)]),
            ),
            "tester",
            0,
        )
        .await
        .expect_err("引用已停用的数据集必须拒");
    assert_eq!(err.code, 400, "{err:?}");

    // ---- 3) 必填参数：缺 → 400 点名参数；填 → 200 且参数原样落库 ----
    let param_ds = svc
        .add_dataset(
            dataset_dto(
                "it_b224_param",
                "SELECT :start AS start_at",
                Some(serde_json::json!([{ "name": "start", "type": "string", "required": true }])),
            ),
            "tester",
            0,
        )
        .await
        .expect("建参数化数据集");
    let err = svc
        .save_dashboard(
            board_dto(
                None,
                "it_b224_param",
                serde_json::json!([chart("c_param", param_ds.dataset_id)]),
            ),
            "tester",
            0,
        )
        .await
        .expect_err("必填参数未填必须拒");
    assert_eq!(err.code, 400, "{err:?}");
    assert!(format!("{err:?}").contains("start"), "{err:?}");

    let board = svc
        .save_dashboard(
            board_dto(
                None,
                "it_b224_param",
                serde_json::json!([{
                    "chartId": "c_param",
                    "chartType": "bar",
                    "datasetId": param_ds.dataset_id,
                    "title": "参数图",
                    "span": 12,
                    "params": { "start": "2026-01-01" }
                }]),
            ),
            "tester",
            0,
        )
        .await
        .expect("参数齐全必须可存");
    // 参数是前端契约的一部分（ChartCard 直接把它交给 preview），必须原样往返
    let saved = svc
        .get_dashboard_by_id(board.dashboard_id, 0)
        .await
        .expect("读回看板");
    let charts = saved
        .layout_json
        .get("charts")
        .and_then(|c| c.as_array())
        .expect("charts 必须是数组");
    assert_eq!(
        charts[0]
            .get("params")
            .and_then(|p| p.get("start"))
            .and_then(|v| v.as_str()),
        Some("2026-01-01"),
        "图表参数必须原样落库并读回: {:?}",
        saved.layout_json
    );

    // ---- 4) 删除被引用数据集：400 点名看板，且数据集一行未改 ----
    let board2 = svc
        .save_dashboard(
            board_dto(
                None,
                "it_b224_ref",
                serde_json::json!([chart("c_ref", ds_id)]),
            ),
            "tester",
            0,
        )
        .await
        .expect("引用存在的数据集必须可存");
    let err = svc
        .remove_dataset(vec![ds_id], "tester", 0)
        .await
        .expect_err("被大屏引用的数据集不得删除");
    assert_eq!(err.code, 400, "{err:?}");
    let text = format!("{err:?}");
    assert!(text.contains("b224-it_b224_ref"), "必须点名看板: {text}");
    let still = svc
        .get_dataset_by_id(ds_id, 0)
        .await
        .expect("被拦下的删除不得改动任何行");
    assert_eq!(still.dataset_id, ds_id);

    // ---- 5) 看板移除该图表后，数据集可删（守卫不是永久锁死） ----
    svc.save_dashboard(
        board_dto(
            Some(board2.dashboard_id),
            "it_b224_ref",
            serde_json::json!([]),
        ),
        "tester",
        0,
    )
    .await
    .expect("清空画布");
    svc.remove_dataset(vec![ds_id], "tester", 0)
        .await
        .expect("无引用后可删");

    // ---- 6) 更新路径同样过判据：把已有看板改成引用不存在的数据集 ⇒ 400 ----
    let err = svc
        .save_dashboard(
            board_dto(
                Some(board2.dashboard_id),
                "it_b224_ref",
                serde_json::json!([chart("c_upd", 9_999_998)]),
            ),
            "tester",
            0,
        )
        .await
        .expect_err("更新路径必须同样校验引用");
    assert_eq!(err.code, 400, "{err:?}");

    // ---- 7) 数据集作者面：模板占位符必须在 params_schema 声明（b224） ----
    // 否则试跑对话框/设计器都按 schema 渲染输入 ⇒ 这个参数永远填不出来，数据集"保存成功、
    // 一定 400"，而作者只看到"缺少必填参数"却找不到输入框
    let err = svc
        .add_dataset(
            dataset_dto(
                "it_b224_undeclared",
                "SELECT :days AS d",
                Some(serde_json::json!([{ "name": "other", "type": "string" }])),
            ),
            "tester",
            0,
        )
        .await
        .expect_err("占位符未声明必须拒");
    assert_eq!(err.code, 400, "{err:?}");
    assert!(
        format!("{err:?}").contains("days"),
        "错误必须点名没声明的占位符: {err:?}"
    );
    // 补齐声明后同一条 SQL 可存（判据不是"禁参数"，是"参数必须可填"）
    svc.add_dataset(
        dataset_dto(
            "it_b224_declared",
            "SELECT :days AS d",
            Some(serde_json::json!([{ "name": "days", "type": "number", "required": true }])),
        ),
        "tester",
        0,
    )
    .await
    .expect("声明齐全必须可存");

    // ---- 8) 形态：charts 非数组 ⇒ 400（不得静默存成空画布） ----
    let mut bad = board_dto(None, "it_b224_shape", serde_json::json!([]));
    bad.layout_json = serde_json::json!({ "schemaVersion": 2, "charts": {} });
    let err = svc
        .save_dashboard(bad, "tester", 0)
        .await
        .expect_err("charts 非数组必须拒");
    assert_eq!(err.code, 400, "{err:?}");
}
