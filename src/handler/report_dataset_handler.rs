//! 报表数据集与大屏 Handler（G-01 M1）
//!
//! - GET/POST/PUT/DELETE /report/dataset（+/{id}）
//! - POST /report/dataset/preview                    试跑（LIMIT 100 + Semaphore）
//! - GET/POST/PUT/DELETE /report/dashboard（+/{id}）

use axum::extract::{Path, Query, State};
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::middleware::Operator;
use crate::service::report_dataset_service::{
    DashboardQueryDto, DashboardUpsertDto, DatasetPreviewDto, DatasetPreviewVo, DatasetQueryDto,
    DatasetUpsertDto,
};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /report/dataset/list
#[utoipa::path(
    get,
    path = "/report/dataset/list",
    params(DatasetQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<crate::service::report_dataset_service::DatasetVo>),
    ),
    tag = "report"
)]
pub async fn dataset_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<DatasetQueryDto>,
) -> Result<TableDataInfo<crate::service::report_dataset_service::DatasetVo>, AppError> {
    let (rows, total) = state
        .report_dataset_service
        .get_dataset_page(query, operator.tenant_id())
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /report/dataset/{datasetId}
#[utoipa::path(
    get,
    path = "/report/dataset/{datasetId}",
    params(("datasetId" = i64, Path, description = "数据集 ID")),
    responses((status = 200, description = "查询成功", body = AjaxResult<crate::service::report_dataset_service::DatasetVo>)),
    tag = "report"
)]
pub async fn dataset_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(dataset_id): Path<i64>,
) -> Result<AjaxResult<crate::service::report_dataset_service::DatasetVo>, AppError> {
    let vo = state
        .report_dataset_service
        .get_dataset_by_id(dataset_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /report/dataset
#[utoipa::path(
    post,
    path = "/report/dataset",
    request_body = DatasetUpsertDto,
    responses((status = 200, description = "新增成功", body = AjaxResult<crate::service::report_dataset_service::DatasetVo>), (status = 400, description = "SQL 白名单校验失败")),
    tag = "report"
)]
pub async fn dataset_add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<DatasetUpsertDto>,
) -> Result<AjaxResult<crate::service::report_dataset_service::DatasetVo>, AppError> {
    let vo = state
        .report_dataset_service
        .add_dataset(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// PUT /report/dataset
#[utoipa::path(
    put,
    path = "/report/dataset",
    request_body = DatasetUpsertDto,
    responses((status = 200, description = "修改成功", body = AjaxResult<crate::service::report_dataset_service::DatasetVo>), (status = 400, description = "SQL 白名单校验失败")),
    tag = "report"
)]
pub async fn dataset_edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<DatasetUpsertDto>,
) -> Result<AjaxResult<crate::service::report_dataset_service::DatasetVo>, AppError> {
    let vo = state
        .report_dataset_service
        .edit_dataset(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// DELETE /report/dataset/{datasetIds}
#[utoipa::path(
    delete,
    path = "/report/dataset/{datasetId}",
    params(("datasetId" = String, Path, description = "数据集 ID 列表（逗号分隔）")),
    responses((status = 200, description = "删除成功", body = AjaxResult<String>)),
    tag = "report"
)]
pub async fn dataset_remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(dataset_ids): Path<String>,
) -> Result<AjaxResult<String>, AppError> {
    let ids: Vec<i64> = parse_id_list(&dataset_ids)?;
    state
        .report_dataset_service
        .remove_dataset(ids, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success("删除成功".to_string()))
}

/// POST /report/dataset/preview
#[utoipa::path(
    post,
    path = "/report/dataset/preview",
    request_body = DatasetPreviewDto,
    responses(
        (status = 200, description = "试跑成功（≤100 行）", body = AjaxResult<DatasetPreviewVo>),
        (status = 400, description = "参数缺失 / SQL 校验失败"),
        (status = 500, description = "并发满 / 查询超时"),
    ),
    tag = "report"
)]
pub async fn dataset_preview(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<DatasetPreviewDto>,
) -> Result<AjaxResult<DatasetPreviewVo>, AppError> {
    let vo = state
        .report_dataset_service
        .preview_dataset(dto, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// GET /report/dashboard/list
#[utoipa::path(
    get,
    path = "/report/dashboard/list",
    params(DashboardQueryDto),
    responses((status = 200, description = "查询成功", body = TableDataInfo<crate::service::report_dataset_service::DashboardVo>)),
    tag = "report"
)]
pub async fn dashboard_list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<DashboardQueryDto>,
) -> Result<TableDataInfo<crate::service::report_dataset_service::DashboardVo>, AppError> {
    let (rows, total) = state
        .report_dataset_service
        .get_dashboard_page(query, operator.tenant_id())
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /report/dataset/{datasetId}/sql — 取 SQL 模板明文（编辑回填）
///
/// 为何独立端点而非 info 出参：list/info 走 `report:dataset:list`（普通可见），
/// 明文仅 `report:dataset:edit` 持有者可见——权限差异在**路由键**层表达，
/// fail-closed 中间件天然拦截无 edit 权限者（VO 恒不含明文，零泄漏面）。
#[utoipa::path(
    post,
    path = "/report/dataset/{datasetId}/sql",
    params(("datasetId" = i64, Path, description = "数据集 ID")),
    responses(
        (status = 200, description = "返回 SQL 明文", body = AjaxResult<String>),
        (status = 403, description = "无 report:dataset:edit 权限"),
    ),
    tag = "report"
)]
pub async fn dataset_sql(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(dataset_id): Path<i64>,
) -> Result<AjaxResult<String>, AppError> {
    let sql = state
        .report_dataset_service
        .get_dataset_sql(dataset_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(sql))
}

/// GET /report/dashboard/{dashboardId}
#[utoipa::path(
    get,
    path = "/report/dashboard/{dashboardId}",
    params(("dashboardId" = i64, Path, description = "大屏 ID")),
    responses((status = 200, description = "查询成功", body = AjaxResult<crate::service::report_dataset_service::DashboardVo>)),
    tag = "report"
)]
pub async fn dashboard_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(dashboard_id): Path<i64>,
) -> Result<AjaxResult<crate::service::report_dataset_service::DashboardVo>, AppError> {
    let vo = state
        .report_dataset_service
        .get_dashboard_by_id(dashboard_id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// POST /report/dashboard（save：新增或更新，dashboardId 缺省=新增）
#[utoipa::path(
    post,
    path = "/report/dashboard",
    request_body = DashboardUpsertDto,
    responses((status = 200, description = "保存成功", body = AjaxResult<crate::service::report_dataset_service::DashboardVo>), (status = 400, description = "layout_json 校验失败")),
    tag = "report"
)]
pub async fn dashboard_save(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<DashboardUpsertDto>,
) -> Result<AjaxResult<crate::service::report_dataset_service::DashboardVo>, AppError> {
    let vo = state
        .report_dataset_service
        .save_dashboard(dto, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(vo))
}

/// DELETE /report/dashboard/{dashboardIds}
#[utoipa::path(
    delete,
    path = "/report/dashboard/{dashboardId}",
    params(("dashboardId" = String, Path, description = "大屏 ID 列表（逗号分隔）")),
    responses((status = 200, description = "删除成功", body = AjaxResult<String>)),
    tag = "report"
)]
pub async fn dashboard_remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(dashboard_ids): Path<String>,
) -> Result<AjaxResult<String>, AppError> {
    let ids: Vec<i64> = parse_id_list(&dashboard_ids)?;
    state
        .report_dataset_service
        .remove_dashboard(ids, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success("删除成功".to_string()))
}

#[cfg(test)]
mod list_paging_guard {
    use std::fs;
    use std::path::{Path, PathBuf};

    fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("handler 目录必须可读") {
            let path = entry.expect("目录项必须可读").path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// 词法屏蔽：把注释、字符串/字符字面量的内容替换为等长空格（保留 `\n`），
    /// 使后续形状匹配只作用于真实代码。字节长度与行号完全不变，所以命中行号仍可换算回原文。
    /// 关键：守卫自身的注释里写了 `_page( 0 ,` 样例、夹具字符串里有 `get_dataset_page(`，
    /// 若不屏蔽就会自匹配假红（本模块初版实测命中自身第 275 行）。
    fn mask_lex(src: &str) -> String {
        let b = src.as_bytes();
        let mut out = b.to_vec();
        let mut i = 0usize;
        let n = b.len();
        fn blank(out: &mut [u8], i: usize) {
            if out[i] != b'\n' {
                out[i] = b' ';
            }
        }
        while i < n {
            // 行注释 // …（保留结尾换行）
            if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
                blank(&mut out, i);
                blank(&mut out, i + 1);
                i += 2;
                while i < n && b[i] != b'\n' {
                    blank(&mut out, i);
                    i += 1;
                }
                continue;
            }
            // 块注释 /* … */（Rust 允许嵌套，按 depth 计数）
            if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                blank(&mut out, i);
                blank(&mut out, i + 1);
                i += 2;
                let mut depth = 1usize;
                while i < n && depth > 0 {
                    if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                        blank(&mut out, i);
                        blank(&mut out, i + 1);
                        i += 2;
                        depth += 1;
                    } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                        blank(&mut out, i);
                        blank(&mut out, i + 1);
                        i += 2;
                        depth -= 1;
                    } else {
                        blank(&mut out, i);
                        i += 1;
                    }
                }
                continue;
            }
            // 原始字符串 r"…" / r#"…"#（# 数量前后配对）
            if b[i] == b'r' {
                let mut j = i + 1;
                let mut hashes = 0usize;
                while j < n && b[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && b[j] == b'"' {
                    for k in i..=j {
                        blank(&mut out, k);
                    }
                    i = j + 1;
                    while i < n {
                        if b[i] == b'"' {
                            let mut k = i + 1;
                            let mut seen = 0usize;
                            while k < n && b[k] == b'#' && seen < hashes {
                                seen += 1;
                                k += 1;
                            }
                            if seen == hashes {
                                for p in i..k {
                                    blank(&mut out, p);
                                }
                                i = k;
                                break;
                            }
                        }
                        blank(&mut out, i);
                        i += 1;
                    }
                    continue;
                }
            }
            // 普通字符串 "…"（含 \" 转义）
            if b[i] == b'"' {
                blank(&mut out, i);
                i += 1;
                while i < n {
                    if b[i] == b'\\' {
                        blank(&mut out, i);
                        i += 1;
                        if i < n {
                            blank(&mut out, i);
                            i += 1;
                        }
                        continue;
                    }
                    if b[i] == b'"' {
                        blank(&mut out, i);
                        i += 1;
                        break;
                    }
                    blank(&mut out, i);
                    i += 1;
                }
                continue;
            }
            // 字符字面量 'x' / '\n'（仅当闭合引号在 2~3 字节内，排除生命周期 'a）
            if b[i] == b'\'' && i + 2 < n {
                let close = if b[i + 1] == b'\\' {
                    if i + 3 < n && b[i + 3] == b'\'' {
                        Some(i + 3)
                    } else {
                        None
                    }
                } else if b[i + 2] == b'\'' {
                    Some(i + 2)
                } else {
                    None
                };
                if let Some(end) = close {
                    for k in i..=end {
                        blank(&mut out, k);
                    }
                    i = end + 1;
                    continue;
                }
            }
            i += 1;
        }
        String::from_utf8(out).expect("屏蔽只把字节替换为 ASCII 空格，UTF-8 仍合法")
    }

    /// 找 `_page( 0 ,` 形态的写死分页起点（纯文本形状匹配，不含词法屏蔽）。
    /// 空白折叠为等长空格 ⇒ 下标仍可换算回原文行号；
    /// 只认"下划线 page 调用 + 第一个实参是 0"，不靠文件名/函数名白名单（换个端点照样抓）。
    /// 扫描真实源码时先过 `mask_lex`，夹具测试直接传形状串以保持证伪能力。
    fn page_call_sites(src: &str) -> (usize, Vec<usize>) {
        let compact: String = src
            .chars()
            .map(|c| if c.is_whitespace() { ' ' } else { c })
            .collect();
        let bytes = compact.as_bytes();
        let mut calls = 0;
        let mut hits = Vec::new();
        let mut from = 0;
        while let Some(rel) = compact[from..].find("_page(") {
            let at = from + rel + 6;
            calls += 1;
            let mut j = at;
            while bytes.get(j) == Some(&b' ') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'0') {
                j += 1;
                while bytes.get(j) == Some(&b' ') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b',') {
                    hits.push(src[..at].bytes().filter(|b| *b == b'\n').count() + 1);
                }
            }
            from = at;
        }
        (calls, hits)
    }

    #[test]
    fn real_tree_never_hardcodes_a_page_start() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handler");
        let mut files = Vec::new();
        collect(&root, &mut files);
        assert!(files.len() >= 40, "采集面塌了（handler/*.rs 不足 40 个）");
        let mut calls = 0;
        let mut report = Vec::new();
        for path in &files {
            let src = fs::read_to_string(path).expect("handler 源码必须可读");
            let masked = mask_lex(&src);
            let (n, hits) = page_call_sites(&masked);
            calls += n;
            for line in hits {
                report.push(format!("{}:{line}", path.display()));
            }
        }
        assert!(calls >= 10, "page 调用点太少，守卫可能恒绿（实测 {calls}）");
        assert!(
            report.is_empty(),
            "列表 handler 写死分页起点（pageNum 被吞）：\n{}",
            report.join("\n")
        );
    }

    #[test]
    fn synthetic_bad_shape_is_caught_and_good_shape_is_not() {
        let bad = "let (rows, total) = svc.get_dataset_page(\n  0,\n  200,\n  tid,\n).await?;";
        assert_eq!(page_call_sites(bad).1, vec![1]);
        let good = "let (rows, total) = svc.get_dataset_page(query, tid).await?;";
        assert!(page_call_sites(good).1.is_empty());
        assert_eq!(page_call_sites(good).0, 1, "对照组必须真的进采集面");
    }

    /// 词法屏蔽证伪：注释/字符串/字符字面量里的假形态必须被抹掉，真实调用必须保留。
    #[test]
    fn mask_lex_blinds_comments_and_literals_but_keeps_real_calls() {
        let src = concat!(
            "/// 找 `_page( 0 ,` 形态的写死起点\n",     // 行注释：假形态
            "/* 块注释里也有 _page( 0 , 这个样例 */\n", // 块注释：假形态
            "let s = \"_page( 0 , 在字符串里\";\n",     // 字符串：假形态
            "let raw = r#\"_page( 0 , 原始串\"#;\n",    // 原始串：假形态
            "let ch = '0';\n",                          // 字符字面量
            "let (a, b) = svc.get_dataset_page(\n  0,\n  20,\n tid,\n).await?;\n", // 真实写死：必须抓
        );
        let masked = mask_lex(src);
        let (calls, hits) = page_call_sites(&masked);
        // 只有最后那条真实调用被保留：命中行号 = 6
        assert_eq!(hits, vec![6], "注释/字符串假形态必须被屏蔽，真调用必须命中");
        assert_eq!(calls, 1, "被屏蔽后只剩一条真实 _page( 调用");
        // 行号换算不因屏蔽而漂移
        assert_eq!(masked.lines().count(), src.lines().count());
    }
}
