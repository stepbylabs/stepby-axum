// stepby-axum/src/common/excel.rs
//! Excel 导出工具（T-09/T-10 重构）
//!
//! 关键变化：
//! - `ExcelColumn` 增加 `key`（= JSON 序列化名，serde camelCase）与双语 `header: (zh, en)`
//! - 单元格类型化（`CellValue`：Text/Number/DateTime/Empty），导出时按列语义写入：
//!   数值列（ID/排序/耗时）→ Number，日期列（create_time 等）→ DateTime，可选缺省 → Empty
//! - `fields` 按 **key** 匹配（兼容旧中文名过渡）
//! - 大数据量走 `constant_memory` 流式模式，内存 O(1)
//! - 整本工作簿构建经 `spawn_blocking` 卸载到阻塞线程池，避免卡 tokio worker
//! - 表头按请求 locale（`common::i18n::pick`）解析
//! - 截断时设置 `X-Export-Truncated` 响应头（N5）

use std::borrow::Cow;
use std::io::{Cursor, Read};

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use calamine::Reader;
use calamine::Xlsx;
use rust_xlsxwriter::{Format, Workbook};

use crate::common::error::AppError;
use crate::common::i18n;
use crate::common::page::EXPORT_MAX_ROWS;

/// 单元格值（类型化，T-10）
pub enum CellValue<'a> {
    Text(Cow<'a, str>),
    Number(f64),
    /// 原始日期时间（写入时按 yyyy-mm-dd hh:mm:ss 格式化为字符串，便于兼容）
    DateTime(chrono::NaiveDateTime),
    /// 空单元格（不写入内容；用于可选字段缺省时输出空白，而非 "0"/"1970..." 等误导值）
    Empty,
}

impl CellValue<'static> {
    /// 可选日期时间 → 单元格值（Some → DateTime；None → Empty）
    pub fn from_opt_datetime(dt: Option<chrono::NaiveDateTime>) -> CellValue<'static> {
        match dt {
            Some(d) => CellValue::DateTime(d),
            None => CellValue::Empty,
        }
    }
}

/// Excel 列定义
///
/// - `key`：稳定标识 = JSON 序列化名（serde camelCase），嵌套用点路径（`dept.deptName`）。
///   前端导出字段选择按 key 匹配；漂移检测：序列化样本行断言 key 存在。
/// - `header`：`(zh, en)` 双语表头，按请求 locale 经 `i18n::pick` 解析。
/// - `getter`：取值函数（保留 fn 指针零成本）。
#[derive(Clone)]
pub struct ExcelColumn<T> {
    pub key: &'static str,
    pub header: (&'static str, &'static str),
    pub getter: for<'a> fn(&'a T) -> CellValue<'a>,
}

/// 超过此行数启用 constant_memory 流式模式（写临时文件，内存 O(1)）
const CONSTANT_MEMORY_THRESHOLD: usize = 5000;

// ==================== 导入（B3） ====================

/// 导入模板列：双语表头 + 示例值 + 列宽
pub struct ImportColumn {
    pub header: (&'static str, &'static str),
    pub sample: &'static str,
    pub width: f64,
}

/// 生成导入模板 xlsx（第 1 行为表头，第 2 行为示例数据行），返回 xlsx 字节
pub fn build_import_template_bytes(
    sheet_name: &str,
    columns: &[ImportColumn],
    locale_zh: bool,
) -> Result<Vec<u8>, AppError> {
    let mut workbook = Workbook::new();
    let worksheet = workbook
        .add_worksheet()
        .set_name(sanitize_sheet_name(sheet_name))
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.sheet_create_failed")))?;
    let header_format = Format::new().set_bold();
    for (i, c) in columns.iter().enumerate() {
        let label = if locale_zh { c.header.0 } else { c.header.1 };
        worksheet
            .write_string_with_format(0, i as u16, label, &header_format)
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.header_write_failed")))?;
        worksheet
            .write_string(1, i as u16, c.sample)
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.data_write_failed")))?;
        let _ = worksheet.set_column_width(i as u16, c.width);
    }
    workbook
        .save_to_buffer()
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.generate_failed")))
}

/// 将 calamine 单元格值转为字符串（空单元格视为空串；数字按无小数输出）
fn import_cell_to_string(d: &calamine::Data) -> String {
    use calamine::Data as Cd;
    match d {
        Cd::String(s) => s.clone(),
        Cd::Int(i) => i.to_string(),
        Cd::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{:.0}", f)
            } else {
                f.to_string()
            }
        }
        Cd::Bool(b) => b.to_string(),
        Cd::DateTime(_) | Cd::DateTimeIso(_) | Cd::DurationIso(_) | Cd::Error(_) | Cd::Empty => {
            String::new()
        }
    }
}

/// 单文件允许的最大数据行数（含表头；b225）。
///
/// 为什么必须有：上传字节上限（`MAX_IMPORT_SIZE` = 5 MiB）**封不住行数**——短字符串行
/// 可以塞进几十万行，先解析成 `Vec<Vec<String>>` 再逐行入事务是纯内存/锁放大，
/// 且租户配额行会在整个事务期间被 `lock_exclusive` 占住。超限在**读取阶段**就失败，
/// 错误文案给出上限，调用方据此拆分文件。
/// 导入文件大小上限（5 MiB）：同步用户导入与通用异步导入共用同一口径。
pub const MAX_IMPORT_SIZE: usize = 5 * 1024 * 1024;

/// 行数硬顶（b225）：上传字节上限封不住行数——短字符串行可以塞进几十万行，
/// 解析成 `Vec<Vec<String>>` 再逐行入事务是纯内存/锁放大。
pub const MAX_IMPORT_ROWS: usize = 10_000;

/// 导入 xlsx 的列跨度硬顶（含稀疏空洞；模板仅 7 列，256 列已足够宽松）。
///
/// 旧实现用 `Range::from_sparse` 按 `max_col - min_col + 1` 一次性铺平矩形，
/// 一个位于 XFD 列的空值/错误值单元格就能让单行矩阵膨胀到 16384 列。
pub const MAX_IMPORT_COLUMNS: usize = 256;

/// xlsx 压缩包预检：条目数 / 解压后总字节 / 单条目字节上限。
///
/// b551：`Xlsx::new` 在流式读取工作表之前就会解压共享字符串、样式等条目；
/// 上传层 5 MiB 只限制压缩包体积，Zip bomb 可在 `Xlsx::new` 阶段展开数 GB。
/// 预检按实际读出的字节计数（不信任中央目录声明），在交给 calamine 前先封顶。
const XLSX_PREFLIGHT_MAX_ENTRIES: usize = 512;
const XLSX_PREFLIGHT_MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const XLSX_PREFLIGHT_MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

fn xlsx_parse_error(e: impl std::fmt::Display) -> AppError {
    AppError::bad_request(&crate::tr!("error.excel.import_parse_failed", e = e))
}

fn xlsx_content_too_large_error() -> AppError {
    AppError::bad_request(&crate::tr!(
        "error.excel.content_too_large",
        max_mb = XLSX_PREFLIGHT_MAX_TOTAL_BYTES / (1024 * 1024)
    ))
}

fn preflight_xlsx_archive_with_limits(
    bytes: &[u8],
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<(), AppError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(xlsx_parse_error)?;
    if archive.len() > max_entries {
        return Err(xlsx_content_too_large_error());
    }
    let mut total: u64 = 0;
    let mut buf = [0u8; 32 * 1024];
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(xlsx_parse_error)?;
        if entry.is_dir() {
            continue;
        }
        let mut entry_bytes: u64 = 0;
        loop {
            let read = entry.read(&mut buf).map_err(xlsx_parse_error)?;
            if read == 0 {
                break;
            }
            entry_bytes = entry_bytes.saturating_add(read as u64);
            total = total.saturating_add(read as u64);
            if entry_bytes > max_entry_bytes || total > max_total_bytes {
                return Err(xlsx_content_too_large_error());
            }
        }
    }
    Ok(())
}

fn preflight_xlsx_archive(bytes: &[u8]) -> Result<(), AppError> {
    preflight_xlsx_archive_with_limits(
        bytes,
        XLSX_PREFLIGHT_MAX_ENTRIES,
        XLSX_PREFLIGHT_MAX_ENTRY_BYTES,
        XLSX_PREFLIGHT_MAX_TOTAL_BYTES,
    )
}

/// 读取 xlsx 字节，返回首个工作表的行矩阵（每行是字符串化后的单元格列表）
///
/// - 仅支持 `.xlsx`（OLE/宏/旧版 xls 不做支持，前端已限制扩展名）
/// - 空数据返回空 Vec；首行为表头（调用方自行跳过/校验）
/// - 行数不超过 [`MAX_IMPORT_ROWS`]（见 `read_xlsx_rows_limited`）
pub fn read_xlsx_rows(bytes: &[u8]) -> Result<Vec<Vec<String>>, AppError> {
    read_xlsx_rows_limited(bytes, MAX_IMPORT_ROWS)
}

/// [`read_xlsx_rows`] 的限量版本：超过 `max_rows` 或列跨度超过
/// [`MAX_IMPORT_COLUMNS`] 立即 400（不把整表铺平进内存）。
///
/// b551：原实现先用 `worksheet_range` 物化整张表，再逐行 `take` 判长度——
/// 行数硬顶在"物化之后"才生效，10 万/百万行的稀疏行或超宽列已先付出内存代价。
/// 现在改用 `worksheet_cells_reader` 流式逐格读取：一旦行/列跨度越界立即返回，
/// 且预检 xlsx 压缩包解压体量，避免在 `Xlsx::new` 读共享字符串阶段被 Zip bomb 拖垮。
pub fn read_xlsx_rows_limited(bytes: &[u8], max_rows: usize) -> Result<Vec<Vec<String>>, AppError> {
    preflight_xlsx_archive(bytes)?;
    let mut workbook = Xlsx::new(Cursor::new(bytes)).map_err(xlsx_parse_error)?;
    let sheet_name = workbook.sheet_names().first().cloned().unwrap_or_default();
    if sheet_name.is_empty() {
        return Ok(Vec::new());
    }
    let mut reader = workbook
        .worksheet_cells_reader(&sheet_name)
        .map_err(xlsx_parse_error)?;
    let mut cells: Vec<(u32, u32, String)> = Vec::new();
    let mut bounds: Option<(u32, u32, u32, u32)> = None;
    while let Some(cell) = reader.next_cell().map_err(xlsx_parse_error)? {
        let data_ref = cell.get_value();
        if matches!(data_ref, calamine::DataRef::Empty) {
            continue;
        }
        let (row, col) = cell.get_position();
        let (min_row, min_col, max_row, max_col) = match bounds {
            Some((min_row, min_col, max_row, max_col)) => (
                min_row.min(row),
                min_col.min(col),
                max_row.max(row),
                max_col.max(col),
            ),
            None => (row, col, row, col),
        };
        let row_span = (max_row - min_row) as usize + 1;
        if row_span > max_rows {
            return Err(AppError::bad_request(&crate::tr!(
                "error.excel.too_many_rows",
                max = max_rows
            )));
        }
        let col_span = (max_col - min_col) as usize + 1;
        if col_span > MAX_IMPORT_COLUMNS {
            return Err(AppError::bad_request(&crate::tr!(
                "error.excel.too_many_columns",
                max = MAX_IMPORT_COLUMNS
            )));
        }
        bounds = Some((min_row, min_col, max_row, max_col));
        let data: calamine::Data = data_ref.clone().into();
        cells.push((row, col, import_cell_to_string(&data)));
    }
    let Some((min_row, min_col, max_row, max_col)) = bounds else {
        return Ok(Vec::new());
    };
    let row_count = (max_row - min_row) as usize + 1;
    let col_count = (max_col - min_col) as usize + 1;
    let mut out = vec![vec![String::new(); col_count]; row_count];
    for (row, col, text) in cells {
        out[(row - min_row) as usize][(col - min_col) as usize] = text;
    }
    Ok(out)
}

/// 通用 Excel 导出（全字段）
///
/// b441：截断标记改由**本函数自己从行数推导**（[`export_is_truncated`]），
/// 不再是调用方要记得传的 `bool`。此前这里固定传 `false`，于是走本入口的
/// 13 个导出端点（logininfor / post / dict / job / config / role / user / webhook …）
/// **永远不会**置 `X-Export-Truncated`，而行数上限照样在 service 层生效
/// ⇒ 超过 5 万行时用户拿到被砍断的文件，界面一句提示都没有。
pub async fn export_to_excel<T>(
    sheet_name: &str,
    filename: &str,
    columns: &[ExcelColumn<T>],
    rows: &[T],
) -> Result<Response, AppError>
where
    T: Clone + Send + Sync + 'static,
{
    export_to_excel_with_fields(
        sheet_name,
        filename,
        columns,
        rows,
        None,
        export_is_truncated(rows.len()),
    )
    .await
}

/// 「本次导出是否被行数上限截断」的**唯一判据**。
///
/// ## 为什么需要它（b441 立案）
///
/// `EXPORT_MAX_ROWS` 是 service 层取数的硬上限（`export_*` 一律 `0..=MAX` 取），
/// 因此**行数恰好等于上限**就是"还有更多没取出来"的充分证据。此前的判据是
/// 各 handler 自己传一个 `truncated: bool`：
/// - `sys_oper_log_handler` 硬编码 `false`；
/// - 走旧版 [`export_to_excel`] 的 13 处（logininfor / post / dict / job / config /
///   role / user / webhook / alert / rateLimit …）由构造点固定 `false`。
///
/// 结果是前端 `plugins/download.ts`（b226 已实现消费，会弹
/// `common.exportTruncated`）**永远收不到那个头**——契约上游发了、下游在等，
/// 中间两个入口同时当成 `false`。用户视角：导出"成功"，文件少了几万行。
///
/// ## 为什么用 `>=` 而不是 `>`
///
/// 取数上限是闭区间 `0..MAX`（最多 `MAX` 行）。`len == MAX` 有两种可能：
/// 恰好有 `MAX` 行，或还有更多但被砍。二者在**不额外 `COUNT(*)` 的前提下不可区分**，
/// 而按"可能被截断"提示的代价（一句话）远小于漏报的代价（用户按残缺数据决策）。
/// 这与 `audit/handler.rs::is_export_truncated` 的既有口径逐字一致——两处不合并是
/// 因为它们观测的数据源不同（那边是 CSV 行数、这边是 Excel 行数），但**判据必须同源**。
pub fn export_is_truncated(row_count: usize) -> bool {
    row_count as u64 >= crate::common::page::EXPORT_MAX_ROWS
}

/// 通用 Excel 导出（支持字段选择 + 截断标记）
///
/// - `fields`：可选字段 key 列表（也兼容旧中文表头名，过渡期）；None/空 = 全部列
/// - `truncated`：是否因 [`crate::common::page::EXPORT_MAX_ROWS`] 截断
///   （true 时设置 `X-Export-Truncated`）。**新调用方一律用 [`export_is_truncated`]
///   从行数推导，不要手写比较式**——手写式会各自选 `>` / `>=`，于是同一份数据在
///   两条导出链上一边提示一边不提示。
pub async fn export_to_excel_with_fields<T>(
    sheet_name: &str,
    filename: &str,
    columns: &[ExcelColumn<T>],
    rows: &[T],
    fields: Option<&[String]>,
    truncated: bool,
) -> Result<Response, AppError>
where
    T: Clone + Send + Sync + 'static,
{
    // 16 条导出端点共用的唯一构造点：并发上限只能在这里收一次，
    // 逐个 handler 接线会留下 16 个可漏点（且新加导出端点默认无闸）。
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::ExcelExport,
    )?;
    // locale 在异步上下文读取（task-local 在 spawn 逃逸后失效），捕获后传入阻塞任务
    // C-i18n：捕获 locale 字符串而非 bool，在 build_xlsx 内通过 LOCALE.scope 注入，
    // 使 getter 内的 crate::tr! 能正确按当前 locale 返回对应语言（修复英文用户导出 Excel 状态值显示中文的问题）
    let locale = i18n::current_locale().to_string();
    // N5 启发式截断探测：行数触及 EXPORT_MAX_ROWS 上限几乎必然意味着被 limit 截断
    // （自然恰等于上限的概率极低）；与调用方显式 truncated 取或
    let auto_truncated = rows.len() as u64 >= EXPORT_MAX_ROWS;
    let final_truncated = truncated || auto_truncated;
    let xlsx_data = export_xlsx_bytes(sheet_name, columns, rows, fields, &locale).await?;

    // 构建响应
    // P1 修复：文件名经 CRLF/控制字符清洗并按 RFC 5987 编码非 ASCII 文件名，
    // 防止响应头注入与中文文件名下载乱码（原实现未清洗，且非 ASCII 文件名经 HeaderValue::from_str 静默降级）。
    // b365：改走"响应头对"单一接线——16 条导出端点的 SPA 下载通道只认 `download-filename`，
    // 旧实现只写 Content-Disposition ⇒ 本地化文件名从未到达用户（保存名恒为 `${url末段}_${时间戳}`）。
    let mut response = Response::new(xlsx_data.into());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    );
    crate::common::http_download::apply_download_headers(
        response.headers_mut(),
        filename,
        "export.xlsx",
    );
    // N5：截断标记（前端 download 工具读取并提示）
    if final_truncated {
        response
            .headers_mut()
            .insert("X-Export-Truncated", HeaderValue::from_static("true"));
    }
    Ok(response)
}

/// 字段选择解析（b632 收编为单一判据）。
///
/// `fields` 为空/None = 全列；非空时按输入顺序匹配列 key 或中文表头并去重；
/// 任一未知 key 或空选择一律 400——同步导出与异步导出提交前的预校验共用本函数，
/// 避免"同步 400、异步入队后才失败"两套严格度。
fn resolve_selected_indices<T>(
    columns: &[ExcelColumn<T>],
    fields: Option<&[String]>,
) -> Result<Vec<usize>, AppError> {
    let selected_indices: Vec<usize> = match fields {
        Some(list) if !list.is_empty() => {
            let mut seen = std::collections::HashSet::new();
            let mut unknown: Vec<&str> = Vec::new();
            let picked: Vec<usize> = list
                .iter()
                .filter_map(|f| {
                    let idx = columns.iter().position(|c| c.key == f || c.header.0 == f);
                    match idx {
                        Some(i) => seen.insert(i).then_some(i),
                        None => {
                            unknown.push(f.as_str());
                            None
                        }
                    }
                })
                .collect();
            if !unknown.is_empty() {
                return Err(AppError::bad_request(&crate::tr!(
                    "error.excel.fields_unknown",
                    fields = unknown.join(", ")
                )));
            }
            picked
        }
        _ => (0..columns.len()).collect(),
    };

    if selected_indices.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.excel.fields_empty"
        )));
    }
    Ok(selected_indices)
}

/// 提交异步导出前的字段选择预校验（与 `build_xlsx_inner` 共用同一判据）。
pub fn validate_export_fields<T>(
    columns: &[ExcelColumn<T>],
    fields: Option<&[String]>,
) -> Result<(), AppError> {
    resolve_selected_indices(columns, fields).map(|_| ())
}

/// 在阻塞线程池中构建 xlsx 字节（b632：异步导出 worker 与同步导出共用）。
///
/// 不在这里取 `HeavyEntry::ExcelExport` 许可：同步路径由
/// [`export_to_excel_with_fields`] 在构造点取闸；异步 worker 在 `run_job` 中
/// 以 `enter_waiting` 排队取同一把闸（后台任务不立即 429，而是按队列等待）。
/// `locale` 由调用方在进入阻塞任务前捕获，避免 `tokio::spawn` 逃逸后回退默认语言。
pub async fn export_xlsx_bytes<T>(
    sheet_name: &str,
    columns: &[ExcelColumn<T>],
    rows: &[T],
    fields: Option<&[String]>,
    locale: &str,
) -> Result<Vec<u8>, AppError>
where
    T: Clone + Send + Sync + 'static,
{
    let columns_owned: Vec<ExcelColumn<T>> = columns.to_vec();
    let rows_owned: Vec<T> = rows.to_vec();
    let fields_owned: Option<Vec<String>> = fields.map(|f| f.to_vec());
    let sheet_name = sheet_name.to_string();
    let locale = locale.to_string();

    tokio::task::spawn_blocking(move || {
        build_xlsx(
            &sheet_name,
            &columns_owned,
            &rows_owned,
            fields_owned.as_deref(),
            locale,
        )
    })
    .await
    .map_err(|_| AppError::internal(&crate::tr!("error.excel.build_task_failed")))?
}

/// 动态表头/文本行 xlsx 字节构造（b637：通用异步导入失败报告）。
///
/// 表头与单元格都是调用方按当前 locale 组装好的字符串（失败报告需保留用户原上传
/// 列序，无法用固定 `ExcelColumn<T>` 静态描述）；行数超阈值时同样启用
/// constant-memory 流式写盘，列宽按内容自适应（cap 60，避免超长错误串撑爆界面）。
pub async fn export_table_xlsx_bytes(
    sheet_name: String,
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
) -> Result<Vec<u8>, AppError> {
    tokio::task::spawn_blocking(move || build_table_xlsx(&sheet_name, &headers, &rows))
        .await
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.build_task_failed")))?
}

fn build_table_xlsx(
    sheet_name: &str,
    headers: &[String],
    rows: &[Vec<String>],
) -> Result<Vec<u8>, AppError> {
    let mut workbook = Workbook::new();
    let worksheet = if rows.len() > CONSTANT_MEMORY_THRESHOLD {
        workbook
            .add_worksheet_with_constant_memory()
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.sheet_create_failed")))?
    } else {
        workbook.add_worksheet()
    };
    let worksheet = worksheet
        .set_name(sanitize_sheet_name(sheet_name))
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.sheet_create_failed")))?;

    let header_format = Format::new().set_bold();
    let mut widths: Vec<f64> = headers
        .iter()
        .map(|h| (h.chars().count() as f64 * 1.6 + 2.0).clamp(8.0, 60.0))
        .collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                let candidate = (cell.chars().count() as f64 * 1.3 + 2.0).clamp(8.0, 60.0);
                if candidate > *w {
                    *w = candidate;
                }
            }
        }
    }
    for (col, width) in widths.iter().enumerate() {
        worksheet
            .set_column_width(col as u16, *width)
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.header_write_failed")))?;
    }

    for (col, header) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, col as u16, header, &header_format)
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.header_write_failed")))?;
    }
    for (row_idx, row) in rows.iter().enumerate() {
        let target_row = (row_idx + 1) as u32;
        for (col, cell) in row.iter().enumerate() {
            worksheet
                .write_string(target_row, col as u16, cell)
                .map_err(|_| AppError::internal(&crate::tr!("error.excel.data_write_failed")))?;
        }
    }
    workbook
        .save_to_buffer()
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.generate_failed")))
}

/// 同步构建 xlsx 字节（在 spawn_blocking 内执行）
///
/// C-i18n：通过 [`i18n::with_locale_sync`] 注入 thread-local locale，
/// 使 getter 内的 `crate::tr!` 能正确按当前 locale 返回对应语言。
/// 修复英文用户导出 Excel 时状态值显示中文的问题（task-local 在 spawn_blocking 内不自动传播）。
/// 净化 Excel sheet 名称（P2）：长度 ≤ 31，XLSX 禁止 `[]:*?/\`、首尾单引号与
/// XML 控制字符全部处理掉，避免超长/非法 sheet 名导致 `set_name` 失败返回 500
fn sanitize_sheet_name(name: &str) -> String {
    // 首尾单引号是 XLSX 明确禁止的形态；先剥掉，避免仅替换内部非法字符后仍被拒。
    let cleaned: String = name
        .trim_matches('\'')
        .chars()
        .map(|c| {
            if "[]:*?/\\".contains(c) || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    // 合并连续下划线（相邻非法字符会产生连续 `_`，如 "a[b]:" → "a_b__c"）
    let mut result = String::with_capacity(cleaned.len());
    let mut prev_underscore = false;
    for c in cleaned.chars() {
        if c == '_' {
            if !prev_underscore {
                result.push(c);
            }
            prev_underscore = true;
        } else {
            result.push(c);
            prev_underscore = false;
        }
    }
    // 截断到 31 字符（XLSX sheet 名限制）；截断后可能重新暴露尾随单引号，需再剥一次
    if result.chars().count() > 31 {
        result = result.chars().take(31).collect();
    }
    let result = result.trim_matches('\'');
    // 全非法/空白字符 → 兜底 Sheet1
    if result.is_empty() || result.chars().all(|c| c == '_' || c.is_whitespace()) {
        "Sheet1".to_string()
    } else {
        result.to_string()
    }
}

fn build_xlsx<T>(
    sheet_name: &str,
    columns: &[ExcelColumn<T>],
    rows: &[T],
    fields: Option<&[String]>,
    locale: String,
) -> Result<Vec<u8>, AppError>
where
    T: Clone + Send + Sync + 'static,
{
    i18n::with_locale_sync(&locale, || {
        build_xlsx_inner(sheet_name, columns, rows, fields)
    })
}

fn build_xlsx_inner<T>(
    sheet_name: &str,
    columns: &[ExcelColumn<T>],
    rows: &[T],
    fields: Option<&[String]>,
) -> Result<Vec<u8>, AppError>
where
    T: Clone + Send + Sync + 'static,
{
    // 按 fields 输入顺序匹配列（兼容旧中文名过渡期），保持导出列序与前端选择一致；
    // b424 的部分未命中即 400 判据与提交前预校验共用 `resolve_selected_indices`。
    let selected_indices = resolve_selected_indices(columns, fields)?;

    // constant_memory：行数超阈值时启用流式写盘，内存 O(1)（需 rust_xlsxwriter feature）
    // rust_xlsxwriter 0.104：`_with_constant_memory` 改返回 Result，普通 `add_worksheet` 仍为 &mut（b308 适配）
    let mut workbook = Workbook::new();
    let worksheet = if rows.len() > CONSTANT_MEMORY_THRESHOLD {
        workbook
            .add_worksheet_with_constant_memory()
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.sheet_create_failed")))?
    } else {
        workbook.add_worksheet()
    };
    let worksheet = worksheet
        .set_name(sanitize_sheet_name(sheet_name))
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.sheet_create_failed")))?;

    let header_format = Format::new().set_bold();
    let datetime_format = Format::new().set_num_format("yyyy-mm-dd hh:mm:ss");

    // 表头（按 locale 解析；is_zh() 现在能正确工作，因为 LOCALE.scope 已注入）
    let locale_zh = i18n::is_zh();
    for (out_col, &col_idx) in selected_indices.iter().enumerate() {
        let col = &columns[col_idx];
        let header_text = if locale_zh {
            col.header.0
        } else {
            col.header.1
        };
        worksheet
            .write_string_with_format(0, out_col as u16, header_text, &header_format)
            .map_err(|_| AppError::internal(&crate::tr!("error.excel.header_write_failed")))?;
    }

    // 数据行
    for (row_idx, row) in rows.iter().enumerate() {
        for (out_col, &col_idx) in selected_indices.iter().enumerate() {
            let col = &columns[col_idx];
            let value = (col.getter)(row);
            let target_row = (row_idx + 1) as u32;
            let target_col = out_col as u16;
            match value {
                CellValue::Text(cow) => {
                    worksheet
                        .write_string(target_row, target_col, cow.as_ref())
                        .map_err(|_| {
                            AppError::internal(&crate::tr!("error.excel.data_write_failed"))
                        })?;
                }
                CellValue::Number(n) => {
                    worksheet
                        .write_number(target_row, target_col, n)
                        .map_err(|_| {
                            AppError::internal(&crate::tr!("error.excel.data_write_failed"))
                        })?;
                }
                CellValue::DateTime(dt) => {
                    // b352：库里的 naive 是 UTC 语义（now_naive 单源），直接 format 会把
                    // UTC 裸串写进 xlsx（东八区用户导出的时间列整体早 8 小时）。
                    // 经 format_utc_naive_local 单源换算成真本地墙钟——16 条导出端点
                    // 共用本构造点，一处修全部生效。
                    let s = crate::common::datetime::format_utc_naive_local(dt);
                    worksheet
                        .write_string_with_format(target_row, target_col, &s, &datetime_format)
                        .map_err(|_| {
                            AppError::internal(&crate::tr!("error.excel.data_write_failed"))
                        })?;
                }
                CellValue::Empty => {
                    worksheet
                        .write_string(target_row, target_col, "")
                        .map_err(|_| {
                            AppError::internal(&crate::tr!("error.excel.data_write_failed"))
                        })?;
                }
            }
        }
    }

    workbook
        .save_to_buffer()
        .map_err(|_| AppError::internal(&crate::tr!("error.excel.generate_failed")))
}

// b139：文件名清洗 / RFC 5987 / Content-Disposition 三个纯函数已迁到
// `common::http_download`（全仓五处下载端点共用一份实现，单测随之迁走）。
// 本模块只保留"xlsx 响应该用哪个兜底名"这个业务选择。

/// 导出时的字典翻译表：`code → 当前 locale 下的标签`。
///
/// ## 为什么需要它
///
/// 界面上的"任务组名"走 `sys_job_group` 字典（`DEFAULT`→默认、`SYSTEM`→系统），
/// 而 `sys_job_handler::export` / `sys_job_log_handler::export` 的列只写了
/// `r.job_group.clone()` ⇒ 导出的 Excel 与界面**不是同一套词**：
/// 用户在界面上筛"默认"，在导出文件里得去找 `DEFAULT`。
///
/// 与 b439 的 `dict_label_en` 缺失同族——都是"界面有、导出没有"。
///
/// ## 为什么不在 getter 里直接查
///
/// [`ExcelColumn::getter`] 是 `for<'a> fn(&'a T) -> CellValue<'a>`（函数指针，
/// 不能捕获环境），编译期拿不到字典表。故在**导出前**把 code 换成 label，
/// 之后照常走原有列定义。
///
/// ## 为什么不用静态映射
///
/// `sys_job_group` 是可被管理员编辑的**展示字典**（不是后端枚举）：改一行字典，
/// 界面立刻变，导出也必须跟着变。写死 `DEFAULT => 默认` 会在字典改名后让两边
/// 再次分裂，那正是本函数要消灭的东西。
///
/// ## 失败语义（为什么不让它变成导出失败）
///
/// 读字典失败 ⇒ 返回空表，调用方退回原始 code，并留一条 WARN。
/// 导出是只读报表：因为"标签查不到"就让用户拿不到文件，比标签退回 code 更糟。
/// 单个 code 未命中同理（字典里没有这一档 ⇒ 显示 code 比显示空白更可诊断）。
pub async fn dict_label_map(
    service: &crate::service::sys_dict_service::SysDictService,
    dict_type: &str,
    tenant_scope: Option<i64>,
) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    match service.get_dict_data_by_type(dict_type, tenant_scope).await {
        Ok(rows) => {
            for r in rows {
                let (Some(code), Some(label)) = (r.dict_value, r.dict_label) else {
                    // 行列缺失（历史脏数据）⇒ 跳过这一档，不伪造标签
                    continue;
                };
                // 英文优先、缺失回退中文——与前端 `resolveDictOptions` 同一判据
                let text = if crate::common::i18n::is_zh() {
                    label
                } else {
                    r.dict_label_en.unwrap_or(label)
                };
                map.insert(code, text);
            }
        }
        Err(e) => {
            tracing::warn!(
                dict_type,
                error = %e,
                "导出字典标签读取失败，该列退回原始 code（不影响导出本身）"
            );
        }
    }
    map
}

/// 按 `dict_label_map` 翻译单个值；未命中时原样返回。
///
/// 单独成函数是为了让调用点写成一行，并且**未命中的语义只在这里定义一次**
/// （多个导出各自 `map.get(..).unwrap_or(v)` 迟早会有一个写成 `unwrap_or_default()`，
/// 那会让未知 code 变成空白单元格——比显示 code 更不可诊断）。
pub fn dict_label_or_code(map: &std::collections::HashMap<String, String>, code: &str) -> String {
    map.get(code).cloned().unwrap_or_else(|| code.to_string())
}

#[cfg(test)]
mod tests {
    //! 覆盖意图：对 Excel 模块的纯逻辑（表头映射 / 字段 key 选择 / sheet 名净化 /
    //! 文件名净化 / Content-Disposition / RFC5987 编码 / 单元格值类型 / 导入模板与
    //! 读取回环）与异步导出响应（状态码 / 截断标记 / 响应体回读）做全面覆盖。

    use super::*;
    use serde::Serialize;

    use chrono::NaiveDateTime;
    use rust_xlsxwriter::Workbook;

    /// 漂移检测：列 key 必须存在于行类型的 JSON 序列化结果中
    ///
    /// 字段改名（serde rename / Rust 字段名）时本测试变红，早于前端发现。
    #[derive(Serialize, Clone, Debug)]
    #[serde(rename_all = "camelCase")]
    struct SampleRow {
        user_id: i64,
        user_name: String,
        dept_id: Option<i64>,
    }

    #[test]
    fn test_column_keys_exist_in_json() {
        let row = SampleRow {
            user_id: 1,
            user_name: "admin".into(),
            dept_id: Some(10),
        };
        let json = serde_json::to_string(&row).unwrap();
        let keys = ["userId", "userName", "deptId"];
        for k in keys {
            assert!(
                json.contains(&format!("\"{k}\"")),
                "漂移：key '{k}' 未出现在 JSON 输出 {json} 中"
            );
        }
    }

    #[test]
    fn test_column_keys_unique_and_nonempty() {
        // 同一导出列集的 key 不应重复或为空
        let cols: Vec<ExcelColumn<SampleRow>> = vec![
            ExcelColumn {
                key: "userId",
                header: ("用户编号", "User ID"),
                getter: |r| CellValue::Text(r.user_id.to_string().into()),
            },
            ExcelColumn {
                key: "userName",
                header: ("用户名称", "Username"),
                getter: |r| CellValue::Text(r.user_name.clone().into()),
            },
        ];
        let mut seen = std::collections::HashSet::new();
        for c in &cols {
            assert!(!c.key.is_empty(), "key 不能为空");
            assert!(seen.insert(c.key), "key 重复: {}", c.key);
        }
    }

    // ---------- 私有纯函数：build_xlsx_inner / sanitize_sheet_name ----------

    #[test]
    fn sanitize_sheet_name_replaces_illegal_chars_and_truncates() {
        // XLSX 非法字符 `[]:*?/\` → `_`
        assert_eq!(sanitize_sheet_name("a[b]:c*d?e/f\\g"), "a_b_c_d_e_f_g");
        // 超长 → 截断到 31 字符
        let long = "x".repeat(40);
        assert_eq!(sanitize_sheet_name(&long).chars().count(), 31);
        // 全空白 → Sheet1
        assert_eq!(sanitize_sheet_name("   "), "Sheet1");
        assert_eq!(sanitize_sheet_name(""), "Sheet1");
        // 非法字符全替换后为空 → Sheet1
        assert_eq!(sanitize_sheet_name("///"), "Sheet1");
        // 合法名原样保留
        assert_eq!(sanitize_sheet_name("用户列表"), "用户列表");
        // 首尾单引号（XLSX 禁止）与控制字符必须净化
        assert_eq!(sanitize_sheet_name("'季度报表'"), "季度报表");
        assert_eq!(sanitize_sheet_name("'"), "Sheet1");
        assert_eq!(sanitize_sheet_name("a\nb\tc"), "a_b_c");
        // 31 字符截断后落在末尾的单引号也要剥掉
        let tricky = format!("{}'{}", "x".repeat(30), "yyyyy");
        let sanitized = sanitize_sheet_name(&tricky);
        assert!(!sanitized.ends_with('\''), "sanitized={sanitized}");
        assert_eq!(sanitized.chars().count(), 30);
        // 净化后的结果必须能被 rust_xlsxwriter 接受并正常回读
        let cols = test_columns();
        let rows = test_rows();
        let bytes = build_xlsx_inner("'a:b'\n[c]", &cols, &rows, None)
            .expect("净化后不应再触发 set_name 错误");
        assert!(read_xlsx_rows(&bytes).is_ok());
    }

    #[test]
    fn build_xlsx_inner_headers_localized_zh() {
        let cols = test_columns();
        let rows = test_rows();
        let bytes = build_xlsx_inner("data", &cols, &rows, None).expect("构建 xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        // 默认（无 locale 注入 → zh）应输出中文表头
        assert_eq!(matrix[0], vec!["用户编号", "用户名称"]);
        // 数据行：Text 原样写入
        assert_eq!(matrix[1][0], "1");
        assert_eq!(matrix[1][1], "admin");
    }

    #[test]
    fn build_xlsx_inner_headers_localized_en() {
        let cols = test_columns();
        let rows = test_rows();
        // 注入 en-US 后表头应切换为英文
        let bytes = i18n::with_locale_sync("en-US", || {
            build_xlsx_inner("data", &cols, &rows, None).expect("构建 xlsx 失败")
        });
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        assert_eq!(matrix[0], vec!["User ID", "Username"]);
    }

    #[test]
    fn build_xlsx_inner_number_and_datetime_cells() {
        // getter 是 fn 指针（非捕获闭包），日期用测试helper 在闭包内重建；
        // 期望值另取同一 helper 的产物走同一换算。
        let cols = vec![
            ExcelColumn {
                key: "n",
                header: ("数值", "Number"),
                getter: |_: &SampleRow| CellValue::Number(42.5),
            },
            ExcelColumn {
                key: "t",
                header: ("时间", "Time"),
                getter: |_: &SampleRow| CellValue::DateTime(dt(2026, 1, 2, 3, 4, 5)),
            },
        ];
        let rows = vec![SampleRow {
            user_id: 1,
            user_name: "x".into(),
            dept_id: None,
        }];
        let bytes = build_xlsx_inner("data", &cols, &rows, None).expect("构建 xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        // 数字按整数形式读回（无小数），日期时间为字符串格式。
        // b352：单元格值经 format_utc_naive_local 由 UTC naive 换算成本地墙钟，
        // 期望值必须走同一换算（测试环境的时区不再钉死断言）。
        let dt_val = dt(2026, 1, 2, 3, 4, 5);
        let expected = chrono::TimeZone::from_utc_datetime(&chrono::Local, &dt_val)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        assert_eq!(matrix[1][0], "42.5");
        assert_eq!(matrix[1][1], expected);
    }

    #[test]
    fn build_xlsx_inner_empty_cells_and_opt_datetime() {
        // Empty 变体写入空白单元格；from_opt_datetime 将 None → Empty、Some → DateTime
        assert!(matches!(
            CellValue::from_opt_datetime(None),
            CellValue::Empty
        ));
        let cols = vec![
            ExcelColumn {
                key: "a",
                header: ("存在", "Has"),
                getter: |_: &SampleRow| CellValue::from_opt_datetime(Some(dt(2026, 3, 4, 5, 6, 7))),
            },
            ExcelColumn {
                key: "b",
                header: ("缺失", "Missing"),
                getter: |_: &SampleRow| CellValue::from_opt_datetime(None),
            },
        ];
        let rows = vec![SampleRow {
            user_id: 1,
            user_name: "x".into(),
            dept_id: None,
        }];
        let bytes = build_xlsx_inner("data", &cols, &rows, None).expect("构建 xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        // b352：期望值与写入侧同走 UTC→本地墙钟换算（时区不再钉死断言）
        let expected =
            chrono::TimeZone::from_utc_datetime(&chrono::Local, &dt(2026, 3, 4, 5, 6, 7))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
        assert_eq!(matrix[1][0], expected);
        assert_eq!(matrix[1][1], "", "None → Empty 应输出空白，而非误导默认值");
    }

    /// CSV 导出走"前缀单引号"中和，xlsx 侧不中和——因为它写的是**字符串单元格**，
    /// 公式只由 `write_formula` 产生。这条锁把"文本里以 `=` 开头不会变成公式"钉成
    /// 运行时事实：`read_xlsx_rows` 把公式错误与字符串都折叠成文本，看不出差别，
    /// 所以这里直接用 calamine 断言单元格的数据类型是 `Data::String`。
    #[test]
    fn text_cells_starting_with_formula_prefix_stay_literal() {
        const LITERAL: &str = "=HYPERLINK(\"http://evil\",\"x\")";
        let cols = vec![ExcelColumn {
            key: "v",
            header: ("值", "Value"),
            getter: |_: &SampleRow| CellValue::Text(LITERAL.into()),
        }];
        let rows = vec![SampleRow {
            user_id: 1,
            user_name: "x".into(),
            dept_id: None,
        }];
        let bytes = build_xlsx_inner("data", &cols, &rows, None).expect("构建 xlsx 失败");
        let mut wb = Xlsx::new(Cursor::new(&bytes)).expect("xlsx 解析失败");
        let range = wb.worksheet_range("data").expect("工作表读取失败");
        let cell = range.get_value((1, 0)).expect("数据单元格必须存在");
        assert!(
            matches!(cell, calamine::Data::String(_)),
            "以 = 开头的文本必须落成字符串单元格，不得变成公式（预期 Data::String，实际 {cell:?}）"
        );
        assert_eq!(import_cell_to_string(cell), LITERAL);
    }

    #[test]
    fn build_xlsx_inner_field_selection_and_errors() {
        let cols = test_columns();
        let rows = test_rows();
        let fields = vec!["userName".to_string(), "userId".to_string()];
        let bytes = build_xlsx_inner("data", &cols, &rows, Some(&fields)).expect("构建 xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        // 按 fields 顺序选择列（key 匹配）
        assert_eq!(matrix[0], vec!["用户名称", "用户编号"]);
        assert_eq!(matrix[1], vec!["admin", "1"]);

        // 空列表 = 全部列
        let empty: Vec<String> = vec![];
        let bytes = build_xlsx_inner("data", &cols, &rows, Some(&empty)).expect("构建 xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        assert_eq!(matrix[0].len(), 2);

        // 全部未命中 → 400（b424 起文案换 `fields_unknown` 并点名未知 key）
        let miss = vec!["nope".to_string()];
        let err = build_xlsx_inner("data", &cols, &rows, Some(&miss)).unwrap_err();
        assert_eq!(err.code, 400);
        assert!(
            err.message.contains("nope"),
            "错误必须点名未知字段，实际: {}",
            err.message
        );

        // b424：**部分未命中同样 400**——原实现静默丢掉未知列（勾 3 列只得 2 列、
        // 无任何提示），与"全错就 400"是两个严格度。这里同时钉住"已知列不得丢"：
        // 错误信息里只出现未知项，命中项照旧可用（用另一条成功用例证明）。
        let partial = vec!["userName".to_string(), "driftedKey".to_string()];
        let err = build_xlsx_inner("data", &cols, &rows, Some(&partial)).unwrap_err();
        assert_eq!(err.code, 400, "部分未命中必须拒绝而非静默少列");
        assert!(
            err.message.contains("driftedKey") && !err.message.contains("userName"),
            "只点名未知项，实际: {}",
            err.message
        );
        let ok = build_xlsx_inner("data", &cols, &rows, Some(&["userName".to_string()]))
            .expect("已知列必须可用");
        let m = read_xlsx_rows(&ok).expect("回读失败");
        assert_eq!(m[0], vec!["用户名称"]);
    }

    // ---------- 文件名清洗 / RFC5987 / Content-Disposition ----------
    // b139：三个纯函数已迁至 `common::http_download`，其单测随实现迁走；
    // 本模块只保留一条"xlsx 响应真的带 filename*"的接线断言（见下方导出测试）。

    // ---------- import_cell_to_string（私有） ----------

    #[test]
    fn import_cell_to_string_variants() {
        use calamine::Data;
        assert_eq!(import_cell_to_string(&Data::String("s".into())), "s");
        assert_eq!(import_cell_to_string(&Data::Int(42)), "42");
        assert_eq!(import_cell_to_string(&Data::Int(-7)), "-7");
        // 整数浮点 → 无小数
        assert_eq!(import_cell_to_string(&Data::Float(3.0)), "3");
        // 小数保留（用非圆周率近似值，避免 clippy::approx_constant 误报）
        assert_eq!(import_cell_to_string(&Data::Float(2.76)), "2.76");
        // 大数（>= 1e15）不再取整，避免精度损失
        assert_eq!(
            import_cell_to_string(&Data::Float(1e15)),
            "1000000000000000"
        );
        assert_eq!(import_cell_to_string(&Data::Bool(true)), "true");
        // 其余变体 → 空串
        assert_eq!(
            import_cell_to_string(&Data::DateTime(calamine::ExcelDateTime::new(
                1.5,
                calamine::ExcelDateTimeType::DateTime,
                false
            ))),
            ""
        );
        assert_eq!(import_cell_to_string(&Data::DateTimeIso("2026".into())), "");
        assert_eq!(import_cell_to_string(&Data::DurationIso("P1D".into())), "");
        assert_eq!(import_cell_to_string(&Data::Empty), "");
        assert_eq!(
            import_cell_to_string(&Data::Error(calamine::CellErrorType::NA)),
            ""
        );
    }

    #[test]
    fn read_xlsx_rows_handles_invalid_bytes_and_empty_sheet() {
        // 非法 xlsx 字节 → 解析失败（400）
        let err = read_xlsx_rows(b"not an xlsx file at all").unwrap_err();
        assert_eq!(err.code, 400);
        // 空字节 → 解析失败（同样 400）
        assert!(read_xlsx_rows(b"").is_err());
    }

    #[test]
    fn read_xlsx_rows_empty_workbook_returns_empty() {
        // 无工作表的 xlsx：读取成功但返回空矩阵
        let mut wb = Workbook::new();
        let bytes = wb.save_to_buffer().expect("空工作簿保存失败");
        let rows = read_xlsx_rows(&bytes).expect("空工作簿应可读");
        assert!(rows.is_empty());
    }

    // ---------- b225：导入行数硬顶 ----------

    /// 行数硬顶：超过 `max_rows` 在**读取阶段**就 400（含表头计数），恰好等于上限时放行。
    ///
    /// 为什么钉"等于上限仍放行"：上限的判断写成 `>` 而不是 `>=`，差一行的批会被无故拒绝；
    /// 两个方向都要有断言，否则"总是拒绝"也能让"超限被拒"这条通过。
    #[test]
    fn read_xlsx_rows_limited_caps_rows() {
        let columns = vec![ImportColumn {
            header: ("用户名", "Username"),
            sample: "admin",
            width: 20.0,
        }];
        let bytes = build_import_template_bytes("导入用户", &columns, true).expect("模板生成失败");

        let ok = read_xlsx_rows_limited(&bytes, 2).expect("2 行上限应放行");
        assert_eq!(ok.len(), 2, "表头 + 示例行 = 2 行");
        assert_eq!(ok[0], vec!["用户名"]);

        let err = read_xlsx_rows_limited(&bytes, 1).expect_err("1 行上限必须拒绝 2 行文件");
        assert_eq!(err.code, 400, "超限必须是 400（可行动），实际: {err:?}");
        assert!(
            err.message.contains('1'),
            "错误必须给出上限，实际: {}",
            err.message
        );
        // 默认入口沿用同一个上限常量
        assert_eq!(MAX_IMPORT_ROWS, 10_000);
    }

    #[test]
    fn read_xlsx_rows_limited_rejects_sparse_row_and_column_spans() {
        // 稀疏超大行: 只有 2 个非空单元格，但跨 50 万行。流式读取在第二个单元格处
        // 就拒绝，不得先按行跨度铺平整张表。
        let mut wb = Workbook::new();
        let ws = wb.add_worksheet();
        ws.write_string(0, 0, "a").expect("写夹具失败");
        ws.write_string(500_000, 0, "b").expect("写夹具失败");
        let bytes = wb.save_to_buffer().expect("保存夹具失败");
        let err = read_xlsx_rows_limited(&bytes, 10).expect_err("稀疏跨行必须按行数上限拒绝");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("10"), "{}", err.message);

        // 稀疏超大列: 300 列跨度超过 MAX_IMPORT_COLUMNS=256。
        let mut wb = Workbook::new();
        let ws = wb.add_worksheet();
        ws.write_string(0, 0, "a").expect("写夹具失败");
        ws.write_string(0, 300, "far").expect("写夹具失败");
        let bytes = wb.save_to_buffer().expect("保存夹具失败");
        assert_eq!(MAX_IMPORT_COLUMNS, 256);
        let err = read_xlsx_rows_limited(&bytes, 10).expect_err("超宽列跨度必须拒绝");
        assert_eq!(err.code, 400);
        assert!(err.message.contains("256"), "{}", err.message);
    }

    #[test]
    fn read_xlsx_rows_materializes_bounding_box_like_range() {
        let mut wb = Workbook::new();
        let ws = wb.add_worksheet();
        ws.write_string(0, 1, "A").expect("写夹具失败");
        ws.write_string(2, 0, "B").expect("写夹具失败");
        let bytes = wb.save_to_buffer().expect("保存夹具失败");
        let rows = read_xlsx_rows(&bytes).expect("回读失败");
        assert_eq!(
            rows,
            vec![
                vec!["".to_string(), "A".to_string()],
                vec!["".to_string(), "".to_string()],
                vec!["B".to_string(), "".to_string()],
            ],
            "空白行与矩形补空必须与旧 Range 视图一致"
        );
    }

    #[test]
    fn xlsx_preflight_rejects_zip_budget_before_calamine() {
        let columns = vec![ImportColumn {
            header: ("用户名", "Username"),
            sample: "admin",
            width: 20.0,
        }];
        let bytes = build_import_template_bytes("导入用户", &columns, true).expect("模板生成失败");
        // 合法模板在生产限额下必须通过预检
        assert!(preflight_xlsx_archive(&bytes).is_ok());
        // 压到极小体量上限或 0 条目上限 → 400 content_too_large，而不是交给 calamine 展开
        let by_total = preflight_xlsx_archive_with_limits(&bytes, 512, u64::MAX, 16).unwrap_err();
        assert_eq!(by_total.code, 400);
        assert!(by_total.message.contains("MiB"), "{}", by_total.message);
        let by_entries =
            preflight_xlsx_archive_with_limits(&bytes, 0, u64::MAX, u64::MAX).unwrap_err();
        assert_eq!(by_entries.code, 400);
        // 非法 zip 字节仍稳定返回 400 解析失败，不 panic
        let malformed = preflight_xlsx_archive(b"not a zip").unwrap_err();
        assert_eq!(malformed.code, 400);
    }

    /// b551 形状锁：生产路径必须走流式读取 + 压缩包预检，不能回退到整表 `worksheet_range`。
    #[test]
    fn read_xlsx_rows_limited_is_wired_to_streaming_reader_and_preflight() {
        let src = include_str!("excel.rs");
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        assert!(
            prod.contains("preflight_xlsx_archive(bytes)?;"),
            "生产路径必须先做 zip 预检"
        );
        assert!(
            prod.contains("worksheet_cells_reader(&sheet_name)"),
            "生产路径必须使用流式 cell reader"
        );
        assert!(
            prod.contains("reader.next_cell()"),
            "生产路径必须逐格拉取并及时按行/列跨度拒绝"
        );
    }

    // ---------- 导入模板（B3） ----------

    #[test]
    fn build_import_template_bytes_roundtrip_zh_and_en() {
        let columns = vec![
            ImportColumn {
                header: ("用户名", "Username"),
                sample: "admin",
                width: 20.0,
            },
            ImportColumn {
                header: ("邮箱", "Email"),
                sample: "a@b.com",
                width: 30.0,
            },
        ];
        let bytes = build_import_template_bytes("导入用户", &columns, true).expect("模板生成失败");
        let rows = read_xlsx_rows(&bytes).expect("模板回读失败");
        // 中文 locale：第 1 行为中文表头，第 2 行为示例
        assert_eq!(rows[0], vec!["用户名", "邮箱"]);
        assert_eq!(rows[1], vec!["admin", "a@b.com"]);

        let bytes_en =
            build_import_template_bytes("Import", &columns, false).expect("模板生成失败");
        let rows_en = read_xlsx_rows(&bytes_en).expect("模板回读失败");
        assert_eq!(rows_en[0], vec!["Username", "Email"]);
    }

    // ---------- 异步导出（export_to_excel / export_to_excel_with_fields） ----------

    #[tokio::test]
    async fn export_to_excel_full_response_and_roundtrip() {
        let cols = test_columns();
        let rows = test_rows();
        let resp = export_to_excel("数据", "报告.xlsx", &cols, &rows)
            .await
            .expect("导出失败");
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        );
        // 非 ASCII 文件名 → RFC5987
        let cd = resp
            .headers()
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .expect("应存在 Content-Disposition");
        assert!(cd.contains("filename*=UTF-8''"), "实际: {cd}");
        // b365：SPA 的保存名来源是 download-filename（不是 Content-Disposition）——
        // 必须与 Content-Disposition 同源且可被前端 decodeURIComponent 还原
        let df = resp
            .headers()
            .get("download-filename")
            .and_then(|v| v.to_str().ok())
            .expect("xlsx 导出必须带 download-filename（否则前端保存名恒为兜底）");
        assert_eq!(df, crate::common::http_download::url_encode("报告.xlsx"));
        // 未截断 → 无 X-Export-Truncated
        assert!(resp.headers().get("X-Export-Truncated").is_none());

        // 响应体回读：表头 + 数据
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("读取响应体失败");
        let matrix = read_xlsx_rows(&body).expect("响应体应为合法 xlsx");
        assert_eq!(matrix[0], vec!["用户编号", "用户名称"]);
        assert_eq!(matrix[1], vec!["1", "admin"]);
    }

    #[tokio::test]
    async fn export_to_excel_with_fields_and_truncation() {
        let cols = test_columns();
        let rows = test_rows();
        let fields = vec!["userName".to_string()];
        let resp =
            export_to_excel_with_fields("数据", "plain.xlsx", &cols, &rows, Some(&fields), true)
                .await
                .expect("导出失败");
        // 显式 truncated=true → 设置标记
        assert_eq!(
            resp.headers()
                .get("X-Export-Truncated")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("读取响应体失败");
        let matrix = read_xlsx_rows(&body).expect("响应体应为合法 xlsx");
        assert_eq!(matrix[0], vec!["用户名称"]);
        assert_eq!(matrix[1], vec!["admin"]);
    }

    #[tokio::test]
    async fn export_to_excel_auto_truncated_at_threshold() {
        // 行数触及 EXPORT_MAX_ROWS → 自动截断标记（N5）
        let cols = test_columns();
        let row = SampleRow {
            user_id: 1,
            user_name: "u".into(),
            dept_id: None,
        };
        let rows: Vec<SampleRow> = std::iter::repeat_n(row, EXPORT_MAX_ROWS as usize).collect();
        let resp = export_to_excel("数据", "big.xlsx", &cols, &rows)
            .await
            .expect("导出失败");
        assert_eq!(
            resp.headers()
                .get("X-Export-Truncated")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
    }

    #[tokio::test]
    async fn export_blank_fields_keep_all_columns() {
        // fields 为空串列表 → 全部列（与 None 等价）
        let cols = test_columns();
        let rows = test_rows();
        let resp = export_to_excel_with_fields("数据", "x.xlsx", &cols, &rows, Some(&[]), false)
            .await
            .expect("导出失败");
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("读取响应体失败");
        let matrix = read_xlsx_rows(&body).expect("响应体应为合法 xlsx");
        assert_eq!(matrix[0].len(), 2);
    }

    // ---------- 测试辅助 ----------

    /// 构造跨 Text 类型列（供表头 / 字段选择 / 导出测试复用）
    fn test_columns() -> Vec<ExcelColumn<SampleRow>> {
        vec![
            ExcelColumn {
                key: "userId",
                header: ("用户编号", "User ID"),
                getter: |r| CellValue::Text(r.user_id.to_string().into()),
            },
            ExcelColumn {
                key: "userName",
                header: ("用户名称", "Username"),
                getter: |r| CellValue::Text(r.user_name.clone().into()),
            },
        ]
    }

    fn test_rows() -> Vec<SampleRow> {
        vec![SampleRow {
            user_id: 1,
            user_name: "admin".into(),
            dept_id: Some(10),
        }]
    }

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> NaiveDateTime {
        NaiveDateTime::new(
            chrono::NaiveDate::from_ymd_opt(y, mo, d).expect("合法日期"),
            chrono::NaiveTime::from_hms_opt(h, mi, s).expect("合法时间"),
        )
    }

    /// 用当前（测试）线程执行闭包：build_xlsx 为纯同步（with_locale_sync + 内存构建）
    #[tokio::test]
    async fn build_xlsx_uses_locale_and_writes_cells() {
        let cols = test_columns();
        let rows = test_rows();
        let bytes =
            build_xlsx("数据", &cols, &rows, None, "en-US".to_string()).expect("build_xlsx 失败");
        let matrix = read_xlsx_rows(&bytes).expect("回读失败");
        // locale 经 build_xlsx 注入 en-US → 英文表头
        assert_eq!(matrix[0], vec!["User ID", "Username"]);
        assert_eq!(matrix[1], vec!["1", "admin"]);
    }

    #[tokio::test]
    async fn export_to_excel_constant_memory_path() {
        // 行数超过阈值走 constant_memory 流式分支（不写内存二次拷贝）
        let cols = test_columns();
        let row = SampleRow {
            user_id: 1,
            user_name: "u".into(),
            dept_id: None,
        };
        let rows: Vec<SampleRow> =
            std::iter::repeat_n(row, CONSTANT_MEMORY_THRESHOLD + 1).collect();
        let resp = export_to_excel("big", "big.xlsx", &cols, &rows)
            .await
            .expect("大数据导出失败");
        let body = axum::body::to_bytes(resp.into_body(), 1 << 24)
            .await
            .expect("读取响应体失败");
        let matrix = read_xlsx_rows(&body).expect("响应体应为合法 xlsx");
        assert_eq!(matrix.len(), CONSTANT_MEMORY_THRESHOLD + 2); // 表头 + 数据行
        assert_eq!(matrix[1][0], "1");
    }

    #[test]
    fn constant_memory_threshold_positive() {
        // 阈值常量为正且导出上限合理（防止误改破坏内存保护语义）
        const _: () = assert!(
            CONSTANT_MEMORY_THRESHOLD > 0 && EXPORT_MAX_ROWS as usize > CONSTANT_MEMORY_THRESHOLD
        );
    }

    /// b422 形状锁：导出的**下载文件名**必须与**工作表名**是同一份本地化文案。
    ///
    /// 立案（真机取证）：16 条导出都写 `export_to_excel(sheet, "<ascii_basename>", …)`，
    /// 于是中文用户下载到 `oper_log.xlsx`，打开后工作表却叫「操作日志」；b421 补了缺失的
    /// `.xlsx` 后缀，但"两个名字不同源"这件事还在。修法是把第二实参改成与第一实参
    /// **同一个** `crate::tr!("excel.sheet.*")` 表达式（复用既有键，不新增 i18n 键）。
    ///
    /// 锁的形态刻意是"逐调用点比对两个实参"，而不是"数某个字符串出现 32 次"：
    /// 前者对新增导出端点自动生效（第 17 条若又写 ASCII 基名会当场红），
    /// 后者只是把今天的数字钉住，明天加一条就变成要人工重数。
    #[test]
    fn export_filename_is_the_same_localized_text_as_sheet_name() {
        use crate::common::prod_scan::{Scan, prod_file, rel_paths};

        /// 取调用括号内的顶层实参（括号配平；`crate::tr!("…")` 自带右括号，
        /// 按 `),` 截断会把第一个实参切掉半截 ⇒ 锁恒真）。
        fn top_level_args(s: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut depth = 0i32;
            let mut cur = String::new();
            for ch in s.chars() {
                match ch {
                    '(' | '[' | '{' => {
                        depth += 1;
                        cur.push(ch);
                    }
                    ')' | ']' | '}' => {
                        if depth == 0 {
                            break; // 最外层右括号 ⇒ 实参列表结束
                        }
                        depth -= 1;
                        cur.push(ch);
                    }
                    ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
                    _ => cur.push(ch),
                }
            }
            if !cur.trim().is_empty() {
                out.push(cur);
            }
            out
        }

        let cfg = Scan::default();
        let mut rels = rel_paths("src/handler");
        rels.extend(rel_paths("src/ai"));

        let mut checked = 0usize;
        for rel in &rels {
            let text = prod_file(rel, &cfg).lines.join("\n");
            for fname in ["export_to_excel_with_fields(", "export_to_excel("] {
                let mut from = 0usize;
                while let Some(pos) = text[from..].find(fname) {
                    let at = from + pos + fname.len();
                    from = at;
                    let parts = top_level_args(&text[at..]);
                    if parts.len() < 2 {
                        continue;
                    }
                    let sheet = parts[0].trim().to_string();
                    let file = parts[1].trim().to_string();
                    assert!(
                        sheet.starts_with("&crate::tr!(\"excel.sheet."),
                        "{rel}: 第一个实参应是 crate::tr!(\"excel.sheet.*\")，实际 {sheet:?}"
                    );
                    assert_eq!(
                        file, sheet,
                        "{rel}: 下载文件名必须与工作表名同源（同一个 tr! 表达式）。\
                         写成 ASCII 基名会让中文用户拿到 `oper_log.xlsx` 而工作表叫「操作日志」"
                    );
                    // b441：`with_fields` 的最后一个实参是 truncation 标记。
                    // 硬编码 `false` 会让这条导出链**永远不提示"只导了一部分"**——
                    // 行数上限 5 万照样生效，用户拿到的是砍断的文件而界面说"成功"。
                    // 判据只拦字面 `false`：真正从行数推导的写法（`export_is_truncated(..)`
                    // 或布尔变量）一律放行，因为它们的值在编译期不可知。
                    if fname == "export_to_excel_with_fields(" && parts.len() >= 6 {
                        let flag = parts[parts.len() - 1].trim();
                        assert_ne!(
                            flag, "false",
                            "{rel}: 导出截断标记不得硬编码 false —— 取数上限 \
                             EXPORT_MAX_ROWS 会在行数触顶时静默砍断数据，而这个标记是\
                             前端 `plugins/download.ts` 弹「仅导出部分记录」的唯一信号。\
                             改用 `crate::common::excel::export_is_truncated(rows.len())`"
                        );
                    }
                    checked += 1;
                }
            }
        }
        assert!(
            checked >= 16,
            "采集面异常：只找到 {checked} 个导出调用点（预期 >=16）——锚点失配时本锁会恒真"
        );
    }
    /// b441：截断判据的**行为**判据（不是形状）。
    ///
    /// CSV 导出（`audit/handler.rs`）与 Excel 导出（本模块）观测的数据源不同，
    /// 但"什么时候该提示用户'只导了一部分'"只能有一种答案。CSV 侧曾有一份私有
    /// 副本、本侧则把标记硬编码 `false` —— 注释声称"同一口径"而实际没有判据。
    /// 现在两边共用 [`export_is_truncated`]，本判据钉住**边界取值**本身。
    #[test]
    fn export_truncation_flag_is_same_ruler_as_audit_csv() {
        let max = crate::common::page::EXPORT_MAX_ROWS as usize;

        // 边界三连：0 / 上限-1 / 上限
        assert!(!export_is_truncated(0), "空结果不是截断");
        assert!(
            !export_is_truncated(max - 1),
            "上限-1 行说明没取满，不该提示截断（误报一次就永久失去可信度）"
        );
        assert!(
            export_is_truncated(max),
            "行数恰好触顶 ⇒ 可能还有更多没取出来，必须提示（不额外 COUNT 就无法区分）"
        );
        assert!(export_is_truncated(max + 1), "超过上限当然要提示");
    }

    /// 反向控制组：拦"硬编码 false"的那条判据必须真的能失败。
    ///
    /// 直接拿生产源码里的实参解析器（`top_level_args`）跑合成样本，确保
    /// ① 字面 `false` 会被识别；② 从行数推导的写法不会被误伤。
    #[test]
    fn truncation_arg_guard_catches_literal_false_only() {
        fn last_arg(call: &str) -> Option<String> {
            fn top_level_args(s: &str) -> Vec<String> {
                let mut out = Vec::new();
                let mut depth = 0i32;
                let mut cur = String::new();
                for ch in s.chars() {
                    match ch {
                        '(' | '[' | '{' => {
                            depth += 1;
                            cur.push(ch);
                        }
                        ')' | ']' | '}' => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                            cur.push(ch);
                        }
                        ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
                        _ => cur.push(ch),
                    }
                }
                if !cur.trim().is_empty() {
                    out.push(cur);
                }
                out
            }
            let at =
                call.find("export_to_excel_with_fields(")? + "export_to_excel_with_fields(".len();
            top_level_args(&call[at..])
                .last()
                .map(|s| s.trim().to_string())
        }

        // 必须被判红：真实历史形态
        let bad =
            r#"export_to_excel_with_fields("s", "f", &cols, &rows, fields.as_deref(), false)"#;
        assert_eq!(
            last_arg(bad).as_deref(),
            Some("false"),
            "字面 false 必须被取到"
        );

        // 不得误伤：从行数推导 / 变量
        let good_fn = r#"export_to_excel_with_fields("s", "f", &cols, &rows, None, crate::common::excel::export_is_truncated(rows.len()))"#;
        assert_ne!(
            last_arg(good_fn).as_deref(),
            Some("false"),
            "从行数推导的写法不得被判红"
        );
        let good_var =
            r#"export_to_excel_with_fields("s", "f", &cols, &rows, fields.as_deref(), truncated)"#;
        assert_ne!(
            last_arg(good_var).as_deref(),
            Some("false"),
            "布尔变量不得被判红"
        );
    }
}

#[cfg(test)]
mod b444_export_status_dict {
    //! 全站导出「状态类列」必须走字典的清单锁（b444）。
    //!
    //! ## 立的案
    //!
    //! b439 修了 `MyLoginPanel` 的列渲染（筛选走字典、列手写二元分支），
    //! b440 修了 5 个页面的 `status` + 1 个导出的 `jobGroup` —— 但**都没扫导出侧**。
    //! b444 把「界面走字典」与「导出走手写分支」逐页对照，又抓出 6 个 handler / 9 处：
    //!
    //! | 导出 | 界面事实源 | 导出原写法 |
    //! | --- | --- | --- |
    //! | `sys_role_handler` status | `sys_normal_disable` | `if status=="0" {正常} else {停用}` |
    //! | `sys_post_handler` status | `sys_normal_disable` | 同上 |
    //! | `sys_user_handler` status | `sys_normal_disable` | 同上 |
    //! | `sys_web_hook_handler` status | `sys_normal_disable` | `if … {启用} else {停用}` |
    //! | `sys_web_hook_handler` logs status | `sys_common_status` | `if … {成功} else {失败}` |
    //! | `sys_job_log_handler` status | `sys_common_status` | 同上 |
    //! | `sys_logininfor_handler` status | `sys_common_status` | 同上 |
    //! | `sys_oper_log_handler` status | `sys_common_status` | `if … {正常} else {异常}` |
    //!
    //! 二元分支的两个后果（与 b440 记录的逐字相同）：
    //! ① **未知值被冒充**成某一档（字典版未命中显示原 code，至少可诊断）；
    //! ② 管理员在字典页改名后**列表变了、导出不变** —— 同一份数据两套词。
    //!
    //! ## 为什么用源码判据
    //!
    //! `ExcelColumn::getter` 是 `for<'a> fn(&'a T) -> CellValue<'a>`（**函数指针**，
    //! 捕获不到环境）⇒ 翻译只能发生在导出前的行数据改写。观测点是**声明面**：
    //! 这 6 个 `export` 函数体里必须出现 `dict_label_map` + 对应字典名 + `dict_label_or_code`。
    //!
    //! ## 反向控制组（刻意不改的两处）
    //!
    //! `sys_dict_handler` 的 `dict_type_export` / `dict_data_export` **保留**手写分支：
    //! 它们导的就是字典表本身，查字典会自引用；且字典导出用于**备份/迁移**，
    //! 原始 code 才可回灌。这两处若被"顺手统一"掉，本模块会红。

    /// 从源码里切出 `pub async fn <name>(` 起、下一个顶层 `}` 前的函数体。
    fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
        let anchor = format!("pub async fn {name}(");
        let start = match src.find(&anchor) {
            Some(i) => i,
            None => return "",
        };
        let bytes = src.as_bytes();
        let mut depth = 0i32;
        let mut i = start;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &src[start..=i];
                    }
                }
                _ => {}
            }
            i += 1;
        }
        ""
    }

    #[test]
    fn every_status_column_is_translated_from_its_dict() {
        // (文件, 源码, 函数名, 字典名)
        let cases: [(&str, &str, &str, &str); 8] = [
            (
                "sys_role_handler.rs",
                include_str!("../handler/sys_role_handler.rs"),
                "export",
                "sys_normal_disable",
            ),
            (
                "sys_post_handler.rs",
                include_str!("../handler/sys_post_handler.rs"),
                "export",
                "sys_normal_disable",
            ),
            (
                "sys_user_handler.rs",
                include_str!("../handler/sys_user_handler.rs"),
                "export",
                "sys_normal_disable",
            ),
            (
                "sys_web_hook_handler.rs",
                include_str!("../handler/sys_web_hook_handler.rs"),
                "export",
                "sys_normal_disable",
            ),
            (
                "sys_web_hook_handler.rs",
                include_str!("../handler/sys_web_hook_handler.rs"),
                "log_export",
                "sys_common_status",
            ),
            (
                "sys_job_log_handler.rs",
                include_str!("../handler/sys_job_log_handler.rs"),
                "export",
                "sys_common_status",
            ),
            (
                "sys_logininfor_handler.rs",
                include_str!("../handler/sys_logininfor_handler.rs"),
                "export",
                "sys_common_status",
            ),
            (
                "sys_oper_log_handler.rs",
                include_str!("../handler/sys_oper_log_handler.rs"),
                "export",
                "sys_common_status",
            ),
        ];

        for (file, src, fn_name, dict) in cases {
            let body = fn_body(src, fn_name);
            assert!(
                !body.is_empty(),
                "{file}::{fn_name} 切片失败 —— 本判据不可信（不是「已翻译」）"
            );
            assert!(
                body.contains("dict_label_map"),
                "{file}::{fn_name} 未调用 dict_label_map —— status 列会导出成手写二元分支：\
                 未知值被冒充成某一档，且字典改名后列表变、导出不变（b444 立案）"
            );
            assert!(
                body.contains(dict),
                "{file}::{fn_name} 没读 `{dict}` 字典 —— 翻译了别的字典等于没修"
            );
            assert!(
                body.contains("dict_label_or_code"),
                "{file}::{fn_name} 未走 dict_label_or_code —— 未命中语义必须只定义一次\
                 （`unwrap_or_default()` 会让未知 code 变成空白单元格）"
            );
            // 关键：行数据改写后，列定义里**不得**再有手写二元分支。
            //
            // ⚠ 必须先剥注释再判（b444 实测踩过）：修复时我在同一函数里写了说明
            // 「原写法是 `if r.status == "0" {…}`」，按字面扫会命中**那段注释**，
            // 判据在正确实现上报红（b439 的 `include_str!` 自吞是同一族）。
            // 观测对象是**生产代码**，不是"文件里出现过这个字符串"。
            let prod = strip_comments(body);
            assert!(
                !prod.contains(r#"== Some("0")"#) && !prod.contains(r#"== "0""#),
                "{file}::{fn_name} 仍残留 `== \"0\"` 的二元分支 —— 字典翻译写了但列没用上，\
                 两套判据并存比只有一套更糟（谁生效取决于先后）"
            );
        }
    }

    /// 反向控制组：`sys_dict_handler` 的两处**必须保留**手写分支。
    ///
    /// 它们导的是字典表自身：查字典会自引用；且字典导出的用途是备份/迁移，
    /// 原始 code 才可回灌。被"顺手统一"掉时本判据红。
    #[test]
    fn dict_self_export_keeps_raw_branch() {
        let src = include_str!("../handler/sys_dict_handler.rs");
        for fn_name in ["dict_type_export", "dict_data_export"] {
            let body = fn_body(src, fn_name);
            assert!(!body.is_empty(), "sys_dict_handler::{fn_name} 切片失败");
            assert!(
                body.contains(r#"Some("0")"#),
                "sys_dict_handler::{fn_name} 的手写状态分支被改掉了 —— 本导出导的就是字典表，\
                 查字典会自引用；且导出用于备份/回灌，原始 code 才可回灌。\
                 若确实要改，必须先证明回灌链路仍能拿到原始值"
            );
        }
    }

    /// 剥掉 Rust 行注释与块注释（字符串字面量里的 `//` 会被误剥，
    /// 但本判据扫的片段不含含 `//` 的字符串常量，可接受）。
    fn strip_comments(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        let bytes = src.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // 块注释
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                out.push('\n');
                continue;
            }
            // 行注释
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }

    /// 采集面自检：`fn_body` 必须真的切到函数体（否则上面所有 `contains` 都空转）。
    #[test]
    fn fn_body_slices_real_function_bodies() {
        let src = include_str!("../handler/sys_role_handler.rs");
        let body = fn_body(src, "export");
        assert!(body.contains("ExcelColumn"), "切片没拿到列清单");
        assert!(body.contains("export_to_excel"), "切片没覆盖到导出调用");
        assert!(
            fn_body(src, "no_such_function").is_empty(),
            "不存在的函数必须返回空 —— 否则「切片失败」与「判据通过」会混为一谈"
        );
    }
}
