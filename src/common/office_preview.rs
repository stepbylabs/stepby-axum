// stepby-axum/src/common/office_preview.rs
//! Office 文档（docx / xlsx / pptx）在线预览解析（b629）。
//!
//! 设计取舍：
//! - **不引入外部 LibreOffice / OnlyOffice 转换服务**：本仓库已依赖 `zip`、`quick-xml`、
//!   `calamine`，直接解析 OOXML 包即可得到可渲染的结构化文本；
//! - **只支持现代 OOXML 三格式**（`.docx` / `.xlsx` / `.pptx`）：legacy `.doc`/`.xls` 为
//!   二进制格式，当前没有可靠且低成本的纯 Rust 解析器，界面继续只提供下载；
//! - **硬上限**：压缩包条目数 / 单条解压字节 / 总解压字节（防 Zip bomb），以及响应中的
//!   文本总字符数、块数、工作表数、行列数、幻灯片数，超限一律截断并标记 `truncated=true`；
//! - **解析失败 fail-closed**：损坏的 XML / ZIP / 工作簿返回 400，不静默返回空文档冒充成功。

use std::collections::HashMap;
use std::io::{Cursor, Read};

use calamine::{Data, Reader as _, Xlsx};
use quick_xml::events::{BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader as XmlReader, XmlVersion};
use serde::Serialize;
use utoipa::ToSchema;

use crate::common::error::AppError;

/// 允许在线预览的单文件体积上限（字节）。
///
/// 与通用上传默认上限 10MB 对齐并留出余量；分片上传可能产生更大的文件，
/// 预览接口在读取前按本上限拒绝（413），不会把整份大文件读进内存。
pub const MAX_OFFICE_PREVIEW_BYTES: usize = 16 * 1024 * 1024;

const MAX_ARCHIVE_ENTRIES: usize = 512;
const MAX_ARCHIVE_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

const MAX_PREVIEW_TEXT_CHARS: usize = 60_000;

const MAX_DOCX_BLOCKS: usize = 300;
const MAX_DOCX_TABLE_ROWS: usize = 100;
const MAX_DOCX_TABLE_COLS: usize = 30;

const MAX_XLSX_SHEETS: usize = 8;
const MAX_XLSX_ROWS: usize = 200;
const MAX_XLSX_COLS: usize = 50;
const MAX_XLSX_CELLS: usize = 8_000;
const MAX_CELL_CHARS: usize = 1_000;

const MAX_PPTX_SLIDES: usize = 60;
const MAX_PPTX_PARAGRAPHS_PER_SLIDE: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OfficePreviewResult {
    /// `docx` / `xlsx` / `pptx`
    pub format: String,
    /// 是否因体量 / 行列 / 文本上限被截断
    pub truncated: bool,
    /// docx：标题、段落、列表、表格
    pub blocks: Vec<OfficeBlock>,
    /// xlsx：工作表与单元格矩阵
    pub sheets: Vec<OfficeSheet>,
    /// pptx：幻灯片与文本段落
    pub slides: Vec<OfficeSlide>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OfficeBlock {
    /// `heading` / `paragraph` / `list` / `table`
    pub kind: String,
    /// 标题级别 1-6；非标题为 0
    pub level: u8,
    /// 文本内容（表格块为空）
    pub text: String,
    /// 表格行（仅 `table` 块非空）
    pub rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OfficeSheet {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OfficeSlide {
    /// 幻灯片序号（从 1 开始）
    pub index: u32,
    pub paragraphs: Vec<String>,
}

fn invalid_office_error() -> AppError {
    AppError::bad_request(&crate::tr!("error.file.preview_invalid"))
}

fn invalid_office_with_source<E>(e: E) -> AppError
where
    E: std::error::Error + Send + Sync + 'static,
{
    invalid_office_error().with_source(e)
}

fn too_complex_error() -> AppError {
    AppError::new(413, crate::tr!("error.file.preview_too_complex"))
}

/// 预览文本字符预算：跨段落 / 单元格 / 幻灯片共享，防止单份文档撑大响应。
struct TextBudget {
    remaining: usize,
    truncated: bool,
}

impl TextBudget {
    fn new() -> Self {
        Self {
            remaining: MAX_PREVIEW_TEXT_CHARS,
            truncated: false,
        }
    }

    fn append(&mut self, dst: &mut String, text: &str) {
        if text.is_empty() {
            return;
        }
        if self.remaining == 0 {
            self.truncated = true;
            return;
        }
        let count = text.chars().count();
        if count <= self.remaining {
            dst.push_str(text);
            self.remaining -= count;
        } else {
            dst.extend(text.chars().take(self.remaining));
            self.remaining = 0;
            self.truncated = true;
        }
    }
}

/// 解析 Office 预览内容（纯 CPU，调用方应放入 `spawn_blocking`）。
pub fn parse_office_preview(bytes: &[u8], ext: &str) -> Result<OfficePreviewResult, AppError> {
    match ext.to_ascii_lowercase().as_str() {
        "docx" => parse_docx(bytes),
        "xlsx" => parse_xlsx(bytes),
        "pptx" => parse_pptx(bytes),
        _ => Err(AppError::bad_request(&crate::tr!(
            "error.file.preview_unsupported"
        ))),
    }
}

/// 解压预检（ZIP 条目数 / 单条 / 总量）：在交给 XML/calamine 解析前封顶。
fn preflight_archive(bytes: &[u8]) -> Result<zip::ZipArchive<Cursor<&[u8]>>, AppError> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(invalid_office_with_source)?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(too_complex_error());
    }
    let mut total: u64 = 0;
    let mut buf = [0u8; 16 * 1024];
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(invalid_office_with_source)?;
        if entry.is_dir() {
            continue;
        }
        let mut entry_bytes: u64 = 0;
        loop {
            let read = entry.read(&mut buf).map_err(invalid_office_with_source)?;
            if read == 0 {
                break;
            }
            entry_bytes = entry_bytes.saturating_add(read as u64);
            total = total.saturating_add(read as u64);
            if entry_bytes > MAX_ARCHIVE_ENTRY_BYTES || total > MAX_ARCHIVE_TOTAL_BYTES {
                return Err(too_complex_error());
            }
        }
    }
    Ok(archive)
}

fn read_archive_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(e) => return Err(invalid_office_with_source(e)),
    };
    if entry.size() > MAX_ARCHIVE_ENTRY_BYTES {
        return Err(too_complex_error());
    }
    let mut out = Vec::new();
    entry
        .take(MAX_ARCHIVE_ENTRY_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(invalid_office_with_source)?;
    if out.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES {
        return Err(too_complex_error());
    }
    Ok(Some(out))
}

fn attr_value(start: &BytesStart<'_>, local: &str) -> Option<String> {
    for attr in start.attributes().flatten() {
        if attr.key.local_name().as_ref() == local {
            return attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

/// 只取带命名空间前缀的属性（如 `r:id`），避免把同名的普通 `id` 属性误当成关系 ID。
fn attr_value_prefixed(start: &BytesStart<'_>, local: &str) -> Option<String> {
    for attr in start.attributes().flatten() {
        let key = attr.key.as_ref();
        if attr.key.local_name().as_ref() == local && key.len() > local.len() {
            return attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

fn resolve_general_ref(e: &BytesRef<'_>) -> String {
    let raw = e.xml10_content();
    if e.is_char_ref() {
        let body = raw.strip_prefix('#').unwrap_or(raw.as_ref());
        let parsed = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            body.parse::<u32>().ok()
        };
        return parsed
            .and_then(char::from_u32)
            .map(|c| c.to_string())
            .unwrap_or_default();
    }
    match raw.as_ref() {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        other => format!("&{other};"),
    }
}

// ==================== DOCX ====================

struct DocxBuilder {
    blocks: Vec<OfficeBlock>,
    budget: TextBudget,
    truncated: bool,
    para_text: String,
    para_style: Option<String>,
    para_outline: Option<u8>,
    in_para: bool,
    in_text: bool,
    table_depth: usize,
    table_rows: Vec<Vec<String>>,
    current_row: Vec<String>,
    current_cell: String,
}

impl DocxBuilder {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            budget: TextBudget::new(),
            truncated: false,
            para_text: String::new(),
            para_style: None,
            para_outline: None,
            in_para: false,
            in_text: false,
            table_depth: 0,
            table_rows: Vec::new(),
            current_row: Vec::new(),
            current_cell: String::new(),
        }
    }

    fn flush_paragraph(&mut self) {
        let raw = std::mem::take(&mut self.para_text);
        let text = raw.trim().to_string();
        let style = self.para_style.take();
        let outline = self.para_outline.take();
        self.in_para = false;
        if text.is_empty() {
            return;
        }
        if self.table_depth > 0 {
            if !self.current_cell.is_empty() {
                self.current_cell.push('\n');
            }
            self.current_cell.push_str(&text);
            return;
        }
        if self.blocks.len() >= MAX_DOCX_BLOCKS {
            self.truncated = true;
            return;
        }
        let (kind, level) = classify_docx_paragraph(style.as_deref(), outline);
        self.blocks.push(OfficeBlock {
            kind: kind.to_string(),
            level,
            text,
            rows: Vec::new(),
        });
    }

    fn start_table(&mut self) {
        if self.table_depth == 0 {
            self.table_rows.clear();
            self.current_row.clear();
            self.current_cell.clear();
        }
        self.table_depth += 1;
    }

    fn end_table(&mut self) {
        if self.table_depth == 0 {
            return;
        }
        self.table_depth -= 1;
        if self.table_depth > 0 {
            return;
        }
        let rows = std::mem::take(&mut self.table_rows);
        self.current_row.clear();
        self.current_cell.clear();
        if rows.is_empty() {
            return;
        }
        if self.blocks.len() >= MAX_DOCX_BLOCKS {
            self.truncated = true;
            return;
        }
        self.blocks.push(OfficeBlock {
            kind: "table".to_string(),
            level: 0,
            text: String::new(),
            rows,
        });
    }

    fn start_cell(&mut self) {
        if self.table_depth == 1 {
            self.current_cell.clear();
        }
    }

    fn end_cell(&mut self) {
        if self.table_depth != 1 {
            return;
        }
        let cell = self.current_cell.trim().to_string();
        self.current_cell.clear();
        if self.current_row.len() >= MAX_DOCX_TABLE_COLS {
            self.truncated = true;
            return;
        }
        self.current_row.push(cell);
    }

    fn start_row(&mut self) {
        if self.table_depth == 1 {
            self.current_row.clear();
        }
    }

    fn end_row(&mut self) {
        if self.table_depth != 1 {
            return;
        }
        let row = std::mem::take(&mut self.current_row);
        if row.is_empty() {
            return;
        }
        if self.table_rows.len() >= MAX_DOCX_TABLE_ROWS {
            self.truncated = true;
            return;
        }
        self.table_rows.push(row);
    }

    fn append_text(&mut self, text: &str) {
        if !self.in_para {
            return;
        }
        self.budget.append(&mut self.para_text, text);
    }
}

fn classify_docx_paragraph(style: Option<&str>, outline: Option<u8>) -> (&'static str, u8) {
    if let Some(level) = outline.filter(|level| (1..=6).contains(level)) {
        return ("heading", level);
    }
    let raw = style.unwrap_or("").trim();
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("heading") {
        let level = rest
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse::<u8>()
            .ok()
            .filter(|level| (1..=6).contains(level))
            .unwrap_or(1);
        return ("heading", level);
    }
    if lower.contains("title") || raw.contains("标题") {
        let level = raw
            .chars()
            .find(|c| ('1'..='6').contains(c))
            .and_then(|c| c.to_digit(10))
            .map(|n| n as u8)
            .unwrap_or(1);
        return ("heading", level);
    }
    if raw.len() == 1
        && let Some(level @ 1..=6) = raw.chars().next().and_then(|c| c.to_digit(10))
    {
        return ("heading", level as u8);
    }
    if lower.starts_with("list") || raw.contains("列表") {
        return ("list", 0);
    }
    ("paragraph", 0)
}

fn parse_docx(bytes: &[u8]) -> Result<OfficePreviewResult, AppError> {
    let mut archive = preflight_archive(bytes)?;
    let xml =
        read_archive_entry(&mut archive, "word/document.xml")?.ok_or_else(invalid_office_error)?;
    let mut reader = XmlReader::from_reader(xml.as_slice());
    let mut buf = Vec::new();
    let mut state = DocxBuilder::new();

    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(invalid_office_with_source)?;
        match event {
            Event::Start(e) => match e.local_name().as_ref() {
                "p" => {
                    state.para_text.clear();
                    state.para_style = None;
                    state.para_outline = None;
                    state.in_para = true;
                }
                "pStyle" => {
                    state.para_style = attr_value(&e, "val");
                }
                "outlineLvl" => {
                    state.para_outline = attr_value(&e, "val")
                        .and_then(|v| v.parse::<u8>().ok())
                        .and_then(|v| v.checked_add(1));
                }
                "t" => state.in_text = true,
                "tab" => state.append_text("\t"),
                "br" | "cr" => state.append_text("\n"),
                "tbl" => state.start_table(),
                "tr" => state.start_row(),
                "tc" => state.start_cell(),
                _ => {}
            },
            Event::Empty(e) => match e.local_name().as_ref() {
                "pStyle" => {
                    state.para_style = attr_value(&e, "val");
                }
                "outlineLvl" => {
                    state.para_outline = attr_value(&e, "val")
                        .and_then(|v| v.parse::<u8>().ok())
                        .and_then(|v| v.checked_add(1));
                }
                "tab" => state.append_text("\t"),
                "br" | "cr" => state.append_text("\n"),
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                "t" => state.in_text = false,
                "p" => state.flush_paragraph(),
                "tc" => state.end_cell(),
                "tr" => state.end_row(),
                "tbl" => state.end_table(),
                _ => {}
            },
            Event::Text(e) => {
                if state.in_text {
                    let text = text_content(&e);
                    state.append_text(&text);
                }
            }
            Event::CData(e) => {
                if state.in_text {
                    state.append_text(&e.xml10_content());
                }
            }
            Event::GeneralRef(e) => {
                if state.in_text {
                    let text = resolve_general_ref(&e);
                    state.append_text(&text);
                }
            }
            Event::Eof => break,
            _ => {}
        }
        if state.budget.remaining == 0 && state.budget.truncated {
            // 文本预算已耗尽：输出不再增长，提前结束解析避免无意义遍历。
            state.truncated = true;
            break;
        }
    }

    Ok(OfficePreviewResult {
        format: "docx".to_string(),
        truncated: state.truncated || state.budget.truncated,
        blocks: state.blocks,
        sheets: Vec::new(),
        slides: Vec::new(),
    })
}

fn text_content(e: &BytesText<'_>) -> String {
    e.xml10_content().into_owned()
}

// ==================== PPTX ====================

fn parse_relationships(xml: &[u8]) -> Result<HashMap<String, String>, AppError> {
    let mut reader = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut map = HashMap::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(invalid_office_with_source)?;
        match event {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == "Relationship" => {
                if let (Some(id), Some(target)) = (attr_value(&e, "Id"), attr_value(&e, "Target")) {
                    if target.starts_with("http://") || target.starts_with("https://") {
                        continue;
                    }
                    map.insert(id, target);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(map)
}

fn parse_slide_relationship_ids(xml: &[u8]) -> Result<Vec<String>, AppError> {
    let mut reader = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut ids = Vec::new();
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(invalid_office_with_source)?;
        match event {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == "sldId" => {
                if let Some(id) = attr_value_prefixed(&e, "id") {
                    ids.push(id);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(ids)
}

/// 将关系里的相对 Target 解析为 ZIP 内绝对路径（如 `slides/slide1.xml` → `ppt/slides/slide1.xml`）。
fn resolve_pptx_target(base_dir: &str, target: &str) -> String {
    if let Some(stripped) = target.strip_prefix('/') {
        return stripped.to_string();
    }
    let mut parts: Vec<&str> = base_dir
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn discover_pptx_slides(archive: &mut zip::ZipArchive<Cursor<&[u8]>>) -> Vec<String> {
    let mut found: Vec<(u32, String)> = Vec::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let Ok(name) = entry.name() else {
            continue;
        };
        let name = name.to_string();
        let Some(rest) = name
            .strip_prefix("ppt/slides/slide")
            .and_then(|s| s.strip_suffix(".xml"))
        else {
            continue;
        };
        if let Ok(num) = rest.parse::<u32>() {
            found.push((num, name));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|(_, name)| name).collect()
}

fn parse_pptx_slide(
    xml: &[u8],
    budget: &mut TextBudget,
    truncated: &mut bool,
) -> Result<Vec<String>, AppError> {
    let mut reader = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut paragraphs = Vec::new();
    let mut current = String::new();
    let mut in_para = false;
    let mut in_text = false;

    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(invalid_office_with_source)?;
        match event {
            Event::Start(e) => match e.local_name().as_ref() {
                "p" => {
                    current.clear();
                    in_para = true;
                }
                "t" => in_text = true,
                "br" if in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE => {
                    budget.append(&mut current, "\n");
                }
                "tab" if in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE => {
                    budget.append(&mut current, "\t");
                }
                _ => {}
            },
            Event::Empty(e) => match e.local_name().as_ref() {
                "br" if in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE => {
                    budget.append(&mut current, "\n");
                }
                "tab" if in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE => {
                    budget.append(&mut current, "\t");
                }
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                "t" => in_text = false,
                "p" => {
                    in_para = false;
                    let text = current.trim().to_string();
                    current.clear();
                    if !text.is_empty() {
                        if paragraphs.len() >= MAX_PPTX_PARAGRAPHS_PER_SLIDE {
                            *truncated = true;
                        } else {
                            paragraphs.push(text);
                        }
                    }
                }
                _ => {}
            },
            Event::Text(e) => {
                if in_text && in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE {
                    budget.append(&mut current, &text_content(&e));
                }
            }
            Event::CData(e) => {
                if in_text && in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE {
                    budget.append(&mut current, &e.xml10_content());
                }
            }
            Event::GeneralRef(e) => {
                if in_text && in_para && paragraphs.len() < MAX_PPTX_PARAGRAPHS_PER_SLIDE {
                    let decoded = resolve_general_ref(&e);
                    budget.append(&mut current, &decoded);
                }
            }
            Event::Eof => break,
            _ => {}
        }
        if budget.remaining == 0 && budget.truncated {
            *truncated = true;
            break;
        }
    }
    Ok(paragraphs)
}

fn parse_pptx(bytes: &[u8]) -> Result<OfficePreviewResult, AppError> {
    let mut archive = preflight_archive(bytes)?;
    let presentation = read_archive_entry(&mut archive, "ppt/presentation.xml")?
        .ok_or_else(invalid_office_error)?;
    let rels = match read_archive_entry(&mut archive, "ppt/_rels/presentation.xml.rels")? {
        Some(xml) => parse_relationships(&xml)?,
        None => HashMap::new(),
    };
    let slide_rids = parse_slide_relationship_ids(&presentation)?;
    let mut slide_paths: Vec<String> = slide_rids
        .iter()
        .filter_map(|rid| rels.get(rid))
        .map(|target| resolve_pptx_target("ppt", target))
        .collect();
    if slide_paths.is_empty() {
        slide_paths = discover_pptx_slides(&mut archive);
    }

    let mut slides = Vec::new();
    let mut budget = TextBudget::new();
    let mut truncated = false;
    if slide_paths.len() > MAX_PPTX_SLIDES {
        truncated = true;
    }
    for (index, path) in slide_paths.iter().take(MAX_PPTX_SLIDES).enumerate() {
        let Some(xml) = read_archive_entry(&mut archive, path)? else {
            continue;
        };
        let paragraphs = parse_pptx_slide(&xml, &mut budget, &mut truncated)?;
        slides.push(OfficeSlide {
            index: index as u32 + 1,
            paragraphs,
        });
        if budget.remaining == 0 && budget.truncated {
            truncated = true;
            break;
        }
    }

    Ok(OfficePreviewResult {
        format: "pptx".to_string(),
        truncated: truncated || budget.truncated,
        blocks: Vec::new(),
        sheets: Vec::new(),
        slides,
    })
}

// ==================== XLSX ====================

fn format_xlsx_cell(data: &Data) -> String {
    match data {
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{f:.0}")
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => {
            if *b {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }
        Data::DateTime(dt) => {
            let (year, month, day, hour, minute, second, milli) = dt.to_ymd_hms_milli();
            if hour == 0 && minute == 0 && second == 0 && milli == 0 {
                format!("{year:04}-{month:02}-{day:02}")
            } else {
                format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
            }
        }
        Data::DateTimeIso(s) => s.clone(),
        Data::DurationIso(s) => s.clone(),
        Data::Error(e) => e.to_string(),
        Data::Empty => String::new(),
    }
}

fn parse_xlsx(bytes: &[u8]) -> Result<OfficePreviewResult, AppError> {
    // 先做 ZIP 解压预检：calamine 构造阶段会读取共享字符串/样式等条目，
    // 不能在 Zip bomb 展开数 GB 后才做体量判断（与 excel 导入同源防护）。
    drop(preflight_archive(bytes)?);
    let mut workbook = Xlsx::new(Cursor::new(bytes)).map_err(invalid_office_with_source)?;
    let sheet_names = workbook.sheet_names();
    let mut sheets = Vec::with_capacity(sheet_names.len().min(MAX_XLSX_SHEETS));
    let mut budget = TextBudget::new();
    let mut truncated = sheet_names.len() > MAX_XLSX_SHEETS;

    for name in sheet_names.iter().take(MAX_XLSX_SHEETS) {
        let mut reader = workbook
            .worksheet_cells_reader(name)
            .map_err(invalid_office_with_source)?;
        let mut cells: Vec<(u32, u32, String)> = Vec::new();
        let mut bounds: Option<(u32, u32, u32, u32)> = None;
        let mut sheet_truncated = false;

        while let Some(cell) = reader.next_cell().map_err(invalid_office_with_source)? {
            let data_ref = cell.get_value();
            if matches!(data_ref, calamine::DataRef::Empty) {
                continue;
            }
            let (row, col) = cell.get_position();
            let data: Data = data_ref.clone().into();
            let mut value = format_xlsx_cell(&data);
            if value.chars().count() > MAX_CELL_CHARS {
                value = value.chars().take(MAX_CELL_CHARS).collect();
                sheet_truncated = true;
            }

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
            let col_span = (max_col - min_col) as usize + 1;
            if row_span > MAX_XLSX_ROWS || col_span > MAX_XLSX_COLS || cells.len() >= MAX_XLSX_CELLS
            {
                sheet_truncated = true;
                break;
            }
            if budget.remaining == 0 && !value.is_empty() {
                sheet_truncated = true;
                budget.truncated = true;
                break;
            }

            let mut cell_text = String::new();
            budget.append(&mut cell_text, &value);
            if cell_text.chars().count() < value.chars().count() {
                sheet_truncated = true;
            }
            bounds = Some((min_row, min_col, max_row, max_col));
            cells.push((row, col, cell_text));

            if budget.remaining == 0 && budget.truncated {
                sheet_truncated = true;
                break;
            }
        }

        let rows = if let Some((min_row, min_col, max_row, max_col)) = bounds {
            let row_count = (max_row - min_row) as usize + 1;
            let col_count = (max_col - min_col) as usize + 1;
            let mut matrix = vec![vec![String::new(); col_count]; row_count];
            for (row, col, text) in cells {
                matrix[(row - min_row) as usize][(col - min_col) as usize] = text;
            }
            matrix
        } else {
            Vec::new()
        };

        sheets.push(OfficeSheet {
            name: name.clone(),
            rows,
            truncated: sheet_truncated,
        });
        if budget.remaining == 0 && budget.truncated {
            truncated = true;
            break;
        }
    }

    if sheets.len() < sheet_names.len() {
        truncated = true;
    }

    Ok(OfficePreviewResult {
        format: "xlsx".to_string(),
        truncated: truncated || budget.truncated || sheets.iter().any(|sheet| sheet.truncated),
        blocks: Vec::new(),
        sheets,
        slides: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, options).expect("start zip entry");
                writer.write_all(data).expect("write zip entry");
            }
            writer.finish().expect("finish zip");
        }
        buf
    }

    #[test]
    fn docx_extracts_heading_paragraph_list_table_and_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>项目周报 &amp; 计划</w:t></w:r></w:p>
    <w:p><w:r><w:t>本周完成</w:t><w:tab/><w:t>Office 预览</w:t></w:r></w:p>
    <w:p><w:pPr><w:pStyle w:val="ListParagraph"/></w:pPr><w:r><w:t>第一项</w:t></w:r></w:p>
    <w:tbl>
      <w:tr><w:tc><w:p><w:r><w:t>模块</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>状态</w:t></w:r></w:p></w:tc></w:tr>
      <w:tr><w:tc><w:p><w:r><w:t>文件管理</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>已完成</w:t></w:r></w:p></w:tc></w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
        let bytes = build_zip(&[("word/document.xml", xml.as_bytes())]);
        let result = parse_office_preview(&bytes, "docx").expect("docx preview");
        assert_eq!(result.format, "docx");
        assert!(!result.truncated);
        assert_eq!(result.blocks.len(), 4);
        assert_eq!(result.blocks[0].kind, "heading");
        assert_eq!(result.blocks[0].level, 1);
        assert_eq!(result.blocks[0].text, "项目周报 & 计划");
        assert_eq!(result.blocks[1].text, "本周完成\tOffice 预览");
        assert_eq!(result.blocks[2].kind, "list");
        assert_eq!(result.blocks[3].kind, "table");
        assert_eq!(result.blocks[3].rows.len(), 2);
        assert_eq!(result.blocks[3].rows[1], vec!["文件管理", "已完成"]);
    }

    #[test]
    fn docx_truncates_at_block_limit_and_reports_truncated() {
        let mut body = String::from(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
        );
        for i in 0..(MAX_DOCX_BLOCKS + 5) {
            body.push_str(&format!("<w:p><w:r><w:t>段落{i}</w:t></w:r></w:p>"));
        }
        body.push_str("</w:body></w:document>");
        let bytes = build_zip(&[("word/document.xml", body.as_bytes())]);
        let result = parse_office_preview(&bytes, "docx").expect("docx preview");
        assert!(result.truncated, "超出块数上限必须标记 truncated");
        assert_eq!(result.blocks.len(), MAX_DOCX_BLOCKS);
    }

    #[test]
    fn pptx_follows_presentation_relationship_order() {
        let presentation = r#"<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId1"/></p:sldIdLst></p:presentation>"#;
        let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="slide" Target="slides/slide1.xml"/><Relationship Id="rId2" Type="slide" Target="slides/slide2.xml"/></Relationships>"#;
        let slide1 = r#"<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>第一张</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let slide2 = r#"<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>第二张</a:t></a:r></a:p><a:p><a:r><a:t>副标题</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let bytes = build_zip(&[
            ("ppt/presentation.xml", presentation.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", rels.as_bytes()),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
            ("ppt/slides/slide2.xml", slide2.as_bytes()),
        ]);
        let result = parse_office_preview(&bytes, "pptx").expect("pptx preview");
        assert_eq!(result.slides.len(), 2);
        // presentation.xml 中 rId2 排第一 ⇒ 先输出 slide2 再输出 slide1
        assert_eq!(result.slides[0].paragraphs, vec!["第二张", "副标题"]);
        assert_eq!(result.slides[1].paragraphs, vec!["第一张"]);
    }

    #[test]
    fn xlsx_previews_multiple_sheets_and_cell_types() {
        let mut workbook = rust_xlsxwriter::Workbook::new();
        {
            let sheet1 = workbook.add_worksheet();
            sheet1.set_name("清单").expect("set sheet name");
            sheet1.write_string(0, 0, "名称").expect("write");
            sheet1.write_string(0, 1, "数量").expect("write");
            sheet1.write_string(1, 0, "苹果").expect("write");
            sheet1.write_number(1, 1, 42.0).expect("write");
            let sheet2 = workbook.add_worksheet();
            sheet2.set_name("汇总").expect("set sheet name");
            sheet2.write_string(0, 0, "总计").expect("write");
            sheet2.write_boolean(0, 1, true).expect("write");
        }
        let bytes = workbook.save_to_buffer().expect("save xlsx");
        let result = parse_office_preview(&bytes, "xlsx").expect("xlsx preview");
        assert_eq!(result.format, "xlsx");
        assert_eq!(result.sheets.len(), 2);
        assert_eq!(result.sheets[0].name, "清单");
        assert_eq!(result.sheets[0].rows[0], vec!["名称", "数量"]);
        assert_eq!(result.sheets[0].rows[1], vec!["苹果", "42"]);
        assert_eq!(result.sheets[1].rows[0], vec!["总计", "TRUE"]);
    }

    #[test]
    fn xlsx_truncates_wide_or_long_sheet_without_error() {
        let mut workbook = rust_xlsxwriter::Workbook::new();
        {
            let sheet = workbook.add_worksheet();
            sheet.write_string(0, 0, "A").expect("write");
            sheet
                .write_string(0, MAX_XLSX_COLS as u16, "过宽")
                .expect("write");
        }
        let bytes = workbook.save_to_buffer().expect("save xlsx");
        let result = parse_office_preview(&bytes, "xlsx").expect("xlsx preview");
        assert!(result.truncated, "列跨度超限应截断");
        assert!(result.sheets[0].truncated);
        assert!(result.sheets[0].rows[0].len() <= MAX_XLSX_COLS);
    }

    #[test]
    fn rejects_corrupt_archive_unsupported_ext_and_zip_bomb_limits() {
        let err = parse_office_preview(b"not a zip", "docx").expect_err("损坏文件必须报错");
        assert_eq!(err.code, 400);

        let err = parse_office_preview(b"anything", "doc").expect_err("legacy doc 不支持预览");
        assert_eq!(err.code, 400);

        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..(MAX_ARCHIVE_ENTRIES + 1) {
            entries.push((format!("f{i}.txt"), b"x".to_vec()));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        let bytes = build_zip(&refs);
        let err = parse_office_preview(&bytes, "docx").expect_err("条目数超限必须拒绝");
        assert_eq!(err.code, 413);
    }
}
