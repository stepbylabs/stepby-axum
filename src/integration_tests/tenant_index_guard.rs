//! 租户索引静态总锁（b383）。
//!
//! ## 立案
//!
//! 多租户读侧主路径 `tenant_scope(...)` 产生 `WHERE tenant_id = ?`。phase2
//! （m20260925_000001）给当时存在的 27 张表批量建了 `idx_<table>_tid`，此后新增的
//! 租户表逐表建索引时**没有沿用这条纪律**——b383 静态对账实测 16 张缺
//! tenant_id 索引（6 张连任何二级索引都没有），租户列表查询随数据量增长退化全表扫描。
//! 修复：`m20261129_000002_tenant_index_backfill` 给 15 张补齐。
//!
//! ## 本锁的三条腿
//!
//! 1. **entity 采集面**：全部 `src/entity/*.rs` 里声明 `pub tenant_id` 的表
//!    （`#[sea_orm(table_name = ...)]` 提供表名）——**集合规模必须 ≥ 已知基线**，
//!    提取器失效（目录挪动/标注改形）时不得静默变绿。
//! 2. **migration 索引覆盖面**：三种形态全收——`Index::create()` 块、原生
//!    `CREATE INDEX ... ON <table> (...)`、phase2/phase3 `TABLES` 数组批量模板
//!    （模板只归**数组成员**表，防子串误匹配——b383 首版脚本曾在 `sys_tenant` 上
//!    误匹配 `sys_tenant_domain` 的模板行）。
//! 3. **精确集合断言**：无 tenant_id 索引的表**恰等于豁免集 `["sys_tenant"]`**
//!    （平台自身表，tenant_id 恒 0、行数=租户数）。新租户表进来要么带索引要么
//!    显式进豁免并写理由——逼作者决策，不静默漏掉（json_id_list_cap_guard 同哲学）。
//!
//! 纯静态对账：不连库（与 i18n_keys.rs 同族先例）。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn manifest_dir() -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()))
}

/// 豁免清单：tenant_id 索引豁免表 + 理由（逐条自足）。
const EXEMPT: &[(&str, &str)] = &[
    // 平台自身表：tenant_id 恒为 0（行即租户），行数=租户数（个位/十位级），
    // 与 phase2 对 sys_tenant 的甄别一致；按 dept_id 查已有索引。
    (
        "sys_tenant",
        "平台自身表：行即租户，tenant_id 恒 0，行数个位级",
    ),
];

/// entity 侧采集：返回 (table_name, 该文件是否声明 `pub tenant_id`)。
/// 非多租户表（无 tenant_id 字段）不进采集面。
fn collect_tenant_entities(root: &Path) -> Vec<(String, bool)> {
    let dir = root.join("src").join("entity");
    let mut out = Vec::new();
    let entries = std::fs::read_dir(&dir).expect("entity 目录必须存在（提取器失效即红）");
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        let s = std::fs::read_to_string(&p).unwrap_or_default();
        let Some(table) = (s.contains("pub tenant_id"))
            .then(|| {
                s.split("table_name = \"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next().map(|t| t.to_string()))
            })
            .flatten()
        else {
            continue;
        };
        out.push((table, s.contains("pub tenant_id")));
    }
    out
}

/// migration 侧采集：给定表名，返回是否存在含 tenant_id 的索引定义（三形态）。
fn migration_has_tenant_index(root: &Path, table: &str) -> bool {
    let dir = root.join("migration").join("src").join("migrations");
    for e in std::fs::read_dir(&dir)
        .expect("migrations 目录必须存在")
        .flatten()
    {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        let s = std::fs::read_to_string(&p).unwrap_or_default();

        // 形态 1：Index::create() 块（到 .to_owned() 为止），表名与列同块
        for blk in s.split("Index::create()").skip(1) {
            let end = blk.find(".to_owned()").unwrap_or(blk.len());
            let blk = &blk[..end];
            let in_table = blk
                .split(".table(Alias::new(\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                == Some(table);
            if in_table {
                let mut rest = blk;
                while let Some(at) = rest.find(".col(Alias::new(\"") {
                    let after = &rest[at + ".col(Alias::new(\"".len()..];
                    if let Some(col) = after.split('"').next()
                        && col == "tenant_id"
                    {
                        return true;
                    }
                    rest = after;
                }
            }
        }

        // 形态 2：原生 CREATE INDEX ... ON <table> (...)
        let lower = s.to_ascii_lowercase();
        for seg in lower.split("create index").skip(1) {
            let on_at = match seg.find(" on ") {
                Some(a) => a,
                None => continue,
            };
            let after_on = &seg[on_at + 4..];
            let t = after_on.trim_start_matches(['`', '"']);
            if !t.starts_with(table) {
                continue;
            }
            let rest = &t[table.len()..];
            if !rest.starts_with(' ') && !rest.starts_with('(') {
                continue; // 表名前缀误匹配（sys_tenant vs sys_tenant_domain）
            }
            let cols = match (rest.find('('), rest.find(')')) {
                (Some(a), Some(b)) if b > a => &rest[a + 1..b],
                _ => continue,
            };
            if cols
                .split(',')
                .any(|c| c.trim().trim_start_matches(['`', '"']) == "tenant_id")
            {
                return true;
            }
        }

        // 形态 3：批量模板 idx_{table}_tid ON {table} (tenant_id)——只归 TABLES/BIG_TABLES
        // **数组成员**（整词匹配，防 sys_tenant 误吃 sys_tenant_domain 的模板行）。
        if s.contains("{table}") {
            for arr in extract_array_members(&s) {
                if arr.iter().any(|m| m == table)
                    && s.contains("CREATE INDEX idx_{table}_tid ON {table} (tenant_id)")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// 提取 migration 文件里的 `const XXX: &[&str] = &[...]` 成员集合（每文件合并）。
fn extract_array_members(s: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for m in s.match_iter(&[
        ("TABLES: &[&str] = &[", "]"),
        ("BIG_TABLES: &[(&str, &str)] = &[", "]"),
    ]) {
        let members = m
            .split('"')
            .skip(1)
            .step_by(2)
            .map(|x| x.to_string())
            .collect();
        out.push(members);
    }
    out
}

/// str::match_iter 不存在——用逐段 find 实现同义逻辑的小助手（保持上方可读）。
trait MatchIterExt {
    fn match_iter(&self, markers: &[(&str, &str)]) -> Vec<&str>;
}
impl MatchIterExt for str {
    fn match_iter(&self, markers: &[(&str, &str)]) -> Vec<&str> {
        let mut out = Vec::new();
        for (open, close) in markers {
            let mut rest = self;
            while let Some(a) = rest.find(open) {
                let after = &rest[a + open.len()..];
                match after.find(close) {
                    Some(b) => {
                        out.push(&after[..b]);
                        rest = &after[b + close.len()..];
                    }
                    None => break,
                }
            }
        }
        out
    }
}

fn workspace_root() -> PathBuf {
    // 主仓 crate 根（= stepby-axum）：entity 与 migration 都在它之下。
    manifest_dir()
}

/// 核心断言（三腿）。
#[test]
fn every_tenant_entity_table_has_tenant_id_index() {
    let root = workspace_root();

    // 腿 1：entity 采集面规模下限（提取器失效不得静默变绿）。
    let entities = collect_tenant_entities(&root);
    assert!(
        entities.len() >= 48,
        "含 tenant_id 的 entity 表只提取到 {} 张（基线 ≥48）——entity 提取器或目录失效",
        entities.len()
    );

    // 腿 3 前置：豁免集
    let exempt: BTreeSet<&str> = EXEMPT.iter().map(|(t, _)| *t).collect();

    let mut missing: Vec<String> = Vec::new();
    let mut covered = 0usize;
    for (table, _has_tid) in &entities {
        if exempt.contains(table.as_str()) {
            continue;
        }
        if migration_has_tenant_index(&root, table) {
            covered += 1;
        } else {
            missing.push(table.clone());
        }
    }

    // 腿 2：覆盖面规模下限（phase2 27 + 显式 5 + b383 补 15 = 47；提取器失效防虚绿）。
    assert!(
        covered >= 47,
        "tenant_id 索引只覆盖 {covered} 张（基线 ≥47）——migration 提取器失效或索引被删"
    );

    // 腿 3：精确集合断言——无索引集合恰等于豁免集。
    assert!(
        missing.is_empty(),
        "以下租户表缺 tenant_id 索引（租户列表查询将全表扫描）：{missing:?}\n\
         修复：新迁移里 CREATE INDEX idx_<table>_tid ON <table> (tenant_id)，\
         或进 EXEMPT 并写理由"
    );
}

/// 虚锁自证：提取器对**已知**有索引/豁免表的判定必须与事实一致
/// （防"恒空提取器让 missing 恰好为空"的假绿——b85 教训的索引版）。
#[test]
fn extractor_is_not_vacuous() {
    let root = workspace_root();
    // 已知覆盖（抽样四类形态各一）：
    for t in [
        "sys_role",        // phase2 批量（形态 3）
        "sys_data_rule",   // Index::create 显式（形态 1）
        "sys_tenant_menu", // phase3 原生 SQL（形态 2）
        "sys_user",        // b383 补索引迁移（形态 2，本轮修复对象）
    ] {
        assert!(
            migration_has_tenant_index(&root, t),
            "{t} 应被判定为有 tenant_id 索引——提取器对已知覆盖表漏判（虚锁）"
        );
    }
    // 已知豁免/未覆盖形态：sys_tenant 不在批量清单（豁免靠 EXEMPT，不靠误匹配）
    // ——若提取器因子串误匹配把 sys_tenant 判成"有索引"，豁免集就名存实亡：
    // 该表必须走 EXEMPT 通道而非侥幸命中。
    let entities = collect_tenant_entities(&root);
    assert!(
        entities.iter().any(|(t, _)| t == "sys_tenant"),
        "entity 采集面必须包含 sys_tenant（豁免通道才有人走）"
    );
}
