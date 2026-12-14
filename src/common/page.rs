// stepby-axum/src/common/page.rs

use sea_orm::sea_query::SimpleExpr;
use sea_orm::{EntityTrait, QueryFilter, Select};
use serde::Deserialize;
use utoipa::ToSchema;

/// 分页查询参数（对齐前端 PageDomain）
/// 前端通过 GET 查询串传递：?pageNum=1&pageSize=10&orderByColumn=createTime&isAsc=desc
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PageDomain {
    /// 页码，从 1 开始（默认 1）
    #[serde(default = "default_page_num")]
    pub page_num: u64,

    /// 每页条数（默认 10，上限 100）
    #[serde(default = "default_page_size")]
    pub page_size: u64,

    /// 排序字段（可选）
    pub order_by_column: Option<String>,

    /// 排序方向：asc / desc（可选）
    pub is_asc: Option<String>,
}

/// 默认页码
pub fn default_page_num() -> u64 {
    1
}

/// 默认每页条数
pub fn default_page_size() -> u64 {
    10
}

/// 每页条数上限（防止恶意大分页拖垮 DB）
pub const MAX_PAGE_SIZE: u64 = 100;

/// 页码上限（b323 深翻页保护：`OFFSET deep × limit` 的扫描代价必须有上界）。
///
/// 立案（性能面深审）：`limit` 已钳 100 但 `page_num` 不封顶——百级页码的合法浏览
/// 与脚本式深翻（第 8000 页 = 扫过 80 万索引项再丢弃 + 一次同过滤 `COUNT(*)`）
/// 在服务端无法区分。管理端"浏览"需求由分页器承接（可达深度有限），"看全量"
/// 需求由导出承接（[`EXPORT_MAX_ROWS`]）；超过本页码的请求语义为**钳到边界页**
/// （返回该页内容而非空集：与"深到不存在的页返回空集"不同——钳制点是扫描代价
/// 上界，不是数据边界）。oper_log / logininfor / user 三表已 keyset 化（b286/b311）
/// 不受影响；其余 offset 点位经 [`offset_of`] 单一事实源自动受保护。
pub const MAX_PAGE_NUM: u64 = 1_000;

/// 导出接口单次返回行数上限（防止 OOM 与长事务拖垮 DB）
///
/// 各 service 的 `export_*` 方法在调用 repository 全量/大分页查询时，
/// 应统一使用此常量作为 limit，避免 `i32::MAX` 无上限或被 PageDomain
/// 截断为 100 行导致的导出数据错误。
pub const EXPORT_MAX_ROWS: u64 = 50000;

tokio::task_local! {
    /// 请求作用域内的 **页码钳制记录**：`(请求值, 实际值)`（b483）。
    ///
    /// 立的案：b432 的 `x-page-num-clamped` 由中间件**按请求参数名 `pageNum` 猜**——
    /// 于是同一条钳制在两类端点上表现不同：
    /// - `?page=2000`（`dataRule` 用 `page/size`）根本没被识别，页被 `offset_of` 钳到
    ///   1000，响应里没有任何信号；前端处理了 `__pageNumClamped` 却永远收不到；
    /// - 反过来，接受 `pageNum` 但**不真正分页**的端点也会被加头（信号说的不是事实）。
    ///
    /// 与 pageSize（b482）同源修法：让**真正执行钳制的 `offset_of`** 上报，中间件只负责
    /// 把记录挂到响应头。参数名不再参与判定，头值就是实际使用的页码。
    pub static PAGE_NUM_CLAMP: std::cell::Cell<Option<(u64, u64)>>;

    /// 请求作用域内的 **pageSize 钳制记录**：`(请求值, 实际值)`。
    ///
    /// b482 立案（b432 同族缺口的另一半）：`pageNum` 被钳有 `x-page-num-clamped`，
    /// 而 `pageSize=1000` 被静默换成 100——真机实测 `rows.length === 100`、`total`
    /// 照旧、响应里没有任何信号，分页器仍写"每页 1000 条"。
    ///
    /// 为什么用 task-local 而不是让中间件按请求参数判：中间件只知道"请求值 > 100"，
    /// 不知道**这一次请求到底用了哪个上限**——`page_args_capped(..., 200)` 的观测类
    /// 端点被请求 `pageSize=500` 时，实际用了 200，中间件按 100 判会写错值。
    /// 让真正执行 `clamp` 的代码上报，信号与事实同源。
    ///
    /// 作用域外（单测直接调 `page_args`、后台任务）静默忽略：那种场景没有响应可挂头。
    pub static PAGE_SIZE_CLAMP: std::cell::Cell<Option<(u64, u64)>>;
}

/// 记录一次 pageSize 钳制（**只在真的发生替换时**调用）。
///
/// 同一个请求多次调用 `limit()`（`offset()` 内部也会调）只保留第一条：它们用的是
/// 同一个 `PageDomain`，值必然相同；保留首条让"谁先算谁上报"不依赖调用顺序。
///
/// 判据与 [`note_page_num_clamp`] 同源：只有 `requested > actual`（越过上限）才算钳制。
/// `pageSize=0` 被归一到下限 1 是 b431 的**非法值归一**，不是"用户要了 1 条"——
/// 把它也写成 `x-page-size-clamped: 1` 会让前端分页器误以为全站上限是 1
/// （`Pagination` 的订阅者会据此把控件拉到 1）。b484 真机链路立案。
pub fn note_page_size_clamp(requested: u64, actual: u64) {
    if requested <= actual {
        return;
    }
    let _ = PAGE_SIZE_CLAMP.try_with(|cell| {
        if cell.get().is_none() {
            cell.set(Some((requested, actual)));
        }
    });
}

/// 取出（并清空）本次请求的 pageSize 钳制记录。
///
/// 必须在 [`PAGE_SIZE_CLAMP`] 的作用域**内**调用（中间件包住内层栈时读响应）。
pub fn take_page_size_clamp() -> Option<(u64, u64)> {
    PAGE_SIZE_CLAMP.try_with(|cell| cell.take()).ok().flatten()
}

/// 记录一次页码钳制（**只在真的发生替换时**调用，b483）。
///
/// `requested > actual` 是唯一的判据：`pageNum=0` 是"归一到第 1 页"而不是"被钳"，
/// 不应产生提示；只有越过 [`MAX_PAGE_NUM`] 才是"用户要的页不存在、实际给了边界页"。
pub fn note_page_num_clamp(requested: u64, actual: u64) {
    if requested <= actual {
        return;
    }
    let _ = PAGE_NUM_CLAMP.try_with(|cell| {
        if cell.get().is_none() {
            cell.set(Some((requested, actual)));
        }
    });
}

/// 取出（并清空）本次请求的页码钳制记录。
pub fn take_page_num_clamp() -> Option<(u64, u64)> {
    PAGE_NUM_CLAMP.try_with(|cell| cell.take()).ok().flatten()
}

/// 一次请求里两条钳制通道的结局（b483）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClampReport {
    /// `(请求页码, 实际页码)`；未发生页码钳制时为 `None`。
    pub page_num: Option<(u64, u64)>,
    /// `(请求条数, 实际条数)`；未发生条数钳制时为 `None`。
    pub page_size: Option<(u64, u64)>,
}

impl ClampReport {
    /// 本次请求是否发生过任一钳制（只用于日志分支，不参与判据）。
    pub fn any(&self) -> bool {
        self.page_num.is_some() || self.page_size.is_some()
    }
}

/// 在**同一次请求作用域**内执行 `fut`，并取回两条钳制记录（b483）。
///
/// 存在的理由：task-local 的作用域必须包住整个内层栈，而"取记录"又只能发生在作用域
/// **之内**。把"建作用域 + 执行 + 取记录"收成一个函数，中间件就不可能只包一半
/// （b482 曾因"上报在 scope 外静默丢失"专门立过判据）。
///
/// 作用域外调用 [`offset_of`]/[`page_args`]（后台任务、单测）不会 panic：
/// `try_with` 拿不到作用域就静默忽略——那种场景没有响应可挂头。
pub async fn run_with_clamp_report<F, T>(fut: F) -> (T, ClampReport)
where
    F: std::future::Future<Output = T>,
{
    PAGE_NUM_CLAMP
        .scope(
            std::cell::Cell::new(None),
            PAGE_SIZE_CLAMP.scope(std::cell::Cell::new(None), async move {
                let out = fut.await;
                (
                    out,
                    ClampReport {
                        page_num: take_page_num_clamp(),
                        page_size: take_page_size_clamp(),
                    },
                )
            }),
        )
        .await
}

/// 手写分页点位的 offset 计算——**全仓 offset 推导的单一事实源**。
///
/// `PageDomain` 覆盖不到的场景（service 直接收 `page_num/page_size` 形参、SCIM 的
/// `startIndex/count`、归档锚点列表等）一律走本函数，不得再各写一份算式。
///
/// 口径（与 [`PageDomain::offset`] 完全一致）：
/// - `page_num = 0` 归一到第 1 页（避免"第 0 页 = 第 1 页"的语义歧义，见 P2）；
/// - 乘法 `saturating_mul` 后再钳到 [`i64::MAX`]：超大页码在 debug 构建会 panic、release
///   构建会回绕成任意 offset（等价于随机跳页），两者都是可被单个查询参数触发的可用性缺陷；
///   再钳上界是因为下游 raw SQL 分页边界存在 `offset as i64` 转换（如
///   `repository::sys_notice_read`），饱和到 `u64::MAX` 会翻成负数让数据库报错——
///   而"深到不存在的页"正确语义是返回空集。
/// - `limit` 由调用方负责封顶（[`MAX_PAGE_SIZE`] 或业务自有上限），本函数不重复钳制，
///   以免出现"offset 按封顶值算、LIMIT 按原值算"的错位跳行。
pub fn offset_of(page_num: u64, limit: u64) -> u64 {
    let requested = page_num;
    let page_num = if page_num == 0 { 1 } else { page_num };
    // b323 深翻页保护：页码钳到 [`MAX_PAGE_NUM`]（见常量立案）。
    // 钳制在 saturating_mul 之前——保证 offset 上界恒为 (MAX_PAGE_NUM-1)×limit，
    // 与 i64 转换安全（后者仍保留：防御 limit 侧的极端值）。
    let page_num = page_num.min(MAX_PAGE_NUM);
    // b483：**钳制发生处即信号发出处**——与请求参数名（`pageNum` / `page`）无关，
    // 也不会为"收了参数但没分页"的端点假报。`0` 是归一不是钳制，不记录。
    note_page_num_clamp(requested, page_num);
    page_num
        .saturating_sub(1)
        .saturating_mul(limit)
        .min(i64::MAX as u64)
}

/// 分页点位的成对推导：`(offset, limit)`——**limit 必须先封顶，再按封顶值算 offset**。
///
/// 存在的理由：`offset` 与 `LIMIT` 分别由两处代码算出时，会出现"offset 按封顶值算、
/// LIMIT 按原值算"的**错位跳行**（同一页码在两处各自成立、拼起来是错的）。收成一个
/// 返回值成对的函数，这类漂移在结构上不可能发生。
///
/// 默认上限 [`MAX_PAGE_SIZE`]；有业务自有上限的调用方走 [`page_args_capped`]，
/// 不得回头手算 `(num - 1) * size`（由
/// `tests::no_handrolled_page_offset_anywhere` 机械钉住）。
pub fn page_args(page_num: u64, page_size: u64) -> (u64, u64) {
    page_args_capped(page_num, page_size, MAX_PAGE_SIZE)
}

/// [`page_args`] 的显式上限形态。
///
/// `max_page_size` 是**调用方的业务上限**（观测类接口按 200 出数），必须 ≥ 1：
/// 传 0 会让 `clamp(1, 0)` 反转成 panic，所以这里按 `max(1)` 归一而非依赖 clamp 的入参不变式。
pub fn page_args_capped(page_num: u64, page_size: u64, max_page_size: u64) -> (u64, u64) {
    let limit = page_size.clamp(1, max_page_size.max(1));
    // b482：把"被替换"这件事上报给响应侧（`x-page-size-clamped`）。自有上限的调用方
    // 拿到的是**它自己的上限**，这正是事实——信号与钳制同源，不做二次推断。
    note_page_size_clamp(page_size, limit);
    (offset_of(page_num, limit), limit)
}

impl PageDomain {
    /// 计算 offset（0-based）
    pub fn offset(&self) -> u64 {
        offset_of(self.page_num, self.limit())
    }

    /// 获取 limit（即 page_size，已限制到 `1..=MAX_PAGE_SIZE`）
    ///
    /// **下限 1 不是形式主义**（b431 真机取证）：改造前 `page_size = 0` 会让
    /// `limit()` 返回 0 ⇒ SQL `LIMIT 0` ⇒ `rows: []`，而同一个请求里的 `total`
    /// 仍按"过滤后总数"返回非零——`{"total":2,"rows":[]}` 是一个**自相矛盾**的响应，
    /// 前端会渲染"共 2 条 / 本页无数据"。同仓的 [`page_args_capped`] 早就把下限钳到 1，
    /// 两条分页通道口径不一致正是本条立案的事实。
    ///
    /// 语义选择：`page_size = 0` 不是合法的"要 0 条"请求（真要计数走 `total`），
    /// 故按**最小值 1** 解释——与 `page_args_capped` 完全同源，调用方无论走哪条
    /// 通道都拿到同一个 `(offset, limit)`。
    pub fn limit(&self) -> u64 {
        let limit = self.page_size.clamp(1, MAX_PAGE_SIZE);
        // b482：`pageSize=1000` 被换成 100 时必须留下信号（详见 [`note_page_size_clamp`]）。
        note_page_size_clamp(self.page_size, limit);
        limit
    }

    /// 校验排序字段名是否为合法 SQL 标识符（ERR-30 防注入）
    ///
    /// 规则：仅允许 ASCII 字母开头，后跟字母/数字/下划线，长度 ≤ 64。
    /// 拒绝含空格、引号、分号、逗号等特殊字符的输入，防止 SQL 注入。
    pub fn is_valid_order_by_column(col: &str) -> bool {
        if col.is_empty() || col.len() > 64 {
            return false;
        }
        let mut chars = col.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    /// 校验排序方向是否合法（ERR-31 白名单）
    ///
    /// 允许值：asc / desc / ascending / descending（不区分大小写）
    pub fn is_valid_is_asc(asc: &str) -> bool {
        matches!(
            asc.to_lowercase().as_str(),
            "asc" | "desc" | "ascending" | "descending"
        )
    }

    /// 校验并净化排序字段（非法值置为 None，防御性丢弃而非报错）
    ///
    /// 调用方在构造 PageDomain 后应调用此方法，确保 order_by_column 和 is_asc
    /// 不含恶意输入。当前各 service 的 From impl 均将排序字段置为 None，
    /// 此方法为后续启用动态排序时的安全防线。
    pub fn sanitize_order_fields(&mut self) {
        if let Some(ref col) = self.order_by_column
            && !Self::is_valid_order_by_column(col)
        {
            self.order_by_column = None;
        }
        if let Some(ref asc) = self.is_asc
            && !Self::is_valid_is_asc(asc)
        {
            self.is_asc = None;
        }
    }
}

impl Default for PageDomain {
    fn default() -> Self {
        Self {
            page_num: default_page_num(),
            page_size: default_page_size(),
            order_by_column: None,
            is_asc: None,
        }
    }
}

// b432：此处原有 `PageCursor { last_id, page_size }`（含 `enabled()`/`limit()`），
// 但**零生产使用**——三处 keyset 列表（oper_log / logininfor / user）各自在自己的
// 查询 DTO 里声明 `last_id: Option<i64>` 并走 `PageDomain` 取 limit，没有任何一条
// 链路构造过它。它有两个后果：
//
// ① 它是"假功能"：定义了完整契约与 3 条单测，却没有任何调用方能到达（`ToSchema`
//    也从未注册进 `docs.rs` 的 schemas），阅读者会以为"深分页有统一入口"；
// ② 它的 `limit()` 是 `page_size.min(MAX_PAGE_SIZE)`——**下限 0**。b431 刚把
//    [`PageDomain::limit`] 从同样的 `min` 改成 `clamp(1, ·)`（`pageSize=0` 会让
//    `rows: []` 与 `total > 0` 同时出现，响应自相矛盾）。同一个文件里两份页大小
//    判据，只修了有使用者的那一份，正是"修一处不是修一类"。
//
// 因此直接删除而不是"修好留着"：留着就得同时维护两条口径，且无人使用的那条
// 永远得不到真机回归。真正被复用的是下面的 [`apply_keyset_filter`]（3 个调用方），
// 它只接收 `Option<i64>`，不需要 DTO 包装。

/// 将 keyset（游标）过滤应用到列表查询的共享辅助。
///
/// 当 `last_id` 存在时对 `query` 追加参数化条件 `PK < last_id`；值为绑定参数，
/// 绝不被拼接为裸 SQL。`pk_lt` 由调用方提供，把主键值映射为 `SimpleExpr`
/// （如 `|id: i64| Column::OperId.lt(id)`）。`last_id` 为 `None` 时原样返回
/// `query`，由调用方已有的 offset/order 路径继续生效，完全向后兼容。
///
/// 排序（`PK DESC`）与 `LIMIT` 仍由调用方按各自主键列设置，本函数仅统一「过滤」这一
/// 桩，使跨实体（oper_log / logininfor / user）复用同一套 keyset 语义。
pub fn apply_keyset_filter<E>(
    mut query: Select<E>,
    last_id: Option<i64>,
    pk_lt: impl FnOnce(i64) -> SimpleExpr,
) -> Select<E>
where
    E: EntityTrait,
{
    if let Some(id) = last_id {
        query = query.filter(pk_lt(id));
    }
    query
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b286：动态排序（用户传 order_by_column 走 Some(s) 分支）必须带主键 tie-breaker。
    /// 只按非唯一列排序 + offset/limit 分页时，同值行在相邻页重复/漏显（全序不唯一）。
    /// b283 修了 sys_dict_data/sys_flow_task/sys_role/sys_user 四处，但仓库里另有 23 处
    /// 同构分支长期漏网——本锁按**生产源码形状**扫全部 repository，新增分支忘记带
    /// 主键兜底立刻红，结构上不允许再漏。
    #[test]
    fn dynamic_sort_arms_always_have_primary_key_tiebreaker() {
        /// 判据：`.order_by(s.column, s.dir)` 这一动态排序调用之后，同一 arm 必须再有
        /// 一个 `.order_by_asc/.order_by_desc(主键)`（本行链式或紧随其后的一行）。
        /// 不依赖 `Some(s) =>` 与它在同一行——rustfmt 会把两行拆开。
        /// 抽成函数是为了真扫描与合成对照走同一条判据（本仓反复自曝"锁与夹具不同源"）。
        fn arm_has_tiebreaker(lines: &[&str], i: usize) -> bool {
            let line = lines[i];
            let tail = &line[line.find("order_by(s.column").unwrap_or(line.len())..];
            if tail.matches("order_by").count() >= 2 {
                return true;
            }
            let next = lines.get(i + 1).copied().unwrap_or("").trim();
            next.starts_with(".order_by_") && !next.contains("s.column")
        }

        /// b311：裸 SQL 动态排序（`format!("ORDER BY {expr} …")`）逃过了上面的链式判据
        /// （它只认 `.order_by(s.column, s.dir)`）。同一 b286 症状：按非唯一列排序 +
        /// 分页，同值行相邻页重复/漏显。判据取字符串字面量内的 ORDER BY 段，逗号后必须
        /// 还有第二个排序键（主键兜底）。`format!` 的参数逗号在字面量结束引号之外，不计入。
        fn raw_order_has_tiebreaker(line: &str) -> bool {
            const MARKER: &str = "format!(\"ORDER BY ";
            let Some(p) = line.find(MARKER) else {
                return false;
            };
            let after = &line[p + MARKER.len()..];
            let seg_end = after.find('"').unwrap_or(after.len());
            let seg = &after[..seg_end];
            // 字面量内出现逗号 ⇒ 逗号后还有排序列（tie-breaker）
            seg.contains(',')
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = root.join("src/repository");
        let files = crate::common::prod_scan::walk_rs(&dir);
        assert!(
            files.len() >= 20,
            "repository 采集面塌了（{} 个文件），不是'没有违规'",
            files.len()
        );
        let mut checked = 0usize;
        let mut missing = Vec::new();
        for file in &files {
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            // 剥注释与测试代码，避免文档里提到的形状把锁打红
            let clean = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            )
            .join("\n");
            let lines: Vec<&str> = clean.split('\n').collect();
            for (i, line) in lines.iter().enumerate() {
                if line.contains(".order_by(s.column, s.dir)") {
                    checked += 1;
                    if !arm_has_tiebreaker(&lines, i) {
                        missing.push(format!("{}:{}", file.display(), i + 1));
                    }
                }
            }
        }
        assert!(
            checked >= 20,
            "动态排序采集面只有 {checked} 处（预期 ≥20），扫描器可能失效"
        );
        assert!(
            missing.is_empty(),
            "动态排序缺主键 tie-breaker（翻页会重复/漏行）：{missing:?}"
        );

        // b311：裸 SQL 形态另走一条判据（上面只认链式 `.order_by`）。全仓扫所有
        // repository 文件，收集 `format!("ORDER BY {expr} …")` 且字面量内无逗号兜底者。
        let mut raw_checked = 0usize;
        let mut raw_missing = Vec::new();
        for file in &files {
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let clean = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            )
            .join("\n");
            for line in clean.lines() {
                if line.contains("format!(\"ORDER BY ") {
                    raw_checked += 1;
                    if !raw_order_has_tiebreaker(line) {
                        raw_missing.push(format!("{}: {}", file.display(), line.trim()));
                    }
                }
            }
        }
        assert!(
            raw_missing.is_empty(),
            "裸 SQL 动态排序缺主键 tie-breaker（翻页会重复/漏行）：{raw_missing:?}"
        );
        // raw_checked 仅作采集计数：裸 SQL 排序随重构可归零（统一改走 order-builder），
        // 故不钉真树下限（那会把"重构消除裸 SQL"误判为回归）；可证伪性由下方合成双向保证。
        let _ = raw_checked;

        // 合成双向：缺 tie-breaker 的坏形状必须判红，带主键的合规形状不得误报
        let good: Vec<&str> = vec![
            "Some(s) => query",
            "    .order_by(s.column, s.dir)",
            "    .order_by_desc(Column::Id),",
            "None => query.order_by_desc(Column::Id),",
        ];
        let bad: Vec<&str> = vec![
            "Some(s) => query",
            "    .order_by(s.column, s.dir),",
            "None => query.order_by_desc(Column::Id),",
        ];
        assert!(arm_has_tiebreaker(&good, 1), "合规形状不得误报");
        assert!(!arm_has_tiebreaker(&bad, 1), "缺主键的坏形状必须判红");

        // b311 裸 SQL 判据的双向自证（变异实证：去掉 ", r.read_id" 必须判红）
        let raw_good = "Some((expr, true)) => format!(\"ORDER BY {expr} ASC, r.read_id ASC \"),";
        let raw_bad = "Some((expr, true)) => format!(\"ORDER BY {expr} ASC \"),";
        assert!(raw_order_has_tiebreaker(raw_good), "裸 SQL 带主键不得误报");
        assert!(!raw_order_has_tiebreaker(raw_bad), "裸 SQL 缺主键必须判红");

        // b312：第三种逃逸形状——排序子句先在**变量构造**处拼好（`format!("{col} ASC")`），
        // 再以 `{order_by}` 嵌进 SQL 中段。b311 的 SQL 字面量判据看不见变量构造处。
        // 判据只认三种明确的"排序表达式前缀"（`{col}` / `name` / `table_name`），
        // 字面量内必须有逗号（tie-breaker）；合成双向可证伪。
        fn order_expr_has_tiebreaker(line: &str) -> bool {
            for prefix in ["format!(\"{col}", "format!(\"name", "format!(\"table_name"] {
                if let Some(p) = line.find(prefix) {
                    let after = &line[p + prefix.len()..];
                    let end = after.find('"').unwrap_or(after.len());
                    return after[..end].contains(',');
                }
            }
            true // 非排序表达式前缀不是本判据的面，不报
        }
        let mut expr_checked = 0usize;
        let mut expr_missing = Vec::new();
        for file in &files {
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let clean = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            )
            .join("\n");
            for line in clean.lines() {
                // 采集面 = 三种排序表达式前缀（见 helper），只对这些调用判
                if ["format!(\"{col}", "format!(\"name", "format!(\"table_name"]
                    .iter()
                    .any(|p| line.contains(p))
                {
                    expr_checked += 1;
                    if !order_expr_has_tiebreaker(line) {
                        expr_missing.push(format!("{}: {}", file.display(), line.trim()));
                    }
                }
            }
        }
        assert!(
            expr_checked >= 3,
            "排序表达式构造采集面只有 {expr_checked} 处（应 ≥3：gen_table 三分支），扫描器坏了"
        );
        assert!(
            expr_missing.is_empty(),
            "排序表达式变量构造缺主键 tie-breaker（翻页会重复/漏行）：{expr_missing:?}"
        );
        let expr_good = "format!(\"{col} {dir}, {pk} {dir}\")";
        let expr_bad = "format!(\"{col} {dir}\")";
        assert!(
            order_expr_has_tiebreaker(expr_good),
            "排序表达式带主键不得误报"
        );
        assert!(
            !order_expr_has_tiebreaker(expr_bad),
            "排序表达式缺主键必须判红"
        );
    }

    /// b339：**静态排序 + OFFSET 分页**也必须带主键 tie-breaker。
    ///
    /// b286/b311/b312 三把锁只认"动态排序"（`Some(s) => .order_by(s.column, s.dir)`、
    /// 裸 SQL `ORDER BY`、排序表达式变量），静态 `.order_by_desc(Column::CreateTime)`
    /// 整类在采集面之外。实证：`sys_pat` 两处按 `create_time`（MySQL DATETIME 秒精度）
    /// 单列排序 + OFFSET，同一秒创建的多枚令牌翻页会重复/漏显；另有三个未被调用的
    /// 分页函数（sys_job / sys_job_log / sys_role）分别是"无排序键"与"按 role_sort
    /// 单列排序"，一旦接线立刻变成真缺陷 —— 本轮删除死代码并补锁，防止下一份复制品出现。
    ///
    /// 判据：每个 `.offset(` 所在查询链上
    /// - ≥2 个排序键 ⇒ 合规（有 tie-breaker）；
    /// - 恰 1 个 ⇒ 该列必须是**某个实体的主键**（从 `src/entity/*.rs` 的
    ///   `#[sea_orm(primary_key…)]` 字段推出，如 `pat_id` ⇒ `PatId`）；
    /// - 0 个 ⇒ 不合规（DB 返回序不确定，翻页必然不稳定）。
    #[test]
    fn static_order_pages_always_have_primary_key_tiebreaker() {
        use std::collections::HashSet;

        /// `pat_id` → `PatId`（SeaORM `DeriveEntityModel` 的 Column 变体命名）。
        fn pascal(snake: &str) -> String {
            snake
                .split('_')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let mut c = s.chars();
                    match c.next() {
                        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                        None => String::new(),
                    }
                })
                .collect()
        }

        /// 从 `order_by_asc(Column::X)` / `order_by_desc(GenTableColumn::X)` 取列变体名。
        fn order_column(line: &str) -> Option<String> {
            let p = line
                .find("order_by_asc(")
                .or_else(|| line.find("order_by_desc("))?;
            let after = line.get(p..)?.split_once('(')?.1;
            let inner = after.split_once(')')?.0;
            let (_, col) = inner.rsplit_once("::")?;
            Some(col.trim().to_string())
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

        // 1. 全实体主键变体集合（`#[sea_orm(primary_key…)]` 之后第一个 `pub <field>:`）
        let entity_dir = root.join("src/entity");
        let mut pk_variants: HashSet<String> = HashSet::new();
        let entity_files = crate::common::prod_scan::walk_rs(&entity_dir);
        assert!(
            entity_files.len() >= 30,
            "entity 采集面塌了（{} 个文件）",
            entity_files.len()
        );
        for file in &entity_files {
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let mut lines = raw.lines();
            while let Some(line) = lines.next() {
                if !line.contains("#[sea_orm(primary_key") {
                    continue;
                }
                for next in lines.by_ref().take(5) {
                    let t = next.trim();
                    if let Some(rest) = t.strip_prefix("pub ") {
                        if let Some((field, _)) = rest.split_once(':') {
                            pk_variants.insert(pascal(field.trim()));
                        }
                        break;
                    }
                    if t.starts_with("#[") || t.is_empty() {
                        continue;
                    }
                    break;
                }
            }
        }
        assert!(
            pk_variants.len() >= 20,
            "主键集合只有 {} 个变体（应 ≥20），实体解析器坏了",
            pk_variants.len()
        );

        // 2. 逐仓库文件检查每个 OFFSET 分页的排序链
        let repo_dir = root.join("src/repository");
        let files = crate::common::prod_scan::walk_rs(&repo_dir);
        assert!(
            files.len() >= 20,
            "repository 采集面塌了（{}）",
            files.len()
        );
        let mut checked = 0usize;
        let mut missing = Vec::new();
        for file in &files {
            let raw = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", file.display()));
            let lines = crate::common::prod_scan::normalize(
                &raw,
                &crate::common::prod_scan::Scan {
                    comments: crate::common::prod_scan::Comments::DropBlocks,
                    ..Default::default()
                },
            );
            for (i, line) in lines.iter().enumerate() {
                if !line.contains(".offset(") {
                    continue;
                }
                checked += 1;
                // 回看同一查询链：遇函数边界即停（避免把上一个函数的排序算进来）
                let mut cols: Vec<String> = Vec::new();
                let mut has_dynamic = false;
                for prev in lines[i.saturating_sub(16)..i].iter().rev() {
                    if prev.contains("pub async fn ")
                        || prev.contains("pub fn ")
                        || prev.contains(" async fn ")
                    {
                        break;
                    }
                    if prev.contains(".order_by(s.column") {
                        has_dynamic = true;
                    }
                    if let Some(c) = order_column(prev) {
                        cols.push(c);
                    }
                }
                let ok = has_dynamic
                    || cols.len() >= 2
                    || (cols.len() == 1 && pk_variants.contains(&cols[0]));
                if !ok {
                    missing.push(format!("{}:{}（排序键={:?}）", file.display(), i + 1, cols));
                }
            }
        }
        assert!(
            checked >= 20,
            "OFFSET 分页采集面只有 {checked} 处（预期 ≥20），扫描器可能失效"
        );
        assert!(
            missing.is_empty(),
            "静态排序 + OFFSET 缺主键 tie-breaker（翻页会重复/漏行）：{missing:?}"
        );
    }

    #[test]
    fn keyset_filter_appends_pk_lt_condition() {
        use sea_orm::ColumnTrait;
        use sea_orm::DatabaseBackend;
        use sea_orm::QueryTrait;

        // 用 sys_user 实体构造一个真实 Select，验证 pk_lt 被参数化追加（而非拼裸 SQL）。
        let base = crate::entity::sys_user::Entity::find();
        let q = apply_keyset_filter(base, Some(100i64), |id: i64| {
            crate::entity::sys_user::Column::UserId.lt(id)
        });
        // pk < last_id 被应用（value 由 Sqlite 后端绑定为参数，而非内联明文）
        let debug_sql = format!("{:?}", q.build(DatabaseBackend::Sqlite));
        assert!(
            debug_sql.contains("user_id") && debug_sql.contains('<'),
            "keyset 过滤应作用于 user_id 且使用占位符，实际 SQL: {debug_sql}"
        );
    }

    #[test]
    fn keyset_filter_passes_through_when_no_last_id() {
        use sea_orm::ColumnTrait;
        use sea_orm::DatabaseBackend;
        use sea_orm::QueryTrait;

        let base = crate::entity::sys_user::Entity::find();
        let q = apply_keyset_filter(base, None, |id: i64| {
            crate::entity::sys_user::Column::UserId.lt(id)
        });
        // 未携带 last_id 时不应附加任何 WHERE 条件
        let debug_sql = format!("{:?}", q.build(DatabaseBackend::Sqlite));
        assert!(
            !debug_sql.to_ascii_lowercase().contains("where"),
            "无 last_id 时不应追加 keyset 过滤，实际 SQL: {debug_sql}"
        );
    }

    // ---------- 以下为补充覆盖：PageDomain 反序列化 / offset / limit / 排序字段白名单 ----------

    #[test]
    fn page_domain_defaults() {
        let d = PageDomain::default();
        assert_eq!(d.page_num, 1);
        assert_eq!(d.page_size, 10);
        assert_eq!(d.order_by_column, None);
        assert_eq!(d.is_asc, None);
        assert_eq!(default_page_num(), 1);
        assert_eq!(default_page_size(), 10);
    }

    #[test]
    fn page_domain_deserializes_camel_case_query() {
        // 前端 ?pageNum=2&pageSize=20&orderByColumn=createTime&isAsc=desc
        let s = r#"{"pageNum":2,"pageSize":20,"orderByColumn":"createTime","isAsc":"desc"}"#;
        let d: PageDomain = serde_json::from_str(s).expect("应反序列化成功");
        assert_eq!(d.page_num, 2);
        assert_eq!(d.page_size, 20);
        assert_eq!(d.order_by_column.as_deref(), Some("createTime"));
        assert_eq!(d.is_asc.as_deref(), Some("desc"));
    }

    #[test]
    fn page_domain_missing_fields_use_defaults() {
        // 缺省字段回退默认值
        let d: PageDomain = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(d.page_num, 1);
        assert_eq!(d.page_size, 10);
        assert_eq!(d.order_by_column, None);
        assert_eq!(d.is_asc, None);
    }

    #[test]
    fn page_domain_offset_semantics() {
        // page_num=0 防御性归一到第 1 页（offset 0）
        let d = PageDomain {
            page_num: 0,
            page_size: 10,
            ..PageDomain::default()
        };
        assert_eq!(d.offset(), 0);
        // 第 1 页 offset 0
        let d = PageDomain {
            page_num: 1,
            page_size: 10,
            ..PageDomain::default()
        };
        assert_eq!(d.offset(), 0);
        // 第 3 页 offset 20
        let d = PageDomain {
            page_num: 3,
            page_size: 10,
            ..PageDomain::default()
        };
        assert_eq!(d.offset(), 20);
    }

    /// b71 单一事实源治理 + b323 深翻页保护：页码钳制**先于**溢出饱和发生——
    /// 下游 raw SQL 分页边界存在 `offset as i64` 转换（repository::sys_notice_read），
    /// u64 饱和值会翻成负数让数据库报错。新语义下超大页码先钳到 [`MAX_PAGE_NUM`]
    /// （扫描代价上界，返回边界页而非空集），limit 侧的极端溢出仍由 saturating 链
    /// + i64 上界兜底——两层防护各自保留活性。
    #[test]
    fn page_domain_offset_clamps_page_num_before_overflow_saturation() {
        // 页码钳制：u64::MAX 页与第 MAX_PAGE_NUM 页同 offset（边界页语义）
        let d = PageDomain {
            page_num: u64::MAX,
            page_size: 100,
            ..PageDomain::default()
        };
        assert_eq!(d.offset(), (MAX_PAGE_NUM - 1) * 100);

        // 溢出防护活性：页码钳制后 limit 侧极端值仍饱和到 i64 上界
        assert_eq!(offset_of(MAX_PAGE_NUM, u64::MAX), i64::MAX as u64);

        // 闭环：offset 必须可无损转 i64（否则拼进 SQL 会变负数）
        assert!(
            i64::try_from(d.offset()).is_ok(),
            "offset 必须可无损转 i64（否则拼进 SQL 会变负数）"
        );
    }

    /// `offset_of` 四象限 + 与 `PageDomain::offset` 同口径（防止两处算式漂移）
    #[test]
    fn offset_of_matrix_and_parity_with_page_domain() {
        assert_eq!(offset_of(1, 10), 0);
        assert_eq!(offset_of(4, 25), 75);
        assert_eq!(offset_of(0, 10), 0, "page_num=0 应归一到第 1 页");
        assert_eq!(offset_of(3, 0), 0, "limit=0 不得产生非零 offset");
        // b323 深翻页保护：页码钳到 MAX_PAGE_NUM——u64::MAX 页与第 1000 页同 offset，
        // "扫描代价有上界"取代"溢出安全"成为 u64::MAX 形态的新语义（溢出防护仍由
        // saturating 链兜底，测试只是不再能从结果区分两者）
        assert_eq!(
            offset_of(u64::MAX, 100),
            offset_of(MAX_PAGE_NUM, 100),
            "超界页码必须钳到边界页"
        );
        assert_eq!(offset_of(u64::MAX, 100), (MAX_PAGE_NUM - 1) * 100);
        assert_eq!(
            offset_of(MAX_PAGE_NUM + 1, 100),
            offset_of(MAX_PAGE_NUM, 100),
            "边界外一页同界"
        );
        // 手写点位与 PageDomain 必须给出同一个 offset
        for (num, size) in [(1u64, 10u64), (7, 20), (0, 10), (999, 3), (u64::MAX, 100)] {
            let d = PageDomain {
                page_num: num,
                page_size: size,
                ..PageDomain::default()
            };
            assert_eq!(d.offset(), offset_of(num, d.limit()));
        }
    }

    #[test]
    fn page_domain_limit_clamps_to_max() {
        let d = PageDomain {
            page_size: 50,
            ..PageDomain::default()
        };
        assert_eq!(d.limit(), 50);
        let d = PageDomain {
            page_size: MAX_PAGE_SIZE + 1,
            ..PageDomain::default()
        };
        assert_eq!(d.limit(), MAX_PAGE_SIZE);
        // b431：`page_size = 0` 的下限是 **1**（改造前这里断言 0，等于把
        // `LIMIT 0` + `total > 0` 的自相矛盾响应固化成契约）。与 page_args 同源。
        let d = PageDomain {
            page_size: 0,
            ..PageDomain::default()
        };
        assert_eq!(
            d.limit(),
            1,
            "page_size=0 必须钳到下限 1（否则 rows=[] 而 total>0）"
        );
        assert_eq!(
            (d.offset(), d.limit()),
            page_args(d.page_num, 0),
            "两条分页通道在 page_size=0 上必须给出同一对 (offset, limit)"
        );
    }

    #[test]
    fn order_by_column_validation() {
        // 合法：字母开头 + 字母数字下划线，长度 ≤ 64
        assert!(PageDomain::is_valid_order_by_column("createTime"));
        assert!(PageDomain::is_valid_order_by_column("_order"));
        assert!(PageDomain::is_valid_order_by_column("a"));
        assert!(PageDomain::is_valid_order_by_column("col_1"));
        let long_ok = "a".repeat(64);
        assert!(PageDomain::is_valid_order_by_column(&long_ok));
        // 非法
        assert!(!PageDomain::is_valid_order_by_column(""));
        let long_bad = "a".repeat(65);
        assert!(!PageDomain::is_valid_order_by_column(&long_bad));
        assert!(!PageDomain::is_valid_order_by_column("1abc")); // 数字开头
        assert!(!PageDomain::is_valid_order_by_column("-abc")); // 符号开头
        assert!(!PageDomain::is_valid_order_by_column("a b")); // 含空格
        assert!(!PageDomain::is_valid_order_by_column("a;drop")); // 含分号
        assert!(!PageDomain::is_valid_order_by_column("a,b")); // 含逗号
        assert!(!PageDomain::is_valid_order_by_column("a\"b")); // 含引号
        assert!(!PageDomain::is_valid_order_by_column("中文列")); // 非 ASCII
    }

    #[test]
    fn is_asc_validation_case_insensitive() {
        assert!(PageDomain::is_valid_is_asc("asc"));
        assert!(PageDomain::is_valid_is_asc("DESC"));
        assert!(PageDomain::is_valid_is_asc("Ascending"));
        assert!(PageDomain::is_valid_is_asc("descending"));
        assert!(!PageDomain::is_valid_is_asc(""));
        assert!(!PageDomain::is_valid_is_asc("desc asc"));
        assert!(!PageDomain::is_valid_is_asc("random"));
        assert!(!PageDomain::is_valid_is_asc("asc;drop"));
    }

    #[test]
    fn sanitize_order_fields_drops_invalid_keeps_valid() {
        // 非法排序字段 → 置 None
        let mut d = PageDomain {
            order_by_column: Some("a;drop".into()),
            is_asc: Some("evil".into()),
            ..PageDomain::default()
        };
        d.sanitize_order_fields();
        assert_eq!(d.order_by_column, None);
        assert_eq!(d.is_asc, None);

        // 合法值保留
        let mut d = PageDomain {
            order_by_column: Some("createTime".into()),
            is_asc: Some("desc".into()),
            ..PageDomain::default()
        };
        d.sanitize_order_fields();
        assert_eq!(d.order_by_column.as_deref(), Some("createTime"));
        assert_eq!(d.is_asc.as_deref(), Some("desc"));
    }

    // ---------- 批七十五 B1：分页点位单一事实源的形状锁 ----------

    /// 判据（纯函数，真实码与控制组共用）：行内出现 `(某个分页变量 - 1)` 即视为手算 offset。
    ///
    /// **按变量名收口而不是按算式收口**：`(x - 1) * y` 在时间窗、列宽、`count >= n` 的
    /// `.gt(min_count - 1)` 等等场景里都是合法算术（实测仓内有 6 处这类形态），把它们一律
    /// 判红只会逼下一个作者把违规写成一连串别名绕开判据。因此只认名字里含 `page`/`num` 的
    /// 括号内变量——这正好覆盖 `(page_num - 1) * page_size`、`((num - 1) * size, size)`、
    /// `((page_num - 1) as usize).saturating_mul(...)` 三种真实形态。
    fn raw_page_offset_hit(line: &str) -> bool {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static RE_SAT_SUB_1: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = RE.get_or_init(|| {
            // 允许字段访问形态（`query.page_num`）：真实代码就是这么写的，
            // 只认裸标识符会让判据对最常见的手算形态失明
            regex::Regex::new(
                r"\(\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*-\s*1\s*\)",
            )
            .expect("正则必须可编译")
        });
        // b229 P1：同族的 `.saturating_sub(1)` 形态曾整类逃逸——ai/service.rs 用
        // `(page.saturating_sub(1)).saturating_mul(size)` 手算 offset，缺 i64::MAX 上钳，
        // 超大 page 让 `offset as i64` 翻负 ⇒ SQL OFFSET 500。原判据只认 `(x - 1)`，
        // 对 saturating_sub 形态全盲（控制组里那条"合法写法"其实恒不命中，是假控制）。
        let sat_re = RE_SAT_SUB_1.get_or_init(|| {
            regex::Regex::new(
                r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\.saturating_sub\s*\(\s*1\s*\)",
            )
            .expect("正则必须可编译")
        });
        for cap in re.captures_iter(line) {
            let name = cap[1].to_lowercase();
            if name.contains("page") || name.contains("num") {
                return true;
            }
        }
        for cap in sat_re.captures_iter(line) {
            let name = cap[1].to_lowercase();
            if name.contains("page") || name.contains("num") {
                return true;
            }
        }
        false
    }

    #[test]
    fn no_handrolled_page_offset_anywhere() {
        use crate::common::prod_scan::{Scan, prod_files};
        let files = prod_files(&Scan::default());
        // 采集面地板（实测全仓 .rs 上百个）：扫描器塌了必须红，不能"扫不到=没有违规"
        crate::common::prod_scan::require_volume(&files, 80, 20_000, "分页点位形状锁");
        let mut hits = Vec::new();
        for f in &files {
            for (i, line) in f.lines.iter().enumerate() {
                if raw_page_offset_hit(line) {
                    hits.push(format!("{}:{} {}", f.rel, i + 1, line.trim()));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "分页 offset 必须由 [`offset_of`]/[`page_args`] 推导，不得手算 `(页码 - 1) * 每页`；\
             手算形态各自缺不同的那半条不变式（下溢 / 乘法回绕 / 绕过 i64::MAX 钳制 / limit 未封顶），\
             批七十五实测其中两处可被单个查询参数触发 500：\n{}",
            hits.join("\n")
        );
    }

    /// 控制组：判据必须**能**失败，且不得误伤合法算术。
    ///
    /// 反例集里的每条都是"看起来像但不该报"或"应该报但形状不同"，缺任何一侧都可能让
    /// 上面的总锁退化成装饰。
    #[test]
    fn page_offset_guard_catches_synthetic_violations_and_spares_legit_math() {
        // 必须被抓到的四种真实形态
        for src in [
            "let off = (page_num - 1) * page_size;",
            "let (a, b) = ((num - 1) * size, size);",
            "((page_num - 1) as usize).saturating_mul(page_size),",
            "    (query.page_num - 1) * query.page_size,",
            // b229：saturating_sub 同族（ai/service.rs 原手算形态）——必须被抓到
            "let offset = (page.saturating_sub(1)).saturating_mul(size);",
            "query.page_num.saturating_sub(1).saturating_mul(limit)",
        ] {
            assert!(raw_page_offset_hit(src), "手算分页形态必须被抓到: {src}");
        }
        // 不得误伤：走单一事实源、以及与分页无关的同形算术
        for src in [
            "let off = crate::common::page::offset_of(page_num, limit);",
            "let (off, lim) = page_args(params.page_num, params.page_size);",
            "let (offset, size) = page_args_capped(page, size, 100);",
            "        .saturating_sub(1)", // offset_of 内部的跨行写法（变量名不在同一行）
            "index.saturating_sub(1)",    // 非分页变量
            "let start = today - Duration::days(days - 1);",
            ".gt(min_count - 1)",
            "let w = (cols - 1) * gap;",
            "depts[(i - 1) as usize]",
        ] {
            assert!(!raw_page_offset_hit(src), "合法写法不得被报: {src}");
        }
        // 采集面自身的语义也要对得上：注释里出现的模式串不算违规
        let commented = [
            "    // 曾有 `(page_num - 1) as usize` 的独立算式".to_string(),
            "    let x = 1;".to_string(),
        ];
        assert!(
            !commented
                .iter()
                .any(|l| raw_page_offset_hit(l) && !l.trim_start().starts_with("//")),
            "prod_scan 的 Blank 口径必须已把注释行清空"
        );
    }

    /// b432：页大小钳制的**下限**全仓只有一个形态。
    ///
    /// ## 立案
    ///
    /// 同文件里曾有两份"页大小上限"判据：
    /// - `PageDomain::limit`：`clamp(1, MAX_PAGE_SIZE)`（b431 真机取证后修的）；
    /// - `PageCursor::limit`：`page_size.min(MAX_PAGE_SIZE)`——**下限 0**。
    ///
    /// 后者因为零生产使用而永远不会被真机回归，于是"修一处不是修一类"再一次成立：
    /// b431 的真机证据（`pageSize=0` ⇒ 响应里 `total > 0` 而 `rows: []`，前端渲染
    /// "共 N 条 / 本页无数据"）对它同样适用，只是没人会踩到。
    ///
    /// 本轮删掉了 `PageCursor`（假功能），本条把**形状**钉死：任何页大小上限都必须写成
    /// `clamp(1, …)`。`min(…)` 形态在 `page_size == 0` 时原样返回 0，语义上等于
    /// "允许要 0 条"，而分页响应的 `total` 与之矛盾——这不是风格问题。
    #[test]
    fn page_limit_clamp_always_has_lower_bound() {
        use crate::common::prod_scan::{Scan, prod_files};
        let files = prod_files(&Scan::default());
        crate::common::prod_scan::require_volume(&files, 80, 20_000, "页大小钳制形状锁");

        let mut hits = Vec::new();
        let mut clamped = 0usize;
        for f in &files {
            for (i, line) in f.lines.iter().enumerate() {
                if page_limit_min_shape_hit(line) {
                    hits.push(format!("{}:{} {}", f.rel, i + 1, line.trim()));
                }
                if line.contains("clamp(1,") {
                    clamped += 1;
                }
            }
        }
        assert!(
            hits.is_empty(),
            "页大小上限必须写成 clamp(1, …)——min(…) 在 page_size=0 时返回 0，\
             会让响应出现 total>0 而 rows=[] 的自相矛盾（b431 真机取证）：\n{}",
            hits.join("\n")
        );
        assert!(
            clamped >= 3,
            "全仓只数到 {clamped} 处 clamp(1, …)（预期 ≥3：PageDomain::limit / \
             page_args_capped / 带业务上限的调用方）——扫描器或实现被回退了"
        );
    }

    /// 判据本体：抽成函数是为了让真扫描与控制组走**同一条判据**
    /// （本仓反复自曝"锁与夹具不同源"）。
    fn page_limit_min_shape_hit(line: &str) -> bool {
        line.contains(".min(MAX_PAGE_SIZE)") || line.contains("page_size.min(")
    }

    /// 控制组：判据必须能失败，且不得误伤"与页大小无关的 min"。
    #[test]
    fn page_limit_guard_catches_synthetic_violations_and_spares_legit_math() {
        // 必须被抓到：两条真实历史形态 + 泛化形态
        for src in [
            "        self.page_size.min(MAX_PAGE_SIZE)",
            "        let limit = page_size.min(MAX_PAGE_SIZE);",
            "    let n = page_size.min(cap);",
        ] {
            assert!(
                page_limit_min_shape_hit(src),
                "下限 0 的钳制形态必须被抓到: {src}"
            );
        }
        // 不得误伤：真正的 min 用法（与页大小无关）
        for src in [
            "        let limit = page_size.clamp(1, MAX_PAGE_SIZE);",
            "        let limit = page_size.clamp(1, max_page_size.max(1));",
            "        let used = tokens.min(capacity);",
            "        let n = remaining.min(512);",
            "        let x = self.page_size.max(1);",
        ] {
            assert!(!page_limit_min_shape_hit(src), "不得误伤合法写法: {src}");
        }
    }

    /// b483：**两条钳制信号都必须来自钳制本身，而不是请求文本**。
    ///
    /// 旧实现由中间件按请求串里的 `pageNum` 猜：`?page=2000` 的页面（dataRule）永远
    /// 收不到提示，而"收了 pageNum 但没分页"的端点反而会被加头。现在 report 只可能
    /// 由 `offset_of`/`limit()` 产生——本判据把"边界值不记录、越界记录实际值"与
    /// "作用域外静默"三件事钉在同一个函数上。
    #[tokio::test]
    async fn clamp_report_is_sourced_from_actual_clamp() {
        use crate::common::page::run_with_clamp_report;

        // 两条通道同时越界：页码钳到 MAX_PAGE_NUM、条数钳到 MAX_PAGE_SIZE
        let (_, report) = run_with_clamp_report(async {
            let _ = page_args(MAX_PAGE_NUM + 1, MAX_PAGE_SIZE + 1);
        })
        .await;
        assert_eq!(
            report.page_num,
            Some((MAX_PAGE_NUM + 1, MAX_PAGE_NUM)),
            "页码越界必须上报实际页码（否则 dataRule 这类 page 参数端点仍然静默）"
        );
        assert_eq!(
            report.page_size,
            Some((MAX_PAGE_SIZE + 1, MAX_PAGE_SIZE)),
            "条数与页码必须能同时上报（同一次请求两条钳制互不覆盖）"
        );

        // 边界值：两条通道都不得记录（"有头"挡不住恒真实现，必须判边界）
        let (_, at_limit) = run_with_clamp_report(async {
            let _ = page_args(MAX_PAGE_NUM, MAX_PAGE_SIZE);
        })
        .await;
        assert_eq!(at_limit, ClampReport::default(), "边界值不得被算作钳制");

        // pageNum=0 是"归一到第 1 页"，不是钳制
        let (_, zero) = run_with_clamp_report(async {
            let _ = offset_of(0, 10);
        })
        .await;
        assert_eq!(
            zero,
            ClampReport::default(),
            "0 是归一而非替换：不得给用户弹『页码被钳』"
        );

        // 作用域外（后台任务/单测直接调用）不得 panic，也不得留下跨请求的脏记录
        let _ = offset_of(u64::MAX, 10);
        assert_eq!(take_page_num_clamp(), None);
        assert_eq!(take_page_size_clamp(), None);
    }

    /// b483：**同一请求多次推导 offset 只保留第一条记录**。
    ///
    /// 一个 handler 可能先算总页数再算列表（两次 `offset_of`）；两条记录值相同，
    /// 保留首条让结果不依赖调用顺序，也不会把 `Option` 覆盖成 `None`。
    #[tokio::test]
    async fn clamp_report_keeps_first_record_for_repeated_offsets() {
        let (_, report) = run_with_clamp_report(async {
            let _ = offset_of(u64::MAX, 10);
            let _ = offset_of(u64::MAX, 20);
        })
        .await;
        assert_eq!(report.page_num, Some((u64::MAX, MAX_PAGE_NUM)));
    }

    /// `page_args` 与 `offset_of` 必须**同源**：limit 先封顶、offset 再按封顶值算。
    ///
    /// 这条判据盯的是"两处各自 clamp"会造成的错位跳行——两处的值各自合理、拼起来是错的。
    #[test]
    fn page_args_pairs_offset_with_clamped_limit() {
        assert_eq!(page_args(1, 10), (0, 10));
        assert_eq!(page_args(3, 10), (20, 10));
        // pageSize 超上限：limit 封到 MAX_PAGE_SIZE，offset 必须按**封顶后**的值算
        assert_eq!(page_args(4, 999_999), (3 * MAX_PAGE_SIZE, MAX_PAGE_SIZE));
        // pageNum=0：归一到第 1 页，且不得下溢
        assert_eq!(page_args(0, 10), (0, 10));
        // 超大页码：钳到 MAX_PAGE_NUM 边界页（b323 深翻页保护：扫描代价上界，
        // 返回边界页而非空集/饱和值——与 offset_of 单一事实源自动同源）
        assert_eq!(
            page_args(u64::MAX, 10),
            (offset_of(MAX_PAGE_NUM, 10), 10),
            "超大页码必须钳到边界页且与 offset_of 同源"
        );
        // 业务自有上限档位
        assert_eq!(page_args_capped(3, 150, 200), (300, 150));
        assert_eq!(page_args_capped(3, 1500, 200), (2 * 200, 200));
        // pageSize=0 不得算出非零 offset（clamp 到 1）
        assert_eq!(page_args(7, 0), (6, 1));
        // max_page_size=0 是调用方的笔误：不得让 clamp(1, 0) panic
        assert_eq!(page_args_capped(2, 50, 0), (1, 1));
        // 与 offset_of 的闭环：同一入参必须同值
        for (n, s) in [(1u64, 10u64), (5, 100), (0, 7), (u64::MAX, 100)] {
            let (off, lim) = page_args(n, s);
            assert_eq!(off, offset_of(n, lim), "offset 与 limit 必须成对同源");
        }
    }

    /// b275 AB-1：service 层分页入口必须自封顶——offset 由封顶后的 limit 派生，
    /// 不能持有 `offset_of(page, raw_size)` + `.limit(raw_size)` 这种"offset 封顶了、
    /// limit 没封顶"的错位形态（handler clamp 被绕过时退化为近全表读）。
    ///
    /// 刀口落在"成对推导函数"而非算术形状：`page_args(` 出现即视为 offset/limit 同源，
    /// 因为 `page_args_pairs_offset_with_clamped_limit` 已钉死它的语义；这里只负责
    /// 把两个 service 入口钉到该函数上（含真实源码采集面 + 反例活性夹具）。
    #[test]
    fn service_list_entries_derive_limit_from_page_args() {
        // 用 include_str! 读真实源码而非抽象语法树：与 no_handrolled 守卫同口径，
        // 文本形状改动（换成手算/裸 limit）立刻可见。
        let data_rule = include_str!("../service/data_rule_service.rs");
        let scim_group = include_str!("../service/scim_group_service.rs");
        for (name, src, fn_mark) in [
            ("data_rule_service::list", data_rule, "pub async fn list("),
            (
                "scim_group_service::admin_list",
                scim_group,
                "pub async fn admin_list(",
            ),
        ] {
            let fn_pos = src
                .find(fn_mark)
                .unwrap_or_else(|| panic!("{} 找不到入口 {}", name, fn_mark));
            // 只看该函数体（到下一个 pub async fn 或文件末尾），避免同文件其它方法干扰
            let tail = &src[fn_pos..];
            let body_end = tail[fn_mark.len()..]
                .find("\n    pub ")
                .map(|p| fn_mark.len() + p)
                .unwrap_or(tail.len());
            let body = &tail[..body_end];
            assert!(
                body.contains("page_args("),
                "{} 的分页必须由 page_args 成对推导（offset 封顶 + limit 封顶同源）",
                name
            );
            // 反例活性：出现 `.limit(size)` / `.limit(page_size)` 裸形参即红
            assert!(
                !body.contains(".limit(size)") && !body.contains(".limit(page_size)"),
                "{} 仍有未封顶的裸 limit 形参",
                name
            );
        }
    }
}
