//! AI 助手 Service：编排「能力校验 → schema 构建 → LLM 生成 SQL → 守卫 → 受控执行」

use anyhow::{Context as _, Result};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use serde_json::Value;

use crate::ai::provider::{AiProvider, OpenAiCompatibleProvider};
use crate::ai::sql_guard;
use crate::config::settings::AiConfig;

/// 每用户 AI 历史滑动窗口缺省值（条数）。
///
/// serde 缺省（`default_ai_history_max_per_user`）与 `Default` 都取这一份——
/// 单一事实源，防止两处数字漂移。`0` = 不裁剪（保留无限历史，逃生口）。
pub const DEFAULT_HISTORY_MAX_PER_USER: usize = 500;

/// 单个 `(tenant_id, user_id)` 的历史窗口裁剪（b404/b405）。
///
/// **唯一实现**：写入路径（`save_history`）与存量收敛（`trim_all_history_windows`）
/// 共用同一份 SQL——两份复制是漂移温床。派生表包装：SQLite 不允许 DELETE 的
/// 子查询直接引用同表，包一层 `t` 三方言通用。返回删除行数。
pub async fn trim_history_window_for(
    db: &DatabaseConnection,
    tenant_id: i64,
    user_id: i64,
    max: usize,
) -> Result<u64, anyhow::Error> {
    let backend = db.get_database_backend();
    let trim = crate::common::sql_dialect::stmt(
        backend,
        "DELETE FROM ai_chat_history WHERE tenant_id = ? AND user_id = ? \
         AND id NOT IN (SELECT id FROM (SELECT id FROM ai_chat_history \
         WHERE tenant_id = ? AND user_id = ? ORDER BY id DESC LIMIT ?) t)",
        [
            tenant_id.into(),
            user_id.into(),
            tenant_id.into(),
            user_id.into(),
            (max as i64).into(),
        ],
    );
    db.execute_raw(trim)
        .await
        .map(|r| r.rows_affected())
        .map_err(Into::into)
}

/// AI 历史窗口的**全量存量收敛**（b405）。
///
/// 立案事实：b404 的写入路径裁剪只在该用户**下次写入**时生效——不再写入的用户
/// （离职/停用）存量永不清理，窗口上限对它们是空头支票。本函数由每日清理轮调用，
/// 补齐存量通道：GROUP BY 找出超窗组，逐组复用 [`trim_history_window_for`]。
///
/// `group_cap` 是单轮处理组数上限（超出的组下轮继续，渐进收敛）——防一次清理轮
/// 被海量组拖爆（清理轮整体有 600s 超时）。返回 `(收敛组数, 删除行数)`。
pub async fn trim_all_history_windows(
    db: &DatabaseConnection,
    max: usize,
    group_cap: usize,
) -> Result<(u32, u64), anyhow::Error> {
    let backend = db.get_database_backend();
    let rows = db
        .query_all_raw(crate::common::sql_dialect::stmt(
            backend,
            "SELECT tenant_id, user_id FROM ai_chat_history \
             GROUP BY tenant_id, user_id HAVING COUNT(*) > ? LIMIT ?",
            [(max as i64).into(), (group_cap as i64).into()],
        ))
        .await?;
    let mut groups = 0u32;
    let mut deleted = 0u64;
    for row in rows {
        let tid = crate::common::raw_cell::cell_i64(&row, "tenant_id");
        let uid = crate::common::raw_cell::cell_i64(&row, "user_id");
        deleted += trim_history_window_for(db, tid, uid, max).await?;
        groups += 1;
    }
    Ok((groups, deleted))
}

/// 表/列的轻量 schema 描述（喂给 LLM 的知识面 = 白名单表结构，别无其它）
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct AiChatOutcome {
    /// LLM 生成的 SQL（已经守卫校验/改写）
    pub sql: String,
    /// SQL 引用的表
    pub tables: Vec<String>,
    /// 结果列名
    pub columns: Vec<String>,
    /// 结果行（每行一个 JSON 数组）
    pub rows: Vec<Value>,
    /// LLM 文本（含其解释）
    pub answer: String,
    /// §5.57 token 用量观测（provider 未上报时为 None）
    pub token_usage: Option<crate::ai::provider::TokenUsage>,
}

/// `chat` 失败的携带体（b348）：LLM 已成功调用时，已消耗的 token 用量必须随失败
/// 一起返回（供应商已计费）。handler 把它写进失败留痕行，失败流量的成本观测才不失真。
#[derive(Debug)]
pub struct AiChatFailure {
    pub error: anyhow::Error,
    /// LLM 已返回（计费已发生）时的用量；LLM 未调用/调用失败为 None
    pub token_usage: Option<crate::ai::provider::TokenUsage>,
}

pub struct AiService {
    pub db: DatabaseConnection,
    pub config: AiConfig,
}

impl AiService {
    pub fn new(db: DatabaseConnection, config: AiConfig) -> Self {
        Self { db, config }
    }

    fn provider(&self) -> OpenAiCompatibleProvider {
        OpenAiCompatibleProvider::new(
            &self.config.base_url,
            &self.config.api_key,
            &self.config.model,
            self.config.timeout_secs,
        )
    }

    /// 白名单表的 schema 描述（跨三库：SQLite PRAGMA / PG & MySQL information_schema）
    ///
    /// 表名一律**不拼进语句**：PG/MySQL 走绑定参数；SQLite 的 `PRAGMA table_info(...)`
    /// 不支持绑定，因此先过 `is_valid_identifier`。配置层（读取与保存）也做了同一校验，
    /// 这里再校验一次是**执行边界的兜底**——`AiService` 在 crate 内可被任意构造，
    /// 不能假设调用方一定走过配置校验。
    pub async fn build_schema(&self) -> Result<Vec<TableSchema>> {
        let backend = self.db.get_database_backend();
        let mut out = Vec::new();
        for table in &self.config.allowed_tables {
            if !crate::common::sql_dialect::is_valid_identifier(table) {
                tracing::warn!(
                    table = %table,
                    "AI 白名单表名不是合法标识符，已跳过该表的 schema 构建"
                );
                continue;
            }
            let rows = match backend {
                DbBackend::Sqlite => {
                    let stmt =
                        Statement::from_string(backend, format!("PRAGMA table_info({table})"));
                    self.db
                        .query_all_raw(stmt)
                        .await
                        .context("AI 白名单表 schema 探测失败，请稍后重试")?
                }
                DbBackend::Postgres => {
                    // `table_schema = current_schema()` 不可省：information_schema.columns 是
                    // 全库视图，同名表在别的 schema 里也有行 ⇒ 不限定会把两套列混成一份 schema
                    // 喂给 LLM（MySQL 分支的 `DATABASE()` 是同一口径）。
                    let stmt = Statement::from_sql_and_values(
                        backend,
                        "SELECT column_name AS name, data_type AS type FROM information_schema.columns WHERE table_name = $1 AND table_schema = current_schema() ORDER BY ordinal_position",
                        [table.as_str().into()],
                    );
                    self.db
                        .query_all_raw(stmt)
                        .await
                        .context("AI 白名单表 schema 探测失败，请稍后重试")?
                }
                DbBackend::MySql => {
                    let stmt = Statement::from_sql_and_values(
                        backend,
                        "SELECT column_name AS name, data_type AS type FROM information_schema.columns WHERE table_name = ? AND table_schema = DATABASE() ORDER BY ordinal_position",
                        [table.as_str().into()],
                    );
                    self.db
                        .query_all_raw(stmt)
                        .await
                        .context("AI 白名单表 schema 探测失败，请稍后重试")?
                }
                backend => unreachable!("unknown backend: {backend:?}"),
            };
            // 列名与列型是喂给模型的 schema 文本本身：读失败折成空串会得到
            // `- orders(,)` 这种**看着合法**的残缺 schema，模型据此生成的 SQL 只会莫名其妙失败，
            // 而运维从界面看不出"schema 探测坏了"。这里函数已在 Result 链上，一律上抛。
            let mut cols = Vec::with_capacity(rows.len());
            for r in &rows {
                let name = crate::common::raw_cell::required_str(r, "name")
                    .map_err(|e| anyhow::anyhow!("表 `{table}` 的 information_schema 列名：{e}"))?;
                let col_type = crate::common::raw_cell::required_str(r, "type")
                    .map_err(|e| anyhow::anyhow!("表 `{table}` 的 information_schema 列型：{e}"))?;
                cols.push((name, col_type));
            }
            if !cols.is_empty() {
                out.push(TableSchema {
                    name: table.clone(),
                    columns: cols,
                });
            }
        }
        Ok(out)
    }

    fn system_prompt(schema: &[TableSchema], caller_tid: i64) -> String {
        let mut schema_text = String::new();
        for t in schema {
            schema_text.push_str(&format!(
                "- {}({})\n",
                t.name,
                t.columns
                    .iter()
                    .map(|(c, ty)| format!("{c} {ty}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let tenant_rule = if caller_tid != 0 {
            format!(
                "你生成的 SQL **必须**对 FROM/JOIN 的每一个表引用都写 `<别名>.tenant_id = {caller_tid}`（无别名时用表名）；\
                 禁用子查询、UNION 与 OR（守卫会拒绝），多表请用 JOIN；不要用括号把该过滤条件包起来。"
            )
        } else {
            "调用者是平台操作者，可查询全部租户数据（无需 tenant_id 条件）；仍禁用子查询、UNION 与 OR。"
                .to_string()
        };
        format!(
            "你是后台管理系统的只读数据查询助手（NL2SQL）。把用户的自然语言问题转换为一条 SQL 查询。\n\
             规则：\n\
             1. 只能生成一条顶层 SELECT 语句，禁止任何写操作/多语句/注释，禁止子查询与 UNION。\n\
             2. 只允许使用下列白名单表及其列，禁止查询其它任何表。\n\
             3. 输出格式：先给出 SQL（用 ```sql ``` 代码块包裹），再用一两句话说明查询意图。除 SQL 外不要输出其它代码。\n\
             4. 优先 SELECT 明确列而非 *；结果集尽量精简。\n\
             5. 时间字段为 TEXT/DATETIME 格式（YYYY-MM-DD HH:MM:SS）。\n\
             6. {tenant_rule}\n\
             7. 日期比较使用字符串比较即可（如 create_time >= '2026-01-01'）。\n\
             8. 禁止调用有副作用或放大资源的函数（如 pg_read_file、load_file、sleep、randomblob）。\n\n\
             白名单表：\n{schema_text}"
        )
    }

    /// 从 LLM 文本提取 SQL（优先带 SQL 语言标签的围栏块，其次 SELECT 开头的围栏块或首行）
    fn extract_sql(answer: &str) -> Option<String> {
        let blocks = fenced_code_blocks(answer);
        // 优先带 SQL 语言标签的代码块（标签大小写不敏感；允许 ```SQL SELECT ...``` 单行围栏）
        for (tag, body) in &blocks {
            if is_sql_fence_lang(tag) && !body.trim().is_empty() {
                return Some(body.trim().to_string());
            }
        }
        // 其次任意语言围栏块中正文以 SELECT 开头的第一块
        for (_, body) in &blocks {
            let trimmed = body.trim();
            if starts_with_select(trimmed) {
                return Some(trimmed.to_string());
            }
        }
        // 最后逐行找以 SELECT 开头的行，剥离行内围栏与尾部闭合反引号
        for line in answer.lines() {
            let trimmed = line.trim();
            let candidate = if let Some(rest) = trimmed.strip_prefix("```") {
                let rest = rest.trim_start();
                let (token, after) = split_first_token(rest);
                if is_sql_fence_lang(token) {
                    after.trim_start()
                } else {
                    rest
                }
            } else {
                trimmed
            };
            let candidate = candidate.trim_end_matches('`').trim();
            if !starts_with_select(candidate) {
                continue;
            }
            let sql = candidate.trim_end_matches(';').trim_end();
            if !sql.is_empty() {
                return Some(sql.to_string());
            }
        }
        None
    }

    /// 受控执行守卫通过的 SQL，返回 (列名, 行数组)。
    ///
    /// 三库共用 sea-orm 的 `query_all_raw` 一条通路，单元格一律经
    /// [`crate::common::raw_cell::cell_json`] 解码。此前这里为三方言各写一遍 sqlx 裸通路，
    /// 且 `try_get(i).unwrap_or(Value::Null)` 把"解不出来"折成 `null`——盘上实测 SQLite 的
    /// TEXT / INTEGER 列**根本解不出** `serde_json::Value`（sqlx 分别报 `expected value` 与
    /// `mismatched types`），于是 AI 问数的结果表格整片空白，而界面与日志都说不出为什么
    /// （AGENTS ㉘：同一句纪律写几遍就有几个严格度；b149：故障不得折成默认值）。
    async fn execute_rows(&self, sql: &str) -> Result<(Vec<String>, Vec<Value>)> {
        let backend = self.db.get_database_backend();
        // 执行预算：`[ai].timeout_secs` 同时约束 LLM 请求与受控 SQL 执行。守卫挡得住
        // 越权与超大 LIMIT，但挡不住"合法 SELECT 的笛卡尔/聚合慢查询"——没有这一层，
        // PG/MySQL 只会受 60s 的语句超时约束，SQLite 更是完全无界。超时后 future 被
        // 丢弃，驱动会关闭该连接（PG/MySQL 服务端随之取消），请求侧不再等待。
        let budget = std::time::Duration::from_secs(self.config.timeout_secs.max(1));
        let stmt = Statement::from_string(backend, sql.to_string());
        // b352：裸 DbErr 的 Display 携带 SQL/表名原文（经 handler 的 bad_request 进响应体），
        // 折成用户可读的 context——根因留在 anyhow 链的 source 上。
        let rows = tokio::time::timeout(budget, self.db.query_all_raw(stmt))
            .await
            .map_err(|_| anyhow::anyhow!("查询超时（已等待 {} 秒）", budget.as_secs()))?
            .context("SQL 执行失败，请调整问题表述后重试")?;
        let columns = rows
            .first()
            .map(sea_orm::QueryResult::column_names)
            .unwrap_or_default();
        let rows_json = rows
            .iter()
            .map(|row| {
                let mut obj = serde_json::Map::with_capacity(columns.len());
                for name in &columns {
                    obj.insert(name.clone(), crate::common::raw_cell::cell_json(row, name));
                }
                Value::Object(obj)
            })
            .collect();
        Ok((columns, rows_json))
    }

    /// 主编排：question → LLM → 守卫 → 受控执行
    ///
    /// b348：失败以 [`AiChatFailure`] 携带已消耗的 token 用量——LLM 调用成功但
    /// `extract_sql`/`sql_guard`/执行失败时，供应商计费已经发生，usage 随 Err 整体丢弃
    /// 会让 handler 的失败留痕行三列落 NULL，失败流量的 token 成本在账面上凭空消失
    /// （提示词调优期间守卫拒绝恰是高频结局，§5.57 观测对失败流量整体失真）。
    pub async fn chat(
        &self,
        question: &str,
        caller_tid: i64,
    ) -> Result<AiChatOutcome, AiChatFailure> {
        let pre_llm = async {
            let q = question.trim();
            if q.is_empty() {
                anyhow::bail!("问题不能为空");
            }
            if q.chars().count() > 500 {
                anyhow::bail!("问题过长（≤500 字）");
            }
            let schema = self.build_schema().await?;
            if schema.is_empty() {
                anyhow::bail!("白名单表 schema 为空（请检查 [ai].allowed_tables）");
            }
            let system_prompt = Self::system_prompt(&schema, caller_tid);
            // §5.57 token 观测：complete_detailed 返回文本 + provider 上报的用量（None=未上报）
            let completion = self.provider().complete_detailed(&system_prompt, q).await?;
            Ok::<_, anyhow::Error>((completion.text, completion.usage))
        };
        // LLM 之前/调用本身的失败：无用量可带（None 即如实）
        let (answer, token_usage) = pre_llm.await.map_err(|error| AiChatFailure {
            error,
            token_usage: None,
        })?;
        // LLM 已成功（计费已发生）：此后的失败把 usage 带出去（见 AiChatFailure 文档）
        let post_llm = async {
            let raw_sql = Self::extract_sql(&answer)
                .context("未能从 AI 回复中提取 SQL，请换个问法或稍后再试")?;
            let guarded = sql_guard::guard(
                &raw_sql,
                caller_tid,
                &self.config.allowed_tables,
                self.config.max_rows,
            )
            .map_err(|v| anyhow::anyhow!("AI 生成的 SQL 未通过安全校验: {v}"))?;
            let (columns, rows) = self.execute_rows(&guarded.sql).await?;
            Ok(AiChatOutcome {
                sql: guarded.sql,
                tables: guarded.tables,
                columns,
                rows,
                answer: answer.clone(),
                token_usage,
            })
        };
        post_llm
            .await
            .map_err(|error| AiChatFailure { error, token_usage })
    }

    // ==================== AI-02：查询历史持久化（§5.39/§5.41） ====================

    /// 重放本人历史（AI-02 决策 2"SQL 可重放"）：
    /// ①本人行校验（横向越权防护）②**重新过 sql_guard**（白名单/租户过滤可能已
    /// 变更，绝不信任历史 SQL 直执行）③受控执行。失败留痕行（sql_text 空）不可重放。
    pub async fn replay(
        &self,
        history_id: i64,
        tenant_id: i64,
        user_id: i64,
    ) -> Result<AiChatOutcome> {
        let backend = self.db.get_database_backend();
        let row = self
            .db
            .query_one_raw(crate::common::sql_dialect::stmt(
                backend,
                "SELECT question, sql_text FROM ai_chat_history WHERE id = ? AND tenant_id = ? AND user_id = ?",
                [history_id.into(), tenant_id.into(), user_id.into()],
            ))
            .await
            .context("历史记录读取失败，请稍后重试")?
            .context("历史记录不存在或无权重放")?;
        let question: String = row.try_get("", "question")?;
        let sql: String = row.try_get("", "sql_text")?;
        if sql.trim().is_empty() {
            anyhow::bail!("该历史为失败留痕（无可重放 SQL）");
        }
        let guarded = sql_guard::guard(
            &sql,
            tenant_id,
            &self.config.allowed_tables,
            self.config.max_rows,
        )
        .map_err(|v| {
            anyhow::anyhow!("历史 SQL 未通过当前安全校验（白名单或租户范围可能已变更）: {v}")
        })?;
        let (columns, rows) = self.execute_rows(&guarded.sql).await?;
        Ok(AiChatOutcome {
            sql: guarded.sql,
            tables: guarded.tables,
            columns,
            rows,
            answer: format!("重放自历史 #{history_id}：{question}"),
            // 重放不调用 LLM——无用量数据
            token_usage: None,
        })
    }

    /// 写入一条历史（**spawn 调用，失败仅 error 日志不阻塞响应**）。
    /// 不存结果集本体（SQL 可重放设计，§5.39 决策 2）；guard 拒绝也留痕（success='0'）。
    /// §5.57：usage 为 provider 返回的 token 用量（None = provider 未上报）。
    #[allow(clippy::too_many_arguments)]
    pub async fn save_history(
        &self,
        tenant_id: i64,
        user_id: i64,
        question: &str,
        sql: &str,
        tables: &[String],
        columns: &[String],
        rows_count: usize,
        duration_ms: u128,
        success: bool,
        error_msg: Option<&str>,
        usage: Option<crate::ai::provider::TokenUsage>,
    ) {
        let backend = self.db.get_database_backend();
        let stmt = crate::common::sql_dialect::stmt(
            backend,
            "INSERT INTO ai_chat_history (tenant_id, user_id, question, sql_text, tables_used, columns_json, rows_count, duration_ms, success, error_msg, prompt_tokens, completion_tokens, total_tokens, create_time) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                tenant_id.into(),
                user_id.into(),
                question.into(),
                sql.into(),
                tables.join(",").into(),
                crate::common::json_text::to_json_text(columns, "ai_history_columns", "[]").into(),
                (rows_count as i64).into(),
                (duration_ms as i64).into(),
                (if success { "1" } else { "0" }).into(),
                error_msg.unwrap_or_default().into(),
                usage.map(|u| u.prompt_tokens).into(),
                usage.map(|u| u.completion_tokens).into(),
                usage.map(|u| u.total_tokens).into(),
                // b83：原交给 `CURRENT_TIMESTAMP`（SQLite 落 UTC、MySQL/PG 落会话时区，
                // compose 给 PG 设 TZ=Asia/Shanghai ⇒ 同语句差 8 小时）。历史表要与
                // 保留期清理、列表排序同口径，一律走 `now_naive()` 这一份事实源。
                crate::common::datetime::now_naive().into(),
            ],
        );
        if let Err(e) = self.db.execute_raw(stmt).await {
            tracing::error!("AI 历史写入失败: {e}");
            return;
        }
        // b404：写入后裁剪——每用户滑动窗口保留最近 N 条。`ai_chat_history` 此前
        // 无任何运行期清理（只有用户自删与删除用户 purge），提问原文含人名/订单号
        // 等业务语义，高频使用一年数万行无限增长（b397/b398 同族）。裁剪失败只记
        // 日志不阻塞响应（与写入同一语义）；并发写下的裁剪幂等收敛（下一次写入
        // 再裁），无用户不可修复的副作用 ⇒ 不需要 write_guard。
        // b405：裁剪 SQL 抽成自由函数——写入路径与存量收敛（每日清理轮）共用
        // 同一实现（两份 SQL 是漂移温床）。
        let max = self.config.history_max_per_user;
        if max > 0
            && let Err(e) = trim_history_window_for(&self.db, tenant_id, user_id, max).await
        {
            tracing::error!("AI 历史窗口裁剪失败 (user_id={user_id}, max={max}): {e}");
        }
    }

    /// 本人历史分页（user_id 强制过滤，租户隔离由 tenant_id 双条件兜底）
    pub async fn list_my_history(
        &self,
        tenant_id: i64,
        user_id: i64,
        page: u64,
        size: u64,
    ) -> Result<(Vec<serde_json::Value>, i64), anyhow::Error> {
        let backend = self.db.get_database_backend();
        // b229 P1：offset 必须走单一事实源 page_args_capped——它除了钳页大小，还把
        // offset 饱和到 i64::MAX。旧手算 `(page-1)*size` 虽 saturating_mul 防了 u64 回绕，
        // 但缺 i64::MAX 上钳：page 极大时 offset as i64 翻成负数 ⇒ SQL `OFFSET -N` 500，
        // 而"深到不存在的页"正确语义是空集。
        let (offset, size) = crate::common::page::page_args_capped(page, size, 100);
        let total_row = self
            .db
            .query_one_raw(crate::common::sql_dialect::stmt(
                backend,
                "SELECT COUNT(*) AS c FROM ai_chat_history WHERE tenant_id = ? AND user_id = ?",
                [tenant_id.into(), user_id.into()],
            ))
            .await?;
        // 聚合行读不出来 ⇒ 上抛，不折成 0：`total: 0` 配上非空的 `items` 是一个
        // 自相矛盾的响应，而分页器会据此把后面的页全部判成"没有数据"。
        let total = crate::common::raw_cell::aggregate_count(total_row, "c")
            .map_err(|e| anyhow::anyhow!("AI 历史总数读取失败: {e}"))?;
        let rows = self
            .db
            .query_all_raw(crate::common::sql_dialect::stmt(
                backend,
                "SELECT id, question, sql_text, tables_used, rows_count, duration_ms, success, error_msg, create_time \
                 FROM ai_chat_history WHERE tenant_id = ? AND user_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                [
                    tenant_id.into(),
                    user_id.into(),
                    (size as i64).into(),
                    (offset as i64).into(),
                ],
            ))
            .await?;
        let items = rows.iter().map(|r| history_item(r, false)).collect();
        Ok((items, total))
    }

    /// 管理/平台视图历史分页（租户管理员=本租户全量；平台=跨租户 tenant_id 可选）
    ///
    /// **页大小上限 100 只属于"分页视图"**（`MAX_PAGE_SIZE` 语义）。导出走
    /// [`Self::export_admin_history`]，上限由导出方自己给——两者共用
    /// `query_admin_history` 的 SQL，但**钳制在各入口**。
    ///
    /// 为什么不能把钳制写在共用查询里（b226 立案）：旧实现 `list_admin_history` 内部
    /// `size.clamp(1, 100)`，导出把 `EXPORT_MAX_ROWS` 传进来后被**再钳一次** ⇒
    /// 导出文件恒为 100 行；而 `export_to_excel` 的截断探测是"行数 ≥ 50000"，
    /// 于是连 `X-Export-Truncated` 都不会置位——用户看到"导出成功"，拿到的是被砍掉的数据。
    pub async fn list_admin_history(
        &self,
        caller_tid: i64,
        tenant_filter: Option<i64>,
        page: u64,
        size: u64,
    ) -> Result<(Vec<serde_json::Value>, i64), anyhow::Error> {
        // b229 P1：同 list_my_history——offset 走 page_args_capped 饱和到 i64::MAX，
        // 深页返回空集而非 `OFFSET -N` 500。
        let (offset, size) = crate::common::page::page_args_capped(page, size, 100);
        self.query_admin_history(caller_tid, tenant_filter, offset, size)
            .await
    }

    /// 管理/平台视图历史的**唯一 SQL 生成点**（分页与导出共用）：
    /// `offset`/`limit` 由调用方按各自语义算好，本函数不再二次钳制页大小。
    async fn query_admin_history(
        &self,
        caller_tid: i64,
        tenant_filter: Option<i64>,
        offset: u64,
        size: u64,
    ) -> Result<(Vec<serde_json::Value>, i64), anyhow::Error> {
        let backend = self.db.get_database_backend();
        // 平台（tid=0）：tenant_filter 有值查单租户，无值跨全量；租户管理员：强制本租户
        let (where_sql, binds): (String, Vec<sea_orm::Value>) = if caller_tid == 0 {
            match tenant_filter {
                Some(t) => ("WHERE tenant_id = ?".into(), vec![t.into()]),
                None => (String::new(), vec![]),
            }
        } else {
            ("WHERE tenant_id = ?".into(), vec![caller_tid.into()])
        };
        let total_row = self
            .db
            .query_one_raw(crate::common::sql_dialect::stmt(
                backend,
                format!("SELECT COUNT(*) AS c FROM ai_chat_history {where_sql}").as_str(),
                binds.clone(),
            ))
            .await?;
        let total = crate::common::raw_cell::aggregate_count(total_row, "c")
            .map_err(|e| anyhow::anyhow!("AI 历史总数读取失败: {e}"))?;
        let rows = self
            .db
            .query_all_raw(crate::common::sql_dialect::stmt(
                backend,
                format!(
                    "SELECT id, tenant_id, user_id, question, sql_text, tables_used, rows_count, duration_ms, success, error_msg, create_time \
                     FROM ai_chat_history {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
                )
                .as_str(),
                {
                    let mut b = binds.clone();
                    b.push((size as i64).into());
                    b.push((offset as i64).into());
                    b
                },
            ))
            .await?;
        let items = rows.iter().map(|r| history_item(r, true)).collect();
        Ok((items, total))
    }

    /// 导出管理/平台视图历史（§5.55 AI-02 结果导出）：
    /// 与 `list_admin_history` **同口径**（同一段 SQL 与租户过滤），但上限是导出语义的
    /// `EXPORT_MAX_ROWS`，**不经过分页视图的 100 行钳制**。
    ///
    /// `max_rows` 由 handler 传 `EXPORT_MAX_ROWS`；这里再钳一次是防调用方传离谱值
    /// （上限只能更小、永不放宽）。达到上限时由 `export_to_excel` 的
    /// `auto_truncated`（行数 ≥ EXPORT_MAX_ROWS）置 `X-Export-Truncated`。
    pub async fn export_admin_history(
        &self,
        caller_tid: i64,
        tenant_filter: Option<i64>,
        max_rows: u64,
    ) -> Result<Vec<serde_json::Value>, anyhow::Error> {
        let size = max_rows.clamp(1, crate::common::page::EXPORT_MAX_ROWS);
        let (items, _) = self
            .query_admin_history(caller_tid, tenant_filter, 0, size)
            .await?;
        Ok(items)
    }

    /// 删除本人历史（横向越权防护：仅本人行可删）
    pub async fn delete_my_history(
        &self,
        tenant_id: i64,
        user_id: i64,
        id: i64,
    ) -> Result<bool, anyhow::Error> {
        let backend = self.db.get_database_backend();
        let res = self
            .db
            .execute_raw(crate::common::sql_dialect::stmt(
                backend,
                "DELETE FROM ai_chat_history WHERE id = ? AND tenant_id = ? AND user_id = ?",
                [id.into(), tenant_id.into(), user_id.into()],
            ))
            .await?;
        Ok(res.rows_affected() > 0)
    }
}

/// 用户删除/擦除时清理其 AI 查询历史（b400）。
///
/// ## 为什么收敛在这里
///
/// `ai_chat_history` 是本仓唯一由 AI 模块**裸 SQL** 维护的表（无 SeaORM 实体），
/// 建表/写入/查询/单条删除的 DDL 知识都在本文件。用户删除的通用清理点
/// （`service::user_private_data::purge`）只调用本函数，不复制表结构知识——
/// 与 b375「同名判据双实现必漂移」同一处置哲学。
///
/// ## 判据
///
/// `question` 是用户自由输入（可能含人名/订单号等 PII），`sql_text` 是按其提问生成的
/// 查询；`user_id` 在删除后永不复用（自增主键），残留行既无读者（列表按 user_id 查）
/// 也不再受任何保留期任务约束。擦除（anonymize）同理：字段已匿名化，而提问原文
/// 仍会把被遗忘权要抹掉的信息留在库里。
///
/// 返回删除行数（调用方用于日志/测试断言；0 行不是错误）。
pub async fn purge_user_history<C>(conn: &C, user_ids: &[i64]) -> Result<u64, sea_orm::DbErr>
where
    C: sea_orm::ConnectionTrait,
{
    if user_ids.is_empty() {
        return Ok(0);
    }
    let backend = conn.get_database_backend();
    let sql = format!(
        "DELETE FROM ai_chat_history WHERE user_id IN ({})",
        crate::common::sql_dialect::in_placeholders(user_ids.len())
    );
    let res = conn
        .execute_raw(crate::common::sql_dialect::stmt_vec(
            backend,
            &sql,
            crate::common::sql_dialect::bigint_values(user_ids),
        ))
        .await?;
    Ok(res.rows_affected())
}

/// 历史行 → 前端 JSON：本人视图与管理视图**共用一份实现**（AGENTS ㉘——同一句纪律写两遍，
/// 就有两个严格度，两批之后它们已经各自漂过）。
///
/// 每一格走 [`crate::common::raw_cell::cell_json`]。此前这里两处各写一遍
/// `try_get::<i64>("", "id").unwrap_or(0)` / `.unwrap_or_default()`：一次列解码失败被折成
/// `0` 或空串，于是"这行没有租户"与"这行的租户列读不出来"在界面上逐字节同形。b97 立的那条案
/// （按 camelCase 取列 ⇒ 恒 0）用的尺是**列名**，而这一族真正的洞是 `unwrap_or` —— 列名取对
/// 了，照样把故障洗成合法值。
///
/// `with_owner` 是两视图唯一的差异：`tenant_id` / `user_id` 只出现在管理视图的 SELECT 里，
/// 本人视图去取它们会落到"读不出来"那一档（凭空多两条留痕与计数），所以由调用方决定取不取。
fn history_item(row: &sea_orm::QueryResult, with_owner: bool) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    if with_owner {
        obj.insert(
            "tenantId".to_string(),
            crate::common::raw_cell::cell_json(row, "tenant_id"),
        );
        obj.insert(
            "userId".to_string(),
            crate::common::raw_cell::cell_json(row, "user_id"),
        );
    }
    obj.insert(
        "id".to_string(),
        crate::common::raw_cell::cell_json(row, "id"),
    );
    obj.insert(
        "question".to_string(),
        crate::common::raw_cell::cell_json(row, "question"),
    );
    obj.insert(
        "sql".to_string(),
        crate::common::raw_cell::cell_json(row, "sql_text"),
    );
    obj.insert(
        "tables".to_string(),
        crate::common::raw_cell::cell_json(row, "tables_used"),
    );
    obj.insert(
        "rowsCount".to_string(),
        crate::common::raw_cell::cell_json(row, "rows_count"),
    );
    obj.insert(
        "durationMs".to_string(),
        crate::common::raw_cell::cell_json(row, "duration_ms"),
    );
    obj.insert(
        "success".to_string(),
        serde_json::Value::Bool(truthy(&crate::common::raw_cell::cell_json(row, "success"))),
    );
    obj.insert(
        "errorMsg".to_string(),
        crate::common::raw_cell::cell_json(row, "error_msg"),
    );
    obj.insert(
        "createTime".to_string(),
        crate::common::raw_cell::cell_json(row, "create_time"),
    );
    serde_json::Value::Object(obj)
}

/// `success` 列的形态归一：本仓写入侧存文本 `'1'` / `'0'`，但 SQLite 的动态类型下
/// 外部工具（以及三方言各自的原生 BOOL 列）可以给出 `1` / `true`。
///
/// 原实现只认 `try_get::<String>(...) == "1"`，因此在 PG/MySQL 把该列建成布尔或整数时
/// **恒为 false**（解码失败 ⇒ 折成空串），界面上每条成功问答都显示"失败"。读不出来时
/// `cell_json` 已经留痕 + 计数，这里只负责给出该字段的安全缺省值。
fn truthy(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        serde_json::Value::Number(n) => n.as_i64() == Some(1),
        serde_json::Value::Bool(b) => *b,
        _ => false,
    }
}

/// SQL 围栏语言标签（大小写不敏感）。
fn is_sql_fence_lang(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "sql"
            | "mysql"
            | "postgresql"
            | "postgres"
            | "pgsql"
            | "sqlite"
            | "sqlite3"
            | "tsql"
            | "plsql"
            | "mssql"
    )
}

/// 按首个空白切出 token 与其后的剩余文本。
fn split_first_token(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    }
}

/// Markdown 围栏首行是否像语言标签（如 `python` / `text` / `sqlite3`）。
fn is_plain_language_tag(token: &str) -> bool {
    let mut chars = token.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '#'))
}

/// SQL 起始关键字：无语言标签的多行块首行可能是 `SELECT` 代码而非围栏标签，不得剥掉。
fn is_sql_start_keyword(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "select"
            | "with"
            | "insert"
            | "update"
            | "delete"
            | "from"
            | "where"
            | "group"
            | "order"
            | "limit"
            | "values"
            | "create"
            | "drop"
            | "alter"
            | "pragma"
            | "explain"
            | "show"
            | "describe"
            | "union"
    )
}

/// 把围栏块原文拆成 `(语言标签, 正文)`；支持多行、单行以及首行直接写 SQL 的无标签块。
fn fence_info_and_body(raw: &str) -> (String, String) {
    if let Some((first, rest)) = raw.split_once('\n') {
        let info_line = first.trim();
        if info_line.is_empty() {
            return (String::new(), rest.trim().to_string());
        }
        let (first_token, remainder) = split_first_token(info_line);
        if is_sql_fence_lang(first_token) {
            // 兼容 ```` ```SQL SELECT ... ```` 紧跟换行的写法：语言标签后同一行剩余内容不得丢
            let body = format!("{}\n{}", remainder.trim(), rest).trim().to_string();
            return (first_token.to_ascii_lowercase(), body);
        }
        if !info_line.chars().any(char::is_whitespace)
            && is_plain_language_tag(info_line)
            && !is_sql_start_keyword(info_line)
        {
            return (info_line.to_ascii_lowercase(), rest.trim().to_string());
        }
        return (String::new(), raw.trim().to_string());
    }
    let line = raw.trim();
    if line.is_empty() {
        return (String::new(), String::new());
    }
    let (first_token, rest) = split_first_token(line);
    if is_sql_fence_lang(first_token) {
        return (first_token.to_ascii_lowercase(), rest.trim().to_string());
    }
    (String::new(), line.to_string())
}

/// 扫描回答中的全部围栏代码块，逐一拆分语言标签与正文。
fn fenced_code_blocks(answer: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = answer[cursor..].find("```") {
        let open = cursor + rel;
        let body_start = open + 3;
        if let Some(close_rel) = answer[body_start..].find("```") {
            let raw = &answer[body_start..body_start + close_rel];
            blocks.push(fence_info_and_body(raw));
            cursor = body_start + close_rel + 3;
        } else {
            let raw = &answer[body_start..];
            blocks.push(fence_info_and_body(raw));
            break;
        }
    }
    blocks
}

/// 是否以 SELECT 关键字开头（大小写不敏感，且不得把 SELECTED 之类误当关键字）。
fn starts_with_select(s: &str) -> bool {
    let trimmed = s.trim_start();
    let Some(prefix) = trimmed.get(..6) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("select") {
        return false;
    }
    match trimmed[6..].chars().next() {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || c == '_'),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::Database;

    /// 提示词自身也要可复核：规则编号不得重复（b98 修掉"6. 6."），
    /// 且租户规则必须把"逐表谓词 / 禁子查询与 UNION 与 OR"说清——LLM 是
    /// 守卫的上游，提示词与守卫口径不一致时，用户会反复收到"未通过安全校验"。
    #[test]
    fn system_prompt_numbers_rules_uniquely_and_matches_guard_policy() {
        let schema = vec![TableSchema {
            name: "sys_user".into(),
            columns: vec![("user_id".into(), "INTEGER".into())],
        }];
        let tenant = AiService::system_prompt(&schema, 7);
        assert!(!tenant.contains("6. 6."), "规则编号不得重复: {tenant}");
        assert!(tenant.contains("6. 你生成的 SQL"), "租户规则必须编号为 6");
        assert!(
            tenant.contains("`<别名>.tenant_id = 7`"),
            "必须给出逐表谓词写法"
        );
        assert!(
            tenant.contains("禁用子查询、UNION 与 OR"),
            "提示词必须与守卫口径一致"
        );
        let platform = AiService::system_prompt(&schema, 0);
        assert!(!platform.contains("6. 6."));
        assert!(platform.contains("无需 tenant_id 条件"));
    }

    #[test]
    fn extract_sql_accepts_case_insensitive_and_single_line_fences() {
        for answer in [
            "```SQL\nSELECT id FROM sys_user\n```",
            "```Sql\nSELECT id FROM sys_user;\n```",
            "```PostgreSQL\nSELECT id FROM sys_user\n```",
            "```MySQL\nSELECT id FROM sys_user\n```",
            "```SQL SELECT id FROM sys_user```",
            "```Sql SELECT id FROM sys_user;```",
            "```SQL SELECT id FROM sys_user\nWHERE id > 0\n```",
        ] {
            let extracted = AiService::extract_sql(answer).expect(answer);
            assert!(
                extracted
                    .to_ascii_uppercase()
                    .starts_with("SELECT ID FROM SYS_USER"),
                "围栏剥离不完整: {answer} -> {extracted}"
            );
            assert!(!extracted.contains("```"), "不得残留闭合围栏: {extracted}");
            assert!(!extracted.to_ascii_uppercase().starts_with("SQL "));
        }
    }

    #[test]
    fn extract_sql_skips_non_sql_fence_and_prefers_later_select_block() {
        let answer = "先说明一下：\n```python\nprint('hello')\n```\n查询语句：\n```SQL\nSELECT count(*) FROM sys_user\n```";
        assert_eq!(
            AiService::extract_sql(answer).as_deref(),
            Some("SELECT count(*) FROM sys_user")
        );

        let generic = "```\n-- 统计用户\nSELECT user_name FROM sys_user\n```";
        assert_eq!(
            AiService::extract_sql(generic).as_deref(),
            Some("SELECT user_name FROM sys_user")
        );

        let untagged = "```\nSELECT name FROM sys_menu\n```";
        assert_eq!(
            AiService::extract_sql(untagged).as_deref(),
            Some("SELECT name FROM sys_menu")
        );
    }

    #[test]
    fn extract_sql_fallback_handles_plain_and_trailing_fence_lines() {
        assert_eq!(
            AiService::extract_sql("查询如下：\nselect id from sys_user;\n").as_deref(),
            Some("select id from sys_user")
        );
        assert_eq!(
            AiService::extract_sql("SELECT id FROM sys_user;```").as_deref(),
            Some("SELECT id FROM sys_user")
        );
        assert_eq!(AiService::extract_sql("SELECTED_VALUE 不是查询"), None);
        assert_eq!(AiService::extract_sql("这里没有 SQL"), None);
    }

    /// 管理视图的 `tenantId` / `userId` 必须取自真实列名 `tenant_id` / `user_id`。
    ///
    /// 立据（b97）：原实现按 **camelCase** 去 `try_get` 列，而 SELECT 选的是 snake_case
    /// ⇒ 两列恒为 0，前端「租户 / 用户」两列对每一行都显示 0；`try_get(...).unwrap_or(0)`
    /// 把"取不到列"洗成了一个合法值，所以断言必须落在**真实值**上（0 恰好也是缺省值）。
    #[tokio::test]
    async fn admin_history_maps_tenant_and_user_from_snake_case_columns() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE ai_chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                question TEXT NOT NULL DEFAULT '',
                sql_text TEXT NOT NULL DEFAULT '',
                tables_used TEXT NOT NULL DEFAULT '',
                rows_count INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                success TEXT NOT NULL DEFAULT '1',
                error_msg TEXT,
                create_time TEXT NOT NULL DEFAULT ''
            )",
        )
        .await
        .expect("建表");
        db.execute_unprepared(
            "INSERT INTO ai_chat_history (tenant_id, user_id, question, rows_count, create_time) \
             VALUES (7, 9, 'q', 3, '2026-10-26 00:00:00')",
        )
        .await
        .expect("插入夹具");

        let svc = AiService::new(db, AiConfig::default());
        let (items, total) = svc.list_admin_history(0, None, 1, 10).await.expect("查询");
        assert_eq!(total, 1);
        assert_eq!(items[0]["tenantId"], 7, "必须取自 tenant_id 列");
        assert_eq!(items[0]["userId"], 9, "必须取自 user_id 列");
        assert_eq!(items[0]["question"], "q");
        assert_eq!(items[0]["rowsCount"], 3);
        assert_eq!(items[0]["success"], true);
    }

    /// 导出**不得**被分页视图的 100 行上限钳住（b226）。
    ///
    /// 立案事实：`export_admin_history` 把 `EXPORT_MAX_ROWS` 传给 `list_admin_history`，
    /// 而后者内部 `size.clamp(1, 100)` 又钳了一次 ⇒ 无论库里有几万行，导出的 Excel
    /// **恒为 100 行**。更隐蔽的是截断标记：`export_to_excel` 判"行数 ≥ 50000"，
    /// 100 永远不够 ⇒ 连 `X-Export-Truncated` 都不置位，用户只看到"导出成功"。
    /// 所以本用例的判据必须**落在真实行数**上（150 行：页面 100、导出 150），
    /// 只断言"导出不报错"或"行数 > 0"都会让这条缺陷继续绿。
    #[tokio::test]
    async fn export_admin_history_ignores_page_size_cap() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE ai_chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                question TEXT NOT NULL DEFAULT '',
                sql_text TEXT NOT NULL DEFAULT '',
                tables_used TEXT NOT NULL DEFAULT '',
                rows_count INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                success TEXT NOT NULL DEFAULT '1',
                error_msg TEXT,
                create_time TEXT NOT NULL DEFAULT ''
            )",
        )
        .await
        .expect("建表");
        // 150 行：本租 140 + 他租 10（后者同时验证导出仍受租户口径约束）
        for i in 0..150 {
            let tid = if i < 140 { 7 } else { 8 };
            db.execute_unprepared(&format!(
                "INSERT INTO ai_chat_history (tenant_id, user_id, question, create_time)                  VALUES ({tid}, 9, 'q{i}', '2026-10-26 00:00:00')"
            ))
            .await
            .expect("插入夹具");
        }

        let svc = AiService::new(db, AiConfig::default());
        // 分页视图：上限仍是 MAX_PAGE_SIZE（传入 500 也只能拿 100，这是视图的契约）
        let (page_items, total) = svc
            .list_admin_history(0, None, 1, 500)
            .await
            .expect("分页查询");
        assert_eq!(total, 150, "总数必须是真实行数，不能跟着页大小变");
        assert_eq!(page_items.len(), 100, "分页视图仍受 100 行上限约束");

        // 导出：上限是导出语义（这里给 EXPORT_MAX_ROWS），必须拿到全部 150 行
        let exported = svc
            .export_admin_history(0, None, crate::common::page::EXPORT_MAX_ROWS)
            .await
            .expect("导出查询");
        assert_eq!(
            exported.len(),
            150,
            "导出被分页上限钳住 ⇒ 用户拿到的是被砍掉的数据（b226）"
        );
        assert_eq!(
            exported[0]["question"], "q149",
            "导出按 id 倒序，首行应是最新一条"
        );
        assert_eq!(exported[149]["question"], "q0");

        // 租户口径不变：租户 7 的导出只含本租 140 行
        let tenant_only = svc
            .export_admin_history(7, Some(8), crate::common::page::EXPORT_MAX_ROWS)
            .await
            .expect("租户导出");
        assert_eq!(
            tenant_only.len(),
            140,
            "租户管理员即使传他租 id 也只能导出本租"
        );
        assert!(
            tenant_only
                .iter()
                .all(|r| r["tenantId"].as_i64() == Some(7)),
            "导出行不得越出租户边界"
        );
    }

    /// 结果表格的**逐型读数定性**（b154 立案处的常驻判据，取代当初的一次性取证探针）：
    /// 文本 / 整数 / 浮点 / JSON 文本 / NULL 五格必须各得其形，且 NULL **不得**被算成故障。
    ///
    /// 立案事实（盘上实测，非推断）：改造前走 `sqlx::Row::try_get::<serde_json::Value>(i)`
    /// 再 `unwrap_or(Value::Null)`，SQLite 的 TEXT 列报 `expected value`、INTEGER 列报
    /// `mismatched types; … not compatible with SQL type INTEGER` ⇒ AI 问数的结果表格
    /// **整片空白**，而界面与日志没有任何一处能说出为什么。这条用例现在钉的是反向承诺：
    /// 只要阶梯被改回"解不出即 `null`"或列型顺序被挪动，它就红。
    #[tokio::test]
    async fn execute_rows_decodes_every_sqlite_cell_shape() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared(
            "CREATE TABLE b154_cells (b154_text TEXT, b154_int INTEGER, b154_real REAL, \
             b154_json TEXT, b154_null TEXT)",
        )
        .await
        .expect("建表");
        db.execute_unprepared("INSERT INTO b154_cells VALUES ('hello', 7, 1.5, '{\"k\":1}', NULL)")
            .await
            .expect("插入夹具");

        let svc = AiService::new(db, AiConfig::default());
        let (columns, rows) = svc
            .execute_rows(
                "SELECT b154_text, b154_int, b154_real, b154_json, b154_null FROM b154_cells",
            )
            .await
            .expect("受控执行");
        assert_eq!(
            columns,
            vec![
                "b154_text".to_string(),
                "b154_int".to_string(),
                "b154_real".to_string(),
                "b154_json".to_string(),
                "b154_null".to_string()
            ],
            "列名必须按 SELECT 顺序给出——前端表头的列序由它决定"
        );
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["b154_text"], "hello", "文本列不得再被折成 null");
        assert_eq!(
            row["b154_int"], 7,
            "整数列必须是数字而不是字符串：前端按数值右对齐与排序"
        );
        assert_eq!(row["b154_real"], 1.5, "浮点列不得被整数探针抢先吃掉");
        assert_eq!(
            row["b154_json"], "{\"k\":1}",
            "SQLite 里 JSON 存在 TEXT 列上，声明型就是文本 ⇒ 原样渲染，不得假装解析"
        );
        assert!(row["b154_null"].is_null(), "NULL 仍是 null");
        assert!(
            !crate::common::raw_cell::column_registered("b154_null"),
            "真 NULL 不得进故障留痕表：否则合法空值会把故障面刷宽"
        );
    }

    /// 阶梯顺序的**反面**用例：文本优先于整数，才能保住 SQLite 动态类型下"存着 `'123'` 的
    /// 列"这个事实（它是文本，不是数字）；而这条只能靠一张故意把整数存进 TEXT 列的表来证。
    #[tokio::test]
    async fn execute_rows_keeps_a_numeric_text_as_text() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        db.execute_unprepared("CREATE TABLE b154_numeric_text (b154_num_text TEXT)")
            .await
            .expect("建表");
        db.execute_unprepared("INSERT INTO b154_numeric_text VALUES ('123')")
            .await
            .expect("插入夹具");

        let svc = AiService::new(db, AiConfig::default());
        let (_, rows) = svc
            .execute_rows("SELECT b154_num_text FROM b154_numeric_text")
            .await
            .expect("受控执行");
        assert_eq!(
            rows[0]["b154_num_text"], "123",
            "文本优先于整数：把 `'123'` 渲染成数字 123 会悄悄改掉这一列的类型语义"
        );
    }

    /// `success` 三形归一：文本 `'1'`（本仓写入侧）、整数 `1`（SQLite 动态类型 / 外部工具）、
    /// 布尔 `true`（三方言原生 BOOL 列）都得读成成功——原实现只认第一种，其余在
    /// `try_get::<String>` 解码失败后被折成空串 ⇒ 每条成功问答在管理界面显示"失败"。
    #[test]
    fn truthy_accepts_every_storage_shape_of_the_success_flag() {
        for v in [
            serde_json::json!("1"),
            serde_json::json!(1),
            serde_json::json!(true),
            serde_json::json!("TRUE"),
        ] {
            assert!(truthy(&v), "{v} 必须读成成功");
        }
        for v in [
            serde_json::json!("0"),
            serde_json::json!(0),
            serde_json::json!(false),
            serde_json::json!(""),
            serde_json::Value::Null,
        ] {
            assert!(!truthy(&v), "{v} 必须读成失败");
        }
    }

    /// b404 夹具：按生产列全集建 `ai_chat_history`（save_history 的 INSERT 涉及
    /// prompt/completion/total_tokens 三列——列表页夹具没有它们，裁剪用例必须全建）。
    async fn create_full_history_table(db: &sea_orm::DatabaseConnection) {
        db.execute_unprepared(
            "CREATE TABLE ai_chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                question TEXT NOT NULL DEFAULT '',
                sql_text TEXT NOT NULL DEFAULT '',
                tables_used TEXT NOT NULL DEFAULT '',
                columns_json TEXT NOT NULL DEFAULT '[]',
                rows_count INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                success TEXT NOT NULL DEFAULT '1',
                error_msg TEXT NOT NULL DEFAULT '',
                prompt_tokens INTEGER,
                completion_tokens INTEGER,
                total_tokens INTEGER,
                create_time TEXT NOT NULL DEFAULT ''
            )",
        )
        .await
        .expect("建全列夹具表");
    }

    /// b404：写入后裁剪——每用户滑动窗口保留最近 N 条，且**互不串扰**。
    ///
    /// 可证伪性：裁剪 SQL 漏 user/tenant 条件 ⇒ 他用户的行被误删（跨用户断言红）；
    /// 保留方向写反（`ORDER BY id ASC`）⇒ 留下的是最旧的（"最近 3 条"断言红）；
    /// 派生表包装缺失 ⇒ SQLite 编译期报错（用例直接红）。
    #[tokio::test]
    async fn save_history_trims_window_per_user_without_cross_user_leak() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        create_full_history_table(&db).await;
        let svc = AiService::new(
            db,
            AiConfig {
                history_max_per_user: 3,
                ..AiConfig::default()
            },
        );

        for i in 1..=5 {
            svc.save_history(
                7,
                9,
                &format!("q{i}"),
                "SELECT 1",
                &[],
                &[],
                0,
                1,
                true,
                None,
                None,
            )
            .await;
        }
        // 另一用户同租户 + 同用户另一租户：裁剪必须按 (tenant_id, user_id) 分片
        svc.save_history(
            7,
            8,
            "other-user",
            "SELECT 2",
            &[],
            &[],
            0,
            1,
            true,
            None,
            None,
        )
        .await;
        svc.save_history(
            8,
            9,
            "other-tenant",
            "SELECT 3",
            &[],
            &[],
            0,
            1,
            true,
            None,
            None,
        )
        .await;

        let (items, total) = svc.list_my_history(7, 9, 1, 10).await.expect("查询");
        assert_eq!(total, 3, "user 9 必须被裁到窗口上限 3 条");
        let qs: Vec<&str> = items
            .iter()
            .map(|it| it["question"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            qs,
            ["q5", "q4", "q3"],
            "必须保留**最近** 3 条（列表按 id DESC，q1/q2 应被裁掉）: {qs:?}"
        );

        let (_, other_user_total) = svc.list_my_history(7, 8, 1, 10).await.expect("查询");
        assert_eq!(other_user_total, 1, "user 8 的一行不得被 user 9 的裁剪误删");
        let (_, other_tenant_total) = svc.list_my_history(8, 9, 1, 10).await.expect("查询");
        assert_eq!(
            other_tenant_total, 1,
            "租户 8 的一行不得被租户 7 的裁剪误删"
        );
    }

    /// b404：`history_max_per_user = 0` 是逃生口——不裁剪（保留无限历史现状行为）。
    #[tokio::test]
    async fn save_history_skips_trim_when_disabled() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        create_full_history_table(&db).await;
        let svc = AiService::new(
            db,
            AiConfig {
                history_max_per_user: 0,
                ..AiConfig::default()
            },
        );

        for i in 1..=5 {
            svc.save_history(
                7,
                9,
                &format!("q{i}"),
                "SELECT 1",
                &[],
                &[],
                0,
                1,
                true,
                None,
                None,
            )
            .await;
        }
        let (_, total) = svc.list_my_history(7, 9, 1, 10).await.expect("查询");
        assert_eq!(total, 5, "0 = 不裁剪，5 条必须全在");
    }

    /// b405：存量窗口收敛——超窗组全量收敛、未超窗组不碰、删除行数可归因。
    ///
    /// 立案事实：写入路径裁剪只在该用户下次写入时生效，不再写入的用户存量
    /// 永不清理。本用例钉：两个超窗组（不同租户）各自收敛到窗口、未超窗组
    /// 原样在、返回值 (组数, 删除行数) 与真实删除一致。
    ///
    /// **夹具必须直插 SQL**：走 `save_history` 的话写入路径裁剪（b404）会在每条
    /// INSERT 后把数据收敛到窗口内 ⇒ GROUP BY 查不到超窗组（首版夹具踩过，
    /// groups=0 意外绿——行为正确、夹具错）。
    #[tokio::test]
    async fn trim_all_history_windows_converges_over_window_groups() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        create_full_history_table(&db).await;
        // 组 1（租户 7 / 用户 9）：5 条超窗 → 应删 2
        for i in 1..=5 {
            db.execute_unprepared(&format!(
                "INSERT INTO ai_chat_history (tenant_id, user_id, question) \
                 VALUES (7, 9, 'q{i}')"
            ))
            .await
            .expect("直插夹具");
        }
        // 组 2（租户 7 / 用户 8）：2 条未超窗 → 不碰
        for q in ["u8-a", "u8-b"] {
            db.execute_unprepared(&format!(
                "INSERT INTO ai_chat_history (tenant_id, user_id, question) \
                 VALUES (7, 8, '{q}')"
            ))
            .await
            .expect("直插夹具");
        }
        // 组 3（租户 8 / 用户 9）：4 条超窗 → 应删 1
        for i in 1..=4 {
            db.execute_unprepared(&format!(
                "INSERT INTO ai_chat_history (tenant_id, user_id, question) \
                 VALUES (8, 9, 't8-q{i}')"
            ))
            .await
            .expect("直插夹具");
        }

        let (groups, deleted) = trim_all_history_windows(&db, 3, 500).await.expect("收敛");
        assert_eq!(groups, 2, "只有两个超窗组");
        assert_eq!(deleted, 3, "删除行数 = 2（组1）+ 1（组3）");

        let db2 = db.clone();
        let svc = AiService::new(
            db2,
            AiConfig {
                history_max_per_user: 3,
                ..AiConfig::default()
            },
        );
        let (_, g1) = svc.list_my_history(7, 9, 1, 10).await.expect("查询");
        assert_eq!(g1, 3, "组 1 收敛到窗口");
        let (_, g2) = svc.list_my_history(7, 8, 1, 10).await.expect("查询");
        assert_eq!(g2, 2, "未超窗组零触碰");
        let (_, g3) = svc.list_my_history(8, 9, 1, 10).await.expect("查询");
        assert_eq!(g3, 3, "组 3 收敛到窗口");
    }

    /// b405：`group_cap` 渐进收敛——单轮只处理 cap 组，其余组留给下一轮
    /// （清理轮整体有 600s 超时，单轮不得被海量组拖爆）。夹具直插 SQL（同上）。
    #[tokio::test]
    async fn trim_all_history_windows_respects_group_cap() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        create_full_history_table(&db).await;
        // 两个超窗组（各 4 条，窗口 2 ⇒ 各删 2）
        for i in 1..=4 {
            for (tid, uid, tag) in [(7, 9, "a"), (7, 8, "b")] {
                db.execute_unprepared(&format!(
                    "INSERT INTO ai_chat_history (tenant_id, user_id, question) \
                     VALUES ({tid}, {uid}, '{tag}{i}')"
                ))
                .await
                .expect("直插夹具");
            }
        }

        // 第一轮 cap=1：只收敛 1 组
        let (groups, deleted) = trim_all_history_windows(&db, 2, 1).await.expect("第一轮");
        assert_eq!(groups, 1, "单轮受 cap 钳制");
        assert_eq!(deleted, 2, "只删了被处理那一组的 2 条");
        // 两轮之后全量收敛
        let (groups2, deleted2) = trim_all_history_windows(&db, 2, 1).await.expect("第二轮");
        assert_eq!(groups2, 1);
        assert_eq!(deleted2, 2);
        let cnt = |db: &sea_orm::DatabaseConnection, tid: i64, uid: i64| {
            let db = db.clone();
            async move {
                let row = db
                    .query_one_raw(crate::common::sql_dialect::stmt(
                        db.get_database_backend(),
                        "SELECT COUNT(*) AS c FROM ai_chat_history WHERE tenant_id = ? AND user_id = ?",
                        [tid.into(), uid.into()],
                    ))
                    .await
                    .expect("计数");
                crate::common::raw_cell::aggregate_count(row, "c").expect("计数值")
            }
        };
        assert_eq!(cnt(&db, 7, 9).await, 2, "两轮后组 1 收敛");
        assert_eq!(cnt(&db, 7, 8).await, 2, "两轮后组 2 收敛");
        // 第三轮零命中（幂等）
        let (groups3, _) = trim_all_history_windows(&db, 2, 500).await.expect("第三轮");
        assert_eq!(groups3, 0, "全收敛后零超窗组");
    }

    /// b404 形状锁：AI 历史窗口裁剪的接线与配置单源。
    ///
    /// 判据面 = service + settings 双文件生产视图：裁剪 SQL 三要素（分片条件 /
    /// 保留方向 / 派生表包装）、逃生口、配置读点、缺省单一事实源——任何一腿
    /// 被拆（裁剪退回无限增长 / 方向写反 / 缺省两处漂移）都立即红。
    #[test]
    fn ai_history_window_trim_is_wired() {
        let src = include_str!("service.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        // save_history 体内裁剪 SQL 三要素
        assert!(
            prod.contains("DELETE FROM ai_chat_history WHERE tenant_id = ? AND user_id = ?"),
            "裁剪 SQL 缺失（窗口退回无限增长）"
        );
        assert!(
            prod.contains("ORDER BY id DESC LIMIT ?"),
            "保留方向必须 id DESC（保留最近 N 条，ASC = 留最旧）"
        );
        assert!(
            prod.contains("SELECT id FROM (SELECT id FROM ai_chat_history"),
            "派生表包装缺失（SQLite 禁 DELETE 子查询直引同表）"
        );
        // 逃生口 + 配置读点 + 缺省单一事实源
        assert!(
            prod.contains("if max > 0"),
            "逃生口缺失（0 必须等于不裁剪）"
        );
        assert!(
            prod.contains("self.config.history_max_per_user"),
            "窗口值必须读配置（写死 = 配置面失效）"
        );
        assert!(
            prod.contains("pub const DEFAULT_HISTORY_MAX_PER_USER"),
            "缺省单一事实源缺失"
        );

        // settings 侧：serde 缺省必须回落同一常量（两处数字漂移即红）
        let ssrc = include_str!("../config/settings.rs");
        let sprod = ssrc.split("#[cfg(test)]").next().unwrap_or(ssrc);
        assert!(
            sprod.contains("crate::ai::service::DEFAULT_HISTORY_MAX_PER_USER"),
            "settings 的 serde 缺省必须取 service 常量（不得另写一个数字）"
        );

        // b405：单源——裁剪 SQL 只允许存在于 trim_history_window_for 一处，
        // save_history 与 trim_all_history_windows 都必须是函数调用（内联复制 = 漂移）
        assert!(
            prod.contains("pub async fn trim_history_window_for("),
            "单源裁剪函数缺失"
        );
        let n_trim_sql = prod.matches("ORDER BY id DESC LIMIT ?) t)").count();
        assert_eq!(
            n_trim_sql, 1,
            "裁剪 SQL 必须单源在 trim_history_window_for（实际 {n_trim_sql} 处——save_history / trim_all_history_windows 内联复制 = 漂移温床）"
        );
        assert!(
            prod.contains("trim_history_window_for(db, tid, uid, max)"),
            "存量收敛必须复用单源裁剪函数"
        );
        assert!(
            prod.contains("pub async fn trim_all_history_windows("),
            "存量收敛入口缺失（写入路径裁剪对不再写入的用户是空头支票）"
        );
    }
}
