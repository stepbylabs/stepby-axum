// stepby-axum/src/repository/sys_msg_channel.rs
//! sys_msg_channel 数据访问层（消息渠道表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展渠道特有查询：
//! - 按 channel_name 模糊 + channel_code/channel_type/status 精确分页查询（过滤已删 del_flag='0'）
//! - 按 channel_code 查询渠道（唯一编码，用于发送时按编码定位）
//! - 按 ID 列表物理删除

use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_msg_channel::{ActiveModel, Column, Entity as SysMsgChannel, Model};
use crate::repository::base::BaseRepository;

/// 消息渠道 Repository
#[derive(Clone)]
pub struct SysMsgChannelRepository {
    base: BaseRepository<SysMsgChannel>,
}

impl SysMsgChannelRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysMsgChannel> {
        &self.base
    }

    /// 按 channel_id 查询渠道（未删除）
    pub async fn find_active_by_id(&self, channel_id: i64) -> Result<Option<Model>, DbErr> {
        SysMsgChannel::find()
            .filter(Column::ChannelId.eq(channel_id))
            .filter(Column::DelFlag.eq("0"))
            .one(self.base.db())
            .await
    }

    /// 按 channel_code 查询渠道（唯一编码，未删除；tenant_scope 过滤租户）
    pub async fn find_by_code(
        &self,
        channel_code: &str,
        tenant_scope: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        let mut q = SysMsgChannel::find();
        q = q.filter(Column::ChannelCode.eq(channel_code));
        q = q.filter(Column::DelFlag.eq("0"));
        if let Some(tid) = tenant_scope {
            q = q.filter(Column::TenantId.eq(tid));
        }
        q.one(self.base.db()).await
    }

    /// 按渠道编码批量查询渠道（未删除；单次 SELECT，**不带租户收窄**）
    ///
    /// b152（B5）：把重试批次的 N 次单键取行收成一次批量读。这一条刻意**只取候选集**——
    /// 租户谓词由 `sys_msg_service` 的纯函数 `split_retry_targets` / `sms_cloud_template_code`
    /// 逐行套上，口径与 [`Self::find_by_code`] 的 `Column::TenantId.eq(tid)` 同一句话
    /// （等价性由本文件 tests 的 `batch_scope_narrowing_matches_find_by_code_scope` 在真实迁移库上
    /// 两路逐档对账，不是注释声明；收窄**本身**的行为由 service 侧两支单测判）。
    /// 每个 code 至多一行的唯一依据是 `channel_code` 建表原文的**全局 UNIQUE**，
    /// 由 `sys_msg_service::code_columns_are_globally_unique_in_migrated_schema` 钉住。
    pub async fn find_by_codes(&self, channel_codes: &[String]) -> Result<Vec<Model>, DbErr> {
        if channel_codes.is_empty() {
            return Ok(Vec::new());
        }
        SysMsgChannel::find()
            .filter(Column::ChannelCode.is_in(channel_codes.to_vec()))
            .filter(Column::DelFlag.eq("0"))
            .all(self.base.db())
            .await
    }

    /// 按 ID 列表批量查询渠道（单次 SELECT）
    pub async fn find_by_ids(&self, channel_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if channel_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysMsgChannel::find()
            .filter(Column::ChannelId.is_in(channel_ids.to_vec()))
            .all(self.base.db())
            .await
    }

    /// 多条件分页查询（channel_name 模糊 + channel_code/channel_type/status 精确）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `channel_id ASC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        channel_name: Option<&str>,
        channel_code: Option<&str>,
        channel_type: Option<&str>,
        status: Option<&str>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysMsgChannel::find();
        query = query.filter(Column::DelFlag.eq("0"));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(name) = channel_name {
            query = query.filter(Column::ChannelName.like(like_contains(name)));
        }
        if let Some(code) = channel_code {
            query = query.filter(Column::ChannelCode.eq(code));
        }
        if let Some(ty) = channel_type {
            query = query.filter(Column::ChannelType.eq(ty));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 channel_id ASC
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_asc(Column::ChannelId),
            None => query.order_by_asc(Column::ChannelId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 按 ID 列表物理删除渠道
    pub async fn delete_by_ids(&self, channel_ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        self.delete_by_ids_conn(self.base.db(), channel_ids).await
    }

    /// [`Self::delete_by_ids`] 的**事务内版本**（b465）。
    ///
    /// 审计留痕必须与业务写同事务（`delete_by_ids` 只用 `self.base.db()`，
    /// 在 `transaction(|txn| ...)` 里调用会另开连接 ⇒ 渠道在事务外删除、审计在事务内，
    /// 回滚时渠道已没了）。同一段 SQL 的唯一实现。
    pub async fn delete_by_ids_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        channel_ids: Vec<i64>,
    ) -> Result<DeleteResult, DbErr> {
        SysMsgChannel::delete_many()
            .filter(Column::ChannelId.is_in(channel_ids))
            .exec(conn)
            .await
    }

    /// 按 channel_code 判断是否已存在（唯一编码校验）
    pub async fn exists_by_code(&self, channel_code: &str) -> Result<bool, DbErr> {
        let count = SysMsgChannel::find()
            .filter(Column::ChannelCode.eq(channel_code))
            .count(self.base.db())
            .await?;
        Ok(count > 0)
    }

    /// 插入渠道
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新渠道
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::tenant::{scope_allows, tenant_scope};
    use crate::entity::sys_msg_template::{
        ActiveModel as TemplateActiveModel, Model as TemplateModel,
    };
    use crate::repository::sys_msg_template::SysMsgTemplateRepository;

    fn channel(code: &str, tid: i64, del_flag: &str) -> ActiveModel {
        ActiveModel {
            tenant_id: Set(tid),
            channel_name: Set(format!("b152_eq_{code}")),
            channel_code: Set(code.to_string()),
            channel_type: Set("sms".to_string()),
            config_json: Set(None),
            status: Set(Some("0".to_string())),
            del_flag: Set(Some(del_flag.to_string())),
            ..Default::default()
        }
    }

    fn template(code: &str, tid: i64, cloud: Option<&str>) -> TemplateActiveModel {
        TemplateActiveModel {
            tenant_id: Set(tid),
            template_name: Set(format!("b152_eq_{code}")),
            template_code: Set(code.to_string()),
            channel_code: Set("sms".to_string()),
            template_subject: Set("【b152】{{name}}".to_string()),
            template_content: Set("内容 {{code}}".to_string()),
            sms_template_code: Set(cloud.map(|c| c.to_string())),
            status: Set(Some("0".to_string())),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        }
    }

    /// 内存侧收窄（`scope_allows`）与 SQL 侧收窄（`find_by_code(.., scope)`）必须同一条规则。
    ///
    /// b152（B5）把重试批次的"每行一次单键 SELECT"收成一次批量读，租户条件因此从 SQL
    /// 搬进了内存——搬错了不会有任何现有用例报错，只会让**别的租户的渠道/模板被当成自己的**
    /// （或反过来把自己的算成孤儿）。两侧同时跑同一批夹具、逐档对账，才有"等价"这句话的载体：
    /// `None`（平台）/ 本租户 / 他租户三档 × 渠道与模板两张表 × 「存在」「软删」「不存在」三种行态。
    #[tokio::test]
    async fn batch_scope_narrowing_matches_find_by_code_scope() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        // 夹具：本租户一条、他租一条、软删一条，外加一个从不存在的编码。
        // 编码全局 UNIQUE 且只在本用例出现 ⇒ 用固定名（同一进程的 `migrated_db()` 是共享库，
        // 名字带批次标识即可，不另造随机后缀——后缀会让"② 那两条候选"的对账数变得不可读）。
        let ch_repo = SysMsgChannelRepository::new(db.clone());
        let tpl_repo = SysMsgTemplateRepository::new(db.clone());
        let own = "b152_scope_own".to_string();
        let other = "b152_scope_other".to_string();
        let gone = "b152_scope_gone".to_string();
        let dead = "b152_scope_dead".to_string();
        for (code, tid, del) in [
            (own.as_str(), 7i64, "0"),
            (other.as_str(), 8i64, "0"),
            (dead.as_str(), 7i64, "2"),
        ] {
            ch_repo.insert(channel(code, tid, del)).await.unwrap();
            tpl_repo
                .insert(template(code, tid, Some("SMS_1")))
                .await
                .unwrap();
        }

        // ① 逐档对账：单键 SQL 路径与"批查 + 内存收窄"必须给出同一个结局
        for tid in [0i64, 7, 8] {
            let scope = tenant_scope(tid);
            for code in [&own, &other, &dead, &gone] {
                let by_sql = ch_repo.find_by_code(code, scope).await.unwrap();
                let rows = ch_repo
                    .find_by_codes(std::slice::from_ref(code))
                    .await
                    .unwrap();
                let by_batch = rows
                    .into_iter()
                    .find(|r| scope_allows(scope, r.tenant_id))
                    .map(|r| r.channel_code);
                assert_eq!(
                    by_sql.as_ref().map(|r| r.channel_code.as_str()),
                    by_batch.as_deref(),
                    "渠道 {code} 在 scope={scope:?} 下两条路径结论不同 ⇒ 批查把租户谓词搬错了"
                );

                let by_sql = tpl_repo.find_by_code(code, scope).await.unwrap();
                let rows = tpl_repo
                    .find_by_codes(std::slice::from_ref(code))
                    .await
                    .unwrap();
                let by_batch = rows
                    .into_iter()
                    .find(|r| scope_allows(scope, r.tenant_id))
                    .map(|r| r.template_code);
                assert_eq!(
                    by_sql.as_ref().map(|r| r.template_code.as_str()),
                    by_batch.as_deref(),
                    "模板 {code} 在 scope={scope:?} 下两条路径结论不同 ⇒ 批查把租户谓词搬错了"
                );
            }
        }

        // ② 方向性反证：批查本身**确实**取回了跨租的行（"没拿到"与"收窄掉了"必须可区分）。
        //    没有这一条，`find_by_codes` 里那句 `DelFlag`/`is_in` 写坏也会以"收窄后为空"的形式蒙过去。
        let all = ch_repo
            .find_by_codes(&[own.clone(), other.clone(), dead.clone(), gone.clone()])
            .await
            .unwrap();
        assert_eq!(
            all.len(),
            2,
            "批查应一次取回两条未删除行（本租 + 他租），软删与不存在都不进候选集：{all:?}"
        );
        let narrowed: Vec<i64> = all
            .iter()
            .filter(|r| scope_allows(tenant_scope(7), r.tenant_id))
            .map(|r| r.tenant_id)
            .collect();
        assert_eq!(
            narrowed,
            vec![7],
            "他租的行必须在收窄后被剔掉（少了这一步，租户就能把他租渠道当自己的投递）"
        );
        let tpl_all: Vec<TemplateModel> = tpl_repo
            .find_by_codes(&[own.clone(), other.clone()])
            .await
            .unwrap();
        assert_eq!(tpl_all.len(), 2, "模板批查同样必须一次取回两条候选");

        // ③ 空入参 ⇒ 空结果且不上抛。这一条**不是**"避免非法 SQL"：sea-query 1.0.2 把空集合
        //    的 `IN` 折成常量谓词 `1 = 2`（`backend/query_builder.rs` 的
        //    `(BinOper::In, Expr::Tuple(t)) if t.is_empty()` 分支），任何方言都能执行。
        //    盘上变异 MB-D/MB-E（删掉两处短路）实测整轮 **rc=0** ⇒ 短路在行为面上不可证伪，
        //    它的价值只是**少一次往返**；这一条真正判的是"空入参不得被读成不加过滤"。
        assert!(
            ch_repo.find_by_codes(&[]).await.unwrap().is_empty(),
            "空编码集必须回空结果——回出整表就是把'批内没有编码'读成'不看编码'"
        );
        assert!(
            tpl_repo.find_by_codes(&[]).await.unwrap().is_empty(),
            "模板侧同理：空编码集不得回出全部模板"
        );
    }
}
