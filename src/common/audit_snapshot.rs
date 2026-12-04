//! 审计快照序列化的**唯一出口**：把「实体 → JSON 快照」这一步的失败**点名**，
//! 而不是折成 `null`（b157 项 4）。
//!
//! # 立案
//!
//! 改造前全仓有 **31 处**（实测分布在 13 个服务文件）把一次实体序列化直接折成
//! `Value::Null`，它们产出的正是 `sys_audit_change.before_value` / `after_value` 两列。
//! 折叠之后「这个实体序列化不了」与「这次变更前后都是空」在库里**逐字节同形**：
//!
//! - 留痕页显示"无变更内容"，而真实变更照常落库 ⇒ 合规域里一条看不见的空洞；
//! - `record_change` 的 diff 侧拿到 `Null` ⇒ 空对象 ⇒ 又回退启发式对比
//!   （`middleware::oper_log` 的 `snapshot_outcome` 在 b157 项 4 之前正是这一族，
//!   那次把读侧与序列化侧一起改成了三态；本模块收的是剩下的 31 处写侧快照）。
//!
//! # 为什么结局是"照旧落库 + 留痕"而不是上抛
//!
//! 按 b157 项 5 写进代码的分界（**被丢弃的结局会不会改变对外可见的事实**）分两支判：
//!
//! - 快照**内容**是对外可见事实 ⇒ 不得静默（本模块的存在理由）；
//! - 但让一次审计快照序列化失败去**回滚用户已经合法的写操作**，是把合规问题换成可用性
//!   问题：变更已在本事务内落库，删掉留痕行不会让变更消失，只会让它更不可解释。
//!
//! 所以这里取"写入 `null` + `WARN` 点名哪个站点"，与 `common::perm_cache`、
//! `initialize` 的回填失败同口径（降级可以，静默不行）。失败原因串经
//! [`crate::common::redact::fold_abs_paths`]：serde 的错误文本里可能带上字段名与
//! 文件路径片段，日志脱敏口径（C.9）在这一支同样成立。
//!
//! # 判据
//!
//! `handler::api_contract_guard`（`#[cfg(test)]` 模块，文档构建里不存在，故只以散文点名）的
//! `audit_snapshot_serialization_must_be_traced` 在生产码采集面上判"被点名的折叠形态
//! 0 处"，并反查本通道真被这些站点消费。

use serde::Serialize;

/// 本通道**替代掉**的折叠形态（单源：判据侧直接读这一张表，不在两处各写一遍，㉘）。
///
/// 为什么把它放在生产模块而不是测试里：`handler::api_contract_guard` 的那把锁与本模块的
/// 活性夹具必须量同一件事；两份清单各自演化，早晚出现"出口说这五种不行、锁只查三种"的
/// 缝（前言 ㉘：同一句纪律写几遍就有几个严格度）。
///
/// 数量由编译期钉住：加一支而不给夹具、或删一支而锁还在查，都会在**构建时**失败，
/// 不必等谁记得跑一遍判据。
pub const FOLD_FORMS_REPLACED: &[&str] = &[
    ".unwrap_or(Value::Null)",
    ".unwrap_or(serde_json::Value::Null)",
    ".unwrap_or_else(|_| Value::Null)",
    ".unwrap_or_default()",
    ".ok()",
];

const _: () = assert!(FOLD_FORMS_REPLACED.len() == 5);

/// 把一次实体的序列化归一成"快照值"：成功原样返回，失败**留痕**并返回 `Value::Null`。
///
/// `site` 由调用方给（形如 `"add_user"`），因为审计站点分散在十几个服务里，
/// 而 `file!()` 只会给出文件名、给不出"哪一次操作"——归因粒度也是判据的一部分。
pub fn snapshot_or_null<T: Serialize + ?Sized>(value: &T, site: &str) -> serde_json::Value {
    match serde_json::to_value(value) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            tracing::warn!(
                site,
                "审计快照序列化失败，该列按 null 记录（原因 {}）",
                crate::common::redact::fold_abs_paths(&e.to_string())
            );
            serde_json::Value::Null
        }
    }
}

/// 给一个实体快照**附加成员集合**，返回"抬头 + 成员 id 列表"的复合快照（b472）。
///
/// # 为什么需要它
///
/// 有些表的"那一行"不足以描述变更的全部含义 —— 典型是 **SCIM 组**：
/// `sys_scim_group` 抬头只有 `display_name` / `external_id` / `mapping_type`，
/// 而「这个组里现在有谁」存在 `sys_scim_group_member`。改组成员会间接改变
/// 「谁能访问什么」，但只记抬头快照的话，审计**答不出「这次改前有哪些成员」**。
///
/// b470 复核时把这条写成了「已知取舍」，b472 补上：复合快照是能答出
/// 成员集合 diff 的**唯一**形态（另两种：逐成员留痕 = 500 条裸关联记录；
/// 换成 `changed_fields` 塞一个计数 = 说了"变了几个"却说不出"变成了谁"）。
///
/// # 形状约定
///
/// ```json
/// { ...抬头字段..., "_members": [12, 34, 56] }
/// ```
///
/// 用 `_members` 前缀下划线：本仓各迁移与实体都以 `_` 开头的键为"扩展/元信息"，
/// 且它不会与任何实体字段撞名（实体字段都是 snake_case 无前导下划线）。
/// 数组**升序**：同样两组成员必须产出逐字节相同的快照，否则 diff 里永远是"改过"。
///
/// # 失败口径
///
/// 与 [`snapshot_or_null`] 一致：序列化失败**留痕 + 按原样返回**（不塞假数组）。
/// 这里刻意不构造"空成员数组" —— 那会让"读不到成员"与"确实没有成员"同形，
/// 正是本模块开头立过的那条禁忌。
pub fn snapshot_with_members<T: Serialize + ?Sized>(
    value: &T,
    members: &[i64],
    site: &str,
) -> serde_json::Value {
    snapshot_with_list(value, "_members", members, site)
}

/// [`snapshot_with_members`] 的通用形态：给实体快照附加**任意键名**的 id 集合（b473）。
///
/// # 为什么需要更通用的形态
///
/// 同一件事（「这一行的变更其实还改了另一张关系表的集合」）不止 SCIM 组一处：
/// 用户角色绑定（`sys_user_role`）、角色授权用户（也是 `sys_user_role`）都在
/// 父表那一条留痕里记录集合 diff。若每个场景各写一份"加 `_xxx` 键"的实现，
/// 就会在"升序去重 / 序列化失败口径"上各写各的——那正是本模块开头立的禁忌。
///
/// # 形状约定
///
/// ```json
/// { ...抬头字段..., "_roleIds": [1, 2, 3] }
/// ```
///
/// 集合**升序 + 去重**：同样的两个集合必须产出逐字节相同的快照，否则 diff 里
/// 永远显示"改过"。失败口径与 [`snapshot_or_null`] 一致（留痕 + 原样返回，
/// 不塞假数组——"读不到"与"确实为空"必须可区分）。
pub fn snapshot_with_list<T: Serialize + ?Sized>(
    value: &T,
    key: &str,
    ids: &[i64],
    site: &str,
) -> serde_json::Value {
    let mut base = snapshot_or_null(value, site);
    let Some(obj) = base.as_object_mut() else {
        // 抬头本身没序列化成对象 ⇒ 已经留痕了，不再叠加一个假集合
        return base;
    };
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    obj.insert(
        key.to_string(),
        serde_json::Value::Array(sorted.into_iter().map(serde_json::Value::from).collect()),
    );
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::Error as SerError;

    /// 一个**必定**序列化失败的实体：它的 `Serialize` 走到 serde_json 上报 `Err` 的那条机制
    /// 上（`<S::Error as serde::ser::Error>::custom`），拿到的就是生产里同一个类型
    /// `serde_json::Error`。
    ///
    /// 生产里这一族失败正是这么来的：嵌套字段里有 JSON 表达不了的东西，serde_json 对它
    /// 返回 `Err` 而不是 panic，调用方一 `unwrap_or(Value::Null)` 就把"这个 VO 序列化不了"
    /// 读成"这次变更前后都是空"。
    ///
    /// ⚠ 两版夹具都被**前提断言**当场证伪过，记在这里是因为它们看起来完全合理：
    /// ① `f64::NAN` 作为字段值 —— serde_json 把它折成 `null` 且 **返回 Ok**；
    /// ② `BTreeMap<i64, String>` 的非字符串键 —— serde_json 把整数键**转成字符串**，同样返回 Ok
    ///    （实得 `Object {"1": String("受保护字段")}`）。
    /// 结论：**"我以为它会报错"不是判据**，前提必须由夹具自己作证（⑯(c)/㉓）。
    struct Boom;

    impl Serialize for Boom {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let _ = serializer;
            Err(<S::Error as SerError>::custom(
                "audit snapshot: 字段无法表示为 JSON",
            ))
        }
    }

    /// 两条结局必须**不同**：合法实体拿到对象，坏实体拿到 `Null` 而不是 panic。
    #[test]
    fn snapshot_outcomes_are_two_different_values() {
        let ok = snapshot_or_null(&serde_json::json!({"a": 1}), "site:ok");
        assert_eq!(
            ok,
            serde_json::json!({"a": 1}),
            "成功分支必须原样返回（折成 Null 即本锁立案的形状）"
        );
        // 前提本身也要断言：夹具必须**真的**序列化失败（否则下面三句全在测成功分支）。
        let premise = serde_json::to_value(&Boom);
        assert!(
            premise.is_err(),
            "夹具必须产出 Err，否则 Err 臂没有被任何用例走过（实得 {premise:?}）"
        );
        let bad = snapshot_or_null(&Boom, "site:boom");
        assert_eq!(
            bad,
            serde_json::Value::Null,
            "失败分支必须是 Null（不是 panic、不是空对象——空对象会与「前后都无字段」同形）"
        );
        assert_ne!(
            ok, bad,
            "两条臂的产出必须可区分，否则本通道没有把任何信息带给下游"
        );
    }

    /// 出口自身不得再引入被它禁止的形态，且这把尺必须**有牙**。
    ///
    /// 判据读的是**本文件的生产码视图**，所以"在出口里又写一份折成 Null"会当场红；
    /// 而缺陷字面量只出现在测试夹具与注释里——两者都不进生产码视图（⑬/㉞：needle
    /// 写在被反查的那份文件里，会让反查判据匹配到自己那一行而恒绿）。
    #[test]
    fn the_channel_itself_has_no_fold_shape() {
        let view = crate::common::prod_scan::squeezed_prod_view("src/common/audit_snapshot.rs");
        // 锚点按**源码字面间距**写：`squeezed_prod_view` 只折叠空白，不在 `(` `::` 旁插空格
        // （b128 `anchor_form` 那一课——锚点跟着排版走，判据就会红在自己的输入上）。
        assert!(
            view.contains("serde_json::to_value(value)"),
            "出口本体必须在生产码视图里（整段删除会让下面的「0 处」只是「一条都没扫到」）"
        );

        let file = crate::common::prod_scan::prod_file(
            "src/common/audit_snapshot.rs",
            &crate::common::prod_scan::Scan::default(),
        );
        let hits = crate::common::fold_scan::sync_shape_hits(
            &file.text(),
            "to_value(",
            FOLD_FORMS_REPLACED,
        );
        assert!(
            hits.is_empty(),
            "出口内部不得出现被它自己禁止的形态：{hits:?}"
        );

        // 活性正控：夹具逐支**必须**被抓（⑥/⑬——"0 处"与"拼错了"在报告里同形）。
        // 形态串只在 `FOLD_FORMS_REPLACED` 的表项里出现，本文件**没有任何一条**语句把
        // 它和 `to_value(` 写在同一段里（74(d)：描述规则的句子也得守这条规则），
        // 所以上面那条"出口内部 0 处"不是因为扫不到。
        for (index, form) in FOLD_FORMS_REPLACED.iter().enumerate() {
            let fixture = format!("let snap = serde_json::to_value(&vo){form};\n");
            assert_eq!(
                crate::common::fold_scan::sync_shape_hits(
                    &fixture,
                    "to_value(",
                    FOLD_FORMS_REPLACED
                )
                .len(),
                1,
                "形态 #{index}（{form}）必须恰被抓到一次"
            );
        }

        // 反证一：同一条语句里没有接收者 ⇒ 不属于这一族（否则任何一次
        // `unwrap_or_default()` 都会红，结局是被放宽，⑯(c)）。
        let unrelated = "let body = resp.text().await.unwrap_or_default();\n";
        assert!(
            crate::common::fold_scan::sync_shape_hits(unrelated, "to_value(", FOLD_FORMS_REPLACED)
                .is_empty(),
            "与序列化无关的默认值不得算这一族"
        );
        // 反证二：合规的上抛不得报——它是本通道**之外**的另一种正确结局。
        let propagated = "let snap = serde_json::to_value(&vo)?;\n";
        assert!(
            crate::common::fold_scan::sync_shape_hits(propagated, "to_value(", FOLD_FORMS_REPLACED)
                .is_empty(),
            "上抛不是折叠，报它等于把另一种合规写法判成缺陷"
        );
    }

    /// 接线反查：站点必须**真的**经这条通道，而不是"通道写好了、调用点各折各的"。
    ///
    /// 只判"生产码 0 处违规"的锁会在有人整段删除出口时保持绿（67(c)/㉔），
    /// 所以这一腿正向数调用点；下限取**关系**而不是记住的数字（72(a)）：
    /// 站点数只会随新审计面增长，跌破它只能说明接线被拆回各文件自折。
    #[test]
    fn every_audit_snapshot_site_goes_through_the_channel() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src"],
        };
        let files = crate::common::prod_scan::prod_files(&cfg);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "审计快照通道的采集面");

        let mut sites = 0usize;
        let mut unnamed = Vec::new();
        for f in &files {
            for (index, line) in f.lines.iter().enumerate() {
                if !line.contains("audit_snapshot::snapshot_or_null(") {
                    continue;
                }
                sites += 1;
                // 站点参数必须是**可归因**的名字：占位串把归因又折成"某个站点"，
                // WARN 出来了但说不出是哪一次操作（㉘ 附 (f)）。
                if line.contains("\"unknown\"") || line.contains(", \"\"") {
                    unnamed.push(format!("{}:{}", f.rel, index + 1));
                }
            }
        }
        assert!(
            sites >= 24,
            "审计快照站点必须经唯一通道（实测 {sites} 处，下限 24）⇒ 数量跌破下限说明\
             接线被拆回各文件自折，而不是本仓少了审计面"
        );
        assert!(
            unnamed.is_empty(),
            "以下站点的 `site` 实参是占位串，归不了因：{}",
            unnamed.join("；")
        );
    }
}
