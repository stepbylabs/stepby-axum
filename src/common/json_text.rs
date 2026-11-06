// stepby-axum/src/common/json_text.rs
//! 「序列化出一段 JSON **文本**」这一步失败的单一通道（b157 项 10）。
//!
//! ## 立的是什么事
//!
//! [`super::audit_snapshot`] 收的是 `to_value(..)` → `Value::Null` 那一族（b157 项 4）；
//! 本模块收它的孪生面：`serde_json::to_string(..)` / `to_string_pretty(..)` 之后把 `Err`
//! 折成一个**字符串**（或折成"这一段代码根本不执行"）。
//! 改造前按 HEAD 字节机械取证（与判据**同尺**：同一套采集面、同一条"截断 → 注释置空 →
//! 掩码"链路、同一对折叠腿）实测 **29 处 / 18 个文件**，五条链上都靠它把"序列化不了"
//! 洗成"这件事没有内容"：同一把尺去掉方向腿会多报 1 处（`sys_flow_service.rs` 的权重回退
//! `.unwrap_or(1)` 配到 3 行之外的 `serde_json::to_string(spec.actions)`），那一处是
//! `common::fold_scan::sync_shape_hits_before_receiver`（方向腿）存在的全部理由，不是欠账。
//!
//! - **脱敏出口 3 处，方向是 fail-open**：`middleware::oper_log` 的参数脱敏与响应体脱敏
//!   是同一条 `sanitize_value` 的两个出口，前者写 `unwrap_or(s)`（`s` = **未脱敏原文**），
//!   后者写 `unwrap_or_else(|_| REDACTED_BODY)` 并带注释"绝不回写原始 body"——同一句纪律
//!   在两处各写一遍，一处关了一处没关（前言 ㉘）。`handler::monitor_cache_handler` 的
//!   `mask_sso_binding_value` 同样回落到入参 `value`（原始绑定值），于是"这条缓存值解不开"
//!   在界面上显示成"这条缓存值的**原文**"。
//! - **落库/发出的空载荷 18 处**：`{}` / `[]` / `__NULL__` / 空串。其中四处代价明显高于其余：
//!   `common::features` 把租户套餐能力位写成 `{}` = **所有能力位退回默认档**（`from_json` 读
//!   空对象 ⇒ `narrowed_by` 逐项跟随平台天花板 ⇒ 管理员显式解锁的那几项被丢弃，而界面写着
//!   "已保存"——AGENTS 铁律「能力全备、默认安全」里最贵的一个方向），
//!   `service::sys_report_board_service` 把看板配置写成 `{}` = 布局清空，
//!   `service::sys_web_hook_service` 把出站请求体写成 `{}` = 对方收到一个没有内容的事件而
//!   签名是对的，`service::sys_report_service` 把报表快照写成 `{}` = 订阅邮件正文全空。
//!   另两处 `unwrap_or_default()` 折成**空串**（操作日志的变更前后快照、审计 diff JSON），
//!   空串既不是合法 JSON 也不是"没有变更"，落库后读侧只会拿到一个解析失败的字符串。
//! - **可选列 4 处**：`.ok()` 把 `Err` 折成 `None`，而 `None` 在这些列里本来就是合法值
//!   （"这一步没有请求头"），于是"采集不到"与"没有这件事"同形。
//! - **静默跳过 3 处**：`if let Ok(text) = serde_json::to_string(..)` 之后**只在 Ok 臂里**
//!   做那件事——`handler::sso_handler` 的用户信息缓存写入（let-chain 形态 `&& let Ok(`）、
//!   `service::sso_service` 的在线键写入、`middleware::oper_log` 的嵌套对象脱敏回写。
//!   这一支连回落值都没有，失败结局是"这一步从来没做过"，而调用方拿到的是 200；最贵的正是
//!   第三处：它在**脱敏链**上，`Err` 时那个"没被换成脱敏文本"的 `parsed` 值原样留在待写的
//!   日志字段里，于是同一族缺陷在这里同时具备两个方向（静默 + fail-open）。
//! - **链锚点 1 处**：`sys_oper_log_service::payload_hex_digest` 把失败折成空串**再拿去
//!   哈希**——落库的 `chain_hash` 看起来是一枚合法锚点，实际是"对任何负载都相同"的常量。
//!   这一支走 [`to_json_text_opt`] 并让 `None` 一路传到"这枚锚点不写"（下面分界第 4 条）。
//!
//! ## 分界：降级可以，静默不行；交出原文不行
//!
//! 取向由**失败之后谁能看见什么**决定，不由"这一列重不重要"决定（与 b157 项 5 写进代码的
//! 分界同源）：
//!
//! 1. 回落值是**协议允许的空载荷**（`{}` / `[]` / `""` / 哨兵 `__NULL__`）⇒ 照旧交出 + `WARN`
//!    点名站点：[`to_json_text`]；需要多行可读文本（导出件、邮件正文）时同一条通道的
//!    [`to_pretty_json_text`]；回落值是 `Option` 且 `None` 有既有语义 ⇒
//!    [`to_json_text_opt`] 把 `None` 交回调用方自决，留痕由本通道做；两者相乘（多行**且**
//!    可缺）是 [`to_pretty_json_text_opt`]——唯一的真实载体是操作录制的 JSON 导出件，
//!    那里"发一个坏掉的 .json 附件"比"不发"更坏。
//! 2. 回落内容会**交给不该看到它的人**（脱敏面）⇒ 一律不得交出原文，回落遮蔽哨兵：
//!    [`to_masked_text`]。这一支的"降级"方向本身就是缺陷，所以通道连"原文"这个参数都不接
//!    ——结构上无从泄露。
//! 3. 失败后被跳过的这一步会**留下对外可见的不一致状态**（缓存没写但接口回 200、在线键
//!    没写但会话已建立、脱敏值没换但日志照写）⇒ 上抛或改成交出协议空载荷，由调用方显式
//!    决定，不许写成 `if let Ok(..)`。故 [`SILENT_SKIP_FORMS`] 也在采集面上。
//! 4. 回落值会**进入不可逆的派生记录**（链锚点的哈希输入）⇒ 让 `None` 一路传到"这条派生
//!    记录不写"（`NULL` 在界面上是**看得见**的缺失，一枚常量锚点看不见）。走的是
//!    [`to_json_text_opt`] 而不是"绕开通道自己写一份"——绕开就等于第二份实现（㉘），
//!    留痕也会漂；`payload_hex_digest` 因此返回 `Option<String>`，调用方按 `None` 落
//!    `payload_hash = NULL` 而不是拿一个稳定值冒充指纹。
//!
//! 序列化在 serde_json 里对 `Value` / `BTreeMap<String,String>` / 派生 `Serialize` 的
//! 纯 `Option<String>` 结构**几乎不会失败**——但"几乎不会"不是把它写回静默的理由：
//! 这几条出口的代价分别是敏感信息外显、能力位退回默认档、审计锚点失真、缓存写了个寂寞，
//! 都是**单向门**。留痕的成本是一行日志；静默的成本是下一次没人知道它响过。
//!
//! ## 判据
//!
//! 四条腿都在本模块的 `tests` 里（与 [`super::audit_snapshot`] 同结构，不另开一把）：
//! 生产码采集面**两张形态表 × 两个接收者**折叠形态 0 处、已知站点**逐支仍在**经这条通道、
//! 形态表逐支 × 接收者逐支必须被抓（含"接收者不在同一段"、"合规的上抛"、"合规的 `Some`
//! 分支"三条反证）、两腿各自独立受力（方向腿与相邻腿的合成用例互不顶班）。
//! 折叠族取**两腿之并**、静默族取窗口尺——理由与两腿各自挡掉的坏形状写在
//! `common::fold_scan`（`#[cfg(test)]` 模块，文档构建里不存在，故只以散文点名）里，
//! 改造前断面（29 处 / 18 个文件，草稿尺多报的那 1 处即方向腿的
//! 功劳）记在本模块开头。失败原因串一律过
//! [`crate::common::redact::fold_abs_paths`]（C.9：serde 的错误文本可能带字段名与路径片段）。

use serde::Serialize;

/// 本通道**替代掉**的折叠形态（单源：判据侧直接读这一张表，不在两处各写一遍，㉘）。
///
/// `.unwrap_or(` 与 `.unwrap_or_default()` 是两支不同的字面（前者匹配不到后者），
/// 只给一支就是"换个写法绕过去"的历史形态——这条由 `fold_scan` 的方向腿
/// `sync_shape_hits_before_receiver` 与相邻腿 `trailing_fold_after_receiver`
/// 两腿取并的文档承担，这里只登记清单。
pub const FOLD_FORMS_REPLACED: &[&str] = &[
    ".unwrap_or(",
    ".unwrap_or_default()",
    ".unwrap_or_else(",
    ".ok()",
];

/// 「折叠成**什么都不做**」的形态：与上面那张表方向相反——上面是"折成一个值"，这里是
/// "只在成功分支执行那一步"。
///
/// 为什么单独一张表而不是并进 `FOLD_FORMS_REPLACED`：`sync_shape_hits` 的判据是"同一语句段
/// 里出现形态串"，而 `if let Ok(text) = serde_json::to_string(&v)` 里**没有任何**那四支字面，
/// 并进同一张表等于这一支永远不进面（⑬：needle 取错形状 ⇒ "0 处"只是"一条都没扫到"）。
///
/// 四支各有真实载体：改造前实测到 `if let Ok(`（`service::sso_service` 的在线键写入）与
/// `&& let Ok(`（let-chain，`handler::sso_handler` 的用户信息缓存写入）两支；`while` / `||`
/// 两支是同族换写法（上面那条注释讲的正是这件事）。它们都**不会**命中合规的 let-else——
/// let-else 的 `else` 分支显式处理了 `Err`，所以它不在这一张表里，并由一条反证钉住。
pub const SILENT_SKIP_FORMS: &[&str] = &["if let Ok(", "while let Ok(", "&& let Ok(", "|| let Ok("];

/// 本把锁的接收者锚点：必须是**全限定**的两个序列化函数。
///
/// 裸 `to_string(` 会把 `.to_string()`（Display 转换，与序列化无关）整片灌进采集面，
/// 误报一片的判据结局是被放宽（⑯(c)）；`read_to_string(` 同理不含 `serde_json::` 前缀。
///
/// ⚠ **两支都必须在册**：`"serde_json::to_string("` 匹配不到
/// `"serde_json::to_string_pretty("`（前缀相同、整串不同），只登记前者时那两处 pretty 站点
/// （改造前实测 = `service::sys_report_service` 的报表快照两支）会"报告 0 处"——而"0 处"与
/// "一条都没扫到"逐字节同形（⑥）。
pub const FOLD_RECEIVERS: &[&str] = &["serde_json::to_string(", "serde_json::to_string_pretty("];

const _: () = assert!(FOLD_FORMS_REPLACED.len() == 4);
const _: () = assert!(SILENT_SKIP_FORMS.len() == 4);
const _: () = assert!(FOLD_RECEIVERS.len() == 2);

/// 唯一实现：成功返回文本，失败**留痕点名站点与这一支接下来做什么**，返回 `None`。
///
/// `outcome` 由四个公有函数各给一句人话——归因粒度也是判据的一部分（前言 ㉘ 附 (f)）：
/// 只说"序列化失败"的话，读日志的人说不出这次是发了空载荷、跳过了列、交了遮蔽哨兵，还是
/// 换了个缩进形状，而这四种结局给人的动作完全不同。
///
/// `ser` 由调用方交进来（函数指针），于是"用 `to_string` 还是 `to_string_pretty`"这件事
/// 在类型层只有一份失败留痕实现——两处各写一遍 `match` 必然漂（㉘）。
fn serialize_traced<T: Serialize + ?Sized>(
    value: &T,
    site: &str,
    outcome: &'static str,
    ser: fn(&T) -> Result<String, serde_json::Error>,
) -> Option<String> {
    match ser(value) {
        Ok(text) => Some(text),
        Err(e) => {
            tracing::warn!(
                site,
                "JSON 文本序列化失败，{outcome}（原因 {}）",
                crate::common::redact::fold_abs_paths(&e.to_string())
            );
            None
        }
    }
}

/// 失败后照旧交出**调用方给定的空载荷**，但站点必须留痕。
///
/// `empty` 由调用方给（`"{}"` / `"[]"` / `""` / 既有哨兵常量），因为"空"的形状是**协议**决定的：
/// 出站 webhook 体与 `sys_tenant_package.features` 的空是两种空。通道不发明回落值。
pub fn to_json_text<T: Serialize + ?Sized>(value: &T, site: &str, empty: &str) -> String {
    serialize_traced(
        value,
        site,
        "按调用方给定的空载荷交出",
        serde_json::to_string,
    )
    .unwrap_or_else(|| empty.to_string())
}

/// [`to_json_text`] 的**缩进**版本：产出必须是多行可读文本（导出件、邮件正文）。
///
/// 单开一支而不是给 `to_json_text` 加一个 bool 参数：bool 参数在调用点不说明任何东西，
/// 而这里"要 pretty"是一份**对外可见的交付形状**（人拿去阅读的文件），必须是名字。
pub fn to_pretty_json_text<T: Serialize + ?Sized>(value: &T, site: &str, empty: &str) -> String {
    serialize_traced(
        value,
        site,
        "按调用方给定的空载荷交出（缩进文本）",
        serde_json::to_string_pretty,
    )
    .unwrap_or_else(|| empty.to_string())
}

/// 失败后交出 `None`（可选列专用），站点必须留痕。
///
/// 调用方拿到的 `None` 与"这一列本来就没有值"在库里同形——这一点**由列语义承担**，不由
/// 本通道承担；本通道保证的是"这一次是序列化坏了"在日志里可归因。
pub fn to_json_text_opt<T: Serialize + ?Sized>(value: &T, site: &str) -> Option<String> {
    serialize_traced(
        value,
        site,
        "本列交回 None（与「这一列本来没有值」同形）",
        serde_json::to_string,
    )
}

/// [`to_json_text_opt`] 的**缩进**版本：交付物要么给出可读的多行文本，要么**没有这份交付物**。
///
/// 与 [`to_pretty_json_text`] 的差别只在有没有回落值：这一支不给回落值，因为它存在的理由
/// 就是"没有任何空载荷对这一族是诚实的"（导出件、对外投递体）——交 `{}` 会被下游读成
/// "这份快照本来就没有内容"，而调用方拿到的 200 与文件的形状互相印证，没人会去查。
/// 失败时说哪句话由调用方决定，留痕由本通道决定。
pub fn to_pretty_json_text_opt<T: Serialize + ?Sized>(value: &T, site: &str) -> Option<String> {
    serialize_traced(
        value,
        site,
        "本份交付物交回 None，由调用方决定怎么说失败（缩进文本）",
        serde_json::to_string_pretty,
    )
}

/// 脱敏出口专用：失败**绝不交出原文**，回落遮蔽哨兵。
///
/// 为什么通道不接"原文"这个参数：这一族改造前的形状是 `unwrap_or(原始字符串)`，
/// 也就是把失败折算成"把没脱敏的那份交出去"。只要函数签名里没有原文，这一支就
/// **结构上写不出来**——比逐处提醒一次更可靠。
pub fn to_masked_text<T: Serialize + ?Sized>(value: &T, site: &str, redacted: &str) -> String {
    serialize_traced(
        value,
        site,
        "交出遮蔽哨兵而不是未脱敏原文",
        serde_json::to_string,
    )
    .unwrap_or_else(|| redacted.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::Error as SerError;

    /// 一条**必定**序列化失败的实体：走 serde_json 上报 `Err` 的同一条机制
    /// （`<S::Error as serde::ser::Error>::custom`），所以夹具与生产站点拿到的是同一个
    /// `serde_json::Error` 类型。
    ///
    /// ⚠ 两条"看着会失败其实返回 Ok"的弯路（`f64::NAN`、整数键 map）已在
    /// [`super::super::audit_snapshot`] 的夹具注释里被实测证伪，这里不重走；
    /// **前提仍然单独断言**（⑯(c)/㉓：我以为它会报错 ≠ 它会报错）。
    struct Boom;

    impl Serialize for Boom {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let _ = serializer;
            Err(<S::Error as SerError>::custom(
                "json text: 字段无法表示为 JSON",
            ))
        }
    }

    /// 两族形态用的是**两把尺**，所以采集面必须做成一个类型而不是两处各写一遍循环：
    /// 折叠族取两腿之并，静默族取窗口尺。同一件事写两遍就有两个严格度（㉘），而出口自检与
    /// 生产码判据一旦分别走两套循环，第二遍必然比第一遍松或反之。
    #[derive(Clone, Copy)]
    enum Family {
        /// `Err` 被折成一个**值**：方向窗口腿（接收者必须排在折叠之前）∪ 相邻腿
        /// （接收者的调用紧后面就是折叠）。后者挡的是跨行构建的参数表达式——`json!({...})`
        /// 的那个 `}` 会把语句窗口切断，只留窗口腿时这一族**结构性打不中**（⑥/⑬）。
        Fold,
        /// `Err` 被折成**什么都不做**：`if let Ok(..)` 里没有那四支折叠字面，只有"同一条语句
        /// 里有接收者 + 有形态"这一种形状能抓到它，所以这一族用无方向的窗口尺。
        Silent,
    }

    impl Family {
        const ALL: [Self; 2] = [Self::Fold, Self::Silent];

        const fn forms(self) -> &'static [&'static str] {
            match self {
                Self::Fold => FOLD_FORMS_REPLACED,
                Self::Silent => SILENT_SKIP_FORMS,
            }
        }

        const fn label(self) -> &'static str {
            match self {
                Self::Fold => "折叠成值",
                Self::Silent => "静默跳过",
            }
        }
    }

    /// 两个接收者 × 本族的尺 ⇒ 拉平成一条命中清单（判据侧只关心"抓到几条、哪一支"）。
    ///
    /// 两支接收者的字面互不重叠（`to_string(` 匹配不到 `to_string_pretty(`），所以同一处
    /// 不会被两支配到同一个数；并集里两腿的重复行由 `sort` + `dedup` 收成一条——
    /// 同一行同一形态报两遍会把"命中 2 处"读成"两个缺陷"。
    fn hits(code: &str, family: Family) -> Vec<crate::common::fold_scan::FoldHazard> {
        let forms = family.forms();
        let mut out = Vec::new();
        for receiver in FOLD_RECEIVERS {
            match family {
                Family::Silent => {
                    out.extend(crate::common::fold_scan::sync_shape_hits(
                        code, receiver, forms,
                    ));
                }
                Family::Fold => {
                    out.extend(crate::common::fold_scan::sync_shape_hits_before_receiver(
                        code, receiver, forms,
                    ));
                    out.extend(crate::common::fold_scan::trailing_fold_after_receiver(
                        code, receiver, forms,
                    ));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// 四条通道各自的结局必须是**文档写的那样**，且都不 panic。
    #[test]
    fn the_four_channels_have_the_documented_outcomes() {
        // 两个接收者各一次前提断言：pretty 那一支如果哪天不报错，下面所有 pretty 用例就退化成
        // "只测了成功分支"（⑯(c)/㉓）。
        let premise = serde_json::to_string(&Boom);
        assert!(
            premise.is_err(),
            "夹具必须让 to_string 产出 Err，否则下面每一条都只在测成功分支（实得 {premise:?}）"
        );
        let premise_pretty = serde_json::to_string_pretty(&Boom);
        assert!(
            premise_pretty.is_err(),
            "夹具必须让 to_string_pretty 也产出 Err（同一条上报机制，实得 {premise_pretty:?}）"
        );

        let good = serde_json::json!({"a": 1});
        assert_eq!(
            to_json_text(&good, "site:text", "{}"),
            r#"{"a":1}"#,
            "成功分支必须原样返回（交出调用方的空载荷即本锁立案的形状）"
        );
        assert_eq!(
            to_json_text(&Boom, "site:text", "{}"),
            "{}",
            "失败分支必须交调用方给定的空载荷（不是 panic，也不是凭猜测造的另一个值）"
        );

        // pretty 支的"成功"必须真的是缩进文本，否则它只是 to_string 改了个名字（假功能）。
        let pretty = to_pretty_json_text(&good, "site:pretty", "{}");
        assert!(
            pretty.contains('\n'),
            "成功分支必须产出缩进文本（实得 {pretty}）⇒ 没有换行说明这支根本没走 pretty"
        );
        assert_eq!(
            to_pretty_json_text(&Boom, "site:pretty", "{}"),
            "{}",
            "pretty 失败分支同样交调用方给定的空载荷"
        );

        assert_eq!(
            to_json_text_opt(&good, "site:opt").as_deref(),
            Some(r#"{"a":1}"#)
        );
        assert_eq!(
            to_json_text_opt(&Boom, "site:opt"),
            None,
            "可选列失败交回 None ⇒ 由调用方按既有语义处理（跳过该列 / 保留上一拍）"
        );

        // 关键的一条方向：脱敏出口的回落**只能是哨兵**，永远不可能是被序列化的那份内容。
        assert_eq!(to_masked_text(&good, "site:mask", "***"), r#"{"a":1}"#);
        assert_eq!(to_masked_text(&Boom, "site:mask", "***"), "***");
        assert_ne!(
            to_masked_text(&Boom, "site:mask", "***"),
            serde_json::to_string(&good).unwrap(),
            "两条臂的产出不得相同，否则遮蔽与放行在界面上同形"
        );
    }

    /// 出口自身不得再引入被它禁止的形态，且这把尺必须**有牙**。
    #[test]
    fn the_channel_itself_has_no_fold_shape() {
        let view = crate::common::prod_scan::squeezed_prod_view("src/common/json_text.rs");
        assert!(
            view.contains("match ser(value)"),
            "出口本体必须在生产码视图里（整段删除会让下面的「0 处」只是「一条都没扫到」）"
        );

        let file = crate::common::prod_scan::prod_file(
            "src/common/json_text.rs",
            &crate::common::prod_scan::Scan::default(),
        );
        for family in Family::ALL {
            let found = hits(&file.text(), family);
            assert!(
                found.is_empty(),
                "出口内部不得出现被它自己禁止的形态（{}）：{found:?}",
                family.label()
            );
        }

        // 活性正控：**接收者 × 形态**逐对**必须**被抓（⑥/㉓）。两支接收者的字面互不重叠
        // （`to_string(` 匹配不到 `to_string_pretty(`），所以逐对断言而不是只断总数——
        // 只断总数时，"pretty 这一支根本没登记"照样绿，而报告打的还是 0 处违规。
        for (r_index, receiver) in FOLD_RECEIVERS.iter().enumerate() {
            for (f_index, form) in FOLD_FORMS_REPLACED.iter().enumerate() {
                // 那个 `)` 是**接收者调用的闭合括号**，不是装饰：少了它，相邻腿的判点
                // （折叠之前跳过空白必须是 `)`）结构上不成立 ⇒ 恒返空集，而"夹具没配对"
                // 会被读成"这条腿没牙"。夹具的形状必须等于生产码真实产出的形状（㉓）。
                let fixture = format!("let text = {receiver}&vo){form};\n");
                for (leg, one) in [
                    (
                        "方向腿",
                        crate::common::fold_scan::sync_shape_hits_before_receiver(
                            &fixture,
                            receiver,
                            FOLD_FORMS_REPLACED,
                        ),
                    ),
                    (
                        "相邻腿",
                        crate::common::fold_scan::trailing_fold_after_receiver(
                            &fixture,
                            receiver,
                            FOLD_FORMS_REPLACED,
                        ),
                    ),
                ] {
                    assert_eq!(
                        one.len(),
                        1,
                        "接收者 #{r_index}（{receiver}）× 形态 #{f_index}（{form}）：{leg}必须恰抓到一次\n\
                         夹具：{fixture:?}\n实际：{one:?}"
                    );
                    assert_eq!(
                        one[0].needle, *form,
                        "接收者 #{r_index} × 形态 #{f_index} 的{leg}报的必须是这一支形态（报别支说明这一支恒为空）"
                    );
                }
                // 同一夹具经并集入口也必须恰有 1 条：证明两支接收者、两条腿没有互相顶班。
                assert_eq!(
                    hits(&fixture, Family::Fold).len(),
                    1,
                    "并集采集面对同一夹具也必须数到 1（接收者 #{r_index} × 形态 #{f_index}）\
                     ⇒ 两腿在同一行写法下会各自报一遍，去重没生效就是同一缺陷计两次"
                );
            }
            // 「静默跳过」那一族同样逐支 × 逐接收者验：只在成功分支写库的形状必须进面。
            for (s_index, form) in SILENT_SKIP_FORMS.iter().enumerate() {
                let skip =
                    format!("{form}text) = {receiver}&vo {{\n    store.set(&k, &text);\n}}\n");
                assert_eq!(
                    crate::common::fold_scan::sync_shape_hits(&skip, receiver, SILENT_SKIP_FORMS)
                        .len(),
                    1,
                    "接收者 #{r_index} × 静默跳过 #{s_index}（{form}）必须恰被抓到一次"
                );
                assert_eq!(
                    hits(&skip, Family::Silent).len(),
                    1,
                    "静默族走窗口尺：拉平后同样必须数到 1"
                );
                // 反向：**折叠那两把尺抓不到静默跳过**（形态串完全不同），而窗口尺也抓不到折叠
                // 形态吗？——抓不到，因为 `if let Ok(text) = serde_json::to_string(&vo) {` 这一行
                // 里没有 `FOLD_FORMS_REPLACED` 的任何一支字面。少了这条断言，"两张表并成一张"
                // 这种放宽（它会让静默族永远不进面）没人拦（⑬）。
                assert!(
                    hits(&skip, Family::Fold).is_empty(),
                    "静默跳过的夹具不得被折叠族抓走：两族各有各的尺，并表就等于关掉其中一族"
                );
            }
        }

        // 反证一：同一段里没有接收者 ⇒ 不属于这一族（否则任何一次 `unwrap_or_default()`
        // 都会红，结局是被放宽，⑯(c)）。
        let unrelated = "let body = resp.text().await.unwrap_or_default();\n";
        assert!(
            hits(unrelated, Family::Fold).is_empty(),
            "与序列化无关的默认值不得算这一族"
        );
        // 反证二：裸 `.to_string()`（Display 转换）不是序列化，不得进面。
        let display = "let key = format!(\"{}\", id.to_string().unwrap_or_default());\n";
        assert!(
            hits(display, Family::Fold).is_empty(),
            "接收者必须是全限定的 serde_json::to_string( ⇒ Display 转换不得算这一族"
        );
        // 反证三：合规的上抛（本模块分界第 4 条）不得报。
        let propagated = "let text = serde_json::to_string(&vo)?;\n";
        assert!(
            hits(propagated, Family::Fold).is_empty(),
            "上抛不是折叠，报它等于把另一种合规写法判成缺陷"
        );
        // 反证四：let-else **显式处理了 Err**，是合规写法，不得被静默跳过那一族抓走。
        // 少了这条，"把 needle 改成 `let Ok(`"这种放宽（其实是最窄写法的扩大）没人拦——
        // 而它会把每一处合规的 let-else 判成缺陷，结局整族被登记成豁免（⑯(c)）。
        let let_else =
            "let Ok(text) = serde_json::to_string(&vo) else {\n    return Err(err());\n};\n";
        assert!(
            hits(let_else, Family::Silent).is_empty(),
            "let-else 的 else 分支处理了 Err，不是静默跳过"
        );
        // 反证五：走通道之后按 `Some` 分支干活同样**不是**静默跳过——失败留痕已由通道做掉，
        // 这正是本模块分界第 1 条推荐的写法。
        let via_channel = "if let Some(text) = json_text::to_json_text_opt(&vo, \"site\") {\n    store.set(&k, &text);\n}\n";
        assert!(
            hits(via_channel, Family::Silent).is_empty(),
            "经通道取 Option 的分支不得报成静默跳过"
        );
    }

    /// 两腿必须**各自独立受力**：每一腿都要有一条"只有它能抓"的合成用例，
    /// 否则并集里那条腿是装饰——摘掉它判据照常绿（㉖：变异必须造出判据声称要挡的那个形状）。
    ///
    /// - 相邻腿独有：参数**跨行构建**的 `json!` 写法。那个 `}` 把语句窗口切断，两把窗口尺
    ///   都看不见接收者，于是这一族**结构性打不中**而"0 处"的报告与"一条都没扫到"同形（⑥/⑬）——
    ///   改造前实测的出站 JSON 文本站点里正是这个形状居多。
    /// - 方向腿独有（两个方向）：① 链式写法里折叠与接收者隔着别的调用，相邻判据不成立；
    ///   ② 构造器式的多参数调用没有 `;`，窗口一路吞到下一个边界，把**下一行**的接收者和
    ///   **本行**的无关默认值配成一次折叠——那一处是假阳性，方向腿把它挡掉。
    #[test]
    fn the_two_fold_legs_catch_shapes_the_other_cannot() {
        // ① 相邻腿独有：跨行 `json!`。
        let multiline = "\
let text = serde_json::to_string(&json!({
    \"a\": a,
})).unwrap_or_default();
";
        assert_eq!(
            crate::common::fold_scan::sync_shape_hits_before_receiver(
                multiline,
                "serde_json::to_string(",
                FOLD_FORMS_REPLACED,
            )
            .len(),
            0,
            "正控：窗口腿在跨行构建下**必须**看不见（这条断言恒为 0 才说明相邻腿在承重）"
        );
        assert_eq!(
            crate::common::fold_scan::trailing_fold_after_receiver(
                multiline,
                "serde_json::to_string(",
                FOLD_FORMS_REPLACED,
            )
            .len(),
            1,
            "跨行 `json!` 的参数必须由相邻腿抓到"
        );
        assert_eq!(
            hits(multiline, Family::Fold).len(),
            1,
            "并集必须把这一处收进来（少了相邻腿，本仓最常见的写法整体不进面）"
        );

        // ② 方向腿独有之一：折叠与接收者之间隔着另一个调用。
        let chained = "let text = serde_json::to_string(&vo).map(|s| s).unwrap_or_default();\n";
        assert_eq!(
            crate::common::fold_scan::trailing_fold_after_receiver(
                chained,
                "serde_json::to_string(",
                FOLD_FORMS_REPLACED,
            )
            .len(),
            0,
            "正控：相邻判据在链式写法下**必须**不成立（否则方向腿就是装饰）"
        );
        assert_eq!(
            crate::common::fold_scan::sync_shape_hits_before_receiver(
                chained,
                "serde_json::to_string(",
                FOLD_FORMS_REPLACED,
            )
            .len(),
            1,
            "隔了别的调用的折叠必须由方向窗口抓到"
        );
        assert_eq!(
            hits(chained, Family::Fold).len(),
            1,
            "并集里这一支恰计一次（两腿不得把同一处算成两处缺陷）"
        );

        // ③ 方向腿独有之二：**假阳性**方向——构造器调用的参数跨行构建，窗口把下一行的
        // 接收者和本行的无关默认值配成一对。断面取 HEAD 的
        // `service::sys_flow_service.rs`（改造前实测 29 处之外的那第 30 处）的形状：
        // `weight: Set(... .unwrap_or(1))` 与本块的 `serde_json::to_string(spec.actions)`。
        let builder = "\
let am = task_model::ActiveModel {
    weight: Set(spec.weights.get(idx).copied().filter(|w| *w > 0).unwrap_or(1)),
    actions_json: Set(Some(serde_json::to_string(spec.actions).unwrap_or_else(|_| \"[]\".to_string()))),
};
";
        // 无方向的窗口尺（`sync_shape_hits`，它仍被另外五把锁共用，语义刻意不改，㉘）
        // 在这一块上会把两处都报出来——其中 `weight` 那一处**不是**序列化折叠。
        let undirected: usize = FOLD_RECEIVERS
            .iter()
            .map(|receiver| {
                crate::common::fold_scan::sync_shape_hits(builder, receiver, FOLD_FORMS_REPLACED)
                    .len()
            })
            .sum();
        assert_eq!(
            undirected, 2,
            "正控：无方向窗口必须在这一块上数到 2（其中一处是假阳性）——\
             它取到 1 就说明这块夹具不再构成方向腿的对照"
        );
        let found = hits(builder, Family::Fold);
        assert_eq!(
            found.len(),
            1,
            "方向腿挡掉的假阳性必须确实被挡掉（实得 {found:?}）"
        );
        assert_eq!(
            found[0].needle, ".unwrap_or_else(",
            "留下的必须是真的那一处（`to_string` 之后紧跟的折叠），实得 {:?}",
            found[0]
        );
        assert_eq!(
            found[0].line, 3,
            "留下的必须落在接收者那一行而不是 `weight` 那一行（行号归因也是判据的一部分，⑨）"
        );
    }

    /// 生产码采集面：两张形态表 × 两个接收者的折叠形态必须 **0 处**。
    #[test]
    fn production_code_has_no_untraced_json_text_fold() {
        let cfg = crate::common::prod_scan::Scan::default();
        let files = crate::common::prod_scan::prod_files(&cfg);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "JSON 文本通道的采集面");

        let mut found = Vec::new();
        for f in &files {
            for family in Family::ALL {
                for hit in hits(&f.text(), family) {
                    found.push(format!(
                        "{}:{}  [{}] {}",
                        f.rel,
                        hit.line,
                        family.label(),
                        hit.needle
                    ));
                }
            }
        }
        assert!(
            found.is_empty(),
            "出站 JSON 文本的折叠必须经 common::json_text（降级要留痕、脱敏不得交原文、\
             失败不得跳过对外可见的一步）：\n{}",
            found.join("\n")
        );
    }

    /// 接线反查：站点必须**真的**经这条通道，而不是"通道写好了、调用点各折各的"。
    ///
    /// 只判"生产码 0 处违规"的锁会在有人整段删除出口时保持绿（67(c)/㉔）。
    /// 下限取**关系**而不是记住的数字（72(a)）：站点只随新出站面增长，跌破只能说明接线被拆。
    /// **逐支**各有下限：只判总数的话，"整条 pretty 支没人用了"会被"to_json_text 又多两处"
    /// 顶掉——那正是这一族想抓的形状（一支通道被静默废弃）。
    ///
    /// 五个出口各有独立载体，所以五个下限互不顶班：`to_pretty_json_text` 只有报表快照两处，
    /// `to_pretty_json_text_opt` 只有录制导出件一处——**这两支的下限就取实测值**，
    /// 因为它们的"存在的理由"就是那一个真实场景，那一处被拆掉时这支通道整个变成死代码，
    /// 而判据必须在那一刻红（另外三支留余量：它们随新出站面增长，取实测值会让"顺手加一处"
    /// 变成红，结局是被人放宽）。
    #[test]
    fn every_json_text_site_goes_through_the_channel() {
        let cfg = crate::common::prod_scan::Scan {
            exclude: &["src/common/json_text.rs"],
            ..Default::default()
        };
        let files = crate::common::prod_scan::prod_files(&cfg);
        crate::common::prod_scan::require_volume(&files, 300, 40_000, "JSON 文本通道的接线面");

        // 五支公有函数名两两互不为子串（`to_json_text(` 不是 `to_json_text_opt(` 的子串，
        // `to_pretty_json_text(` 也不含 `to_json_text(`），所以按"包含"归类不会有歧义；
        // 下面那条 `no_overlapping_needles` 断言把这件事签成运行期判据，而不是靠我读名字。
        let forms = [
            ("json_text::to_json_text(", 4usize),
            ("json_text::to_pretty_json_text(", 2usize),
            ("json_text::to_json_text_opt(", 8usize),
            ("json_text::to_pretty_json_text_opt(", 1usize),
            ("json_text::to_masked_text(", 3usize),
        ];
        for (i, (a, _)) in forms.iter().enumerate() {
            for (j, (b, _)) in forms.iter().enumerate() {
                assert!(
                    i == j || !b.contains(a),
                    " needle 重叠：`{b}` 包含 `{a}` ⇒ 一行调用会把两支都算数，逐支下限失去意义"
                );
            }
        }

        let mut counts = [0usize; 5];
        let mut unnamed = Vec::new();
        for f in &files {
            for (index, line) in f.lines.iter().enumerate() {
                let mut matched = false;
                for (slot, (form, _)) in forms.iter().enumerate() {
                    if line.contains(form) {
                        counts[slot] += 1;
                        matched = true;
                    }
                }
                if !matched {
                    continue;
                }
                // 站点参数必须可归因：占位串把归因又折成"某个站点"，WARN 出来了但说不出
                // 是哪一次操作（㉘ 附 (f)）。
                if line.contains("\"unknown\"") || line.contains(", \"\"") {
                    unnamed.push(format!("{}:{}", f.rel, index + 1));
                }
            }
        }
        for (slot, (form, floor)) in forms.iter().enumerate() {
            assert!(
                counts[slot] >= *floor,
                "出站 JSON 文本站点 `{form}` 必须经唯一通道（实测 {} 处，下限 {floor}）⇒ \
                 数量跌破下限说明这一支接线被拆回各文件自折，而不是本仓少了出站面",
                counts[slot]
            );
        }
        assert!(
            unnamed.is_empty(),
            "以下站点的 `site` 实参是占位串，归不了因：{}",
            unnamed.join("；")
        );
    }
}
