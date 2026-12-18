// stepby-axum/src/middleware/response_cache.rs
//
// P3-6：HTTP 响应缓存层
//
// 设计口径（仅对「幂等只读 GET + 白名单」的接口做缓存）：
// - 只缓存 GET 请求，POST/PUT/DELETE 一律不缓存、不读缓存（避免写透污染）。
// - 只缓存白名单中的「静态元数据」接口（字典下拉、字典按类型、参数按 key）。
//   白名单不包含任何带当前用户身份差异的接口（如 /system/user/list、
//   /system/menu/list 等），避免缓存污染登录态、权限判断与个人数据泄漏。
// - 缓存 key = "GET <path>?<query>#tid=<tid>"，TTL 默认 60s（可配置），进程内 moka 缓存。
//   多租户（§27.8）：白名单中的字典类型下拉内容随租户域变化（本租户自建类型 + 平台类型），
//   故 key 必须携带租户 ID，杜绝跨租户共享缓存导致的数据串读。
//   b243：key 同时携带 query string——当前白名单唯一端点（optionselect）无查询参数，
//   带上 query 行为完全等价（空 query 退化为原形状）；但它从结构上堵住"未来误把带参
//   GET 端点加进白名单后，pageNum=1 与 pageNum=2 共用同一 key 串数据"的隐患。
//   键不含身份信息与 Authorization（这些 header 不入 key），仍只服务已登录用户。
//
// 挂载位置与安全说明：
// - 作为 protected 路由栈中 auth_middleware 之后、rate_limit 之前的 route_layer（最外层之一）。
//   白名单接口为登录后可见的只读元数据，且 key 已按租户隔离，故位于鉴权之后复用安全：
//   首个请求仍需通过 auth+permission 校验并触发真实 DB 查询，之后相同 path+tid 的 GET 命中缓存
//   直接返回，既不重复鉴权也不重复查库，仅服务已登录用户（杜绝未登录可访问的疑虑）。
// - 位于压缩层（CompressionLayer，全局最外层）之内：缓存的是解压后的原始响应体，
//   压缩层对命中/未命中响应一视同仁地统一压缩，不产生 Content-Encoding 与缓存体不一致的问题。

use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use moka::future::Cache;

use crate::common::error::{AppError, ServiceError};
use crate::jwt::claims::Claims;

/// 缓存默认 TTL（60s）
const DEFAULT_TTL_SECS: u64 = 60;

/// 单条缓存响应体的体积上限（1MB）
///
/// 超出上限不缓存、放行原逻辑，避免把超大/流式响应（如导出文件）塞进内存。
const MAX_CACHED_BODY_BYTES: usize = 1024 * 1024;

/// 缓存最大条目数（防止极端情况内存膨胀；每条 ≤1MB，理论最多 ~128MB 上限）
const MAX_CACHE_ENTRIES: u64 = 128;

/// 响应缓存白名单（幂等只读 GET 的纯静态元数据接口）
///
/// 设计约束：白名单只放「内容会被写操作改变，但写路径已配对调用
/// [`ResponseCache::invalidate_all`] 做本进程显式失效（b304c）+ 多实例其它节点按
/// TTL 自愈」的接口。曾因"改删后再查命中旧缓存"暴露过脏读的 `dict/data/type/*`、
/// `configKey/*` 一律不在白名单（它们的写路径没有本层失效，属可变资源）。
const WHITELIST: &[&str] = &[
    // 字典类型下拉（全量静态下拉，登录后任意用户可见，内容与用户无关；
    // 字典类型变更低频：本进程写路径 add/edit/remove 成功后显式失效（b304c），
    // 其它节点按 TTL 60s 自愈）
    "/system/dict/type/optionselect",
];

/// 缓存的响应体快照
///
/// 存 body + Content-Type，返回时重建 HeaderMap，避免丢失响应类型。
#[derive(Clone)]
struct CachedResponse {
    body: Vec<u8>,
    content_type: Option<HeaderValue>,
}

/// 响应缓存句柄（Clone 廉拷贝，随 from_fn_with_state 注入中间件）
#[derive(Clone)]
pub struct ResponseCache {
    inner: Cache<String, CachedResponse>,
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_TTL_SECS))
    }
}

impl ResponseCache {
    /// 以指定 TTL 构造响应缓存（route_layer 挂载处可自行配置）
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Cache::builder()
                .time_to_live(ttl)
                .max_capacity(MAX_CACHE_ENTRIES)
                .build(),
        }
    }

    /// 判断请求 path 是否命中白名单（`{...}` 段通配）
    fn is_whitelisted(&self, path: &str) -> bool {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        WHITELIST.iter().any(|pat| {
            let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
            if pat_segs.len() != segs.len() {
                return false;
            }
            pat_segs
                .iter()
                .zip(&segs)
                .all(|(p, s)| p.starts_with('{') || p == s)
        })
    }

    /// 全量失效进程内响应缓存（b304c：写路径 → 主动失效）。
    ///
    /// 白名单端点（字典类型下拉 `optionselect`）的内容会被字典类型的增/改/删改变——
    /// 此前该层"不做写操作失效"，管理页刚加的字典类型最长 60s 在下拉里看不见
    /// （TTL 自愈），本进程内改用显式失效把这一窗口收敛到 0。
    /// 多实例部署时**其它节点**仍按 TTL 自愈（进程内缓存不跨节点，属本层既有边界）。
    ///
    /// 消费方（同一事实源约束，改动须同步）：
    /// - 字典类型写路径 `sys_dict_handler.rs` 的 add/edit/remove 三处成功分支；
    /// - 备份恢复收尾 `sys_backup_handler.rs::restore`（恢复可能整体替换字典类型表，
    ///   与限流 local_cache 的 P0-H2 同款形状）——由
    ///   `the_restore_post_action_lock` 形状锁钉住，摘掉即红。
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }
}

/// 构造缓存键的**单一事实源**（b243）：`METHOD path[?query]#tid=N`。
///
/// 空 query 退化为旧形状 `METHOD path#tid=N`（当前白名单端点即此形态，完全兼容）；
/// 非空 query 追加 `?query` 让不同参数的响应各占一条缓存，杜绝跨请求串数据。
fn cache_key(method: &Method, path: &str, query: &str, tid: i64) -> String {
    if query.is_empty() {
        format!("{method} {path}#tid={tid}")
    } else {
        format!("{method} {path}?{query}#tid={tid}")
    }
}

/// 全量读取下游响应体。
///
/// 读体失败（下游流中断 / 应用层包装故障）必须**响亮失败**：原实现
/// `to_bytes(body, usize::MAX).await.unwrap_or_default()` 会把这个失败折成
/// 空字节，于是客户端收到 **200 + 空响应体**，而且这份空 200 还会被写进缓存
/// 供后续请求复用 60s——一次流故障被固化成"元数据为空"的界面事实。
async fn read_full_body(body: Body) -> Result<Vec<u8>, ServiceError> {
    match to_bytes(body, usize::MAX).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        Err(e) => {
            // 只记错误类型与描述，不带请求体/路径（C.9：结构化日志不泄漏业务数据）
            tracing::warn!(error = %e, "响应缓存：读取下游响应体失败，本次按 500 返回且不入缓存");
            Err(ServiceError::internal(&crate::tr!("error.common.internal")))
        }
    }
}

/// 从请求里取**租户域**，并把「平台域」与「证不了归属」分成两个事实。
///
/// `Some(0)` 与 `None` 语义相反：前者是 Claims 里真实写着 `tenant_id = 0`（平台域——
/// 平台租户的自建类型集合正是这一档的正确答案），后者是**这一层没能证明这次请求属于谁**。
/// 原实现 `.map(|c| c.tid).unwrap_or(0)` 把两者折叠，于是缺 Claims 的租户请求会把自己的
/// 下拉写进 `tid=0` 这个"平台域"键，随后任何租户读同一个键 ⇒ **跨租户串读**
/// （白名单里的 `optionselect` 内容 = 本租户自建类型 + 平台类型，§27.8 把 tid 放进 key
/// 为的正是挡住这一条）。归属证不了时的正确结局是**整条缓存通道不走**（读写都跳过），
/// 而不是替请求猜一个域——猜错的成本是一份能对外复用 60s 的他租数据。
fn tenant_scope_of(req: &axum::extract::Request) -> Option<i64> {
    req.extensions().get::<Claims>().map(|c| c.tid)
}

/// 响应缓存中间件
///
/// - 非 GET 或未命中白名单 → 直接放行（不读缓存、不写缓存）。
/// - 命中白名单但未读到租户域 → 放行且不读不写缓存（见 `tenant_scope_of`）。
/// - 命中白名单且缓存命中 → 直接返回缓存体（含 Content-Type/Content-Length）。
/// - 命中白名单但未命中 → 放行下游；下游为 2xx 成功时按 body 存缓存，否则不缓存。
pub async fn response_cache_middleware(
    State(cache): State<ResponseCache>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let _trace_stage = crate::observability::trace::stage("response_cache");
    let method = req.method().clone();
    // b478：**必须先归一化同源部署前缀**，理由与 request_timeout 同款。
    // 本层挂在 `route_layer`（nest 内层），正常路径下 `uri().path()` 已被 StripPrefix
    // 剥过前缀；但这一层的判据是"白名单精确段比较"，任何形态差异（含未来若有
    // 中间件在 nest 之外读同一份 path）都会让它**静默失效**——白名单永不命中，
    // 缓存层等于关闭，而没有任何日志说它关了。
    // 归一化是幂等的：已剥前缀的路径原样返回，不改变现有行为。
    let path = crate::middleware::normalize_api_prefix(req.uri().path()).to_string();
    // b243：query 在 key 构造前取出（`next.run(req)` 之后 req 被 move，取不到）。
    // 与租户判定同属"构造 key 之前必须完成的取值"。
    let query = req.uri().query().unwrap_or("").to_string();

    // 仅缓存幂等只读 GET 且命中白名单的请求
    if method != Method::GET || !cache.is_whitelisted(&path) {
        return next.run(req).await;
    }

    // 多租户（§27.8）：key 必须携带租户 ID，否则本租户自建字典类型会被跨租户共享缓存串读。
    // 本中间件位于 auth_middleware 之后，Claims 已注入 extensions；**读不到归属时整条
    // 缓存通道不走**（见 `tenant_scope_of`），并留一条 WARN：走到这里说明层序变了或
    // Claims 没注入，属结构缺陷而非运行时噪声，必须让运维看得见而不是静默降级。
    let Some(tid) = tenant_scope_of(&req) else {
        tracing::warn!(path = %path, "响应缓存：请求里没有 Claims，无法证明租户域 ⇒ 本次跳过缓存读写");
        return next.run(req).await;
    };
    // b243：键构造走单一事实源（含 query 维度，语义见 cache_key 文档）。
    let key = cache_key(&method, &path, &query, tid);

    // 1. 缓存命中：直接返回缓存体
    if let Some(cached) = cache.inner.get(&key).await {
        let body_len = cached.body.len();
        let mut resp = Response::new(Body::from(cached.body));
        if let Some(ct) = cached.content_type {
            resp.headers_mut().insert(header::CONTENT_TYPE, ct);
        }
        // 回填 Content-Length，避免与 body 实际长度不一致
        if let Ok(len) = HeaderValue::from_str(&body_len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, len);
        }
        return resp;
    }

    // 2. 未命中：放行下游，待真实计算完成后再决定是否入缓存
    let resp = next.run(req).await;
    if !resp.status().is_success() {
        // 非 2xx（如 401/403/404）不缓存，保持原始响应
        return resp;
    }

    let (parts, body) = resp.into_parts();
    // 全量读取响应体（白名单接口为静态 JSON，体积可控），再决定是否入缓存
    let bytes = match read_full_body(body).await {
        Ok(bytes) => bytes,
        // 读体失败不缓存、也不返回「空 200」：走统一错误契约（500 + body.code/msg），
        // 前端拿到的是可重试的失败，而不是一份看起来成功的空元数据。
        Err(e) => return AppError::from(e).into_response(),
    };
    let content_type = parts.headers.get(header::CONTENT_TYPE).cloned();

    // 仅缓存未超体积上限的响应；超大/流式响应不入缓存但原样返回
    if bytes.len() <= MAX_CACHED_BODY_BYTES {
        cache
            .inner
            .insert(
                key,
                CachedResponse {
                    body: bytes.to_vec(),
                    content_type,
                },
            )
            .await;
    }

    // 用相同 parts + 已收集的 body 重建响应（保留状态码、其他响应头）
    Response::from_parts(parts, Body::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whitelist_exact_match() {
        let cache = ResponseCache::default();
        assert!(cache.is_whitelisted("/system/dict/type/optionselect"));
        // 白名单已被收紧（仅保留纯静态下拉），可变资源接口不应命中缓存
        // （样本取**在册真旋钮** sys.index.sideTheme：拿一个已退役、库里根本没有行的键
        //   当样本，测的是空气——URL 形状相同但那条请求永远不会再发生）
        assert!(!cache.is_whitelisted("/system/config/configKey/sys.index.sideTheme"));
        assert!(!cache.is_whitelisted("/system/dict/data/type/sys_user_sex"));
    }

    #[test]
    fn test_whitelist_wildcard_match() {
        // 白名单不再含通配段：`{dictType}`/`{configKey}` 类可变资源已移出缓存
        let cache = ResponseCache::default();
        assert!(cache.is_whitelisted("/system/dict/type/optionselect"));
        assert!(!cache.is_whitelisted("/system/dict/data/type/it_type_abc"));
        assert!(!cache.is_whitelisted("/system/config/configKey/it.test.configKey"));
    }

    #[test]
    fn test_whitelist_rejects_segment_mismatch() {
        let cache = ResponseCache::default();
        // 段数不同不匹配
        assert!(!cache.is_whitelisted("/system/dict/type"));
        // 多余层级不匹配
        assert!(!cache.is_whitelisted("/system/dict/type/optionselect/extra"));
        // 非白名单路径不匹配
        assert!(!cache.is_whitelisted("/system/user/list"));
        assert!(!cache.is_whitelisted("/system/menu/list"));
        assert!(!cache.is_whitelisted("/system/dict/type/list"));
        assert!(!cache.is_whitelisted("/system/dict/data/type/sys_user_sex"));
    }

    // ============ b142 项 2：读体失败不得折成「200 + 空响应体」 ============

    #[tokio::test]
    async fn read_full_body_returns_bytes_on_success() {
        let body = Body::from("{\"code\":200}");
        let bytes = read_full_body(body).await.expect("正常响应体必须读到");
        assert_eq!(bytes, b"{\"code\":200}");
    }

    /// 缺陷形状：下游响应流在下发途中报错。原实现 `unwrap_or_default()` 会返回
    /// 一份空 200（且写进缓存 60s）；现在必须是 500 —— 前端可重试，而不是读到
    /// "字典下拉为空"这种看起来成功的元数据。
    #[tokio::test]
    async fn read_full_body_fails_loudly_when_stream_errors() {
        let stream = futures::stream::once(async {
            Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other("upstream body broke"))
        });
        let err = read_full_body(Body::from_stream(stream))
            .await
            .expect_err("读体失败必须上抛，不得折成空字节");
        assert_eq!(err.code, 500, "必须走统一错误契约的 500");
        assert!(!err.message.is_empty(), "错误文案不得为空");
    }

    const SOURCE: &str = include_str!("response_cache.rs");

    /// 花括号配平截取函数体（b304c 泛化： SOURCE 之外的文件也要能提取——
    /// 写路径配对失效扫描锁需要读 sys_dict_handler.rs 的三个 handler 函数体）。
    fn fn_body(src: &str, name: &str) -> String {
        let marker = format!("fn {name}");
        let start = src
            .find(&marker)
            .unwrap_or_else(|| panic!("找不到函数 {name}（改名后本锁必须同步）"));
        let open = src[start..]
            .find('{')
            .map(|i| start + i)
            .expect("函数签名后必须有花括号");
        let mut depth = 0usize;
        for (i, ch) in src[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return src[open..=open + i].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("函数 {name} 花括号不配平");
    }

    fn function_body(name: &str) -> String {
        fn_body(SOURCE, name)
    }

    /// 共用尺（b149 项 27 并轨）：本仓这一族此前有三份互不相等的私有谓词，
    /// 方向取**最严的并集**；下面那条测试保留本地 `unwrap_or_default()` clause，
    /// 因为"换成共用尺"不得顺手放松任何一支既有锁（b87 §6 同一条纪律）。
    fn fold_hits(body: &str) -> Vec<crate::common::fold_scan::FoldHazard> {
        crate::common::fold_scan::folds_errors_into_defaults(body)
    }

    #[test]
    fn body_read_errors_are_never_folded_into_an_empty_cache_entry() {
        let middleware = function_body("response_cache_middleware");
        assert!(
            middleware.contains("read_full_body(body).await"),
            "中间件必须经 read_full_body 读体（否则读体失败会再次被就地折叠）"
        );
        assert!(
            middleware.contains("AppError::from(e).into_response()"),
            "读体失败必须转成统一错误响应，而不是返回下游的半截响应"
        );
        assert!(
            !middleware.contains("unwrap_or_default()"),
            "`unwrap_or_default()` 会把读体失败折成空字节 ⇒ 200 + 空体被缓存"
        );
        assert!(
            fold_hits(&middleware).is_empty(),
            "共用尺在中间件里看到折叠：{:?}",
            fold_hits(&middleware)
        );
        let reader = function_body("read_full_body");
        assert!(
            !reader.contains("unwrap_or_default()"),
            "read_full_body 自己不得把失败折成成功"
        );
        assert!(
            fold_hits(&reader).is_empty(),
            "共用尺在读体函数里看到折叠：{:?}",
            fold_hits(&reader)
        );
        assert!(
            reader.contains("Err(ServiceError::internal"),
            "read_full_body 必须返回 Err（否则调用方无从区分成败）"
        );
    }

    /// 判据活性：原实现的形状必须被同一谓词抓到
    #[test]
    fn empty_cache_fold_detector_is_falsifiable() {
        let original_shape = r#"
            let (parts, body) = resp.into_parts();
            let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
            Response::from_parts(parts, Body::from(bytes))
        "#;
        assert!(original_shape.contains("unwrap_or_default()"));
        assert!(!original_shape.contains("read_full_body(body).await"));
        // 并且共用尺也必须抓到它（这条把"文本里含有那个词"升级成"这一型会被判红"）
        assert_eq!(
            fold_hits(original_shape).len(),
            1,
            "HEAD 的读体折叠必须被共用尺抓到"
        );
    }

    /// 共用尺那一支在本文件也必须**独立承重**：`unwrap_or(None)` 这一型不在
    /// 上面那条本地 `unwrap_or_default()` clause 的视野里，只有并集才看得见
    /// （b149 项 27；方向取并集，摘掉本地 clause 等于放松既有那把锁）。
    #[test]
    fn shared_fold_strictness_is_load_bearing_in_cache_read() {
        let blind_to_local_clause =
            "let hit: Option<String> = store.get(&cache_key).await.unwrap_or(None);\n";
        assert!(
            !blind_to_local_clause.contains("unwrap_or_default()"),
            "夹具必须落在本地 clause 的盲区里，否则证明不了新腿"
        );
        assert_eq!(fold_hits(blind_to_local_clause).len(), 1);
        // 正控：读体成功、失败上抛的形状不得被抓
        assert!(
            fold_hits("let bytes = read_full_body(body).await?;\nnext.run(req).await?\n")
                .is_empty()
        );
    }

    // ============ b157 项 2：读不到 Claims 不得折成「平台域（0）」 ============

    /// 只填判据需要的字段，其余取编译期合法的占位值。
    ///
    /// 为什么不在这里造一份"完整 Claims"：本锁判的是 **tid 的三种读法**，
    /// 与签名、过期时间无关；把八个字段都写全反而会让"Claims 结构变了"这件事
    /// 以编译错误的形式出现在一条缓存锁上（影响面归错地方）。
    fn sample_claims(tid: i64) -> Claims {
        Claims {
            sub: "1".into(),
            username: "it".into(),
            exp: 0,
            iat: 0,
            iss: "it".into(),
            aud: "it".into(),
            jti: "it".into(),
            pwd_ver: 0,
            pat_scopes: None,
            tid,
        }
    }

    /// b304c：`invalidate_all` 必须真实清空缓存条目（行为锁）。
    ///
    /// 白名单写路径配对失效的前提是"失效调用真的有效"——往缓存里放一条再全量失效，
    /// 条目必须读不到（否则写路径的失效调用就是打在空气上的安慰剂）。
    #[tokio::test]
    async fn invalidate_all_evicts_cached_entries() {
        let cache = ResponseCache::default();
        let key = "GET /system/dict/type/optionselect#tid=0".to_string();
        cache
            .inner
            .insert(
                key.clone(),
                CachedResponse {
                    body: b"{\"code\":200}".to_vec(),
                    content_type: None,
                },
            )
            .await;
        assert!(
            cache.inner.get(&key).await.is_some(),
            "前置：条目必须真实在缓存中（否则本测试测的是空气）"
        );
        cache.invalidate_all();
        assert!(
            cache.inner.get(&key).await.is_none(),
            "失效后条目必须读不到——写路径的失效调用不得是安慰剂"
        );
    }

    /// b304c：字典类型三处写路径必须与失效**配对**（结构锁，跨文件扫描）。
    ///
    /// `invalidate_all` 是行为锁（上一条）；本锁钉的是**调用面**：add/edit/remove 三个
    /// handler 的函数体必须各含一次失效调用——新增写入口（或漏掉其中一处）都会让
    /// "刚改完下拉 60s 旧值"从个别页面复发为部分页面常态。
    /// 判据在 `masked_body_source`（注释/字符串掩码）之后提取：**注释里写这句话不算数**
    ///（b304c 变异实证：注释掉调用行后裸 contains 仍绿，端到端用例才把它抓回来——
    /// 形状锁自身必须先免疫这一型）。
    #[test]
    fn dict_type_write_paths_invalidate_response_cache() {
        use crate::common::prod_scan::masked_body_source;
        const HANDLER: &str = include_str!("../handler/sys_dict_handler.rs");
        for name in ["dict_type_add", "dict_type_edit", "dict_type_remove"] {
            let body = masked_body_source(&fn_body(HANDLER, name));
            assert!(
                body.contains("response_cache.invalidate_all()"),
                "{name} 成功分支缺少响应缓存失效调用——写后下拉最长 60s 旧值（b304c 回归；注释不算数）"
            );
        }
        // 反证（锁自身免疫性）：调用行被注释掉的形状不得骗过本锁——
        // b304c 变异实证裸 contains 会被注释行骗绿，掩码是本锁承重的必要条件
        let commented_shape =
            "async fn dict_type_add() {\n    // state.response_cache.invalidate_all();\n}";
        assert!(
            !masked_body_source(commented_shape).contains("response_cache.invalidate_all()"),
            "掩码必须把注释行抹掉（否则注释能骗过本锁，结构锁退化为装饰）"
        );
    }

    /// `Some(0)`（平台域）与 `None`（**证不了归属**）必须是两个事实。
    #[test]
    fn tenant_scope_separates_platform_domain_from_unknown() {
        let bare = axum::extract::Request::new(Body::empty());
        assert_eq!(
            tenant_scope_of(&bare),
            None,
            "没有 Claims 时必须读出 None ⇒ 调用方据此跳过缓存（原实现折成 0 就是这一条的回归）"
        );
        let mut platform = axum::extract::Request::new(Body::empty());
        platform.extensions_mut().insert(sample_claims(0));
        assert_eq!(
            tenant_scope_of(&platform),
            Some(0),
            "平台域是**读出来的事实**，不是缺省值——它与 None 走不同分支"
        );
        let mut other = axum::extract::Request::new(Body::empty());
        other.extensions_mut().insert(sample_claims(7));
        assert_eq!(tenant_scope_of(&other), Some(7), "租户域必须原样带出");
        // 三个读数不得有两个同形（None 与 Some(0) 折叠正是本批的缺陷形状）
        assert_ne!(
            tenant_scope_of(&bare),
            tenant_scope_of(&platform),
            "「没有 Claims」与「Claims 写着 tid=0」必须可区分"
        );
    }

    /// b243：缓存键必须纳入 query string（结构锁）。
    ///
    /// 当前白名单唯一端点无查询参数，把 query 放进键行为完全等价；但省掉 query 会留下
    /// 一个结构性开口——未来任何带参 GET 端点被加进白名单，`pageNum=1` 与 `pageNum=2`
    /// 就会共用同一 key 串数据。这里在**代码结构**上钉住两件事：
    /// ① `req.uri().query()` 的取值必须存在且排在 `next.run(req)` 之前（req 被 move 后取不到）；
    /// ② `let key = …` 的构造视图里必须出现 query 变量（两个分支至少一个用到）。
    /// 任一支被删（退回只按 path 缓存）即红——与 b241/b242 门禁"结构锁"同一纪律。
    #[test]
    fn cache_key_includes_query_before_req_is_moved() {
        use crate::common::prod_scan::masked_body_source;
        let view = masked_body_source(&function_body("response_cache_middleware"));
        let at_query = view
            .find("uri()")
            .and_then(|p| view[p..].find("query()").map(|q| p + q))
            .or_else(|| view.find("query()"))
            .expect("中间件必须经 req.uri().query() 取 query（缺了就退回只按 path 缓存）");
        let at_next = view
            .find("next.run(req)")
            .expect("找不到下游调用点 ⇒ 判据输入已坏，不得据此判通过");
        assert!(
            at_query < at_next,
            "query 取值必须排在 next.run(req) 之前：req 在下游调用处被 move，之后再取不到 query"
        );
        let at_key = view
            .find("let key =")
            .expect("找不到 key 构造点 ⇒ 判据输入已坏");
        let key_view = &view[at_key..];
        assert!(
            key_view.contains("cache_key(") && key_view.contains("query"),
            "缓存键必须委托单一事实源 cache_key 且传入 query，否则带参端点会跨请求串数据：{key_view:.80}"
        );
    }

    /// 单一事实源的**值级**测试（可证伪）：不同 query 出不同键；空 query 与旧形状逐字符相同
    /// （保证当前白名单端点的缓存行为完全不变）；租户 ID 仍是隔离维度；不同方法不串。
    #[test]
    fn cache_key_separates_query_tenant_and_method() {
        let p = "/system/dict/type/optionselect";
        // 空 query 退化为旧形状——当前白名单端点的行为零变化
        assert_eq!(
            cache_key(&Method::GET, p, "", 0),
            format!("GET {p}#tid=0"),
            "空 query 必须与 b242 及以前的键逐字符相同（兼容性）"
        );
        // 不同 query 必须不同键
        let a = cache_key(&Method::GET, "/x/list", "pageNum=1", 0);
        let b = cache_key(&Method::GET, "/x/list", "pageNum=2", 0);
        assert_ne!(a, b, "不同查询参数不得共用缓存键（否则分页串数据）");
        assert!(a.contains("?pageNum=1"), "非空 query 必须进键：{a}");
        // 租户维度仍隔离（同 query 不同 tid 不同键）
        assert_ne!(
            cache_key(&Method::GET, "/x/list", "q=1", 7),
            cache_key(&Method::GET, "/x/list", "q=1", 8),
            "query 相同但租户不同仍须分键"
        );
        // 方法维度仍隔离
        assert_ne!(
            cache_key(&Method::GET, "/x", "q=1", 0),
            cache_key(&Method::POST, "/x", "q=1", 0)
        );
    }

    /// 中间件里那一步的**顺序**也是判据：跳过缓存必须排在构造 key 之前。
    ///
    /// 只判"没有 `unwrap_or(0)`"不够——把猜测挪到别处（`unwrap_or_else(|| 0)`、
    /// `tid.unwrap_or_default()`）照样是同一个缺陷；所以三条腿分别钉：
    /// ① Claims 只在 `tenant_scope_of` 一处被读（第二处来路 = 两份实现必漂）；
    /// ② 中间件体内不得出现任何"取不到就当 0"的形态；
    /// ③ `tenant_scope_of` 的调用与提前返回必须**先于** `let key =`——顺序反了
    ///    等于仍然拿猜出来的域去构造 key（AGENTS ⑨「闸的顺序也是判据」在此的形态：
    ///    这条早退就是那道闸）。
    #[test]
    fn missing_claims_bails_out_before_any_cache_key_is_built() {
        use crate::common::prod_scan::masked_body_source;
        let middleware = masked_body_source(&function_body("response_cache_middleware"));
        // ① Claims 的唯一读取点
        assert!(
            !middleware.contains("get::<Claims>()"),
            "中间件体内不得再出现第二处 Claims 读取（归属判定只允许住在一个函数里）"
        );
        let scope = masked_body_source(&function_body("tenant_scope_of"));
        assert!(
            scope.contains("get::<Claims>()"),
            "`tenant_scope_of` 必须真的是 Claims 的读取点（改名/搬走后本锁不得静默放行）"
        );
        // ② 无"取不到就当 0"
        for banned in [
            "unwrap_or(0)",
            "unwrap_or_else(|| 0)",
            "unwrap_or_default()",
            "tid.unwrap",
        ] {
            assert!(
                !middleware.contains(banned),
                "租户域不得有「取不到就当 0」的来路：`{banned}` 仍在中间件里 ⇒ 缺 Claims 的租户会共用平台域缓存"
            );
        }
        // ③ 早退排在构造 key 之前
        let at_scope = middleware
            .find("tenant_scope_of(&req)")
            .expect("中间件必须经 tenant_scope_of 取归属（没有这一句 = 归属判定没接线）");
        let at_key = middleware
            .find("let key =")
            .expect("找不到 key 构造点 ⇒ 判据的输入已坏，不得据此判通过");
        assert!(
            at_scope < at_key,
            "归属判定必须排在 key 构造之前（否则缺 Claims 时仍会用猜出来的域写入缓存）"
        );
        let bail = middleware[at_scope..at_key]
            .find("return next.run(req).await")
            .expect("归属取不到时必须直接放行下游（跳过缓存读写），而不是继续往下构造 key");
        assert!(
            !middleware[at_scope..at_scope + bail].contains("cache.inner.get"),
            "跳过缓存意味着**读**也不能发生：早退之前不得触碰缓存"
        );
    }

    /// 活性反证：HEAD 的形状必须被上面那把尺抓到，否则那条断言是恒真的装饰
    /// （AGENTS ⑥：反脆弱用例必须配一条期望成功的正控，反之亦然）。
    #[test]
    fn platform_domain_fold_detector_is_falsifiable() {
        let head_shape = "let tid = req.extensions().get::<Claims>().map(|c| c.tid).unwrap_or(0);\n\
                          let key = format!(\"{} {}#tid={}\", method, path, tid);\n";
        let masked = crate::common::prod_scan::masked_body_source(head_shape);
        assert!(
            masked.contains("get::<Claims>()"),
            "夹具必须落在①那条腿的视野里（掩码不得把代码折没）"
        );
        assert!(
            masked.contains("unwrap_or(0)"),
            "夹具必须落在②那条腿的视野里"
        );
        assert!(
            !masked.contains("tenant_scope_of(&req)"),
            "夹具也不得满足③——旧形状三点全违，才能证明新锁不是换个写法绕过去"
        );
        // 正控：修复后的形状必须**不**被②抓到
        let fixed = crate::common::prod_scan::masked_body_source(
            "let Some(tid) = tenant_scope_of(&req) else {\n    return next.run(req).await;\n};\n\
             let key = format!(\"{} {}#tid={}\", method, path, tid);\n",
        );
        assert!(
            !fixed.contains("unwrap_or(0)") && !fixed.contains("get::<Claims>()"),
            "合规夹具不得被判红（否则这条锁会每轮噪声）"
        );
    }
}
