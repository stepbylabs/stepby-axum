//! 账号锁定计数（失败计数键 / 读取口径 / 清零）的**单一事实源**（b416）。
//!
//! # 为什么必须收在一处
//!
//! 键的派生曾经有两份实现：`auth_service::login_fail_key`（`trim + 小写折叠`）与
//! 「解锁用户」handler 里的 `format!("login_fail:{}", 路径参数)`。同一个逻辑键被
//! 派生成两个不同字符串，后果是**解锁接口返回成功、账号仍然锁定**：
//!
//! - 计数由登录链写在 `login_fail:admin`（归一化后）；
//! - 管理员在登录日志里看到一个变体写法（MySQL 默认 `*_ci` 排序规则下 `Admin`
//!   与 `admin` 解析到同一账号，日志行保留用户输入的原始大小写），点「解锁」；
//! - handler 去删 `login_fail:Admin`（不存在）⇒ 200「解锁成功」、DB 里的失败日志
//!   被删掉、**锁定计数纹丝不动**；
//! - 用户下一次登录仍然 429。真机复现见 `docs/optimization/quality-batch-416-*.md`。
//!
//! 这正是 b348 在登录链内部收敛过的同一缺陷形态（"同一判据两份副本 ⇒ 两个严格度"），
//! 但收敛只覆盖了登录链的四处，解锁口是**第五处**、当时没有被检索到。因此本轮把键
//! 派生整个搬出 `auth_service`，任何调用方（登录、TOTP、解锁、口令重置）都不得再自己
//! `format!`。
//!
//! # 三个职责
//!
//! 1. 键派生：[`login_fail_key`]（按归一化用户名）、[`user_fail_key`]（按 user_id）；
//! 2. 计数读取：[`fail_count_from_store`]（畸形/负值 ⇒ 按已锁定，fail-closed）；
//! 3. 账号维度清零：[`clear_account_lockouts`]（密码锁定 + 登录 TOTP 锁定两族）。

use super::{SharedStore, StoreError};

/// 登录密码失败计数前缀（按归一化用户名分键）。
pub const LOGIN_FAIL_PREFIX: &str = "login_fail";

/// 口令失败次数上限（每账号，窗口 [`LOGIN_FAIL_TTL`]）。
///
/// b624：从 `auth_service` 迁入。登录、锁屏解锁、**个人改密**三条"证明旧口令"的链
/// 必须共用同一配额——否则改密口就是那条第 5 次尝试仍可无限试的旁路。
pub const MAX_LOGIN_FAIL_COUNT: i64 = 5;

/// 口令失败计数 TTL（秒，5 分钟固定窗口）。
pub const LOGIN_FAIL_TTL: i64 = 300;

/// 登录 TOTP 验证码失败计数前缀（同样按归一化用户名分键）。
///
/// 与密码锁定分开计数的理由：密码正确但 TOTP 连续错，说明第一因子已经失守，
/// 两条链的锁定窗口互不覆盖才能分别观测。
pub const TOTP_LOGIN_FAIL_PREFIX: &str = "totp:login_fail";

/// 自助**启用** TOTP 的验证码失败计数前缀（按 user_id 分键——调用者已登录）。
pub const TOTP_VERIFY_FAIL_PREFIX: &str = "totp:verify_fail";

/// 自助**关闭** TOTP 的失败计数前缀（按 user_id 分键）。
pub const TOTP_DISABLE_FAIL_PREFIX: &str = "totp:disable_fail";

/// 用户名类失败计数键的归一化（`trim` + 大小写折叠）——**唯一派生点**。
///
/// `find_active_by_user_name` 的大小写折叠交由 DB collation：MySQL 部署（config
/// 模板默认 `mysql://`）默认 `*_ci` 下 `Admin`/`ADMIN` 与 `admin` 命中同一行；
/// 失败计数键若用原始字符串分键，每个大小写变体各自享有独立的 5 次配额 ⇒ 账号
/// 锁定（登录密码与 TOTP 验证码同族）被变体爆破完全绕过。计数键是内部键，折叠
/// 无用户可见影响；SQLite（BINARY，大小写敏感）下变体本就查不到行，归一化无害。
///
/// **所有**读写该键的路径（登录校验、失败计数、成功后 DEL、管理员解锁、口令重置
/// 清零）必须共用本函数——少一处即留下一个"看起来成功、实际没生效"的分键面。
pub fn login_fail_key(prefix: &str, username: &str) -> String {
    format!("{}:{}", prefix, username.trim().to_lowercase())
}

/// 按用户主键分键的失败计数（TOTP 自助操作族）。
///
/// 与用户名族分开：自助操作时操作者已通过鉴权，`user_id` 是权威身份；把它折回
/// 用户名会重新引入"改用户名后计数丢失"的耦合。
pub fn user_fail_key(prefix: &str, user_id: i64) -> String {
    format!("{prefix}:{user_id}")
}

/// 读取失败计数（SharedStore 里以十进制字符串存）的**fail-closed**语义。
///
/// 三种结局各自有理由：
/// - 键不存在 ⇒ 0（首次失败，正常起点）；
/// - 可解析的非负数值 ⇒ 原值；
/// - **不可解析或为负 ⇒ 上限**：这两种值本服务从不写入，`0`/`None` 在这里恰是 fail-open
///   方向（等于"从未失败过"，只要把计数改成非数字就能重置锁定窗口），
///   所以一律按"已锁定"处理；键自身的 TTL 会让异常态自行收敛，不需要人工介入。
///
/// 返回 `(计数, 是否为异常值)`：第二个分量只用于让调用方留 WARN，不参与控制流。
///
/// b416：本函数从 `auth_service` 迁入并**扩到 TOTP 自助计数**。改造前那两处用
/// `.and_then(|v| v.parse().ok())`——畸形值退化成 `None` ⇒ 当作"从未失败"，与登录链
/// 的严格度相反（同一类键、同一威胁模型，两个口径）。
pub fn fail_count_from_store(raw: Option<String>, max: i64) -> (i64, bool) {
    match raw {
        None => (0, false),
        Some(s) => match s.trim().parse::<i64>() {
            Ok(n) if n >= 0 => (n, false),
            _ => (max, true),
        },
    }
}

/// 一个账号在**用户名维度**上的全部锁定计数键。
///
/// 顺序固定（密码在前、TOTP 在后），供清零与测试共用；新增用户名维度计数时必须
/// 加进本函数，否则「解锁」会重新变成半个动作。
pub fn account_lockout_keys(username: &str) -> [String; 2] {
    [
        login_fail_key(LOGIN_FAIL_PREFIX, username),
        login_fail_key(TOTP_LOGIN_FAIL_PREFIX, username),
    ]
}

/// 清零一个账号的全部锁定计数（密码 + 登录 TOTP 两族，单次 DEL）。
///
/// 调用点（b416）：
/// - 管理员「解锁用户」——界面承诺是"解锁用户"，只清密码一族会让被 TOTP 锁定的
///   账号**解锁后仍然登不进去**；
/// - 管理员「重置密码」——旧口令已被新口令替换，针对旧口令的锁定不再有任何意义，
///   残留只会让用户拿着新口令继续被 429。
///
/// 失败语义：调用方按 best-effort 处理（记 WARN），但**不得把失败说成成功**——
/// 解锁接口在清零失败时仍返回成功会让管理员以为已经放行（本函数的返回值为
/// `Result`，就是要求调用方至少留痕）。
pub async fn clear_account_lockouts(
    store: &dyn SharedStore,
    username: &str,
) -> Result<u64, StoreError> {
    let keys = account_lockout_keys(username);
    store.del(&keys).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 归一化：大小写与首尾空白折叠到同一条键（b348 的原始判据，随函数迁入）。
    #[test]
    fn login_fail_key_folds_case_and_whitespace() {
        let base = login_fail_key(LOGIN_FAIL_PREFIX, "admin");
        assert_eq!(login_fail_key(LOGIN_FAIL_PREFIX, "Admin"), base);
        assert_eq!(login_fail_key(LOGIN_FAIL_PREFIX, "ADMIN"), base);
        assert_eq!(login_fail_key(LOGIN_FAIL_PREFIX, "aDmIn "), base);
        assert_eq!(login_fail_key(LOGIN_FAIL_PREFIX, " admin"), base);
        // 两个前缀必须仍然分开：TOTP 锁定与密码锁定是两条链
        assert_eq!(
            login_fail_key(TOTP_LOGIN_FAIL_PREFIX, "Admin"),
            login_fail_key(TOTP_LOGIN_FAIL_PREFIX, "admin")
        );
        assert_ne!(base, login_fail_key(LOGIN_FAIL_PREFIX, "root"));
        assert_ne!(base, login_fail_key(TOTP_LOGIN_FAIL_PREFIX, "admin"));
    }

    /// 读取口径的五种结局（含 fail-closed 的两条）。
    #[test]
    fn fail_count_from_store_is_fail_closed() {
        let max = 5;
        assert_eq!(fail_count_from_store(None, max), (0, false));
        assert_eq!(fail_count_from_store(Some("3".into()), max), (3, false));
        assert_eq!(
            fail_count_from_store(Some(" 4\n".into()), max),
            (4, false),
            "容忍存储层带回来的首尾空白"
        );
        assert_eq!(
            fail_count_from_store(Some("not-a-number".into()), max),
            (max, true),
            "不可解析按已锁定，不得退化成 0（否则改值即可解锁）"
        );
        assert_eq!(
            fail_count_from_store(Some("-100".into()), max),
            (max, true),
            "负值同族"
        );
        assert_eq!(
            fail_count_from_store(Some("9".into()), max),
            (9, false),
            "超过上限按原值返回，由调用方比较"
        );
        assert_eq!(fail_count_from_store(Some(String::new()), max), (max, true));
    }

    /// 一个账号的锁定键必须**同时**覆盖密码与登录 TOTP 两族，且都走同一归一化。
    ///
    /// 反证：若 `account_lockout_keys` 退回只返回密码一族（b416 改造前的行为），
    /// 被 TOTP 锁定的账号在管理员点「解锁」后仍然登不进去——本断言当场变红。
    #[test]
    fn account_lockout_keys_cover_password_and_totp_with_one_normalization() {
        let keys = account_lockout_keys("  Admin ");
        assert_eq!(
            keys,
            [
                "login_fail:admin".to_string(),
                "totp:login_fail:admin".to_string()
            ]
        );
        assert_eq!(keys, account_lockout_keys("admin"));
        assert_eq!(keys, account_lockout_keys("ADMIN"));
    }

    /// 按 user_id 分键的族与用户名族不得互相命中（前缀不同即是隔离）。
    #[test]
    fn user_fail_key_is_separate_from_username_keys() {
        let uid_key = user_fail_key(TOTP_VERIFY_FAIL_PREFIX, 42);
        assert_eq!(uid_key, "totp:verify_fail:42");
        assert_ne!(uid_key, user_fail_key(TOTP_DISABLE_FAIL_PREFIX, 42));
        assert!(
            !account_lockout_keys("42").contains(&uid_key),
            "用户名族的清零不得误伤按 uid 分键的自助计数"
        );
    }
}
