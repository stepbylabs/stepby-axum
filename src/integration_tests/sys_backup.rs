//! 数据备份/恢复模块链路集成测试：
//! - 备份日志：分页列表 / 详情 / 创建手动备份 / 批量删除 / 空 id 参数校验
//! - 危险端点（下载 / 恢复）：仅测试参数校验与 404/400 分支，避免在测试库上执行真实恢复改写数据
//!
//! 说明：
//! - 种子无备份数据，初始列表为空。
//! - 创建备份需调用 sqlite3 CLI 子进程（本机缺失时记录 failed 日志并返回 500），
//!   测试对"成功/失败"两种结局均做确定性断言（成功或失败都会落一条日志）。
//! - 手动创建备份带 60s Redis 限流锁，60s 内二次创建必然返回 400（确定性）。
//! - 恢复是高危操作（会真实改写数据库），只对不存在的 backupId 断言 404，不触发真实恢复。

use super::TestContext;
use axum::http::{Method, StatusCode};

/// 备份创建是**进程级 1 许可**的资源闸（AGENTS A.2 的生产语义，不可为测试放宽）。
/// 本文件两条用例都要真跑 `POST /system/backup`：默认并行度下后者必然 429，
/// 前者的"恰好 1 条日志"断言随之变红。模块级互斥把**文件内的并发**收成串行，
/// 这是测试编排，不是给闸门开后门（跨文件仍由闸门本身的 fail-closed 裁决）。
static BACKUP_CREATE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 备份全链路：空列表 → 创建 → 列表 → 详情 → 限流 400 → 下载/恢复 404 → 删除 → 空 id 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_backup_chain() {
    let _serial = BACKUP_CREATE_TEST_LOCK.lock().await;
    let ctx = TestContext::new().await;

    // 1. 初始列表应为空（无种子备份数据）
    let v = ctx
        .get_json("/system/backup/list?pageNum=1&pageSize=10")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(rows.is_empty(), "初始不应有备份数据，实际: {v}");

    // 2. 创建手动备份（依赖 sqlite3 CLI，缺失时记录 failed 日志并返回 500，两种结局都允许）
    let (create_status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/backup", None))
        .await;
    let created_ok = create_status == StatusCode::OK;
    if created_ok {
        ctx.assert_ok(&v);
    }

    // 3. 列表应恰好 1 条 manual 备份（成功/失败都会落日志），状态与创建结果一致
    let v = ctx
        .get_json("/system/backup/list?pageNum=1&pageSize=10")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert_eq!(rows.len(), 1, "应恰好 1 条备份日志，实际: {v}");
    assert_eq!(
        rows[0]["backupType"], "manual",
        "备份类型应为 manual，实际: {v}"
    );
    assert_eq!(rows[0]["createBy"], "admin", "操作人应为 admin，实际: {v}");
    let backup_id = rows[0]["backupId"].as_i64().expect("backupId 应为数字");
    let row_status = rows[0]["status"]
        .as_str()
        .expect("备份日志应有 status")
        .to_string();
    assert_eq!(
        row_status == "success",
        created_ok,
        "备份日志状态应与创建结果一致，实际: {v}"
    );

    // 4. 详情
    let v = ctx.get_json(&format!("/system/backup/{}", backup_id)).await;
    assert_eq!(
        v["data"]["backupId"], backup_id,
        "备份详情 backupId 应匹配，实际: {v}"
    );

    // 5. 60s 内二次创建应被限流拒绝（400，确定性）
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/backup", None))
        .await;
    assert_ne!(v["code"], 200, "限流拒绝业务码不应为 200，实际: {v}");
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "二次创建应 400（限流），实际: {status}"
    );

    // 6. 下载已创建备份：success 且文件存在时 200；failed 时 400
    let (status, _) = ctx
        .send_raw(ctx.request(
            Method::GET,
            &format!("/system/backup/download/{}", backup_id),
            None,
        ))
        .await;
    if row_status == "success" {
        assert_eq!(
            status,
            StatusCode::OK,
            "success 备份应可下载，实际: {status}"
        );
    } else {
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "failed 备份下载应 400，实际: {status}"
        );
    }

    // 6b. b137：下载属 **GET 外带面**（`oper_log` 中间件只记写方法）⇒ 处理器必须自己补审计。
    //     期望值与 row_status 同源：only success 的备份才有可下载文件（failed ⇒ 下载 400）。
    let expected_audit: i64 = if row_status == "success" { 1 } else { 0 };
    let audited = super::egress_audit::settled_egress_rows(
        &ctx,
        &format!("/system/backup/download/{}", backup_id),
        expected_audit as usize,
    )
    .await;
    assert_eq!(
        audited.len() as i64,
        expected_audit,
        "成功下载必须恰好留一条 GET 外带审计（failed 备份不可下载 ⇒ 0 条），实际: {audited:?}"
    );
    if let Some(r) = audited.first() {
        assert_eq!(
            r.title.as_deref(),
            Some("module.backup"),
            "下载审计的模块归类必须可读: {r:?}"
        );
        assert_eq!(
            r.method.as_deref(),
            Some("/system/backup/download/{backupId}"),
            "method 必须是路由模板（与限流档位同口径）: {r:?}"
        );
        assert_eq!(
            r.request_method.as_deref(),
            Some("GET"),
            "必须标明 GET: {r:?}"
        );
        assert_eq!(
            r.status.as_deref(),
            Some("0"),
            "只有真正可取才落审计: {r:?}"
        );
        assert_eq!(r.business_type, Some(5), "外带归 5=导出: {r:?}");
        assert_eq!(r.tenant_id, 0, "平台管理员挂在租户 0: {r:?}");
        assert!(
            r.target_tenant_id.is_none(),
            "同租户下载不写目标租户: {r:?}"
        );
        let detail: serde_json::Value =
            serde_json::from_str(r.json_result.as_deref().unwrap_or("null")).unwrap_or_default();
        assert!(
            detail["fileName"].as_str().is_some_and(|n| !n.is_empty()),
            "审计必须记下被带走的文件名: {detail}"
        );
        assert!(
            detail["size"].as_i64().is_some(),
            "审计必须记下体积: {detail}"
        );
    }

    // 7. 下载不存在的备份 → 404
    let (status, _) = ctx
        .send_raw(ctx.request(Method::GET, "/system/backup/download/999999", None))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "下载不存在的备份应 404，实际: {status}"
    );
    // 7b. 失败路径不落审计：404 的 URL 与成功那次不同，可直接按 URL 判"零行"。
    assert!(
        super::egress_audit::settled_egress_rows(&ctx, "/system/backup/download/999999", 0)
            .await
            .is_empty(),
        "404 下载不得写审计（失败留痕由后端 WARN 日志承担）"
    );

    // 8. 恢复不存在的备份 → 404（恢复为高危操作，仅测 404 分支，避免真实改写测试库）
    let (status, _) = ctx
        .send_raw(ctx.request(Method::POST, "/system/backup/restore/999999", None))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "恢复不存在的备份应 404，实际: {status}"
    );

    // 9. 删除备份（会同时尽力删除备份文件）
    let v = ctx
        .delete_json(&format!("/system/backup/{}", backup_id))
        .await;
    ctx.assert_ok(&v);

    // 10. 删除后详情应 404
    let (status, _) = ctx
        .send_raw(ctx.request(Method::GET, &format!("/system/backup/{}", backup_id), None))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "删除后查询备份应 404，实际: {status}"
    );

    // 11. 空 id 列表删除应返回 400
    let (status, v) = ctx
        .send_raw(ctx.request(Method::DELETE, "/system/backup/,", None))
        .await;
    assert_ne!(v["code"], 200, "空 id 删除业务码不应为 200，实际: {v}");
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "空 id 删除应返回 400，实际: {status}"
    );
}

/// b73 启动期收敛「卡在 running」的备份日志：只有**超过 2×子进程超时 + 余量**的行才被判失败。
///
/// 可证伪性：
/// - 阈值算错（用 `now` 而非 `now - 660s`）⇒ "本进程正在跑的备份"会被误判失败 ⇒ 新鲜行断言变红；
/// - 收敛体没写终态（只记日志不改状态）⇒ 旧行仍是 running ⇒ 第一条断言变红；
/// - 幂等性破坏（重复调用反复改写）⇒ 第二次调用计数非 0 ⇒ 末条断言变红。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_backup_running_rows_reconciled_only_when_stale() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, EntityTrait, Statement};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 造两行 running：一行 6 天前（进程早已不在），一行刚刚（合法在途）。
    // create_time 与生产写入口径一致（naive UTC 文本），故比较基准必须同为 naive UTC。
    let naive = |d: chrono::Duration| {
        (chrono::Utc::now() + d)
            .naive_utc()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    };
    for (name, ts) in [
        ("reconcile_stale.db", naive(chrono::Duration::days(-6))),
        ("reconcile_fresh.db", naive(chrono::Duration::seconds(-5))),
    ] {
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_backup_log \
                 (file_name, file_path, file_size, backup_type, status, create_time, tenant_id) \
                 VALUES ('{name}', 'uploads/{name}', 0, 'manual', 'running', '{ts}', 0)"
            ),
        ))
        .await
        .unwrap();
    }

    let svc = crate::service::SysBackupService::new(db.clone(), ctx.state.config.clone());
    let reconciled = svc.reconcile_interrupted_backups().await.unwrap();
    assert!(
        reconciled >= 1,
        "6 天前的 running 行必须被收敛为 failed，实际收敛 {reconciled} 条"
    );

    let rows = crate::entity::sys_backup_log::Entity::find()
        .all(db)
        .await
        .unwrap();
    let stale = rows
        .iter()
        .find(|r| r.file_name == "reconcile_stale.db")
        .expect("stale 行必须仍在库（收敛只改状态、不删行，保留可追溯）");
    assert_eq!(stale.status, "failed", "stale running 行必须判为 failed");
    assert!(
        stale
            .error_msg
            .as_deref()
            .unwrap_or_default()
            .contains("running"),
        "error_msg 必须写明原判据（运维要能看出这是启动期收敛而非备份自身报错），实际: {:?}",
        stale.error_msg
    );
    let fresh = rows
        .iter()
        .find(|r| r.file_name == "reconcile_fresh.db")
        .expect("fresh 行应存在");
    assert_eq!(
        fresh.status, "running",
        "刚刚创建的 running 行**不得**被误判（本进程可能正在备份，阈值必须远大于子进程超时）"
    );

    // 幂等：再跑一次不重复改写（fresh 仍在阈值保护内）
    let again = svc.reconcile_interrupted_backups().await.unwrap();
    assert_eq!(again, 0, "二次调用必须零命中（幂等），实际 {again}");
}

/// b99：备份恢复端到端（真实 sqlite3 子进程）。
///
/// 历史缺陷（b99 实证）：SQLite 恢复把 `.dump` 文本 `.read` 回非空库 ⇒
/// 第一条 `CREATE TABLE` 就报 `table already exists`，**任何真实数据库都恢复不了**；
/// 且 CLI 遇错继续执行 ⇒ 留下半恢复状态。现实现改为"临时库重建 → 完整性/核心表校验
/// → Backup API 原子替换"，本用例钉四条：
/// 1. 截断备份（大小与登记不符）⇒ 400 且在线库**未被改动**、恢复日志留痕；
/// 2. 同长度脏备份 ⇒ 400（SQL 解析失败）且在线库未被改动；
/// 3. 合法备份 ⇒ 200，备份之后的改动被整体回滚（快照语义），且恢复后应用仍能读库；
/// 4. 恢复不留下临时库（`.stepby-restore-*`）。
///
/// 依赖 sqlite3 CLI——与备份功能本身的前置相同（缺失时备份也做不出来，创建步会直接红）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_backup_restore_rolls_back_and_rejects_broken_dump() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let _serial = BACKUP_CREATE_TEST_LOCK.lock().await;

    struct BackupFileGuard(std::path::PathBuf);
    impl Drop for BackupFileGuard {
        fn drop(&mut self) {
            // 清理失败只可能因为文件已不在（NotFound 正常）——真删不掉时保留原始错误，
            // 但不 panic：Drop 里 panic 会在用例已通过时把整轮判红，掩盖真正结论。
            if let Err(e) = std::fs::remove_file(&self.0)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %e, "b99 测试清理备份文件失败");
            }
        }
    }

    async fn probe_count(ctx: &TestContext, code: &str) -> i64 {
        let row = ctx
            .state
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT count(*) AS n FROM sys_post WHERE post_code = ?",
                [code.into()],
            ))
            .await
            .unwrap()
            .expect("count 必回一行");
        row.try_get("", "n").unwrap()
    }

    fn sqlite_file_from_url(url: &str) -> std::path::PathBuf {
        let stripped = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
            .unwrap_or(url);
        std::path::PathBuf::from(stripped.split('?').next().unwrap_or(stripped))
    }

    let ctx = TestContext::new().await;

    // 1) 创建备份（真实 sqlite3 .dump）
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/backup", None))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "创建备份应成功（本用例依赖 sqlite3 CLI，与备份功能同一前置）: {v}"
    );
    ctx.assert_ok(&v);
    let backup_id = v["data"]["backupId"].as_i64().expect("backupId 应为数字");

    // 备份文件路径取自记录（服务端 canonicalize 生成）；guard 保证用例结束即清理磁盘
    let row = ctx
        .state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT file_path FROM sys_backup_log WHERE backup_id = ?",
            [backup_id.into()],
        ))
        .await
        .unwrap()
        .expect("备份记录必须存在");
    let dump_path = std::path::PathBuf::from(row.try_get::<String>("", "file_path").unwrap());
    let original = std::fs::read(&dump_path).expect("读取备份产物");
    assert!(!original.is_empty(), "备份产物不得为空");
    let _guard = BackupFileGuard(dump_path.clone());

    // 2) 备份之后写入一行：恢复成功时它必须消失（快照替换），失败时必须仍在
    let marker = format!("b99_probe_{}", uuid::Uuid::new_v4().simple());
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO sys_post \
             (tenant_id, post_code, post_name, post_sort, status, del_flag, create_by, remark) \
             VALUES (0, ?, 'B99 restore probe', 999, '0', '0', 'it', 'b99')",
            [marker.clone().into()],
        ))
        .await
        .unwrap();
    assert_eq!(probe_count(&ctx, &marker).await, 1);

    async fn restore_once(ctx: &TestContext, backup_id: i64) -> (StatusCode, serde_json::Value) {
        let uri = format!("/system/backup/restore/{backup_id}");
        ctx.send_raw(ctx.request(Method::POST, &uri, None)).await
    }

    // 3) 截断备份：大小不符 ⇒ 400，在线库不变，且失败恢复必须留痕
    std::fs::write(&dump_path, &original[..original.len() / 2]).unwrap();
    let (status, v) = restore_once(&ctx, backup_id).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "大小不一致的备份必须在触碰在线库前拒绝: {v}"
    );
    assert_eq!(
        probe_count(&ctx, &marker).await,
        1,
        "失败的恢复不得改动在线库"
    );
    let restore_rows: i64 = ctx
        .state
        .db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT count(*) AS n FROM sys_backup_log WHERE backup_type = 'restore' AND status = 'failed'",
        ))
        .await
        .unwrap()
        .expect("count 行")
        .try_get("", "n")
        .unwrap();
    assert!(
        restore_rows >= 1,
        "恢复失败必须落一条 restore/failed 日志（否则运维只能从 oper_log 猜）"
    );

    // 4) 同长度脏备份 ⇒ SQL 解析失败 ⇒ 400，在线库仍不变
    std::fs::write(&dump_path, vec![b'X'; original.len()]).unwrap();
    let (status, v) = restore_once(&ctx, backup_id).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非 SQL 的备份必须在临时库阶段被拒: {v}"
    );
    assert_eq!(
        probe_count(&ctx, &marker).await,
        1,
        "脏备份恢复不得改动在线库（旧实现会半应用）"
    );

    // 5) 合法备份 ⇒ 200；备份之后的写入被整体回滚
    std::fs::write(&dump_path, &original).unwrap();
    let (status, v) = restore_once(&ctx, backup_id).await;
    assert_eq!(status, StatusCode::OK, "合法备份必须恢复成功: {v}");
    ctx.assert_ok(&v);
    assert_eq!(
        probe_count(&ctx, &marker).await,
        0,
        "恢复是快照替换：备份之后写入的行必须消失"
    );

    // 6) 恢复后应用仍能正常读写（池内连接未失效），且没留下临时库
    let list = ctx
        .get_json("/system/backup/list?pageNum=1&pageSize=10")
        .await;
    ctx.assert_ok(&list);
    let live_db = sqlite_file_from_url(&ctx.state.config.database.url);
    let live_dir = live_db.parent().expect("库文件必须有父目录");
    let leftovers: Vec<String> = std::fs::read_dir(live_dir)
        .expect("读取库目录")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".stepby-restore-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "恢复结束不得留下临时库，实际: {leftovers:?}"
    );
}

/// b404：加密备份的下载必须**解密到同目录临时明文文件再流式**，不得整块进内存。
///
/// 历史缺陷（b404 立案）：b395 的下载通道整读密文 + 整块解密 + 响应体三份拷贝，
/// 3.3GB dump 的 RSS 峰值 ≈ 3×文件大小（resource_gate 2 permits 下并发两路 ≈ 20GB），
/// 把 b99 的流式修复整块绕过。本用例钉四条：
/// 1. 加密备份下载 ⇒ 200 且 body == **明文**（"下载备份 = 拿到可用明文"语义不变）；
/// 2. Content-Length == 明文大小（新口径；旧实现回的是密文大小，与 body 不一致）；
/// 3. 下载结束后备份目录**不得残留** `.enc_tmp_*.plain` 临时明文（守卫随流终结）；
/// 4. 未加密备份不受影响（走直通流式）——由既有 test_backup_chain 覆盖，此处不再重复。
///
/// 密文文件手工构造（encrypt_bytes 与生产加密钩子同源），DB 记录 raw SQL 插行——
/// 与 reconcile 用例同一夹具形态，不依赖真实备份子进程。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_encrypted_backup_download_streams_tmp_plain_file() {
    use sea_orm::{
        ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait, QueryFilter, Statement,
    };

    let key = "b404-test-key-32-chars-minimum-ok!".to_string();
    let ctx = TestContext::new_with(&[], |s| {
        s.backup.encryption = "aes256gcm".to_string();
        s.backup.encryption_key = key.clone();
    })
    .await;

    struct CipherFileGuard(std::path::PathBuf);
    impl Drop for CipherFileGuard {
        fn drop(&mut self) {
            if let Err(e) = std::fs::remove_file(&self.0)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %e, "b404 测试清理密文备份失败");
            }
        }
    }

    // 造密文备份文件：与生产加密钩子同源（encrypt_bytes + SBEN1 魔数）。
    // BACKUP_DIR 是相对工作目录的既有常量（test_backup_chain 的真实备份同写这里，
    // 根仓 .gitignore 已忽略 /backups/）。
    let backup_dir = std::path::Path::new("backups");
    std::fs::create_dir_all(backup_dir).expect("建备份目录失败");
    let plain_dump: Vec<u8> = b"-- stepby dump\nINSERT INTO sys_config VALUES (1);\n".repeat(64);
    let cipher = crate::utils::crypto::encrypt_bytes(&plain_dump, &key).expect("加密失败");
    let name = format!("b404_enc_{}.sql", uuid::Uuid::new_v4().simple());
    let cipher_path = backup_dir.join(&name);
    std::fs::write(&cipher_path, &cipher).expect("写密文备份失败");
    let _guard = CipherFileGuard(cipher_path.clone());

    // 插 DB 记录：file_size 必须等于**密文**大小（validate_backup_file_size 按盘上文件比对）
    let db = &ctx.state.db;
    let now = chrono::Utc::now().naive_utc().format("%Y-%m-%d %H:%M:%S");
    db.execute_raw(Statement::from_string(
        DatabaseBackend::Sqlite,
        format!(
            "INSERT INTO sys_backup_log \
             (file_name, file_path, file_size, backup_type, status, create_time, tenant_id) \
             VALUES ('{name}', 'backups/{name}', {}, 'manual', 'success', '{now}', 0)",
            cipher.len()
        ),
    ))
    .await
    .unwrap();
    let log = crate::entity::sys_backup_log::Entity::find()
        .filter(crate::entity::sys_backup_log::Column::FileName.eq(&name))
        .one(db)
        .await
        .unwrap()
        .expect("夹具行必须插入成功");
    let backup_id = log.backup_id;

    // 下载：200 + body == 明文 + Content-Length == 明文大小
    let (status, headers, body) = ctx
        .send_binary(ctx.request(
            Method::GET,
            &format!("/system/backup/download/{backup_id}"),
            None,
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "加密备份必须可下载: {status}");
    assert_eq!(
        body.as_ref(),
        plain_dump.as_slice(),
        "下载得到的必须是**可用明文**（解密通道语义）"
    );
    let cl = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .expect("Content-Length 必须存在且可解析");
    assert_eq!(
        cl,
        plain_dump.len() as u64,
        "Content-Length 必须是**明文**大小（旧实现回密文大小与 body 不一致）"
    );

    // 临时明文不得残留（守卫随流终结删除）
    let leftovers: Vec<String> = std::fs::read_dir(backup_dir)
        .expect("读备份目录")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(".enc_tmp_") && n.ends_with(".plain"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "加密下载结束不得留下临时明文（at-rest 语义），实际: {leftovers:?}"
    );
}
