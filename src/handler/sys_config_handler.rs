//! 参数配置 Handler（Axum 原生实现）
//!
//! 接口路径对齐前端调用规范：
//! - GET    /system/config/list                 分页查询参数配置
//! - GET    /system/config/configKey/{configKey} 按 key 查询参数值（需 system:config:query 权限，P0-R81-003）
//! - GET    /system/config/{configId}           查询参数配置详情
//! - POST   /system/config                      新增参数配置
//! - PUT    /system/config                      修改参数配置
//! - DELETE /system/config/{configIds}          批量删除参数配置
//! - DELETE /system/config/refreshCache         刷新缓存
//! - POST   /system/config/export               导出参数配置

use crate::common::extract::LenientForm;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use std::sync::Arc;

use crate::common::ValidatedJson;
use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::excel::{CellValue, ExcelColumn, export_to_excel};
use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::entity::sys_config::Model as SysConfigModel;
use crate::middleware::Operator;
use crate::service::sys_config_service::SysConfigService;
use crate::service::sys_config_service::{ConfigAddDto, ConfigEditDto, ConfigQueryDto};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// GET /system/config/list
/// 分页查询参数配置
#[utoipa::path(
    get,
    path = "/system/config/list",
    params(ConfigQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysConfigModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-config"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<ConfigQueryDto>,
) -> Result<TableDataInfo<SysConfigModel>, AppError> {
    // 治理视图（§27.8）：平台操作者(0) 全量；租户仅返回「本租户行 + 平台 visible_to_tenant='1' 行」
    let (rows, total) = state
        .config_service
        .get_config_page(query, Some(operator.tenant_id()))
        .await?;
    // b349：敏感值掩码（与详情端点 `configKey/{key}` 同一 `is_sensitive_key` 判定）——
    // 此前列表 JSON 明文直出，详情 *** 而列表明文 = 同一操作者两面口径自相矛盾；
    // b639：列表/详情/导出统一走 `mask_sensitive_model` 单一出口，详情此前漏掩码一并收口。
    let rows: Vec<SysConfigModel> = rows
        .into_iter()
        .map(SysConfigService::mask_sensitive_model)
        .collect();
    Ok(TableDataInfo::new(total, rows))
}

/// GET /system/config/governance-locked
/// 平台锁定（Coverage::Locked）参数键清单（E-04 参数治理 UI 辅助数据）
///
/// 前端编辑对话框据此禁用锁定键的治理控件（后端 resolve_governance 恒强制
/// platform_only/'0'/'0' 兜底）。治理视图=平台专属：租户的列表行恒为
/// tenant_private，无锁定语义，故仅平台操作者可取（tenant_id=0 双保险）。
#[utoipa::path(
    get,
    path = "/system/config/governance-locked",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<Vec<String>>),
        (status = 403, description = "非平台操作者"),
    ),
    tag = "system-config"
)]
pub async fn governance_locked_keys(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<Vec<String>>, AppError> {
    if operator.tenant_id() != 0 {
        return Err(AppError::from(
            crate::common::error::ServiceError::forbidden(&crate::tr!(
                "error.config.governance_platform_only"
            )),
        ));
    }
    let _ = state; // AppState 一致性签名；清单为编译期常量
    Ok(AjaxResult::success(
        crate::service::sys_config_service::platform_locked_keys()
            .map(|s| s.to_string())
            .collect(),
    ))
}

/// GET /system/config/configKey/{configKey}
/// 按 config_key 查询参数值（需 system:config:query 权限，由 permission_middleware 强制校验，P0-R81-003）
#[utoipa::path(
    get,
    path = "/system/config/configKey/{configKey}",
    params(
        ("configKey" = String, Path, description = "参数键名")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<String>),
        (status = 404, description = "参数不存在"),
    ),
    tag = "system-config"
)]
pub async fn get_config_by_key(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(config_key): Path<String>,
) -> Result<AjaxResult<String>, AppError> {
    // 治理视图（§27.8）：租户读取平台不可见行（含 platform_only）时脱敏为 ***
    let value = state
        .config_service
        .get_config_by_key(&config_key, Some(operator.tenant_id()))
        .await?;
    Ok(AjaxResult::success(value))
}

/// GET /system/config/{configId}
/// 查询参数配置详情
#[utoipa::path(
    get,
    path = "/system/config/{configId}",
    params(
        ("configId" = i64, Path, description = "参数 ID")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<SysConfigModel>),
        (status = 404, description = "参数不存在"),
    ),
    tag = "system-config"
)]
pub async fn get_info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(config_id): Path<i64>,
) -> Result<AjaxResult<SysConfigModel>, AppError> {
    // 治理视图（§27.8）：租户仅可见本租户行或平台 visible_to_tenant='1' 行，否则 403
    let model = state
        .config_service
        .get_config_by_id(config_id, Some(operator.tenant_id()))
        .await?;
    // b639：详情与列表/导出共用同一敏感掩码出口（此前详情返回明文/密文，掩码只剩列表装饰）；
    // 编辑表单回显 `***` 后提交由 edit_config 按"掩码=不改值"处理，不会覆盖真实值。
    Ok(AjaxResult::success(SysConfigService::mask_sensitive_model(
        model,
    )))
}

/// POST /system/config
/// 新增参数配置
#[utoipa::path(
    post,
    path = "/system/config",
    request_body = ConfigAddDto,
    responses(
        (status = 200, description = "新增成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误或参数键名重复"),
    ),
    tag = "system-config"
)]
pub async fn add(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ConfigAddDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .config_service
        .add_config(
            dto,
            operator.username(),
            operator.tenant_id(),
            operator.user_id_i64().ok(),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.add")))
}

/// PUT /system/config
/// 修改参数配置
#[utoipa::path(
    put,
    path = "/system/config",
    request_body = ConfigEditDto,
    responses(
        (status = 200, description = "修改成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数错误"),
        (status = 404, description = "参数不存在"),
    ),
    tag = "system-config"
)]
pub async fn edit(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(dto): ValidatedJson<ConfigEditDto>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    state
        .config_service
        .edit_config(
            dto,
            operator.username(),
            operator.tenant_id(),
            operator.user_id_i64().ok(),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.edit")))
}

/// DELETE /system/config/{configIds}
/// 批量删除参数配置（configIds 为逗号分隔的 ID 字符串）
#[utoipa::path(
    delete,
    path = "/system/config/{configId}",
    params(
        ("configId" = String, Path, description = "参数 ID 列表（逗号分隔）")
    ),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "参数 ID 不合法"),
    ),
    tag = "system-config"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(config_ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&config_ids)?;

    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.config.id_invalid"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }

    state
        .config_service
        .delete_configs(ids, operator.username(), operator.tenant_id())
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// DELETE /system/config/refreshCache
/// 刷新参数缓存
///
/// 生效参数走**两层共享缓存**（平台默认层 `config:def:{key}` + 租户覆盖层
/// `config:{tid}:{key}`，TTL 300s，见 `SysConfigService::get_config_value_by_key_cached`），
/// 本接口扫描并删除全部 `config:*` 键，令其它节点/进程的下一次读取回落查库。
///
/// **不是 no-op**（旧文档写"直接走 DB、无缓存层"与实现相反）：scan/del 失败一律 5xx ——
/// 这是显式用户动作，不能把"一个键都没删掉"答复成"刷新成功"。
#[utoipa::path(
    delete,
    path = "/system/config/refreshCache",
    responses(
        (status = 200, description = "刷新成功", body = AjaxResult<crate::common::NoData>),
        (status = 429, description = "缓存维护入口繁忙"),
        (status = 500, description = "扫描或删除缓存键失败"),
    ),
    tag = "system-config"
)]
pub async fn refresh_cache(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::CacheMaintenance,
    )?;
    // b339：租户操作者只清本租户命名空间；平台保留全量刷新。
    // 调用保持单行：`resource_gate` 的接线形状锁按 `config_service.refresh_cache(` 采集。
    let scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let deleted = state.config_service.refresh_cache(scope).await?;
    tracing::debug!(deleted, "参数缓存已刷新（显式请求）");
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.refresh")))
}

/// POST /system/config/export
/// 导出参数配置列表为 Excel
///
/// 前端 download() 发送 application/x-www-form-urlencoded，使用 Form 提取器
#[utoipa::path(
    post,
    path = "/system/config/export",
    request_body(content = inline(ConfigQueryDto), content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "导出成功", content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "system-config"
)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    LenientForm(query): LenientForm<ConfigQueryDto>,
) -> Result<Response, AppError> {
    // 治理视图（§27.8）：平台操作者全量导出；租户导出生效视图（绝不导出 platform_only）
    // b639：敏感值/信封密文键与列表/详情共用同一 `mask_sensitive_model` 出口，
    // 不再在导出行内联一份掩码判据（此前三处判据各自维护）。
    let rows: Vec<SysConfigModel> = state
        .config_service
        .export_configs(query, Some(operator.tenant_id()))
        .await?
        .into_iter()
        .map(SysConfigService::mask_sensitive_model)
        .collect();

    let columns = [
        ExcelColumn {
            key: "configId",
            header: ("参数主键", "Config ID"),
            getter: |r: &SysConfigModel| CellValue::Number(r.config_id as f64),
        },
        ExcelColumn {
            key: "configName",
            header: ("参数名称", "Config Name"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(r.config_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "configKey",
            header: ("参数键名", "Config Key"),
            getter: |r: &SysConfigModel| CellValue::Text(r.config_key.clone().into()),
        },
        ExcelColumn {
            key: "configValue",
            header: ("参数键值", "Config Value"),
            // b349/b639：rows 已由 `mask_sensitive_model` 统一掩码，这里只负责取值。
            getter: |r: &SysConfigModel| {
                CellValue::Text(r.config_value.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "isBuiltIn",
            header: ("系统内置", "Built-in"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(
                    match r.config_type.as_deref() {
                        Some("Y") => crate::tr!("common.yes"),
                        Some("N") => crate::tr!("common.no"),
                        _ => String::new(),
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "remark",
            header: ("备注", "Remark"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(r.remark.clone().unwrap_or_default().into())
            },
        },
        // b442：多租户治理列。参数页列表把它们显示成「作用域 / 租户可见」标签
        // （`config/index.vue:147` 起），导出却没有 ⇒ 管理员把参数表导出来做迁移/评审时，
        // 看不出哪些是平台专属、哪些被隐藏于租户，而这两项**决定租户能不能改**。
        //
        // 取值不翻译成人类可读的强语义：`scope` 是 `global`/`platform_only` 这类
        // **契约枚举**（后端按它判定门控），导出必须保留原值以便回灌比对；
        // 翻译成「全局/平台专属」会让"导出→改→导入"链路失去可比性。
        ExcelColumn {
            key: "scope",
            header: ("作用域", "Scope"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(
                    r.scope
                        .clone()
                        .unwrap_or_else(|| "global".to_string())
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "visibleToTenant",
            header: ("租户可见", "Visible to Tenant"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(
                    match r.visible_to_tenant.as_deref() {
                        Some("0") => crate::tr!("common.no"),
                        // 缺省语义是"对租户可见"（治理列默认开放），与 `_ => yes` 一致
                        _ => crate::tr!("common.yes"),
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "tenantEditable",
            header: ("租户可改", "Tenant Editable"),
            getter: |r: &SysConfigModel| {
                CellValue::Text(
                    match r.tenant_editable.as_deref() {
                        Some("0") => crate::tr!("common.no"),
                        _ => crate::tr!("common.yes"),
                    }
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &SysConfigModel| CellValue::from_opt_datetime(r.create_time),
        },
    ];

    export_to_excel(
        &crate::tr!("excel.sheet.config"),
        &crate::tr!("excel.sheet.config"),
        &columns,
        &rows,
    )
    .await
}

#[cfg(test)]
mod b442_config_governance_columns {
    //! 参数导出治理列形状锁（b442）。
    //!
    //! 缺陷本体：参数页列表把 `scope` / `visibleToTenant` 显示成治理标签
    //! （`config/index.vue:147` 起），导出却没有这几列 ⇒ 管理员把参数表导出来做
    //! 迁移/评审时，看不出哪些是平台专属、哪些被隐藏于租户，而这两项**决定租户
    //! 能不能改**。多租户是本仓铁律，治理信息不该在导出里消失。

    const SRC: &str = include_str!("sys_config_handler.rs");

    fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
        let anchor = format!("pub async fn {name}(");
        let start = src
            .find(&anchor)
            .unwrap_or_else(|| panic!("找不到函数 {name} —— 名称变了要同步本判据"));
        let rest = &src[start..];
        let open = rest.find('{').expect("函数体缺 {");
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in rest.char_indices().skip(open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        &rest[..end.expect("函数体括号不配平") + 1]
    }

    #[test]
    fn config_export_carries_governance_columns() {
        let body = fn_body(SRC, "export");
        for key in ["scope", "visibleToTenant", "tenantEditable"] {
            assert!(
                body.contains(&format!("key: \"{key}\"")),
                "参数导出缺治理列 `{key}`：这三项决定租户能不能改这个参数，\
                 导出里没有它们，迁移/评审时看不出多租户边界"
            );
        }
        // 反向控制组：`scope` 必须**保留原值**而不是翻译成人类语义 ——
        // 它是后端门控用的契约枚举，翻译后"导出→改→导入"失去可比性。
        //
        // 判据刻意**不依赖排版**：初版写的是 `body.contains("r.scope.clone().unwrap_or_else(...)")`，
        // `cargo fmt` 把那条链拆成 4 行后它就红了 —— 而实现一个字都没改。
        // 这正是本仓记过的"判据把自己绑在源码排版上"：格式化不是语义变更，
        // 却能让守卫误报（比漏报更浪费，因为它教人"改判据"而不是"看实现"）。
        // 现在只断言两件语义事实：`scope` 走的是 `r.scope`（原值），且**没有**包 tr!。
        let scope_block = {
            let at = body.find("key: \"scope\"").expect("没找到 scope 列");
            &body[at..at + 400.min(body.len() - at)]
        };
        assert!(
            scope_block.contains("r.scope"),
            "`scope` 列必须直接取 `r.scope`（原值）—— 取别的来源说明实现换了"
        );
        assert!(
            !scope_block.contains("tr!("),
            "`scope` 列不得经 tr! 翻译：它是后端门控用的契约枚举（global/platform_only），\
             翻译成中文会让导出→改→导入失去可比性"
        );
    }

    /// 反向控制组：确认切到了 export 函数。
    #[test]
    fn fn_body_really_is_the_config_export() {
        let body = fn_body(SRC, "export");
        assert!(body.contains("ExcelColumn"), "函数体解析没拿到列清单");
        assert!(body.contains("export_to_excel"), "函数体解析没覆盖导出调用");
    }

    /// 安全：敏感值掩码必须还在（b349/b639）—— 加列不得把这条挤掉，且导出与列表/详情共用单一掩码出口。
    #[test]
    fn sensitive_values_stay_masked_after_adding_columns() {
        let body = fn_body(SRC, "export");
        assert!(
            body.contains("mask_sensitive_model"),
            "参数导出必须复用 mask_sensitive_model 统一掩码出口（b349/b639 回归）"
        );
    }

    /// b639：详情端点此前返回明文/密文，与列表/导出掩码口径分裂；必须走同一掩码出口。
    #[test]
    fn config_detail_uses_shared_sensitive_mask() {
        let body = fn_body(SRC, "get_info");
        assert!(
            body.contains("mask_sensitive_model"),
            "参数详情端点必须与列表/导出共用 mask_sensitive_model 掩码出口"
        );
        assert!(
            body.contains("is_sensitive_key") || body.contains("mask_sensitive_model"),
            "详情掩码必须以敏感键判据为准"
        );
        let list_body = fn_body(SRC, "list");
        assert!(
            list_body.contains("mask_sensitive_model"),
            "参数列表也必须复用同一掩码出口，避免两处各写一套"
        );
    }
}
