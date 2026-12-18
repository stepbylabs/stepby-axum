// stepby-axum/src/service/export_columns.rs
//! 导出列定义的**单一事实源**（b632）。
//!
//! 同步导出与异步大导出共用同一份 `ExcelColumn` / CSV 构造实现：
//! - 操作日志：`POST /monitor/operlog/export` 与异步导出 `operlog`
//! - 登录日志：`POST /monitor/logininfor/export` 与异步导出 `logininfor`
//!
//! 为什么单独收在这里：如果异步 worker 复制一份列定义，前端字段选择、双语表头、
//! 字典翻译、时间格式任意一处调整都会在两条链路上漂移——同一份数据同步导出是
//! 一列、异步导出少一列，用户拿着两份文件对不上。收成函数后 handler 与 worker
//! 都只能调用这里，列 key 也是前端 `ExportDialog` 勾选与后端字段校验的共同契约。

use crate::common::excel::{CellValue, ExcelColumn};
use crate::entity::sys_logininfor::Model as SysLogininforModel;
use crate::entity::sys_oper_log::Model as SysOperLogModel;

/// 操作日志导出列（key 与 `OperLogExportDto.fields` / 前端 `exportColumns` 一致）。
pub fn oper_log_columns() -> Vec<ExcelColumn<SysOperLogModel>> {
    vec![
        ExcelColumn {
            key: "operId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysOperLogModel| CellValue::Number(r.oper_id as f64),
        },
        ExcelColumn {
            key: "title",
            header: ("模块标题", "Module Title"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(
                    crate::common::i18n::module_title(r.title.as_deref().unwrap_or_default())
                        .into_owned()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "businessType",
            header: ("业务类型", "Business Type"),
            getter: |r: &SysOperLogModel| {
                // b437：此前原样输出数字码（1/2/3/5…），同一张表里"状态"列却是
                // "正常/异常"——审计报告要给人读，数字码要读者自己去查字典。
                // 未登记的码回退成数字串（不得被吞成空串）。
                CellValue::Text(
                    r.business_type
                        .map(|b| crate::common::i18n::oper_business_type(b).into_owned())
                        .unwrap_or_default()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "requestMethod",
            header: ("请求方式", "Request Method"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.request_method.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operName",
            header: ("操作人员", "Operator"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operUrl",
            header: ("请求URL", "Request URL"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_url.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operIp",
            header: ("主机地址", "Host Address"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.oper_ip.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "status",
            header: ("操作状态", "Status"),
            // b444：值已在导出前逐行翻译成 `sys_common_status` 的标签
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "errorMsg",
            header: ("错误消息", "Error Message"),
            getter: |r: &SysOperLogModel| {
                CellValue::Text(r.error_msg.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "operTime",
            header: ("操作时间", "Operation Time"),
            getter: |r: &SysOperLogModel| CellValue::from_opt_datetime(r.oper_time),
        },
        ExcelColumn {
            key: "costTime",
            header: ("消耗时间(ms)", "Cost Time (ms)"),
            getter: |r: &SysOperLogModel| {
                CellValue::Number(r.cost_time.map(|c| c as f64).unwrap_or(0.0))
            },
        },
    ]
}

/// 登录日志导出列（key 与前端既有导出字段约定一致）。
pub fn logininfor_columns() -> Vec<ExcelColumn<SysLogininforModel>> {
    vec![
        ExcelColumn {
            key: "operId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysLogininforModel| CellValue::Number(r.info_id as f64),
        },
        ExcelColumn {
            key: "userName",
            header: ("用户名称", "Username"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.user_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "ipaddr",
            header: ("IP地址", "IP Address"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.ipaddr.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "loginLocation",
            header: ("登录地点", "Login Location"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.login_location.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "browser",
            header: ("浏览器", "Browser"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.browser.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "os",
            header: ("操作系统", "OS"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.os.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // b444：值已在导出前逐行翻译成 `sys_common_status` 的标签
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "msg",
            header: ("操作信息", "Message"),
            getter: |r: &SysLogininforModel| {
                CellValue::Text(r.msg.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "loginTime",
            header: ("登录时间", "Login Time"),
            getter: |r: &SysLogininforModel| CellValue::from_opt_datetime(r.login_time),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 前端 `operlog/index.vue` 的 exportColumns 与后端列 key 必须逐项一致：
    /// 字段选择导出与异步导出校验都按这些 key 匹配，漂一项就会 400 `fields_unknown`。
    #[test]
    fn oper_log_column_keys_match_export_contract() {
        let keys: Vec<&str> = oper_log_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "operId",
                "title",
                "businessType",
                "requestMethod",
                "operName",
                "operUrl",
                "operIp",
                "status",
                "errorMsg",
                "operTime",
                "costTime"
            ]
        );
    }

    #[test]
    fn logininfor_column_keys_are_stable() {
        let keys: Vec<&str> = logininfor_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "operId",
                "userName",
                "ipaddr",
                "loginLocation",
                "browser",
                "os",
                "status",
                "msg",
                "loginTime"
            ]
        );
    }
}
