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
use crate::entity::flow_demo_doc::Model as FlowDemoDocModel;
use crate::entity::sys_job_log::Model as SysJobLogModel;
use crate::entity::sys_logininfor::Model as SysLogininforModel;
use crate::entity::sys_msg_send_log::Model as SysMsgSendLogModel;
use crate::entity::sys_oper_log::Model as SysOperLogModel;
use crate::entity::sys_web_hook_log::Model as SysWebHookLogModel;
use crate::service::sys_user_service::UserVo;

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

/// 用户导出列（同步 `POST /system/user/export` 与异步 `user` 共用）。
///
/// 字段级权限裁剪在取数层完成（隐藏列在 SQL 投影中直接省略），本列定义只负责值形状，
/// 不另做过滤，避免同步/异步两条链路各自判断隐藏字段。
pub fn user_columns() -> Vec<ExcelColumn<UserVo>> {
    vec![
        ExcelColumn {
            key: "userId",
            header: ("用户编号", "User ID"),
            getter: |r: &UserVo| CellValue::Number(r.user.user_id as f64),
        },
        ExcelColumn {
            key: "loginName",
            header: ("登录名称", "Login Name"),
            getter: |r: &UserVo| CellValue::Text(r.user.user_name.clone().into()),
        },
        ExcelColumn {
            key: "nickName",
            header: ("用户姓名", "Nickname"),
            getter: |r: &UserVo| CellValue::Text(r.user.nick_name.clone().into()),
        },
        ExcelColumn {
            key: "dept.deptName",
            header: ("部门", "Department"),
            getter: |r: &UserVo| {
                CellValue::Text(
                    r.dept
                        .as_ref()
                        .map(|d| d.dept_name.clone())
                        .unwrap_or_default()
                        .into(),
                )
            },
        },
        ExcelColumn {
            key: "phonenumber",
            header: ("手机号码", "Phone"),
            getter: |r: &UserVo| {
                CellValue::Text(r.user.phonenumber.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "email",
            header: ("邮箱", "Email"),
            getter: |r: &UserVo| CellValue::Text(r.user.email.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "sex",
            header: ("性别", "Gender"),
            // 值已由导出链路按 `sys_user_sex` 字典逐行翻译（未知 code 回退原值）
            getter: |r: &UserVo| CellValue::Text(r.user.sex.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // 值已由导出链路按 `sys_normal_disable` 字典逐行翻译（未知 code 回退原值）
            getter: |r: &UserVo| CellValue::Text(r.user.status.clone().unwrap_or_default().into()),
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &UserVo| CellValue::from_opt_datetime(r.user.create_time),
        },
    ]
}

/// 调度日志导出列（同步 `POST /monitor/jobLog/export` 与异步 `job_log` 共用）。
pub fn job_log_columns() -> Vec<ExcelColumn<SysJobLogModel>> {
    vec![
        ExcelColumn {
            key: "operId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysJobLogModel| CellValue::Number(r.job_log_id as f64),
        },
        ExcelColumn {
            key: "jobName",
            header: ("任务名称", "Job Name"),
            getter: |r: &SysJobLogModel| CellValue::Text(r.job_name.clone().into()),
        },
        ExcelColumn {
            key: "jobGroup",
            header: ("任务组名", "Job Group"),
            // 值已按 `sys_job_group` 字典逐行翻译（未知 code 回退原值）
            getter: |r: &SysJobLogModel| CellValue::Text(r.job_group.clone().into()),
        },
        ExcelColumn {
            key: "invokeTarget",
            header: ("调用目标字符串", "Invoke Target"),
            getter: |r: &SysJobLogModel| CellValue::Text(r.invoke_target.clone().into()),
        },
        ExcelColumn {
            key: "jobMessage",
            header: ("日志信息", "Message"),
            getter: |r: &SysJobLogModel| {
                CellValue::Text(r.job_message.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "execStatus",
            header: ("执行状态", "Status"),
            // 值已按 `sys_common_status` 字典逐行翻译（未知 code 回退原值）
            getter: |r: &SysJobLogModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "exceptionInfo",
            header: ("异常信息", "Exception"),
            getter: |r: &SysJobLogModel| {
                CellValue::Text(r.exception_info.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "execTime",
            header: ("执行时间", "Execute Time"),
            getter: |r: &SysJobLogModel| CellValue::from_opt_datetime(r.create_time),
        },
    ]
}

/// WebHook 推送记录导出列（同步 `POST /monitor/webHook/log/export` 与异步 `web_hook_log` 共用）。
pub fn web_hook_log_columns() -> Vec<ExcelColumn<SysWebHookLogModel>> {
    vec![
        ExcelColumn {
            key: "id",
            header: ("ID", "ID"),
            getter: |r: &SysWebHookLogModel| CellValue::Number(r.id as f64),
        },
        ExcelColumn {
            key: "hookName",
            header: ("回调名称", "Hook Name"),
            getter: |r: &SysWebHookLogModel| {
                CellValue::Text(r.hook_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "eventType",
            header: ("事件类型", "Event Type"),
            getter: |r: &SysWebHookLogModel| CellValue::Text(r.event_type.clone().into()),
        },
        ExcelColumn {
            key: "targetUrl",
            header: ("目标 URL", "Target URL"),
            getter: |r: &SysWebHookLogModel| CellValue::Text(r.target_url.clone().into()),
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            // 值已按 `sys_common_status` 字典逐行翻译（未知 code 回退原值）
            getter: |r: &SysWebHookLogModel| CellValue::Text(r.status.clone().into()),
        },
        ExcelColumn {
            key: "costMs",
            header: ("耗时(ms)", "Cost (ms)"),
            getter: |r: &SysWebHookLogModel| CellValue::Number(f64::from(r.cost_ms)),
        },
        // b658：自动重试/死信治理字段（与列表页同源）
        ExcelColumn {
            key: "retryCount",
            header: ("重试次数/上限", "Retry Count / Max"),
            getter: |r: &SysWebHookLogModel| {
                CellValue::Text(format!("{}/{}", r.retry_count, r.max_retry_count).into())
            },
        },
        ExcelColumn {
            key: "nextRetryTime",
            header: ("下次重试时间", "Next Retry Time"),
            getter: |r: &SysWebHookLogModel| CellValue::from_opt_datetime(r.next_retry_time),
        },
        ExcelColumn {
            key: "deadLetter",
            header: ("死信", "Dead Letter"),
            getter: |r: &SysWebHookLogModel| {
                CellValue::Text(if r.dead_letter { "true" } else { "false" }.into())
            },
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &SysWebHookLogModel| CellValue::from_opt_datetime(r.create_time),
        },
    ]
}

/// 消息发送记录导出列（`POST /system/msg/log/export`）。
///
/// 状态值由导出链路按 `msg.send_status.*` 逐行翻译后传入（未知 code 原样保留），
/// 与列表页 `msg.log.status.*` 同一套中文/英文标签。
pub fn msg_send_log_columns() -> Vec<ExcelColumn<SysMsgSendLogModel>> {
    vec![
        ExcelColumn {
            key: "logId",
            header: ("日志编号", "Log ID"),
            getter: |r: &SysMsgSendLogModel| CellValue::Number(r.log_id as f64),
        },
        ExcelColumn {
            key: "templateCode",
            header: ("模板编码", "Template Code"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(r.template_code.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "channelCode",
            header: ("渠道编码", "Channel Code"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(r.channel_code.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "toAddr",
            header: ("收件地址", "Recipient"),
            getter: |r: &SysMsgSendLogModel| CellValue::Text(r.to_addr.clone().into()),
        },
        ExcelColumn {
            key: "subject",
            header: ("主题", "Subject"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(r.subject.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "status",
            header: ("状态", "Status"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(r.status.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "retryCount",
            header: ("重试次数/上限", "Retry Count / Max"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(
                    format!(
                        "{}/{}",
                        r.retry_count.unwrap_or(0),
                        r.max_retry_count.unwrap_or(0)
                    )
                    .into(),
                )
            },
        },
        ExcelColumn {
            key: "lastError",
            header: ("最后错误", "Last Error"),
            getter: |r: &SysMsgSendLogModel| {
                CellValue::Text(r.last_error.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "sendTime",
            header: ("发送时间", "Send Time"),
            getter: |r: &SysMsgSendLogModel| CellValue::from_opt_datetime(r.send_time),
        },
        ExcelColumn {
            key: "createTime",
            header: ("创建时间", "Create Time"),
            getter: |r: &SysMsgSendLogModel| CellValue::from_opt_datetime(r.create_time),
        },
    ]
}

/// 审批单据导出列（同步 `POST /system/flow/export` 与异步 `flow_doc` 共用）。
pub fn flow_doc_columns() -> Vec<ExcelColumn<FlowDemoDocModel>> {
    vec![
        ExcelColumn {
            key: "docId",
            header: ("单据编号", "Document ID"),
            getter: |r: &FlowDemoDocModel| CellValue::Number(r.doc_id as f64),
        },
        ExcelColumn {
            key: "title",
            header: ("单据标题", "Title"),
            getter: |r: &FlowDemoDocModel| CellValue::Text(r.title.clone().into()),
        },
        ExcelColumn {
            key: "applicantName",
            header: ("提交人", "Applicant"),
            getter: |r: &FlowDemoDocModel| {
                CellValue::Text(r.applicant_name.clone().unwrap_or_default().into())
            },
        },
        ExcelColumn {
            key: "leaveType",
            header: ("请假类型", "Leave Type"),
            getter: |r: &FlowDemoDocModel| CellValue::Text(r.leave_type.clone().into()),
        },
        ExcelColumn {
            key: "days",
            header: ("请假天数", "Days"),
            getter: |r: &FlowDemoDocModel| CellValue::Number(r.days as f64),
        },
        ExcelColumn {
            key: "flowMode",
            header: ("审批模式", "Flow Mode"),
            getter: |r: &FlowDemoDocModel| CellValue::Text(r.flow_mode.clone().into()),
        },
        ExcelColumn {
            key: "status",
            header: ("单据状态", "Status"),
            getter: |r: &FlowDemoDocModel| CellValue::Text(r.status.clone().into()),
        },
        ExcelColumn {
            key: "currentRound",
            header: ("当前轮次", "Round"),
            getter: |r: &FlowDemoDocModel| CellValue::Number(r.current_round as f64),
        },
        ExcelColumn {
            key: "submittedAt",
            header: ("提交时间", "Submitted At"),
            getter: |r: &FlowDemoDocModel| CellValue::from_opt_datetime(r.submitted_at),
        },
        ExcelColumn {
            key: "finishedAt",
            header: ("办结时间", "Finished At"),
            getter: |r: &FlowDemoDocModel| CellValue::from_opt_datetime(r.finished_at),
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

    #[test]
    fn b634_column_keys_are_stable() {
        let keys: Vec<&str> = user_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "userId",
                "loginName",
                "nickName",
                "dept.deptName",
                "phonenumber",
                "email",
                "sex",
                "status",
                "createTime"
            ]
        );
        let keys: Vec<&str> = job_log_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "operId",
                "jobName",
                "jobGroup",
                "invokeTarget",
                "jobMessage",
                "execStatus",
                "exceptionInfo",
                "execTime"
            ]
        );
        let keys: Vec<&str> = web_hook_log_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "id",
                "hookName",
                "eventType",
                "targetUrl",
                "status",
                "costMs",
                "retryCount",
                "nextRetryTime",
                "deadLetter",
                "createTime"
            ]
        );
        let keys: Vec<&str> = flow_doc_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "docId",
                "title",
                "applicantName",
                "leaveType",
                "days",
                "flowMode",
                "status",
                "currentRound",
                "submittedAt",
                "finishedAt"
            ]
        );
    }

    /// b666：消息发送记录导出列 key 稳定（前端/测试按列 key 对齐，不含 content 大字段）。
    #[test]
    fn b666_msg_send_log_column_keys_are_stable() {
        let keys: Vec<&str> = msg_send_log_columns().iter().map(|c| c.key).collect();
        assert_eq!(
            keys,
            vec![
                "logId",
                "templateCode",
                "channelCode",
                "toAddr",
                "subject",
                "status",
                "retryCount",
                "lastError",
                "sendTime",
                "createTime"
            ]
        );
    }
}
