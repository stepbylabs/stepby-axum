// stepby-axum/src/common/async_task_cancel.rs
//! 异步导入/导出任务的**进程内取消通知**（b640）。
//!
//! 取消的权威事实源仍是 `sys_task.status = 'cancelled'`（由仓储的
//! `WHERE status = 'pending'` 原子 CAS 落库）；本模块只负责把"已取消"事件
//! 低延迟送给当前实例上正在排队等资源闸的 worker，避免它继续占着队首/拿许可。
//!
//! 为什么不把取消状态只放内存：多副本部署时取消请求可能落到另一实例，
//! 因此 worker 还必须在取闸后通过 DB 状态再确认一次（见
//! [`wait_until_cancelled`] 的周期回查）。内存通道只是本地加速，不是真相源。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::watch;

use crate::state::AppState;

static CHANNELS: OnceLock<Mutex<HashMap<i64, watch::Sender<bool>>>> = OnceLock::new();

fn channels() -> &'static Mutex<HashMap<i64, watch::Sender<bool>>> {
    CHANNELS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 取消订阅句柄：Drop 时移除注册项，避免任务结束后留下永久 map 项。
pub struct CancelRegistration {
    task_id: i64,
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        channels()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.task_id);
    }
}

/// 为任务注册取消通道，返回 RAII 注册守卫与订阅端。
///
/// 同一 task_id 重复注册（重试轮次使用新 task_id，正常不会冲突）会覆盖旧通道；
/// 旧 worker 已结束或捕获不到取消通知时仍会由 DB 终态检查兜底。
pub fn register(task_id: i64) -> (CancelRegistration, watch::Receiver<bool>) {
    let (tx, rx) = watch::channel(false);
    channels()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(task_id, tx);
    (CancelRegistration { task_id }, rx)
}

/// 通知本实例上等待中的 worker：该任务已被取消（幂等，无订阅者时静默）。
pub fn notify(task_id: i64) {
    if let Some(tx) = channels()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&task_id)
    {
        let _ = tx.send(true);
    }
}

fn is_cancelled(rx: &watch::Receiver<bool>) -> bool {
    *rx.borrow()
}

/// 等待取消（本地通知立即返回；跨实例取消依赖周期回查 DB 状态）。
///
/// 供 `resource_gate::enter_waiting_cancellable` 的取消 future 使用：
/// - 本地 `notify` 到达即返回；
/// - 每 `poll_interval` 回查一次任务状态，任务已不是 `pending`/`running`（被取消或
///   被孤儿回收器落 failed）就返回；
/// - DB 抖动时继续等待（不把查询失败误判成取消；真正的取消通知仍可唤醒）。
pub async fn wait_until_cancelled(
    state: &AppState,
    task_id: i64,
    rx: &mut watch::Receiver<bool>,
    poll_interval: Duration,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // 消费 interval 的立即首 tick
    loop {
        if is_cancelled(rx) {
            return;
        }
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    // 发送端意外销毁：退回按周期回查，避免空转。
                    tokio::time::sleep(poll_interval).await;
                }
            }
            _ = ticker.tick() => {
                match state.task_service.get_task_by_id(task_id, None).await {
                    Ok(task) if matches!(task.status.as_str(), "pending" | "running") => {}
                    Ok(_) => return,
                    Err(_) => {
                        tracing::debug!(task_id = task_id, "取消等待期间回查任务状态失败，继续等待下一次轮询");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_notify_and_drop_are_isolated_by_task_id() {
        let (g1, rx1) = register(9_001);
        let (g2, rx2) = register(9_002);
        notify(9_001);
        assert!(is_cancelled(&rx1));
        assert!(!is_cancelled(&rx2));
        assert!(rx1.has_changed().unwrap_or(false));
        assert!(!rx2.has_changed().unwrap_or(false));
        drop(g1);
        drop(g2);
        // 守卫释放后注册表不再持有该任务项：再通知是幂等 no-op
        notify(9_001);
        assert!(!is_cancelled(&rx2));
    }
}
