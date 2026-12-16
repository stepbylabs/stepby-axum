// stepby-axum/src/common/idempotency_slot.rs
//
//! 「已抢占的幂等槽位」RAII 守卫（b184）。
//!
//! 立案：`middleware/idempotency.rs` 用 `set_nx_ex` 抢占 `{user}:{key}` 槽位（TTL 24h），
//! 原本只在 `next.run(req).await` **返回之后**按响应状态决定是否 DEL。而 axum 的 handler
//! future 可被丢弃——客户端断开、外层 120s 止损层（router/mod.rs）、进程收尾都会让它停在
//! await 点上，此后那行 DEL **一次都不会执行** ⇒ 槽位挂到 TTL（24h）。期间客户端用同一
//! `Idempotency-Key` 重试一律 409，而第一次请求其实从未成功完成——"允许客户端安全重试"
//! 的语义被取消路径破坏。这与 `held_lock.rs` 修的是同一族缺陷，只是这里释放的是 DEL 而非 CAS。
//!
//! 与 `HeldLock` 同构：显式路径与 Drop 兜底**幂等共存** —— `armed` 表示"槽位仍待决"
//! （请求尚无定论）。成功响应 `keep()` disarm（保留槽位满 TTL，防止真正重复提交）；
//! 失败响应 `release().await` 删除槽位并 disarm（让客户端可用同 key 重试）；future 被取消
//! 时 Drop 发现仍 armed ⇒ spawn 后台任务删除槽位（同 `background::run_tracked`，超时 +
//! panic 隔离 + `bg:idempSlotRelease` 指标）。
//!
//! 边界：Drop 时若运行时已关闭（进程收尾），不 spawn —— 槽位由 TTL 自然失效；此时硬 spawn
//! 会触发"Drop 中 panic 导致双重 panic abort"。删除失败只告警（best-effort，TTL 兜底）。

use std::sync::Arc;

use async_trait::async_trait;

use crate::shared_store::{SharedStore, StoreError};

/// 槽位释放能力的最小契约（测试用记录器即可构造释放成功/失败/只走 Drop 三种断面）。
#[async_trait]
pub trait SlotReleaseOps: Send + Sync {
    async fn delete(&self, key: &str) -> Result<(), StoreError>;
}

#[async_trait]
impl SlotReleaseOps for dyn SharedStore {
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        SharedStore::del(self, std::slice::from_ref(&key.to_string()))
            .await
            .map(|_| ())
    }
}

/// 通用的「已抢占键」RAII 释放守卫别名（b184）。
///
/// 除了幂等槽，`common::write_guard` 的写路径互斥闸也复用同一实现：两者都是
/// 「`set_nx_ex` 抢占一个键 → 业务 await → 释放」，都需要 future 被取消时由 Drop 兜底删除。
/// 语义差异仅在使用方式——幂等槽成功时 `keep()`（保留槽位防重复提交），写闸成功/失败一律
/// `release()`（闸本就该在业务完成后释放）；取消路径两者都由 Drop 兜底。共用一份释放实现
/// 避免"两把锁两个严格度"（AGENTS ㉘）。
pub type HeldKeyLease<S> = IdempotencySlot<S>;

/// 已抢占的幂等槽位：离开作用域时若仍待决则自动删除（Drop 兜底）。
pub struct IdempotencySlot<S: SlotReleaseOps + ?Sized + 'static> {
    ops: Arc<S>,
    key: String,
    armed: bool,
}

impl<S: SlotReleaseOps + ?Sized + 'static> IdempotencySlot<S> {
    pub fn new(ops: Arc<S>, key: String) -> Self {
        Self {
            ops,
            key,
            armed: true,
        }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    /// 是否仍待决（测试钉住 keep/release 的 disarm 语义）。
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// 成功响应：保留槽位到 TTL，解除 Drop 兜底。
    pub fn keep(&mut self) {
        self.armed = false;
    }

    /// 失败响应：删除槽位允许重试，解除 Drop 兜底（best-effort）。
    ///
    /// b530：必须在 DEL await **返回之后**才 disarm——`release()` 自身也可被取消
    /// （请求 future 在等待共享态 RTT 时被丢弃）。旧实现先 disarm 再 await，取消窗口里
    /// Drop 不再补发删除 ⇒ 幂等槽位挂满 24h TTL、同 key 重试恒 409；修复后取消期间
    /// armed 保持为真，Drop 派生后台删除，与可能已到达服务端的显式 DEL 幂等共存。
    pub async fn release(&mut self) {
        if !self.armed {
            return;
        }
        let result = self.ops.delete(&self.key).await;
        self.armed = false;
        if let Err(e) = result {
            tracing::warn!(
                slot_key = %self.key,
                error = %e,
                "幂等槽位删除失败（将在 TTL 到期后自然失效）"
            );
        }
    }
}

impl<S: SlotReleaseOps + ?Sized + 'static> Drop for IdempotencySlot<S> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        // 运行时已关闭时静默跳过：槽位由 TTL 自然失效；此时 spawn 会 panic。
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let ops = self.ops.clone();
        let key = self.key.clone();
        rt.spawn(crate::common::background::run_tracked(
            "idempSlotRelease",
            crate::common::background::LIGHT_DB_BUDGET,
            Some(crate::observability::metrics::MetricsRegistry::global()),
            async move {
                if let Err(e) = ops.delete(&key).await {
                    tracing::warn!(
                        slot_key = %key,
                        error = %e,
                        "幂等槽位删除失败（Drop 兜底；将在 TTL 到期后自然失效）"
                    );
                }
            },
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;

    struct RecordingOps {
        calls: AtomicUsize,
        fail: AtomicBool,
        released: Notify,
    }

    impl RecordingOps {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(fail),
                released: Notify::new(),
            })
        }
    }

    #[async_trait]
    impl SlotReleaseOps for RecordingOps {
        async fn delete(&self, _key: &str) -> Result<(), StoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.released.notify_one();
            if self.fail.load(Ordering::SeqCst) {
                Err(StoreError::backend(&"注入的删除失败"))
            } else {
                Ok(())
            }
        }
    }

    fn key() -> String {
        "idempotency:42:k1".to_string()
    }

    /// b530：release() 等待 DEL 返回时被取消不得提前 disarm，否则槽位挂满 24h TTL。
    /// 第一次删除停在 never-ready future 上；取消后守卫必须仍为 armed，Drop 补发删除。
    struct BlockingOnceOps {
        calls: AtomicUsize,
        released: Notify,
        block_next: AtomicBool,
    }

    impl BlockingOnceOps {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                released: Notify::new(),
                block_next: AtomicBool::new(true),
            })
        }
    }

    #[async_trait]
    impl SlotReleaseOps for BlockingOnceOps {
        async fn delete(&self, _key: &str) -> Result<(), StoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.block_next.swap(false, Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.released.notify_one();
            Ok(())
        }
    }

    #[tokio::test]
    async fn cancelled_release_stays_armed_and_drop_deletes() {
        let ops = BlockingOnceOps::new();
        let mut slot = IdempotencySlot::new(ops.clone(), key());
        let timed =
            tokio::time::timeout(std::time::Duration::from_millis(20), slot.release()).await;
        assert!(
            timed.is_err(),
            "夹具：第一次删除必须停在 await 上，不能提前完成"
        );
        assert!(
            slot.is_armed(),
            "release await 被取消时不得提前 disarm（否则 Drop 不补发删除）"
        );
        drop(slot);
        tokio::time::timeout(std::time::Duration::from_secs(3), ops.released.notified())
            .await
            .expect("Drop 必须补发后台删除");
        assert_eq!(
            ops.calls.load(Ordering::SeqCst),
            2,
            "显式删除被取消后 Drop 必须再删一次"
        );
    }

    #[tokio::test]
    async fn keep_disarms_and_does_not_delete() {
        let ops = RecordingOps::new(false);
        let mut slot = IdempotencySlot::new(ops.clone(), key());
        assert!(slot.is_armed());
        slot.keep();
        assert!(!slot.is_armed());
        drop(slot);
        assert_eq!(ops.calls.load(Ordering::SeqCst), 0, "成功保留槽位不得删除");
    }

    #[tokio::test]
    async fn release_deletes_once_and_disarms() {
        let ops = RecordingOps::new(false);
        let mut slot = IdempotencySlot::new(ops.clone(), key());
        slot.release().await;
        assert!(!slot.is_armed());
        drop(slot);
        assert_eq!(
            ops.calls.load(Ordering::SeqCst),
            1,
            "显式释放与 Drop 兜底必须幂等共存，恰好删一次"
        );
    }

    #[tokio::test]
    async fn release_failure_still_disarms_best_effort() {
        let ops = RecordingOps::new(true);
        let mut slot = IdempotencySlot::new(ops.clone(), key());
        slot.release().await;
        drop(slot);
        assert_eq!(
            ops.calls.load(Ordering::SeqCst),
            1,
            "删除失败只告警，不重试（TTL 兜底），且不重复删"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn drop_when_still_armed_spawns_background_delete() {
        let ops = RecordingOps::new(false);
        {
            let _slot = IdempotencySlot::new(ops.clone(), key());
            // 离开作用域时仍 armed ⇒ Drop 必须派生后台删除任务
        }
        // 等后台任务完成（run_tracked 在 tokio runtime 上派生）
        tokio::time::timeout(std::time::Duration::from_secs(3), ops.released.notified())
            .await
            .expect("Drop 兜底必须派生后台删除任务");
        assert_eq!(ops.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn key_accessor_returns_the_slot_key() {
        let ops = RecordingOps::new(false);
        let slot = IdempotencySlot::new(ops, key());
        assert_eq!(slot.key(), "idempotency:42:k1");
    }
}
