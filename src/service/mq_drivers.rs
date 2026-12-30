// stepby-axum/src/service/mq_drivers.rs
//! 可插拔 MQ 外部驱动（b685 · 路线图 M4）：RabbitMQ / Kafka / NATS JetStream。
//!
//! 全部驱动按 Cargo feature 条件编译（`mq-rabbitmq` / `mq-kafka` / `mq-nats`），
//! 默认构建不引入依赖、不编入任何分支；未编译的 provider 在 `MqProvider::parse_strict`
//! 阶段即 fail-closed 拒绝启动，因此这里不会出现“未实现占位分支”。
//!
//! 耐久性底线（与路线图 §2.3 对齐）：
//! - RabbitMQ：持久 topic exchange + 耐久队列（绑定 `{topic_prefix}.#`，AMQP 通配符 `#`）+ delivery_mode=2
//!   + publisher confirms（每个事件等待 broker ack，nack 视为失败重试）；
//! - Kafka：`acks=all` + `enable.idempotence=true`；消息 key 为 `{event_type}:{tenant_id}`
//!   保证同事件类型同租户落同一分区有序；
//! - NATS：JetStream File 持久流（自动 `get_or_create_stream`，捕获 `{subject}.>`），
//!   以 `Nats-Msg-Id = event_id` 启用 broker 端重复抑制（core NATS 不满足持久投递，不提供）。
//!
//! 连接生命周期：启动期只构造轻量句柄（无网络 I/O，broker 暂时不可达不阻断进程启动）；
//! 首次投递懒建连并初始化耐久拓扑；任何建连/发布错误都会丢弃缓存连接，下次投递重连，
//! 由 dispatcher 的 outbox 退避重试/死信机制兜底。

/// 外部 broker 单次操作（建连/声明/发布确认）超时；超时按投递失败计入 outbox 退避。
#[cfg(any(feature = "mq-rabbitmq", feature = "mq-kafka", feature = "mq-nats"))]
const MQ_DRIVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 将错误文本中可能出现的 `scheme://user:pass@host` userinfo 段替换为 `***@`，
/// 防止驱动原始错误通过 `last_error`/日志泄露连接串口令。
#[cfg(any(
    test,
    feature = "mq-rabbitmq",
    feature = "mq-kafka",
    feature = "mq-nats"
))]
fn redact_credentials(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("://") {
        out.push_str(&rest[..pos + 3]);
        let after = &rest[pos + 3..];
        if let Some(at) = after.find('@') {
            let boundary = after
                .find(|c: char| c.is_whitespace() || c == '/')
                .unwrap_or(after.len());
            if at < boundary {
                out.push_str("***@");
                rest = &after[at + 1..];
                continue;
            }
        }
        rest = after;
    }
    out.push_str(rest);
    out.truncate(240);
    out
}

// ============================================================================
// RabbitMQ（lapin，feature mq-rabbitmq）
// ============================================================================

#[cfg(feature = "mq-rabbitmq")]
mod rabbitmq {
    use super::{MQ_DRIVER_TIMEOUT, redact_credentials};
    use crate::config::settings::MqConfig;
    use crate::service::mq_service::MessageQueuePublisher;
    use lapin::options::{
        BasicPublishOptions, ConfirmSelectOptions, ExchangeDeclareOptions, QueueBindOptions,
        QueueDeclareOptions,
    };
    use lapin::types::FieldTable;
    use lapin::{BasicProperties, Connection, ConnectionProperties, ExchangeKind};
    use tokio::sync::Mutex;

    struct RabbitState {
        _conn: Connection,
        channel: lapin::Channel,
    }

    /// RabbitMQ 驱动：topic exchange + 耐久队列 + publisher confirms。
    pub struct RabbitMqPublisher {
        url: String,
        exchange: String,
        queue: String,
        binding_key: String,
        state: Mutex<Option<RabbitState>>,
    }

    impl RabbitMqPublisher {
        pub fn new(cfg: &MqConfig) -> Result<Self, String> {
            let url = cfg.rabbitmq.url.trim().to_string();
            if url.is_empty() {
                return Err("rabbitmq_url_missing".to_string());
            }
            Ok(Self {
                url,
                exchange: cfg.rabbitmq.exchange.trim().to_string(),
                queue: cfg.rabbitmq_queue_name(),
                binding_key: cfg.rabbitmq_binding_key(),
                state: Mutex::new(None),
            })
        }

        async fn connect(&self) -> Result<RabbitState, String> {
            let conn = tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                Connection::connect(&self.url, ConnectionProperties::default()),
            )
            .await
            .map_err(|_| "rabbitmq_connect_timeout".to_string())?
            .map_err(|e| {
                format!(
                    "rabbitmq_connect_failed: {}",
                    redact_credentials(&e.to_string())
                )
            })?;
            let channel = tokio::time::timeout(MQ_DRIVER_TIMEOUT, conn.create_channel())
                .await
                .map_err(|_| "rabbitmq_channel_timeout".to_string())?
                .map_err(|e| {
                    format!(
                        "rabbitmq_channel_failed: {}",
                        redact_credentials(&e.to_string())
                    )
                })?;
            tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                channel.exchange_declare(
                    self.exchange.clone().into(),
                    ExchangeKind::Topic,
                    ExchangeDeclareOptions {
                        durable: true,
                        ..Default::default()
                    },
                    FieldTable::default(),
                ),
            )
            .await
            .map_err(|_| "rabbitmq_exchange_declare_timeout".to_string())?
            .map_err(|e| {
                format!(
                    "rabbitmq_exchange_declare_failed: {}",
                    redact_credentials(&e.to_string())
                )
            })?;
            tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                channel.queue_declare(
                    self.queue.clone().into(),
                    QueueDeclareOptions {
                        durable: true,
                        ..Default::default()
                    },
                    FieldTable::default(),
                ),
            )
            .await
            .map_err(|_| "rabbitmq_queue_declare_timeout".to_string())?
            .map_err(|e| {
                format!(
                    "rabbitmq_queue_declare_failed: {}",
                    redact_credentials(&e.to_string())
                )
            })?;
            tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                channel.queue_bind(
                    self.queue.clone().into(),
                    self.exchange.clone().into(),
                    self.binding_key.clone().into(),
                    QueueBindOptions::default(),
                    FieldTable::default(),
                ),
            )
            .await
            .map_err(|_| "rabbitmq_queue_bind_timeout".to_string())?
            .map_err(|e| {
                format!(
                    "rabbitmq_queue_bind_failed: {}",
                    redact_credentials(&e.to_string())
                )
            })?;
            tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                channel.confirm_select(ConfirmSelectOptions::default()),
            )
            .await
            .map_err(|_| "rabbitmq_confirm_select_timeout".to_string())?
            .map_err(|e| {
                format!(
                    "rabbitmq_confirm_select_failed: {}",
                    redact_credentials(&e.to_string())
                )
            })?;
            Ok(RabbitState {
                _conn: conn,
                channel,
            })
        }
    }

    #[async_trait::async_trait]
    impl MessageQueuePublisher for RabbitMqPublisher {
        fn provider_name(&self) -> &'static str {
            "rabbitmq"
        }

        async fn publish(
            &self,
            topic: &str,
            event_id: &str,
            _tenant_id: i64,
            event_type: &str,
            message: &str,
        ) -> Result<(), String> {
            let mut guard = self.state.lock().await;
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            let state = guard.as_ref().expect("rabbit state initialized");
            let props = BasicProperties::default()
                .with_delivery_mode(2)
                .with_content_type("application/json".into())
                .with_message_id(event_id.to_string().into())
                .with_type(event_type.to_string().into());
            let publish = async {
                let confirm = state
                    .channel
                    .basic_publish(
                        self.exchange.clone().into(),
                        topic.to_string().into(),
                        BasicPublishOptions::default(),
                        message.as_bytes(),
                        props,
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "rabbitmq_publish_failed: {}",
                            redact_credentials(&e.to_string())
                        )
                    })?
                    .await
                    .map_err(|e| {
                        format!(
                            "rabbitmq_confirm_failed: {}",
                            redact_credentials(&e.to_string())
                        )
                    })?;
                if confirm.is_ack() {
                    Ok(())
                } else {
                    Err("rabbitmq_publish_nacked".to_string())
                }
            };
            match tokio::time::timeout(MQ_DRIVER_TIMEOUT, publish).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => {
                    // 连接/通道可能已失效：丢弃缓存，下次投递重新建连并重声明拓扑
                    *guard = None;
                    Err(e)
                }
                Err(_) => {
                    *guard = None;
                    Err("rabbitmq_publish_confirm_timeout".to_string())
                }
            }
        }
    }
}

#[cfg(feature = "mq-rabbitmq")]
pub use rabbitmq::RabbitMqPublisher;

// ============================================================================
// Kafka（rdkafka，feature mq-kafka）
// ============================================================================

#[cfg(feature = "mq-kafka")]
mod kafka {
    use super::{MQ_DRIVER_TIMEOUT, redact_credentials};
    use crate::config::settings::MqConfig;
    use crate::service::mq_service::MessageQueuePublisher;
    use rdkafka::ClientConfig;
    use rdkafka::producer::{FutureProducer, FutureRecord};

    /// Kafka 驱动：`acks=all` + 幂等生产者，key 为 `{event_type}:{tenant_id}`。
    pub struct KafkaPublisher {
        producer: FutureProducer,
        topic: String,
    }

    impl KafkaPublisher {
        pub fn new(cfg: &MqConfig) -> Result<Self, String> {
            let brokers = cfg
                .kafka
                .brokers
                .iter()
                .map(|b| b.trim())
                .filter(|b| !b.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            if brokers.is_empty() {
                return Err("kafka_brokers_missing".to_string());
            }
            let producer: FutureProducer = ClientConfig::new()
                .set("bootstrap.servers", brokers)
                .set("acks", "all")
                .set("enable.idempotence", "true")
                .set("message.timeout.ms", "5000")
                .set("request.timeout.ms", "3000")
                .set("socket.timeout.ms", "3000")
                .set("reconnect.backoff.ms", "500")
                .set("reconnect.backoff.max.ms", "5000")
                .set("security.protocol", "plaintext")
                .create()
                .map_err(|e| {
                    format!(
                        "kafka_producer_create_failed: {}",
                        redact_credentials(&e.to_string())
                    )
                })?;
            Ok(Self {
                producer,
                topic: cfg.kafka.topic.trim().to_string(),
            })
        }
    }

    #[async_trait::async_trait]
    impl MessageQueuePublisher for KafkaPublisher {
        fn provider_name(&self) -> &'static str {
            "kafka"
        }

        async fn publish(
            &self,
            _topic: &str,
            _event_id: &str,
            tenant_id: i64,
            event_type: &str,
            message: &str,
        ) -> Result<(), String> {
            let key = format!("{event_type}:{tenant_id}");
            // FutureRecord 借用局部 payload/message；send 驱动需要其活到调用结束
            let record = FutureRecord::to(&self.topic).payload(message).key(&key);
            match tokio::time::timeout(
                MQ_DRIVER_TIMEOUT,
                self.producer
                    .send(record, std::time::Duration::from_millis(500)),
            )
            .await
            {
                Ok(Ok(delivery)) => {
                    tracing::debug!(
                        partition = delivery.partition,
                        offset = delivery.offset,
                        "kafka event delivered"
                    );
                    Ok(())
                }
                Ok(Err((e, _))) => Err(format!(
                    "kafka_publish_failed: {}",
                    redact_credentials(&e.to_string())
                )),
                Err(_) => Err("kafka_publish_timeout".to_string()),
            }
        }
    }
}

#[cfg(feature = "mq-kafka")]
pub use kafka::KafkaPublisher;

// ============================================================================
// NATS JetStream（async-nats，feature mq-nats）
// ============================================================================

#[cfg(feature = "mq-nats")]
mod nats {
    use super::{MQ_DRIVER_TIMEOUT, redact_credentials};
    use crate::config::settings::MqConfig;
    use crate::service::mq_service::MessageQueuePublisher;
    use async_nats::jetstream::{self, stream::StorageType};
    use tokio::sync::Mutex;

    /// NATS JetStream 驱动：File 持久流 + `Nats-Msg-Id` 幂等发布确认。
    pub struct NatsPublisher {
        url: String,
        stream_name: String,
        stream_subject: String,
        state: Mutex<Option<jetstream::Context>>,
    }

    impl NatsPublisher {
        pub fn new(cfg: &MqConfig) -> Result<Self, String> {
            let url = cfg.nats.url.trim().to_string();
            if url.is_empty() {
                return Err("nats_url_missing".to_string());
            }
            Ok(Self {
                url,
                stream_name: cfg.nats_stream_name(),
                stream_subject: cfg.nats_stream_subject_wildcard(),
                state: Mutex::new(None),
            })
        }

        async fn connect(&self) -> Result<jetstream::Context, String> {
            let client = tokio::time::timeout(MQ_DRIVER_TIMEOUT, async_nats::connect(&self.url))
                .await
                .map_err(|_| "nats_connect_timeout".to_string())?
                .map_err(|e| {
                    format!(
                        "nats_connect_failed: {}",
                        redact_credentials(&e.to_string())
                    )
                })?;
            let js = jetstream::new(client);
            let stream_cfg = jetstream::stream::Config {
                name: self.stream_name.clone(),
                subjects: vec![self.stream_subject.clone()],
                storage: StorageType::File,
                // 固定上限防止持久流无限膨胀；Default 的 DiscardPolicy::Old 淘汰最旧消息
                max_bytes: 1_073_741_824,
                max_messages: 1_000_000,
                ..Default::default()
            };
            tokio::time::timeout(MQ_DRIVER_TIMEOUT, js.get_or_create_stream(stream_cfg))
                .await
                .map_err(|_| "nats_stream_init_timeout".to_string())?
                .map_err(|e| {
                    format!(
                        "nats_stream_init_failed: {}",
                        redact_credentials(&e.to_string())
                    )
                })?;
            Ok(js)
        }
    }

    #[async_trait::async_trait]
    impl MessageQueuePublisher for NatsPublisher {
        fn provider_name(&self) -> &'static str {
            "nats"
        }

        async fn publish(
            &self,
            topic: &str,
            event_id: &str,
            _tenant_id: i64,
            _event_type: &str,
            message: &str,
        ) -> Result<(), String> {
            let mut guard = self.state.lock().await;
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            let js = guard.as_ref().expect("nats state initialized");
            let mut headers = async_nats::HeaderMap::new();
            headers.insert("Nats-Msg-Id", event_id.to_string());
            let payload = message.as_bytes().to_vec().into();
            let publish = async {
                let ack_fut = js
                    .publish_with_headers(topic.to_string(), headers, payload)
                    .await
                    .map_err(|e| {
                        format!(
                            "nats_publish_failed: {}",
                            redact_credentials(&e.to_string())
                        )
                    })?;
                ack_fut.await.map_err(|e| {
                    format!(
                        "nats_publish_ack_failed: {}",
                        redact_credentials(&e.to_string())
                    )
                })?;
                Ok::<(), String>(())
            };
            match tokio::time::timeout(MQ_DRIVER_TIMEOUT, publish).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => {
                    *guard = None;
                    Err(e)
                }
                Err(_) => {
                    *guard = None;
                    Err("nats_publish_ack_timeout".to_string())
                }
            }
        }
    }
}

#[cfg(feature = "mq-nats")]
pub use nats::NatsPublisher;

// 无任何外部驱动 feature 时，本模块只保留上方文档注释；provider 解析层
// `MqProvider::parse_strict` 已对这些 provider 返回点名 feature 的未编译错误。

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "mq-kafka")]
    use crate::config::settings::MqKafkaConfig;
    use crate::config::settings::{MqConfig, MqNatsConfig, MqRabbitmqConfig};
    #[cfg(any(feature = "mq-rabbitmq", feature = "mq-kafka", feature = "mq-nats"))]
    use crate::config::settings::{MqProvider, RedisConfig};

    #[cfg(any(feature = "mq-rabbitmq", feature = "mq-kafka", feature = "mq-nats"))]
    fn dummy_redis() -> RedisConfig {
        RedisConfig {
            url: "redis://127.0.0.1:6379/0".to_string(),
            cmd_timeout_secs: 3,
            tls: Default::default(),
        }
    }

    #[test]
    fn mq_config_debug_redacts_broker_urls_and_nats_derived_names() {
        let cfg = MqConfig {
            rabbitmq: MqRabbitmqConfig {
                url: "amqp://user:supersecret@127.0.0.1:5672/%2f".to_string(),
                exchange: "stepby.events".to_string(),
            },
            nats: MqNatsConfig {
                url: "nats://user:supersecret@127.0.0.1:4222".to_string(),
                subject: "stepby.events".to_string(),
            },
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("supersecret"), "Debug 不得泄露 broker 口令");
        assert!(dbg.contains("<redacted>"));
        assert_eq!(cfg.nats_stream_name(), "STEPBY_EVENTS");
        assert_eq!(cfg.nats_stream_subject_wildcard(), "stepby.events.>");
        assert_eq!(cfg.rabbitmq_queue_name(), "stepby.events.queue");
        assert_eq!(cfg.rabbitmq_binding_key(), "stepby.events.#");
        assert_eq!(cfg.public_target_summary(), "off");
    }

    #[test]
    fn redact_credentials_masks_userinfo_only() {
        assert_eq!(
            redact_credentials("connect amqp://alice:topsecret@mq.local:5672/vhost failed"),
            "connect amqp://***@mq.local:5672/vhost failed"
        );
        assert_eq!(
            redact_credentials("plain error without url"),
            "plain error without url"
        );
    }

    #[cfg(feature = "mq-rabbitmq")]
    #[test]
    fn rabbitmq_provider_is_compiled_and_config_is_strict() {
        assert_eq!(
            MqProvider::parse_strict("rabbitmq").unwrap(),
            MqProvider::Rabbitmq
        );
        let mut cfg = MqConfig {
            provider: "rabbitmq".to_string(),
            ..Default::default()
        };
        cfg.rabbitmq.url = "amqp://guest:guest@127.0.0.1:5672/%2f".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        cfg.rabbitmq.url = "http://127.0.0.1:5672".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
        cfg.rabbitmq.url = "amqp://CHANGE_ME@127.0.0.1:5672".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
        cfg.rabbitmq.url = "amqp://guest:guest@127.0.0.1:5672/%2f".to_string();
        cfg.rabbitmq.exchange = "bad exchange".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
    }

    #[cfg(feature = "mq-kafka")]
    #[test]
    fn kafka_provider_is_compiled_and_config_is_strict() {
        assert_eq!(
            MqProvider::parse_strict("kafka").unwrap(),
            MqProvider::Kafka
        );
        let mut cfg = MqConfig {
            provider: "kafka".to_string(),
            ..Default::default()
        };
        assert!(
            cfg.validate_self(&dummy_redis()).is_err(),
            "缺 brokers 必须拒绝"
        );
        cfg.kafka = MqKafkaConfig {
            brokers: vec!["127.0.0.1:9092".to_string()],
            topic: "stepby.events".to_string(),
        };
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        cfg.kafka.brokers = vec!["http://127.0.0.1:9092".to_string()];
        assert!(cfg.validate_self(&dummy_redis()).is_err());
        cfg.kafka.brokers = vec!["127.0.0.1".to_string()];
        assert!(cfg.validate_self(&dummy_redis()).is_err());
        cfg.kafka.brokers = vec!["127.0.0.1:9092".to_string()];
        cfg.kafka.topic = "bad topic*".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
    }

    #[cfg(feature = "mq-nats")]
    #[test]
    fn nats_provider_is_compiled_and_config_is_strict() {
        assert_eq!(MqProvider::parse_strict("nats").unwrap(), MqProvider::Nats);
        let mut cfg = MqConfig {
            provider: "nats".to_string(),
            ..Default::default()
        };
        cfg.nats.url = "nats://127.0.0.1:4222".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        cfg.nats.url = "http://127.0.0.1:4222".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
        cfg.nats.url = "nats://127.0.0.1:4222".to_string();
        cfg.nats.subject = "stepby.other".to_string();
        assert!(
            cfg.validate_self(&dummy_redis()).is_err(),
            "subject 与 topic_prefix 不一致必须拒绝（否则流捕获不到）"
        );
        cfg.nats.subject = "stepby.*".to_string();
        assert!(cfg.validate_self(&dummy_redis()).is_err());
    }

    /// 真实 broker 集成测试共用：SQLite 内存 outbox 建表 + 写入一行 + 真实驱动
    /// 执行一轮 dispatch_once，断言 outbox 行 CAS 置为 published。返回 event_id。
    #[cfg(any(feature = "mq-rabbitmq", feature = "mq-kafka", feature = "mq-nats"))]
    async fn dispatch_one_through_real_outbox(
        publisher: std::sync::Arc<dyn crate::service::mq_service::MessageQueuePublisher>,
        cfg: &MqConfig,
        tenant_id: i64,
    ) -> (String, String) {
        use crate::entity::sys_event_outbox::{
            ActiveModel as OutboxActiveModel, Column as OutboxColumn, Entity as SysEventOutbox,
        };
        use crate::service::mq_service::{OUTBOX_STATUS_PUBLISHED, dispatch_once};
        use sea_orm::*;

        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            r#"CREATE TABLE sys_event_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id VARCHAR(64) NOT NULL,
                tenant_id BIGINT NOT NULL DEFAULT 0,
                event_type VARCHAR(128) NOT NULL,
                payload TEXT NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at DATETIME,
                lease_owner VARCHAR(128),
                lease_until DATETIME,
                last_error VARCHAR(512),
                created_at DATETIME NOT NULL,
                published_at DATETIME
            )"#,
        )
        .await
        .unwrap();
        let event_id = format!("evt-it-{}", uuid::Uuid::new_v4());
        let payload = serde_json::json!({
            "source": "stepby",
            "event": "tenant.created",
            "occurredAt": "2026-12-31T00:00:00",
            "data": { "tenantId": tenant_id }
        });
        let now = chrono::Utc::now().naive_utc();
        SysEventOutbox::insert(OutboxActiveModel {
            id: NotSet,
            event_id: Set(event_id.clone()),
            tenant_id: Set(tenant_id),
            event_type: Set("tenant.created".to_string()),
            payload: Set(payload.to_string()),
            status: Set("pending".to_string()),
            attempts: Set(0),
            next_retry_at: Set(None),
            lease_owner: Set(None),
            lease_until: Set(None),
            last_error: Set(None),
            created_at: Set(now),
            published_at: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        let stats = dispatch_once(&db, publisher.as_ref(), cfg, "it-owner", now)
            .await
            .expect("dispatch_once 不应返回 DB 错误");
        assert_eq!(stats.claimed, 1, "应领取 1 行 outbox");
        assert_eq!(
            stats.published, 1,
            "真实 broker 投递应成功（retried={}, dead={}）",
            stats.retried, stats.dead
        );
        let row = SysEventOutbox::find()
            .filter(OutboxColumn::EventId.eq(&event_id))
            .one(&db)
            .await
            .unwrap()
            .expect("outbox 行应存在");
        assert_eq!(row.status, OUTBOX_STATUS_PUBLISHED);
        assert_eq!(row.attempts, 1);
        assert!(row.published_at.is_some());
        (
            event_id,
            format!("{}.{}", cfg.topic_prefix, "tenant.created"),
        )
    }

    #[cfg(feature = "mq-rabbitmq")]
    #[tokio::test]
    #[ignore = "需要真实 RabbitMQ：设置 MQ_IT_RABBITMQ_URL 后带 --ignored 运行"]
    async fn mq_driver_it_rabbitmq_outbox_publish_confirm_and_get() {
        use crate::service::mq_service::MessageQueuePublisher;
        use lapin::options::{BasicAckOptions, BasicGetOptions, QueueDeclareOptions};
        use lapin::types::FieldTable;
        use lapin::{Connection, ConnectionProperties};

        let url = std::env::var("MQ_IT_RABBITMQ_URL").expect("需设置 MQ_IT_RABBITMQ_URL");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let exchange = format!("stepby.it.{suffix}");
        let cfg = MqConfig {
            provider: "rabbitmq".to_string(),
            rabbitmq: MqRabbitmqConfig {
                url: url.clone(),
                exchange: exchange.clone(),
            },
            ..Default::default()
        };
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        let publisher: std::sync::Arc<dyn MessageQueuePublisher> =
            std::sync::Arc::new(RabbitMqPublisher::new(&cfg).expect("publisher new"));
        let (event_id, topic) = dispatch_one_through_real_outbox(publisher, &cfg, 7).await;

        // 用独立 AMQP 连接从耐久队列读取并校验线消息，再 ack 清除
        let conn = Connection::connect(&url, ConnectionProperties::default())
            .await
            .expect("consumer connect");
        let channel = conn.create_channel().await.expect("consumer channel");
        let queue = cfg.rabbitmq_queue_name();
        let declared = channel
            .queue_declare(
                queue.clone().into(),
                QueueDeclareOptions {
                    passive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .expect("队列应已由驱动声明为耐久队列");
        assert_eq!(declared.name().as_str(), queue);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let msg = loop {
            if let Some(m) = channel
                .basic_get(queue.clone().into(), BasicGetOptions { no_ack: false })
                .await
                .expect("basic_get")
            {
                break m;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "等待 RabbitMQ 消息超时"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        assert_eq!(msg.routing_key.as_str(), topic);
        assert_eq!(
            msg.properties.message_id().as_ref().map(|s| s.to_string()),
            Some(event_id.clone())
        );
        let wire: serde_json::Value =
            serde_json::from_slice(&msg.delivery.data).expect("线消息 JSON");
        assert_eq!(wire["id"], event_id);
        assert_eq!(wire["event"], "tenant.created");
        assert_eq!(wire["topic"], topic);
        assert_eq!(wire["data"]["tenantId"], 7);
        msg.delivery
            .ack(BasicAckOptions::default())
            .await
            .expect("ack");
    }

    #[cfg(feature = "mq-kafka")]
    #[tokio::test]
    #[ignore = "需要真实 Kafka：设置 MQ_IT_KAFKA_BROKERS 后带 --ignored 运行"]
    async fn mq_driver_it_kafka_outbox_publish_acks_all_and_consume() {
        use crate::service::mq_service::MessageQueuePublisher;
        use rdkafka::ClientConfig;
        use rdkafka::Message;
        use rdkafka::consumer::{Consumer, StreamConsumer};

        let brokers = std::env::var("MQ_IT_KAFKA_BROKERS").expect("需设置 MQ_IT_KAFKA_BROKERS");
        let brokers_vec: Vec<String> = brokers
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let topic = format!("stepby.it.{}", uuid::Uuid::new_v4().simple());
        let cfg = MqConfig {
            provider: "kafka".to_string(),
            kafka: MqKafkaConfig {
                brokers: brokers_vec,
                topic: topic.clone(),
            },
            ..Default::default()
        };
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        let publisher: std::sync::Arc<dyn MessageQueuePublisher> =
            std::sync::Arc::new(KafkaPublisher::new(&cfg).expect("publisher new"));
        let (event_id, expected_topic) = dispatch_one_through_real_outbox(publisher, &cfg, 7).await;
        assert_eq!(expected_topic, format!("stepby.events.tenant.created"));

        let group_id = format!("stepby-it-{}", uuid::Uuid::new_v4().simple());
        let consumer: StreamConsumer = ClientConfig::new()
            .set("bootstrap.servers", brokers)
            .set("group.id", group_id)
            .set("auto.offset.reset", "earliest")
            .set("session.timeout.ms", "6000")
            .create()
            .expect("consumer create");
        consumer.subscribe(&[&topic]).expect("subscribe");
        let received = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                match consumer.recv().await {
                    Ok(m) => break m,
                    Err(_) => continue,
                }
            }
        })
        .await
        .expect("等待 Kafka 消息超时");
        let payload = received.payload_view::<str>().unwrap().unwrap();
        let wire: serde_json::Value = serde_json::from_str(payload).expect("线消息 JSON");
        assert_eq!(wire["id"], event_id);
        assert_eq!(wire["event"], "tenant.created");
        assert_eq!(wire["topic"], expected_topic);
        assert_eq!(wire["data"]["tenantId"], 7);
        assert_eq!(
            received.key_view::<str>().unwrap().unwrap(),
            "tenant.created:7",
            "Kafka key 应为 {{event_type}}:{{tenant_id}}"
        );
    }

    #[cfg(feature = "mq-nats")]
    #[tokio::test]
    #[ignore = "需要真实 NATS JetStream：设置 MQ_IT_NATS_URL 后带 --ignored 运行"]
    async fn mq_driver_it_nats_outbox_publish_jetstream_dedup_and_consume() {
        use crate::service::mq_service::MessageQueuePublisher;
        use async_nats::jetstream::consumer::PullConsumer;
        use futures::StreamExt;

        let url = std::env::var("MQ_IT_NATS_URL").expect("需设置 MQ_IT_NATS_URL");
        let prefix = format!("stepby.it.{}", uuid::Uuid::new_v4().simple());
        let cfg = MqConfig {
            provider: "nats".to_string(),
            topic_prefix: prefix.clone(),
            nats: MqNatsConfig {
                url: url.clone(),
                subject: prefix.clone(),
            },
            ..Default::default()
        };
        assert!(cfg.validate_self(&dummy_redis()).is_ok());
        let publisher: std::sync::Arc<dyn MessageQueuePublisher> =
            std::sync::Arc::new(NatsPublisher::new(&cfg).expect("publisher new"));
        let (event_id, topic) = dispatch_one_through_real_outbox(publisher.clone(), &cfg, 7).await;
        // 同一 event_id 重发一次：JetStream 以 Nats-Msg-Id 去重，流内消息数仍应为 1
        let wire = serde_json::json!({
            "source": "stepby", "event": "tenant.created", "occurredAt": "2026-12-31T00:00:00",
            "data": {"tenantId": 7}, "id": event_id, "attempt": 1, "topic": topic
        });
        publisher
            .publish(&topic, &event_id, 7, "tenant.created", &wire.to_string())
            .await
            .expect("重复发布应成功确认（broker 去重）");

        let client = async_nats::connect(&url).await.expect("nats connect");
        let js = async_nats::jetstream::new(client);
        let mut stream = js
            .get_stream(&cfg.nats_stream_name())
            .await
            .expect("JetStream 流应已由驱动创建");
        let info = stream.info().await.expect("stream info");
        assert_eq!(
            info.state.messages, 1,
            "Nats-Msg-Id 去重应使同 event_id 两次发布只落 1 条"
        );
        let consumer: PullConsumer = stream
            .create_consumer(async_nats::jetstream::consumer::pull::Config {
                durable_name: Some(format!("it-{}", uuid::Uuid::new_v4().simple())),
                ack_policy: async_nats::jetstream::consumer::AckPolicy::Explicit,
                ..Default::default()
            })
            .await
            .expect("pull consumer");
        let mut messages = consumer
            .fetch()
            .max_messages(1)
            .messages()
            .await
            .expect("fetch messages");
        let msg = tokio::time::timeout(std::time::Duration::from_secs(10), messages.next())
            .await
            .expect("等待 NATS 消息超时")
            .expect("应收到消息")
            .expect("message ok");
        assert_eq!(msg.subject.as_str(), topic);
        let payload: serde_json::Value = serde_json::from_slice(&msg.payload).expect("线消息 JSON");
        assert_eq!(payload["id"], event_id);
        assert_eq!(payload["event"], "tenant.created");
        assert_eq!(payload["topic"], topic);
        assert_eq!(payload["data"]["tenantId"], 7);
        msg.ack().await.expect("ack");
    }
}
