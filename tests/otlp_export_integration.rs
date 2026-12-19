//! b646 集成测试：真实进程全局总线 → OTLP 导出器 → 本地 HTTP Collector。
//!
//! 与 `observability::otlp` 的模块单测互补：这里从 `init_from_settings` 全局入口启动，
//! 通过 `TraceBus::global().record`、`ErrorLogBus::global().record`、`MetricsRegistry::global()`
//! 写入真实信号，验证队列、批量任务、HTTP 出站与脱敏全链路（不使用模块内部私有入口）。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use stepby_axum::config::settings::OtlpConfig;
use stepby_axum::observability::error_log::{ErrorEntry, ErrorLogBus};
use stepby_axum::observability::metrics::MetricsRegistry;
use stepby_axum::observability::otlp;
use stepby_axum::observability::trace::{
    CURRENT_TRACE, TraceBus, TraceCollector, TraceRecord, TraceSpanRecord,
};

#[derive(Clone, Debug)]
struct Captured {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

fn spawn_collector() -> (
    SocketAddr,
    Arc<Mutex<Vec<Captured>>>,
    Arc<AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind collector");
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let captured_clone = captured.clone();
    let stop_clone = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let mut header_end = None;
                    let mut content_length = 0usize;
                    loop {
                        match stream.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if header_end.is_none()
                                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    header_end = Some(pos + 4);
                                    let head = String::from_utf8_lossy(&buf[..pos]);
                                    for line in head.lines() {
                                        if let Some((k, v)) = line.split_once(':')
                                            && k.eq_ignore_ascii_case("content-length")
                                        {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                                if let Some(end) = header_end
                                    && buf.len() >= end + content_length
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let Some(end) = header_end else { continue };
                    let head = String::from_utf8_lossy(&buf[..end - 4]).to_string();
                    let mut lines = head.lines();
                    let path = lines
                        .next()
                        .unwrap_or_default()
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[end..]).to_string();
                    captured_clone.lock().unwrap().push(Captured {
                        path,
                        headers,
                        body,
                    });
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, captured, stop, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_global_buses_export_to_local_otlp_collector() {
    let (addr, captured, stop, collector) = spawn_collector();
    let cfg = OtlpConfig {
        mode: "otlp-http".to_string(),
        endpoint: format!("http://{addr}"),
        service_name: "stepby-axum-it".to_string(),
        timeout_secs: 2,
        interval_secs: 1,
        batch_size: 8,
        queue_capacity: 128,
        export_traces: true,
        export_metrics: true,
        export_logs: true,
        ..OtlpConfig::default()
    };
    assert!(otlp::init_from_settings(&cfg), "exporter should initialize");
    assert!(otlp::is_enabled());

    MetricsRegistry::global().record("GET", 200, "/health", 0.001);
    TraceBus::global().record(TraceRecord {
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
        parent_span_id: Some("00f067aa0ba902b7".to_string()),
        request_id: "req-it-b646".to_string(),
        method: "GET".to_string(),
        path: "/health".to_string(),
        status: 200,
        duration_ms: 3,
        started_at: "2026-12-19T00:00:00Z".to_string(),
        spans: vec![TraceSpanRecord {
            span_id: "1111111111111111".to_string(),
            parent_span_id: None,
            name: "http.request".to_string(),
            kind: "server".to_string(),
            start_offset_ms: 0,
            duration_ms: 3,
        }],
    });
    // 真实请求作用域：ErrorCaptureLayer 在 CURRENT_TRACE task-local 内调用 ErrorLogBus::record
    let collector_scope = TraceCollector::new(
        "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
        "req-it-b646".to_string(),
        "1111111111111111".to_string(),
        "2026-12-19T00:00:00Z".to_string(),
        true,
        Some("00f067aa0ba902b7".to_string()),
    );
    CURRENT_TRACE
        .scope(collector_scope, async {
            ErrorLogBus::global().record(ErrorEntry {
                request_id: "req-it-b646".to_string(),
                path: "/health".to_string(),
                message: "probe failure token=it-super-secret Bearer itBearerSecret999".to_string(),
                module: "stepby_axum::it".to_string(),
                level: "ERROR".to_string(),
                at: "2026-12-19T00:00:00Z".to_string(),
            });
        })
        .await;

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let snapshot = captured.lock().unwrap().clone();
        let paths: Vec<String> = snapshot.iter().map(|c| c.path.clone()).collect();
        let has_self_metric = snapshot
            .iter()
            .any(|c| c.path == "/v1/metrics" && c.body.contains("stepby_otlp_exports_total"));
        if paths.iter().any(|p| p == "/v1/traces")
            && has_self_metric
            && paths.iter().any(|p| p == "/v1/logs")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "collector missing signals, got: {paths:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 优雅停机：应把队列尾部刷出后退出（此时各信号已收到，主要验证不超时、不 panic）
    otlp::shutdown().await;

    stop.store(true, Ordering::Relaxed);
    collector.join().expect("collector thread");

    let requests = captured.lock().unwrap().clone();
    let find = |path: &str| {
        requests
            .iter()
            .find(|c| c.path == path)
            .unwrap_or_else(|| panic!("missing {path}: {requests:?}"))
    };
    let traces = find("/v1/traces");
    assert_eq!(
        traces.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let traces_json: serde_json::Value = serde_json::from_str(&traces.body).unwrap();
    assert_eq!(
        traces_json.pointer("/resourceSpans/0/resource/attributes/0/key"),
        Some(&serde_json::json!("service.name"))
    );
    assert_eq!(
        traces_json.pointer("/resourceSpans/0/resource/attributes/0/value/stringValue"),
        Some(&serde_json::json!("stepby-axum-it"))
    );
    assert_eq!(
        traces_json.pointer("/resourceSpans/0/scopeSpans/0/spans/0/traceId"),
        Some(&serde_json::json!("4bf92f3577b34da6a3ce929d0e0e4736"))
    );
    assert_eq!(
        traces_json.pointer("/resourceSpans/0/scopeSpans/0/spans/0/parentSpanId"),
        Some(&serde_json::json!("00f067aa0ba902b7"))
    );

    let metrics = requests
        .iter()
        .find(|c| c.path == "/v1/metrics" && c.body.contains("stepby_otlp_exports_total"))
        .unwrap_or_else(|| panic!("missing metrics snapshot with self counter: {requests:?}"));
    let metrics_json: serde_json::Value = serde_json::from_str(&metrics.body).unwrap();
    let names: Vec<String> = metrics_json
        .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
        .and_then(|v| v.as_array())
        .expect("metrics array")
        .iter()
        .filter_map(|m| m["name"].as_str().map(str::to_string))
        .collect();
    assert!(
        names.contains(&"stepby_http_requests_total".to_string()),
        "metrics names: {names:?}"
    );
    assert!(
        names.contains(&"stepby_otlp_exports_total".to_string()),
        "exporter self metric should be in snapshot: {names:?}"
    );

    let logs = find("/v1/logs");
    assert!(
        !logs.body.contains("it-super-secret"),
        "log leaked secret: {}",
        logs.body
    );
    assert!(
        !logs.body.contains("itBearerSecret999"),
        "log leaked bearer: {}",
        logs.body
    );
    let logs_json: serde_json::Value = serde_json::from_str(&logs.body).unwrap();
    let rec = logs_json
        .pointer("/resourceLogs/0/scopeLogs/0/logRecords/0")
        .expect("log record");
    assert_eq!(rec["severityText"], "ERROR");
    assert_eq!(rec["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(rec["spanId"], "1111111111111111");
}
