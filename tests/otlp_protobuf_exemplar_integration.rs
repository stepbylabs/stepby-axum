//! b650 集成测试：真实全局总线 → OTLP/HTTP protobuf 导出 + Exemplar + 采样判定 → 本地 Collector。
//!
//! 与 `otlp_export_integration.rs`（JSON）互补：本进程独立二进制初始化 `protocol = http-protobuf`、
//! `trace_sample_ratio = 0.0`（仅 5xx 强制采样），验证：
//! - 请求 `Content-Type: application/x-protobuf`，三类信号均为官方 protobuf wire 格式；
//! - 200 根链路被采样丢弃并计入 `stepby_otlp_exports_total{signal="traces",outcome="sampled_out"}`；
//! - 500 根链路无视比例强制导出；
//! - 当前请求作用域内记录的 HTTP counter/histogram 附带 Exemplar（traceId/spanId 与导出的 span 一致）。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    body: Vec<u8>,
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
                    let body = buf[end..end + content_length].to_vec();
                    captured_clone.lock().unwrap().push(Captured {
                        path,
                        headers,
                        body,
                    });
                    // 官方 Collector 对 protobuf 请求返回空 200 响应体（无 partial_success）
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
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

#[derive(Clone, Debug)]
struct Field {
    number: u32,
    wire: u8,
    varint: u64,
    data: Vec<u8>,
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = bytes[*pos];
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// 集成测试侧独立 protobuf wire 读取器（不复用被测编码器内部实现）。
fn parse_fields(mut bytes: &[u8]) -> Vec<Field> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let mut pos = 0usize;
        let key = read_varint(bytes, &mut pos);
        let number = (key >> 3) as u32;
        let wire = (key & 0x7) as u8;
        let mut field = Field {
            number,
            wire,
            varint: 0,
            data: Vec::new(),
        };
        match wire {
            0 => field.varint = read_varint(bytes, &mut pos),
            1 => {
                field.data = bytes[pos..pos + 8].to_vec();
                pos += 8;
            }
            2 => {
                let len = read_varint(bytes, &mut pos) as usize;
                field.data = bytes[pos..pos + len].to_vec();
                pos += len;
            }
            5 => {
                field.data = bytes[pos..pos + 4].to_vec();
                pos += 4;
            }
            other => panic!("unexpected wire type {other}"),
        }
        fields.push(field);
        bytes = &bytes[pos..];
    }
    fields
}

fn len_values(fields: &[Field], number: u32) -> Vec<&[u8]> {
    fields
        .iter()
        .filter(|f| f.number == number && f.wire == 2)
        .map(|f| f.data.as_slice())
        .collect()
}

fn varint_value(fields: &[Field], number: u32) -> Option<u64> {
    fields
        .iter()
        .find(|f| f.number == number && f.wire == 0)
        .map(|f| f.varint)
}

fn fixed64_value(data: &[u8]) -> u64 {
    u64::from_le_bytes(data.try_into().expect("fixed64 8 bytes"))
}

fn fixed64_field(fields: &[Field], number: u32) -> u64 {
    fields
        .iter()
        .find(|f| f.number == number && f.wire == 1)
        .map(|f| fixed64_value(&f.data))
        .unwrap_or_else(|| panic!("missing fixed64 field {number}"))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn metric_by_name(metrics_payload: &[u8], name: &str) -> (Vec<u8>, Vec<Field>) {
    let root = parse_fields(metrics_payload);
    let resource_metrics = parse_fields(len_values(&root, 1)[0]);
    let scope_metrics = parse_fields(len_values(&resource_metrics, 2)[0]);
    for metric_bytes in len_values(&scope_metrics, 2) {
        let owned = metric_bytes.to_vec();
        let fields = parse_fields(&owned);
        if len_values(&fields, 1)
            .first()
            .is_some_and(|v| *v == name.as_bytes())
        {
            return (owned, fields);
        }
    }
    panic!("metric {name} not found in protobuf metrics payload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protobuf_export_with_exemplar_and_error_sampling() {
    let (addr, captured, stop, collector) = spawn_collector();
    let cfg = OtlpConfig {
        mode: "otlp-http".to_string(),
        protocol: "http-protobuf".to_string(),
        endpoint: format!("http://{addr}"),
        service_name: "stepby-axum-b650".to_string(),
        timeout_secs: 2,
        interval_secs: 60,
        batch_size: 8,
        queue_capacity: 128,
        export_traces: true,
        export_metrics: true,
        export_logs: true,
        trace_sample_ratio: 0.0,
        trace_sample_errors: true,
    };
    assert!(
        otlp::init_from_settings(&cfg),
        "protobuf exporter should initialize"
    );

    let ok_trace = "11111111111111111111111111111111";
    let error_trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let error_span = "9999999999999999";
    let make_trace = |trace_id: &str, span_id: &str, status: u16| TraceRecord {
        trace_id: trace_id.to_string(),
        parent_span_id: None,
        request_id: format!("req-{status}"),
        method: "GET".to_string(),
        path: "/probe".to_string(),
        status,
        duration_ms: 20,
        started_at: "2026-12-20T00:00:00Z".to_string(),
        spans: vec![TraceSpanRecord {
            span_id: span_id.to_string(),
            parent_span_id: None,
            name: "http.request".to_string(),
            kind: "server".to_string(),
            start_offset_ms: 0,
            duration_ms: 20,
        }],
    };

    // 200 根链路：ratio=0 且非 5xx → 采样丢弃（不入队），计数 sampled_out
    TraceBus::global().record(make_trace(ok_trace, "2222222222222222", 200));
    // 500 根链路：sample_errors=true 强制保留
    TraceBus::global().record(make_trace(error_trace, error_span, 500));

    // 真实请求作用域：记录 HTTP 指标触发 Exemplar 采集，同时写一条 ERROR 日志验证 trace 关联
    let scope = TraceCollector::new(
        error_trace.to_string(),
        "req-500".to_string(),
        error_span.to_string(),
        "2026-12-20T00:00:00Z".to_string(),
        true,
        None,
    );
    CURRENT_TRACE
        .scope(scope, async {
            MetricsRegistry::global().record("GET", 500, "/probe", 0.02);
            ErrorLogBus::global().record(ErrorEntry {
                request_id: "req-500".to_string(),
                path: "/probe".to_string(),
                message: "probe failure token=it-secret-650 Bearer b650BearerSecret".to_string(),
                module: "stepby_axum::it_b650".to_string(),
                level: "ERROR".to_string(),
                at: "2026-12-20T00:00:00Z".to_string(),
            });
        })
        .await;

    // 优雅停机走 drain + flush 路径，确保队列与最新指标快照全部发出
    otlp::shutdown().await;
    stop.store(true, Ordering::Relaxed);
    collector.join().expect("collector thread");

    let requests = captured.lock().unwrap().clone();
    let traces_reqs: Vec<&Captured> = requests.iter().filter(|c| c.path == "/v1/traces").collect();
    assert_eq!(traces_reqs.len(), 1, "only sampled traces batch expected");
    for req in &requests {
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/x-protobuf"),
            "path {} must use protobuf content-type",
            req.path
        );
    }

    // traces：只包含强制采样的 500 链路，不包含被采样丢弃的 200 链路
    let trace_root = parse_fields(&traces_reqs[0].body);
    let trace_rs = parse_fields(len_values(&trace_root, 1)[0]);
    let trace_ss = parse_fields(len_values(&trace_rs, 2)[0]);
    let span_bytes = len_values(&trace_ss, 2);
    assert_eq!(span_bytes.len(), 1, "200 root trace must be sampled out");
    let span = parse_fields(span_bytes[0]);
    let trace_id_bytes = hex::decode(error_trace).unwrap();
    assert_eq!(len_values(&span, 1)[0], trace_id_bytes.as_slice());
    assert_eq!(
        len_values(&span, 2)[0],
        hex::decode(error_span).unwrap().as_slice()
    );
    let status = parse_fields(len_values(&span, 15)[0]);
    assert_eq!(
        varint_value(&status, 3),
        Some(2),
        "500 span status must be ERROR"
    );

    // logs：ERROR/17，traceId 关联到 500 链路，令牌脱敏
    let logs_req = requests
        .iter()
        .find(|c| c.path == "/v1/logs")
        .expect("logs request");
    let log_root = parse_fields(&logs_req.body);
    let log_rl = parse_fields(len_values(&log_root, 1)[0]);
    let log_sl = parse_fields(len_values(&log_rl, 2)[0]);
    let record = parse_fields(len_values(&log_sl, 2)[0]);
    assert_eq!(varint_value(&record, 2), Some(17));
    assert_eq!(len_values(&record, 9)[0], trace_id_bytes.as_slice());
    assert!(!contains_subslice(&logs_req.body, b"it-secret-650"));
    assert!(!contains_subslice(&logs_req.body, b"b650BearerSecret"));

    // metrics：必须包含 HTTP counter/histogram（带 Exemplar）、自监控 sampled_out 计数
    let metrics_reqs: Vec<&Captured> = requests
        .iter()
        .filter(|c| c.path == "/v1/metrics")
        .collect();
    let metrics_req = metrics_reqs
        .iter()
        .rev()
        .find(|req| {
            contains_subslice(&req.body, b"stepby_http_requests_total")
                && contains_subslice(&req.body, b"stepby_otlp_exports_total")
        })
        .unwrap_or_else(|| panic!("metrics snapshot missing expected names: {requests:?}"));

    let (_, counter_fields) = metric_by_name(&metrics_req.body, "stepby_http_requests_total");
    let sum = parse_fields(len_values(&counter_fields, 7)[0]);
    let counter_points = len_values(&sum, 1);
    let counter_point = parse_fields(
        counter_points
            .iter()
            .find(|p| contains_subslice(p, "/probe".as_bytes()))
            .expect("counter point for /probe"),
    );
    let counter_exemplar = parse_fields(len_values(&counter_point, 5)[0]);
    assert_eq!(
        len_values(&counter_exemplar, 5)[0],
        trace_id_bytes.as_slice(),
        "counter exemplar traceId must match exported error trace"
    );
    assert_eq!(
        len_values(&counter_exemplar, 4)[0],
        hex::decode(error_span).unwrap().as_slice(),
        "counter exemplar spanId must match exported root span"
    );
    assert!((f64::from_bits(fixed64_field(&counter_exemplar, 3)) - 1.0).abs() < 1e-9);

    let (_, hist_fields) =
        metric_by_name(&metrics_req.body, "stepby_http_request_duration_seconds");
    let histogram = parse_fields(len_values(&hist_fields, 9)[0]);
    let hist_points = len_values(&histogram, 1);
    let hist_point = parse_fields(
        hist_points
            .iter()
            .find(|p| contains_subslice(p, "/probe".as_bytes()))
            .expect("histogram point for /probe"),
    );
    let hist_exemplar = parse_fields(len_values(&hist_point, 8)[0]);
    assert_eq!(
        len_values(&hist_exemplar, 5)[0],
        trace_id_bytes.as_slice(),
        "histogram exemplar traceId must match exported error trace"
    );
    assert_eq!(
        len_values(&hist_exemplar, 4)[0],
        hex::decode(error_span).unwrap().as_slice()
    );
    let exemplar_value = f64::from_bits(fixed64_field(&hist_exemplar, 3));
    assert!((exemplar_value - 0.02).abs() < 1e-9);
    // 直方图桶计数已由累计换算为非累计：所有打包 fixed64 之和应等于 count 字段
    let count = fixed64_field(&hist_point, 4);
    let bucket_bytes = len_values(&hist_point, 6)
        .first()
        .copied()
        .unwrap_or_default();
    let bucket_sum: u64 = bucket_bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .sum();
    assert_eq!(
        bucket_sum, count,
        "non-cumulative bucket counts must sum to count"
    );

    assert!(
        contains_subslice(&metrics_req.body, b"sampled_out"),
        "traces sampled_out counter must be exported"
    );
    assert!(contains_subslice(&metrics_req.body, b"traces"));
}
