//! b650：OTLP/HTTP protobuf 编码器（零新增依赖，兼容 opentelemetry-proto wire format）。
//!
//! 设计：`otlp.rs` 先把三条信号统一组装成 OTLP/JSON 语义载荷（字段名与官方 OTLP/JSON 规范一致），
//! 本模块再把同一份载荷逐层编码为 OTLP protobuf 请求体：
//!
//! - traces → `ExportTraceServiceRequest`（`resource_spans = 1`）
//! - metrics → `ExportMetricsServiceRequest`（`resource_metrics = 1`）
//! - logs → `ExportLogsServiceRequest`（`resource_logs = 1`）
//!
//! 这样 JSON 与 protobuf 两种传输共用同一套字段提取、脱敏、时间戳与 Exemplar 组装逻辑，
//! 不会出现"两套 exporter 各自漏字段/漂移"的问题。字段编号与 wire type 对照
//! `opentelemetry-proto` 生成的官方 Rust 类型（common/resource/trace/logs/metrics/collector）。
//! 只编码导出所需字段；未知/缺失字段按错误返回，由上层计数并限频告警，不静默丢数据。

use serde_json::{Map, Value};

const WIRE_VARINT: u8 = 0;
const WIRE_FIXED64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_FIXED32: u8 = 5;

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, (u64::from(field) << 3) | u64::from(wire));
}

fn put_len_delimited(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_tag(out, field, WIRE_LEN);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_string(out: &mut Vec<u8>, field: u32, value: &str) {
    if !value.is_empty() {
        put_len_delimited(out, field, value.as_bytes());
    }
}

fn put_message(out: &mut Vec<u8>, field: u32, message: &[u8]) {
    put_len_delimited(out, field, message);
}

fn put_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    put_tag(out, field, WIRE_VARINT);
    put_varint(out, value);
}

fn put_uint64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        put_varint_field(out, field, value);
    }
}

fn put_bool_field(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        put_varint_field(out, field, 1);
    }
}

fn put_fixed64(out: &mut Vec<u8>, field: u32, value: u64) {
    put_tag(out, field, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_double(out: &mut Vec<u8>, field: u32, value: f64) {
    put_fixed64(out, field, value.to_bits());
}

fn put_fixed32(out: &mut Vec<u8>, field: u32, value: u32) {
    put_tag(out, field, WIRE_FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

fn as_object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{what} 必须是 JSON 对象"))
}

fn opt_array<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(format!("字段 {key} 必须是数组")),
    }
}

fn opt_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("字段 {key} 必须是字符串")),
    }
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    opt_str(obj, key)?.ok_or_else(|| format!("缺少必填字符串字段 {key}"))
}

fn parse_u64_value(value: &Value) -> Option<u64> {
    if let Some(v) = value.as_u64() {
        return Some(v);
    }
    value.as_str()?.trim().parse::<u64>().ok()
}

fn parse_i64_value(value: &Value) -> Option<i64> {
    if let Some(v) = value.as_i64() {
        return Some(v);
    }
    if let Some(v) = value.as_u64() {
        return i64::try_from(v).ok();
    }
    value.as_str()?.trim().parse::<i64>().ok()
}

fn opt_u64(obj: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_u64_value(value)
            .map(Some)
            .ok_or_else(|| format!("字段 {key} 必须是无符号整数或十进制字符串")),
    }
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    opt_u64(obj, key)?.ok_or_else(|| format!("缺少必填时间戳/计数字段 {key}"))
}

fn opt_i64(obj: &Map<String, Value>, key: &str) -> Result<Option<i64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_i64_value(value)
            .map(Some)
            .ok_or_else(|| format!("字段 {key} 必须是有符号整数或十进制字符串")),
    }
}

fn opt_f64(obj: &Map<String, Value>, key: &str) -> Result<Option<f64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| format!("字段 {key} 必须是有限数字")),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| format!("字段 {key} 必须是有限数字")),
        Some(_) => Err(format!("字段 {key} 必须是数字")),
    }
}

fn opt_bool(obj: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("字段 {key} 必须是布尔值")),
    }
}

fn decode_hex_id(raw: &str, expected_bytes: usize, what: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.len() != expected_bytes * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{what} 必须是 {} 位十六进制", expected_bytes * 2));
    }
    hex::decode(trimmed).map_err(|e| format!("{what} 解码失败: {e}"))
}

fn encode_any_value(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "AnyValue")?;
    let mut out = Vec::new();
    if let Some(v) = obj.get("stringValue") {
        let s = v
            .as_str()
            .ok_or_else(|| "AnyValue.stringValue 必须是字符串".to_string())?;
        put_len_delimited(&mut out, 1, s.as_bytes());
        return Ok(out);
    }
    if let Some(v) = obj.get("boolValue") {
        let b = v
            .as_bool()
            .ok_or_else(|| "AnyValue.boolValue 必须是布尔值".to_string())?;
        put_varint_field(&mut out, 2, u64::from(b));
        return Ok(out);
    }
    if let Some(v) = obj.get("intValue") {
        let i = parse_i64_value(v).ok_or_else(|| "AnyValue.intValue 必须是整数".to_string())?;
        put_varint_field(&mut out, 3, i as u64);
        return Ok(out);
    }
    if let Some(v) = obj.get("doubleValue") {
        let f = v
            .as_f64()
            .filter(|f| f.is_finite())
            .ok_or_else(|| "AnyValue.doubleValue 必须是有限数字".to_string())?;
        put_double(&mut out, 4, f);
        return Ok(out);
    }
    Err("AnyValue 缺少受支持的 value 字段（string/bool/int/double）".to_string())
}

fn encode_key_value(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "KeyValue")?;
    let mut out = Vec::new();
    put_string(&mut out, 1, req_str(obj, "key")?);
    if let Some(v) = obj.get("value")
        && !v.is_null()
    {
        put_message(&mut out, 2, &encode_any_value(v)?);
    }
    Ok(out)
}

fn put_attributes(
    out: &mut Vec<u8>,
    field: u32,
    obj: &Map<String, Value>,
    key: &str,
) -> Result<(), String> {
    for item in opt_array(obj, key)? {
        put_message(out, field, &encode_key_value(item)?);
    }
    Ok(())
}

fn encode_resource(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Resource")?;
    let mut out = Vec::new();
    put_attributes(&mut out, 1, obj, "attributes")?;
    Ok(out)
}

fn encode_scope(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "InstrumentationScope")?;
    let mut out = Vec::new();
    if let Some(name) = opt_str(obj, "name")? {
        put_string(&mut out, 1, name);
    }
    if let Some(version) = opt_str(obj, "version")? {
        put_string(&mut out, 2, version);
    }
    Ok(out)
}

fn encode_status(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Status")?;
    let mut out = Vec::new();
    if let Some(message) = opt_str(obj, "message")? {
        put_string(&mut out, 2, message);
    }
    if let Some(code) = opt_i64(obj, "code")? {
        put_uint64_field(&mut out, 3, code as u64);
    }
    Ok(out)
}

fn encode_span(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Span")?;
    let mut out = Vec::new();
    let trace_id = decode_hex_id(req_str(obj, "traceId")?, 16, "Span.traceId")?;
    put_len_delimited(&mut out, 1, &trace_id);
    let span_id = decode_hex_id(req_str(obj, "spanId")?, 8, "Span.spanId")?;
    put_len_delimited(&mut out, 2, &span_id);
    if let Some(parent) = opt_str(obj, "parentSpanId")?.filter(|s| !s.is_empty()) {
        let parent_id = decode_hex_id(parent, 8, "Span.parentSpanId")?;
        put_len_delimited(&mut out, 4, &parent_id);
    }
    put_string(&mut out, 5, req_str(obj, "name")?);
    if let Some(kind) = opt_i64(obj, "kind")? {
        put_uint64_field(&mut out, 6, kind as u64);
    }
    put_fixed64(&mut out, 7, req_u64(obj, "startTimeUnixNano")?);
    put_fixed64(&mut out, 8, req_u64(obj, "endTimeUnixNano")?);
    put_attributes(&mut out, 9, obj, "attributes")?;
    if let Some(status) = obj.get("status")
        && !status.is_null()
    {
        put_message(&mut out, 15, &encode_status(status)?);
    }
    if let Some(flags) = opt_u64(obj, "flags")? {
        put_fixed32(&mut out, 16, flags as u32);
    }
    Ok(out)
}

fn encode_traces_request(payload: &Value) -> Result<Vec<u8>, String> {
    let root = as_object(payload, "ExportTraceServiceRequest")?;
    let mut out = Vec::new();
    for resource_spans in opt_array(root, "resourceSpans")? {
        let rs = as_object(resource_spans, "ResourceSpans")?;
        let mut rs_bytes = Vec::new();
        if let Some(resource) = rs.get("resource")
            && !resource.is_null()
        {
            put_message(&mut rs_bytes, 1, &encode_resource(resource)?);
        }
        for scope_spans in opt_array(rs, "scopeSpans")? {
            let ss = as_object(scope_spans, "ScopeSpans")?;
            let mut ss_bytes = Vec::new();
            if let Some(scope) = ss.get("scope")
                && !scope.is_null()
            {
                put_message(&mut ss_bytes, 1, &encode_scope(scope)?);
            }
            for span in opt_array(ss, "spans")? {
                put_message(&mut ss_bytes, 2, &encode_span(span)?);
            }
            put_message(&mut rs_bytes, 2, &ss_bytes);
        }
        put_message(&mut out, 1, &rs_bytes);
    }
    Ok(out)
}

fn encode_log_record(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "LogRecord")?;
    let mut out = Vec::new();
    put_fixed64(&mut out, 1, req_u64(obj, "timeUnixNano")?);
    if let Some(observed) = opt_u64(obj, "observedTimeUnixNano")? {
        put_fixed64(&mut out, 11, observed);
    }
    if let Some(severity) = opt_i64(obj, "severityNumber")? {
        put_uint64_field(&mut out, 2, severity as u64);
    }
    if let Some(text) = opt_str(obj, "severityText")? {
        put_string(&mut out, 3, text);
    }
    if let Some(body) = obj.get("body")
        && !body.is_null()
    {
        put_message(&mut out, 5, &encode_any_value(body)?);
    }
    put_attributes(&mut out, 6, obj, "attributes")?;
    if let Some(trace_id) = opt_str(obj, "traceId")?.filter(|s| !s.is_empty()) {
        put_len_delimited(
            &mut out,
            9,
            &decode_hex_id(trace_id, 16, "LogRecord.traceId")?,
        );
    }
    if let Some(span_id) = opt_str(obj, "spanId")?.filter(|s| !s.is_empty()) {
        put_len_delimited(
            &mut out,
            10,
            &decode_hex_id(span_id, 8, "LogRecord.spanId")?,
        );
    }
    if let Some(flags) = opt_u64(obj, "flags")? {
        // LogRecord.flags 是 fixed32（tag 8），与 Span.flags 同类型。
        put_fixed32(&mut out, 8, flags as u32);
    }
    Ok(out)
}

fn encode_logs_request(payload: &Value) -> Result<Vec<u8>, String> {
    let root = as_object(payload, "ExportLogsServiceRequest")?;
    let mut out = Vec::new();
    for resource_logs in opt_array(root, "resourceLogs")? {
        let rl = as_object(resource_logs, "ResourceLogs")?;
        let mut rl_bytes = Vec::new();
        if let Some(resource) = rl.get("resource")
            && !resource.is_null()
        {
            put_message(&mut rl_bytes, 1, &encode_resource(resource)?);
        }
        for scope_logs in opt_array(rl, "scopeLogs")? {
            let sl = as_object(scope_logs, "ScopeLogs")?;
            let mut sl_bytes = Vec::new();
            if let Some(scope) = sl.get("scope")
                && !scope.is_null()
            {
                put_message(&mut sl_bytes, 1, &encode_scope(scope)?);
            }
            for record in opt_array(sl, "logRecords")? {
                put_message(&mut sl_bytes, 2, &encode_log_record(record)?);
            }
            put_message(&mut rl_bytes, 2, &sl_bytes);
        }
        put_message(&mut out, 1, &rl_bytes);
    }
    Ok(out)
}

fn encode_exemplar(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Exemplar")?;
    let mut out = Vec::new();
    if let Some(time) = opt_u64(obj, "timeUnixNano")? {
        put_fixed64(&mut out, 2, time);
    }
    if let Some(as_double) = opt_f64(obj, "asDouble")? {
        put_double(&mut out, 3, as_double);
    } else if let Some(as_int) = opt_i64(obj, "asInt")? {
        put_fixed64(&mut out, 6, as_int as u64);
    }
    if let Some(span_id) = opt_str(obj, "spanId")?.filter(|s| !s.is_empty()) {
        put_len_delimited(&mut out, 4, &decode_hex_id(span_id, 8, "Exemplar.spanId")?);
    }
    if let Some(trace_id) = opt_str(obj, "traceId")?.filter(|s| !s.is_empty()) {
        put_len_delimited(
            &mut out,
            5,
            &decode_hex_id(trace_id, 16, "Exemplar.traceId")?,
        );
    }
    put_attributes(&mut out, 7, obj, "filteredAttributes")?;
    Ok(out)
}

fn encode_number_data_point(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "NumberDataPoint")?;
    let mut out = Vec::new();
    put_fixed64(&mut out, 2, req_u64(obj, "startTimeUnixNano")?);
    put_fixed64(&mut out, 3, req_u64(obj, "timeUnixNano")?);
    if let Some(as_double) = opt_f64(obj, "asDouble")? {
        put_double(&mut out, 4, as_double);
    } else if let Some(as_int) = opt_i64(obj, "asInt")? {
        put_fixed64(&mut out, 6, as_int as u64);
    }
    for exemplar in opt_array(obj, "exemplars")? {
        put_message(&mut out, 5, &encode_exemplar(exemplar)?);
    }
    put_attributes(&mut out, 7, obj, "attributes")?;
    if let Some(flags) = opt_u64(obj, "flags")? {
        // metrics NumberDataPoint.flags 是 uint32（varint wire），不是 Span.flags 的 fixed32。
        put_uint64_field(&mut out, 8, flags);
    }
    Ok(out)
}

fn encode_gauge(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Gauge")?;
    let mut out = Vec::new();
    for point in opt_array(obj, "dataPoints")? {
        put_message(&mut out, 1, &encode_number_data_point(point)?);
    }
    Ok(out)
}

fn encode_sum(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Sum")?;
    let mut out = Vec::new();
    for point in opt_array(obj, "dataPoints")? {
        put_message(&mut out, 1, &encode_number_data_point(point)?);
    }
    if let Some(temporality) = opt_i64(obj, "aggregationTemporality")? {
        put_uint64_field(&mut out, 2, temporality as u64);
    }
    put_bool_field(&mut out, 3, opt_bool(obj, "isMonotonic")?);
    Ok(out)
}

fn encode_histogram_data_point(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "HistogramDataPoint")?;
    let mut out = Vec::new();
    put_fixed64(&mut out, 2, req_u64(obj, "startTimeUnixNano")?);
    put_fixed64(&mut out, 3, req_u64(obj, "timeUnixNano")?);
    put_fixed64(&mut out, 4, req_u64(obj, "count")?);
    if let Some(sum) = opt_f64(obj, "sum")? {
        put_double(&mut out, 5, sum);
    }
    // proto3 repeated 标量默认 packed：bucketCounts 是 repeated fixed64，显式按 length-delimited 打包。
    let mut bucket_bytes = Vec::new();
    for item in opt_array(obj, "bucketCounts")? {
        let count = parse_u64_value(item)
            .ok_or_else(|| "HistogramDataPoint.bucketCounts 元素必须是非负整数".to_string())?;
        bucket_bytes.extend_from_slice(&count.to_le_bytes());
    }
    if !bucket_bytes.is_empty() {
        put_len_delimited(&mut out, 6, &bucket_bytes);
    }
    let mut bound_bytes = Vec::new();
    for item in opt_array(obj, "explicitBounds")? {
        let bound = item
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or_else(|| "HistogramDataPoint.explicitBounds 元素必须是有限数字".to_string())?;
        bound_bytes.extend_from_slice(&bound.to_bits().to_le_bytes());
    }
    if !bound_bytes.is_empty() {
        put_len_delimited(&mut out, 7, &bound_bytes);
    }
    for exemplar in opt_array(obj, "exemplars")? {
        put_message(&mut out, 8, &encode_exemplar(exemplar)?);
    }
    put_attributes(&mut out, 9, obj, "attributes")?;
    if let Some(flags) = opt_u64(obj, "flags")? {
        // metrics HistogramDataPoint.flags 是 uint32（varint wire），不是 Span.flags 的 fixed32。
        put_uint64_field(&mut out, 10, flags);
    }
    Ok(out)
}

fn encode_histogram(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Histogram")?;
    let mut out = Vec::new();
    for point in opt_array(obj, "dataPoints")? {
        put_message(&mut out, 1, &encode_histogram_data_point(point)?);
    }
    if let Some(temporality) = opt_i64(obj, "aggregationTemporality")? {
        put_uint64_field(&mut out, 2, temporality as u64);
    }
    Ok(out)
}

fn encode_metric(value: &Value) -> Result<Vec<u8>, String> {
    let obj = as_object(value, "Metric")?;
    let mut out = Vec::new();
    put_string(&mut out, 1, req_str(obj, "name")?);
    if let Some(description) = opt_str(obj, "description")? {
        put_string(&mut out, 2, description);
    }
    if let Some(unit) = opt_str(obj, "unit")? {
        put_string(&mut out, 3, unit);
    }
    if let Some(gauge) = obj.get("gauge")
        && !gauge.is_null()
    {
        put_message(&mut out, 5, &encode_gauge(gauge)?);
    } else if let Some(sum) = obj.get("sum")
        && !sum.is_null()
    {
        put_message(&mut out, 7, &encode_sum(sum)?);
    } else if let Some(histogram) = obj.get("histogram")
        && !histogram.is_null()
    {
        put_message(&mut out, 9, &encode_histogram(histogram)?);
    } else {
        return Err(format!(
            "Metric {} 缺少 gauge/sum/histogram 数据体",
            obj.get("name")
                .and_then(Value::as_str)
                .unwrap_or("<unknown>")
        ));
    }
    Ok(out)
}

fn encode_metrics_request(payload: &Value) -> Result<Vec<u8>, String> {
    let root = as_object(payload, "ExportMetricsServiceRequest")?;
    let mut out = Vec::new();
    for resource_metrics in opt_array(root, "resourceMetrics")? {
        let rm = as_object(resource_metrics, "ResourceMetrics")?;
        let mut rm_bytes = Vec::new();
        if let Some(resource) = rm.get("resource")
            && !resource.is_null()
        {
            put_message(&mut rm_bytes, 1, &encode_resource(resource)?);
        }
        for scope_metrics in opt_array(rm, "scopeMetrics")? {
            let sm = as_object(scope_metrics, "ScopeMetrics")?;
            let mut sm_bytes = Vec::new();
            if let Some(scope) = sm.get("scope")
                && !scope.is_null()
            {
                put_message(&mut sm_bytes, 1, &encode_scope(scope)?);
            }
            for metric in opt_array(sm, "metrics")? {
                put_message(&mut sm_bytes, 2, &encode_metric(metric)?);
            }
            put_message(&mut rm_bytes, 2, &sm_bytes);
        }
        put_message(&mut out, 1, &rm_bytes);
    }
    Ok(out)
}

/// 按信号名编码对应 OTLP 导出请求体；失败返回可诊断但不含载荷敏感值的错误串。
pub(crate) fn encode_request(signal: &str, payload: &Value) -> Result<Vec<u8>, String> {
    match signal {
        "traces" => encode_traces_request(payload),
        "metrics" => encode_metrics_request(payload),
        "logs" => encode_logs_request(payload),
        other => Err(format!("未知 OTLP 信号: {other}")),
    }
}

/// 从 OTLP protobuf 成功响应体中解析 `partial_success`（field 1）。
///
/// 三类导出响应的 partial_success 形状一致：`rejected_* = 1 (int64)`、`error_message = 2 (string)`。
/// 返回 `Ok(None)` 表示空响应或无拒绝；解析失败返回 `Err`（调用方按协议异常保守处理）。
pub(crate) fn decode_partial_success_protobuf(
    bytes: &[u8],
) -> Result<Option<(String, Option<String>)>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let top = read_fields(bytes)?;
    let Some(field) = top
        .into_iter()
        .find(|f| f.number == 1 && f.wire == WIRE_LEN)
    else {
        return Ok(None);
    };
    let inner = read_fields(&field.data)?;
    let mut message = String::new();
    let mut rejected: u64 = 0;
    for item in inner {
        match (item.number, item.wire) {
            (1, WIRE_VARINT) => rejected = item.varint,
            (2, WIRE_LEN) => {
                message = String::from_utf8_lossy(&item.data).trim().to_string();
            }
            _ => {}
        }
    }
    if rejected > 0 || !message.is_empty() {
        Ok(Some((
            rejected.to_string(),
            (!message.is_empty()).then_some(message),
        )))
    } else {
        Ok(None)
    }
}

struct WireField {
    number: u32,
    wire: u8,
    varint: u64,
    data: Vec<u8>,
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| "protobuf varint 截断".to_string())?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err("protobuf varint 超过 10 字节".to_string())
}

fn read_fields(mut bytes: &[u8]) -> Result<Vec<WireField>, String> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let mut pos = 0usize;
        let key = read_varint(bytes, &mut pos)?;
        let number =
            u32::try_from(key >> 3).map_err(|_| "protobuf field number 溢出".to_string())?;
        let wire = (key & 0x7) as u8;
        let mut field = WireField {
            number,
            wire,
            varint: 0,
            data: Vec::new(),
        };
        match wire {
            WIRE_VARINT => field.varint = read_varint(bytes, &mut pos)?,
            WIRE_FIXED64 => {
                let end = pos + 8;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| "protobuf fixed64 截断".to_string())?;
                field.data = slice.to_vec();
                pos = end;
            }
            WIRE_LEN => {
                let len = read_varint(bytes, &mut pos)?;
                let len = usize::try_from(len).map_err(|_| "protobuf length 溢出".to_string())?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "protobuf length 溢出".to_string())?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| "protobuf length-delimited 截断".to_string())?;
                field.data = slice.to_vec();
                pos = end;
            }
            WIRE_FIXED32 => {
                let end = pos + 4;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| "protobuf fixed32 截断".to_string())?;
                field.data = slice.to_vec();
                pos = end;
            }
            other => return Err(format!("不支持的 protobuf wire type {other}")),
        }
        fields.push(field);
        bytes = &bytes[pos..];
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fields_of(bytes: &[u8]) -> Vec<WireField> {
        read_fields(bytes).expect("valid protobuf wire")
    }

    fn len_field(fields: &[WireField], number: u32) -> &[u8] {
        fields
            .iter()
            .find(|f| f.number == number && f.wire == WIRE_LEN)
            .map(|f| f.data.as_slice())
            .unwrap_or_else(|| panic!("missing length-delimited field {number}"))
    }

    fn varint_field(fields: &[WireField], number: u32) -> u64 {
        fields
            .iter()
            .find(|f| f.number == number && f.wire == WIRE_VARINT)
            .map(|f| f.varint)
            .unwrap_or_else(|| panic!("missing varint field {number}"))
    }

    fn fixed64_field(fields: &[WireField], number: u32) -> u64 {
        fields
            .iter()
            .find(|f| f.number == number && f.wire == WIRE_FIXED64)
            .map(|f| {
                u64::from_le_bytes(
                    f.data
                        .as_slice()
                        .try_into()
                        .expect("fixed64 must be 8 bytes"),
                )
            })
            .unwrap_or_else(|| panic!("missing fixed64 field {number}"))
    }

    fn wire_trace_payload() -> Value {
        json!({
            "resourceSpans": [{
                "resource": {"attributes": [
                    {"key": "service.name", "value": {"stringValue": "svc"}}
                ]},
                "scopeSpans": [{
                    "scope": {"name": "stepby-axum", "version": "0.3.0"},
                    "spans": [{
                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                        "spanId": "1111111111111111",
                        "parentSpanId": "00f067aa0ba902b7",
                        "name": "GET /health",
                        "kind": 2,
                        "startTimeUnixNano": "1797638400000000000",
                        "endTimeUnixNano": "1797638400012000000",
                        "attributes": [
                            {"key": "http.response.status_code", "value": {"intValue": "500"}}
                        ],
                        "status": {"code": 2, "message": "HTTP 500"},
                        "flags": 1
                    }]
                }]
            }]
        })
    }

    #[test]
    fn encodes_trace_request_with_official_field_numbers() {
        let bytes = encode_request("traces", &wire_trace_payload()).unwrap();
        let root = fields_of(&bytes);
        let resource_spans = len_field(&root, 1);
        let rs = fields_of(resource_spans);
        let resource = fields_of(len_field(&rs, 1));
        let resource_attrs = fields_of(len_field(&resource, 1));
        assert_eq!(len_field(&resource_attrs, 1), b"service.name");
        let scope_spans = fields_of(len_field(&rs, 2));
        let spans = fields_of(len_field(&scope_spans, 2));
        assert_eq!(
            len_field(&spans, 1),
            hex::decode("4bf92f3577b34da6a3ce929d0e0e4736")
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            len_field(&spans, 2),
            hex::decode("1111111111111111").unwrap().as_slice()
        );
        assert_eq!(
            len_field(&spans, 4),
            hex::decode("00f067aa0ba902b7").unwrap().as_slice()
        );
        assert_eq!(len_field(&spans, 5), b"GET /health");
        assert_eq!(varint_field(&spans, 6), 2);
        assert_eq!(fixed64_field(&spans, 7), 1_797_638_400_000_000_000);
        assert_eq!(fixed64_field(&spans, 8), 1_797_638_400_012_000_000);
        // Span.attributes 的 KeyValue/AnyValue 必须按官方 wire 编码：intValue 是 field 3 varint。
        let attr = fields_of(len_field(&spans, 9));
        assert_eq!(len_field(&attr, 1), b"http.response.status_code");
        let attr_value = fields_of(len_field(&attr, 2));
        assert_eq!(varint_field(&attr_value, 3), 500);
        let status = fields_of(len_field(&spans, 15));
        assert_eq!(len_field(&status, 2), b"HTTP 500");
        assert_eq!(varint_field(&status, 3), 2);
        let flags = spans
            .iter()
            .find(|f| f.number == 16 && f.wire == WIRE_FIXED32)
            .expect("span flags field 16 fixed32");
        assert_eq!(
            u32::from_le_bytes(flags.data.as_slice().try_into().unwrap()),
            1
        );
    }

    #[test]
    fn encodes_log_request_with_trace_span_and_severity() {
        let payload = json!({
            "resourceLogs": [{
                "resource": {"attributes": []},
                "scopeLogs": [{
                    "scope": {"name": "stepby-axum"},
                    "logRecords": [{
                        "timeUnixNano": "1797638400000000000",
                        "observedTimeUnixNano": "1797638400000000001",
                        "severityNumber": 17,
                        "severityText": "ERROR",
                        "body": {"stringValue": "boom"},
                        "attributes": [{"key": "log.target", "value": {"stringValue": "test"}}],
                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                        "spanId": "1111111111111111"
                    }]
                }]
            }]
        });
        let bytes = encode_request("logs", &payload).unwrap();
        let root = fields_of(&bytes);
        let rl = fields_of(len_field(&root, 1));
        let sl = fields_of(len_field(&rl, 2));
        let rec = fields_of(len_field(&sl, 2));
        assert_eq!(fixed64_field(&rec, 1), 1_797_638_400_000_000_000);
        assert_eq!(fixed64_field(&rec, 11), 1_797_638_400_000_000_001);
        assert_eq!(varint_field(&rec, 2), 17);
        assert_eq!(len_field(&rec, 3), b"ERROR");
        let body = fields_of(len_field(&rec, 5));
        assert_eq!(len_field(&body, 1), b"boom");
        assert_eq!(
            len_field(&rec, 9),
            hex::decode("4bf92f3577b34da6a3ce929d0e0e4736")
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            len_field(&rec, 10),
            hex::decode("1111111111111111").unwrap().as_slice()
        );
    }

    #[test]
    fn encodes_metrics_packed_histogram_and_exemplar() {
        let payload = json!({
            "resourceMetrics": [{
                "resource": {"attributes": []},
                "scopeMetrics": [{
                    "scope": {"name": "stepby-axum"},
                    "metrics": [
                        {
                            "name": "stepby_http_requests_total",
                            "description": "req",
                            "sum": {
                                "dataPoints": [{
                                    "attributes": [{"key": "method", "value": {"stringValue": "GET"}}],
                                    "startTimeUnixNano": "100",
                                    "timeUnixNano": "200",
                                    "asDouble": 7.0,
                                    "exemplars": [{
                                        "timeUnixNano": "150",
                                        "asDouble": 1.0,
                                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                        "spanId": "1111111111111111"
                                    }]
                                }],
                                "aggregationTemporality": 2,
                                "isMonotonic": true
                            }
                        },
                        {
                            "name": "stepby_http_request_duration_seconds",
                            "unit": "s",
                            "histogram": {
                                "dataPoints": [{
                                    "attributes": [{"key": "path", "value": {"stringValue": "/health"}}],
                                    "startTimeUnixNano": "100",
                                    "timeUnixNano": "200",
                                    "count": "4",
                                    "sum": 0.25,
                                    "bucketCounts": ["1", "2", "1"],
                                    "explicitBounds": [0.005, 0.01],
                                    "exemplars": [{
                                        "timeUnixNano": "180",
                                        "asDouble": 0.012,
                                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                        "spanId": "1111111111111111"
                                    }]
                                }],
                                "aggregationTemporality": 2
                            }
                        }
                    ]
                }]
            }]
        });
        let bytes = encode_request("metrics", &payload).unwrap();
        let root = fields_of(&bytes);
        let rm = fields_of(len_field(&root, 1));
        let sm = fields_of(len_field(&rm, 2));
        let metrics: Vec<Vec<WireField>> = sm
            .iter()
            .filter(|f| f.number == 2 && f.wire == WIRE_LEN)
            .map(|f| fields_of(&f.data))
            .collect();
        assert_eq!(metrics.len(), 2);

        let sum = fields_of(len_field(&metrics[0], 7));
        assert_eq!(varint_field(&sum, 2), 2);
        assert_eq!(varint_field(&sum, 3), 1);
        let number_dp = fields_of(len_field(&sum, 1));
        let counter_exemplar = fields_of(len_field(&number_dp, 5));
        assert_eq!(fixed64_field(&counter_exemplar, 2), 150);
        assert_eq!(f64::from_bits(fixed64_field(&counter_exemplar, 3)), 1.0);
        assert_eq!(
            len_field(&counter_exemplar, 5),
            hex::decode("4bf92f3577b34da6a3ce929d0e0e4736")
                .unwrap()
                .as_slice()
        );
        assert_eq!(
            len_field(&counter_exemplar, 4),
            hex::decode("1111111111111111").unwrap().as_slice()
        );

        let hist = fields_of(len_field(&metrics[1], 9));
        let hist_dp = fields_of(len_field(&hist, 1));
        assert_eq!(fixed64_field(&hist_dp, 4), 4);
        // repeated fixed64 bucketCounts 按 proto3 默认 packed 编码（wire 2，长度 24）
        let buckets = len_field(&hist_dp, 6);
        let counts: Vec<u64> = buckets
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        assert_eq!(counts, vec![1, 2, 1]);
        let bounds = len_field(&hist_dp, 7);
        let bounds: Vec<f64> = bounds
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| f64::from_bits(u64::from_le_bytes(*c)))
            .collect();
        assert_eq!(bounds, vec![0.005, 0.01]);
        let hist_exemplar = fields_of(len_field(&hist_dp, 8));
        assert_eq!(f64::from_bits(fixed64_field(&hist_exemplar, 3)), 0.012);
        assert_eq!(
            len_field(&hist_exemplar, 5),
            hex::decode("4bf92f3577b34da6a3ce929d0e0e4736")
                .unwrap()
                .as_slice()
        );
    }

    #[test]
    fn encodes_any_value_and_metric_flags_with_official_wire_types() {
        // 回归：曾把 intValue 误写成裸 varint（缺 field 3 tag），官方解码器报 InvalidTag。
        let int_value = fields_of(&encode_any_value(&json!({"intValue": "500"})).unwrap());
        assert_eq!(varint_field(&int_value, 3), 500);
        let bool_value = fields_of(&encode_any_value(&json!({"boolValue": true})).unwrap());
        assert_eq!(varint_field(&bool_value, 2), 1);
        let double_value = fields_of(&encode_any_value(&json!({"doubleValue": 1.5})).unwrap());
        assert_eq!(f64::from_bits(fixed64_field(&double_value, 4)), 1.5);
        let string_value = fields_of(&encode_any_value(&json!({"stringValue": "ok"})).unwrap());
        assert_eq!(len_field(&string_value, 1), b"ok");
        assert!(encode_any_value(&json!({"kvlistValue": {}})).is_err());

        // NumberDataPoint.flags / HistogramDataPoint.flags 是 uint32 varint，不能按 fixed32 编码。
        let number_fields = fields_of(
            &encode_number_data_point(&json!({
                "startTimeUnixNano": "1",
                "timeUnixNano": "2",
                "asDouble": 3.0,
                "flags": 1
            }))
            .unwrap(),
        );
        assert_eq!(varint_field(&number_fields, 8), 1);
        let hist_fields = fields_of(
            &encode_histogram_data_point(&json!({
                "startTimeUnixNano": "1",
                "timeUnixNano": "2",
                "count": "1",
                "sum": 0.5,
                "bucketCounts": ["1"],
                "explicitBounds": [],
                "flags": 1
            }))
            .unwrap(),
        );
        assert_eq!(varint_field(&hist_fields, 10), 1);

        // LogRecord.flags 是 fixed32（tag 8）。
        let log_fields = fields_of(
            &encode_log_record(&json!({
                "timeUnixNano": "1",
                "severityNumber": 17,
                "severityText": "ERROR",
                "body": {"stringValue": "boom"},
                "flags": 1
            }))
            .unwrap(),
        );
        let flags = log_fields
            .iter()
            .find(|f| f.number == 8 && f.wire == WIRE_FIXED32)
            .expect("log flags field 8 fixed32");
        assert_eq!(
            u32::from_le_bytes(flags.data.as_slice().try_into().unwrap()),
            1
        );
    }

    #[test]
    fn invalid_payloads_and_partial_success_are_explicit() {
        let empty = json!({"resourceSpans": []});
        assert!(encode_request("traces", &empty).unwrap().is_empty());
        assert!(encode_request("unknown", &empty).is_err());
        let bad = json!({"resourceSpans": [{
            "resource": {"attributes": []},
            "scopeSpans": [{"scope": {"name": "x"}, "spans": [{"traceId": "zz"}]}]
        }]});
        assert!(encode_request("traces", &bad).is_err());

        assert!(decode_partial_success_protobuf(&[]).unwrap().is_none());
        // 构造 ExportTraceServiceResponse { partial_success: { rejected_spans: 2, error_message: "bad" } }
        let partial = {
            let mut inner = Vec::new();
            put_varint_field(&mut inner, 1, 2);
            put_string(&mut inner, 2, "bad");
            let mut body = Vec::new();
            put_message(&mut body, 1, &inner);
            body
        };
        let parsed = decode_partial_success_protobuf(&partial).unwrap().unwrap();
        assert_eq!(parsed.0, "2");
        assert_eq!(parsed.1.as_deref(), Some("bad"));
        assert!(decode_partial_success_protobuf(&[0x0a, 0x05, 0x01]).is_err());
    }
}
