# stepby-axum 部署文档

> 版本：v0.1.0 | 更新日期：2026-07-12

## 目录

1. [环境要求](#1-环境要求)
2. [依赖服务部署](#2-依赖服务部署)
3. [源码构建](#3-源码构建)
4. [配置说明](#4-配置说明)
5. [数据库初始化](#5-数据库初始化)
6. [IP 归属地数据库](#6-ip-归属地数据库)
7. [启动服务](#7-启动服务)
8. [反向代理配置](#8-反向代理配置)
9. [Docker 部署](#9-docker-部署)
10. [生产环境检查清单](#10-生产环境检查清单)
11. [故障排查](#11-故障排查)

---

## 1. 环境要求

| 组件 | 最低版本 | 推荐版本 |
|------|---------|---------|
| Rust | 1.96+ | 1.96+ |
| MySQL / PostgreSQL / SQLite | 8.0+ / 13+ / 3.35+ | 8.0+ / 15+ / 最新版 |
| Redis | 6.0+ | 7.0+ |
| 操作系统 | Linux x86_64 | Ubuntu 22.04 / CentOS 8+ |

> 数据库支持 MySQL、PostgreSQL 和 SQLite 三种类型，通过 `DATABASE_URL` 协议前缀自动识别：
> - MySQL：`mysql://user:password@host:3306/database`
> - PostgreSQL：`postgres://user:password@host:5432/database`
> - SQLite：`sqlite://./data/stepby.db?mode=rwc`（适合开发/测试环境）

**硬件建议（生产环境）**

| 资源 | 最低配置 | 推荐配置 |
|------|---------|---------|
| CPU | 2 核 | 4 核 |
| 内存 | 2 GB | 4 GB |
| 磁盘 | 20 GB | 50 GB SSD |
| 网络 | 100 Mbps | 1 Gbps |

---

## 2. 依赖服务部署

### 2.1 MySQL 8.0

```bash
# Ubuntu
sudo apt update
sudo apt install mysql-server-8.0
sudo systemctl enable mysql
sudo systemctl start mysql

# 创建数据库和用户
sudo mysql -u root -p
```

```sql
CREATE DATABASE stepby CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'stepby'@'%' IDENTIFIED BY 'your_strong_password';
GRANT ALL PRIVILEGES ON stepby.* TO 'stepby'@'%';
FLUSH PRIVILEGES;
```

**PostgreSQL 替代方案**

如使用 PostgreSQL，连接串改为 `postgres://stepby:password@127.0.0.1:5432/stepby`：

```bash
sudo apt install postgresql postgresql-contrib
sudo systemctl enable postgresql
sudo systemctl start postgresql

sudo -u postgres psql
```

```sql
CREATE DATABASE stepby;
CREATE USER stepby WITH PASSWORD 'your_strong_password';
GRANT ALL PRIVILEGES ON DATABASE stepby TO stepby;
```

**SQLite 替代方案（开发/测试环境）**

SQLite 无需独立服务，连接串使用 `sqlite://./data/stepby.db?mode=rwc`，数据库文件自动创建于 `data/` 目录下。

### 2.2 Redis 7.0

```bash
# Ubuntu
sudo apt install redis-server
sudo systemctl enable redis-server
sudo systemctl start redis-server

# 验证连接
redis-cli ping
# 期望输出: PONG
```

**安全加固（生产环境必做）**

编辑 `/etc/redis/redis.conf`：
```
# 设置密码
requirepass your_redis_password

# 禁用危险命令
rename-command FLUSHDB ""
rename-command FLUSHALL ""
rename-command CONFIG ""
```

> 注意：如果禁用了 `FLUSHDB`，缓存监控的"清除全部缓存"功能将不可用。

---

## 3. 源码构建

### 3.1 安装 Rust 工具链

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env

# 验证
rustc --version
cargo --version
```

### 3.2 克隆代码

```bash
git clone <your-repo-url> stepby
cd stepby/stepby-axum
```

### 3.3 编译构建

**开发环境（Debug 构建）**

```bash
cargo build
```

**生产环境（Release 构建）**

> **先决条件：`frontend-dist/` 必须是本次前端构建的产物。** 后端用 rust-embed 在
> **编译期**把 `stepby-axum/frontend-dist/` 整个目录打进二进制（见 `src/embedded_assets.rs`）。
> 目录缺失时 `build.rs` 会 panic（提示明确，不会静默）；但**目录存在而内容过期时不会有任何
> 提示**——构建照样成功，产出的却是"新后端 + 旧界面"，只有对比页面资源哈希才能发现
> （2026-10-19 批七十七实测踩中：单独跑 `cargo build --release` 时 `frontend-dist/` 还是
> 上一轮的 chunk 名，二进制里嵌的 `index-Pk3JL6bv.js` 与刚构建的 `index-DrifpurU.js` 不是同一版）。
> 因此 release 构建一律走根仓编排脚本，它按
> `build:embedded → 镜像复制 dist→frontend-dist（先清空）→ build:prod → cargo build`
> 的固定顺序执行，并核对两侧文件数一致：
>
> ```bash
> powershell -File scripts/build-all.ps1 -Release -Jobs 4   # 三仓并列在同一根目录下
> ```
>
> 只有在确认 `frontend-dist/` 已是最新时，才可以单独 `cargo build --release` 省时
> （`scripts/build-all.ps1 -Release -SkipFrontend` 就是为这个场景准备的）。

```bash
cargo build --release
```

Release 构建启用了以下优化（见 `Cargo.toml` `[profile.release]`）：
- `opt-level = 3`：最高优化等级
- `lto = "fat"`：全量链接时优化
- `codegen-units = 1`：单代码生成单元（更好优化）
- `strip = true`：移除调试符号（减小二进制体积）

编译产物位于 `target/release/stepby-axum`。

### 3.4 数据库初始化（全自动）

**无需手动执行迁移**。后端首次启动时自动检测全新数据库（`seaql_migrations` 表不存在），
自动执行 `Migrator::up` 完成全部建表与基础种子数据，随后 AppInitializer 幂等兜底补齐
各模块表/菜单/权限（详见 `src/initialize/mod.rs` 的 `run_migrator_if_fresh_db`）。

```bash
# 确保数据库可达（sqlite 为零配置默认；postgres/mysql 用 docker compose up -d）
# 然后直接启动后端即可——空库会被自动初始化
./target/release/stepby-axum
```

自动迁移会创建全部系统表（17 张基础表 + 演进期新增的 30+ 张业务表：限流/任务/备份/
WebHook/消息/OAuth/SCIM/flow/租户/报表/PAT/前端错误采集/代码生成等）。

初始数据包含：超级管理员账号（admin / admin123）、测试账号（stepby / admin123）、
默认角色、默认菜单树、系统字典、系统配置。存量库（已有 `seaql_migrations`）启动时
自动跳过迁移，由 AppInitializer 的 ensure_* 幂等兜底负责演进兼容。

> 也可以脱离服务单独执行迁移（批六十一补齐 bin target、批七十六加回滚通道）：
> `DATABASE_URL=<连接串> cargo run -p migration [步数]` 前滚，
> `cargo run -p migration -- --down [步数]` 回滚；位置参数是"本次最多推进/退回的迁移条数"，
> 存量库逐条定位不幂等的对象时靠它把范围收窄。CI 的 `migration-matrix` 对
> SQLite / MySQL / PostgreSQL 三库各跑四趟：前滚 → 全量回滚 → 再前滚 → 活库方言 smoke
> （`cargo test --lib live_db_smoke -- --ignored`，见 `src/integration_tests/live_db_smoke.rs`）。
>
> ⚠ **SQLite 的回滚不是真逆操作**：3 条迁移的 `down()` 里 `DROP COLUMN` 因 SQLite 3.35
> 之前不支持该语法而被 warn+skip（方言事实，不是缺陷）。所以 SQLite 上的回滚演练只保证
> "能退回去且不报错"，**不能当作生产数据迁移的回滚预案**；需要真回滚能力的部署请用
> MySQL / PostgreSQL（这两者的 up→down→up 已实测 schema 与迁移计数完全收敛）。

---

## 4. 配置说明

### 4.1 配置文件

```bash
# 从模板创建配置
cp config/config.toml.example config/config.toml
```

### 4.1.1 外部 APM / OTLP 导出（运行时可选，默认关闭）

`[monitor.otlp]` 控制向外部 OTLP/HTTP Collector 或 APM 网关导出 traces / metrics / logs
（JSON 或 protobuf 编码，均走 OTLP/HTTP 协议）。默认 `mode = "off"`，不启用时零出站、零行为变化；
不需要安装额外 crate 或重编二进制。

```toml
[monitor.otlp]
mode = "otlp-http"                       # off（默认）/ otlp-http
protocol = "http-json"                   # http-json（默认）/ http-protobuf；grpc 未实现，启动告警禁用
endpoint = "http://127.0.0.1:4318"        # 基础地址，导出器自动追加 /v1/traces|metrics|logs
service_name = "stepby-axum"
timeout_secs = 5
interval_secs = 10
batch_size = 256
queue_capacity = 2048
export_traces = true
export_metrics = true
export_logs = true
trace_sample_ratio = 1.0                 # 根链路采样比例 0.0..=1.0（默认全采样）
trace_sample_errors = true               # 5xx 无视采样比例强制导出 trace
```

常用环境变量（优先级高于配置文件，遵循 OpenTelemetry 约定）：

| 环境变量 | 说明 |
|---------|------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | 非空即写入 endpoint；若 `mode = "off"` 会自动切换为 `otlp-http` |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/json` 或 `http/protobuf`（兼容 `http-json`/`http-protobuf`）；`grpc` 明确拒绝并在启动时 WARN 禁用外部导出，不静默降级 |
| `OTEL_SERVICE_NAME` | 覆盖 `service.name` 资源属性，默认 `stepby-axum` |
| `OTEL_EXPORTER_OTLP_TIMEOUT` | 超时毫秒数（转换为 1..=60 秒） |
| `OTEL_METRIC_EXPORT_INTERVAL` | 指标导出周期毫秒数（转换为 1..=300 秒） |
| `OTEL_EXPORTER_OTLP_HEADERS` | 全局鉴权/租户头，`key=value,key2=value2`；**不写入 Settings/日志** |
| `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_HEADERS` | 按信号追加/覆盖请求头 |
| `OTEL_TRACES_SAMPLER` | `always_on` / `parentbased_always_on`（默认）/ `always_off` / `parentbased_always_off` / `traceidratio` / `parentbased_traceidratio` |
| `OTEL_TRACES_SAMPLER_ARG` | `traceidratio` 系列采样比例（0.0..=1.0）；非法值启动 WARN 并禁用外部导出 |

编码与互操作口径：

- `http-json` 发送 `application/json`，`http-protobuf` 发送官方 OTLP protobuf wire format
  （`application/x-protobuf`）。两者复用同一套 OTLP 语义载荷（字段、时间戳、脱敏、Exemplar 组装），
  不是两套实现；protobuf 编码器为零新增依赖的手写实现，由独立 `opentelemetry-proto` 官方解码器
  在测试与探针中按官方类型解码校验（字段编号/类型/打包数组/Exemplar/partial_success）。
- `grpc` 协议**未实现**：如需 gRPC 接入，请部署 OpenTelemetry Collector 的 OTLP/gRPC 接收端，
  由 Collector 的 `otlphttp` receiver 或本导出器直接走 OTLP/HTTP（Collector 常见部署方式）。
  应用不会伪造 gRPC 客户端，也不会把 `grpc` 配置静默降级为 JSON；启动日志 WARN 后禁用外部导出，
  进程内 `/metrics`、TraceBus、ErrorLogBus 保持可用。
- **采样策略**：入队前对根 trace 做确定性比例采样，按 `trace_id` 末 8 字节大端 u64 右移 1 位
  与 `ratio * 2^63` 比较（与官方 OpenTelemetry SDK `TraceIdRatioBased` 判定一致，多实例可复现）；
  带合法入站 `traceparent` 的链路沿用父采样（本地 TraceBus 只记录已采样父链路，等价 ParentBased）；
  `trace_sample_errors = true` 时 `status >= 500` 无视比例强制保留；被比例丢弃计入
  `stepby_otlp_exports_total{signal="traces",outcome="sampled_out"}`，不登记告警错误事件，
  也不影响业务响应。默认 `trace_sample_ratio = 1.0` 行为与历史一致（全部保留）。
- **Exemplars**：仅在 OTLP metrics 启用且请求 trace 已本地采样并通过采样判定时，为
  `stepby_http_requests_total`（增量 1.0）与 `stepby_http_request_duration_seconds`（耗时秒数）
  记录携带 `traceId`/`spanId`/`timeUnixNano`/`asDouble` 的 Exemplar（有界 1024 条，最旧淘汰），
  随 JSON 与 protobuf 的 dataPoint 导出；Prometheus `/metrics` 文本格式不变。
- **直方图桶语义**：Prometheus `_bucket` 是累计计数，OTLP HistogramDataPoint.bucketCounts 是
  单桶增量，导出前已逐桶做差（`sum(bucketCounts) == count`），避免后端再次累加导致桶计数膨胀。
- **partial_success**：2xx 响应体在 JSON/protobuf 两种编码下都会解析 `partial_success`
  （`rejectedSpans`/`rejectedDataPoints`/`rejectedLogRecords` 或 snake_case 别名与 `errorMessage`；
  响应体上限 64 KiB）；只要服务端明确部分拒绝或给出错误消息，就按 `outcome="error"` 计数、
  登记 `otlp_export_error` 近期事件并限频 WARN（脱敏 reason），不会把 HTTP 200 误记为成功。

安全与降级口径：endpoint 仅允许 `http`/`https`，禁止 userinfo/query/fragment 与 `/v1/*` 后缀；
出站不跟随重定向，避免鉴权头被带到其它主机；有界队列满时丢弃并计入
`stepby_otlp_exports_total{signal,outcome="dropped"}` 不阻塞业务；网络/非 2xx/partial_success 失败只计入
`outcome="error"` 并限频输出 WARN（60 秒）；请求头 Debug 仅打印条数，错误日志/导出日志正文脱敏
（Bearer/JWT/敏感键值/query/绝对路径）；启动配置非法或客户端构造失败只 WARN 禁用，不阻断启动；
进程优雅停机时刷出尾部批次（内部 8 秒收敛）。Kubernetes/Helm 部署可通过 `extraEnv` 传端点，把
`OTEL_EXPORTER_OTLP_HEADERS` 放入 Secret 并用 `extraEnvFromSecretKeys` 注入，避免明文落入 values。
未启用或非法配置不会写入任何占位导出；采集侧需部署支持 OTLP/HTTP JSON 或 protobuf 的
Collector/APM（如 OpenTelemetry Collector 的 `otlphttp` receiver、Jaeger/Tempo、Prometheus OTLP receiver 等）。

### 4.1.2 国密与全链路加密（b647）

后端进程只监听 HTTP，TLS/TLCP 由前端 Nginx、Ingress 或国密网关终止。本批提供**应用层国密算法敏捷**
（SM4-GCM + PBKDF2-HMAC-SM3）、**入站 HTTPS 强约束**与**国密备份格式**，不内置 TLCP/SM2 证书握手；
需要 TLCP 时由外部国密网关/支持国密双证书的 Nginx（如 Tongsuo）终止协议，再按可信反代链路转发给后端。

```toml
[security]
encryption_algorithm = "aes256gcm"  # 默认；sm4gcm = 国密 SM4-GCM + PBKDF2-HMAC-SM3
require_https = false               # 默认；true 时除 /health /ready 外须可信反代 https
```

| 环境变量 | 说明 |
|---------|------|
| `ENCRYPTION_ALGORITHM` | 覆盖 `[security].encryption_algorithm`，仅接受 `aes256gcm` / `sm4gcm`（大小写与首尾空白不敏感，非法启动期拒绝） |
| `REQUIRE_HTTPS` | 覆盖 `[security].require_https`；true 必须同时配置 `TRUSTED_PROXIES` / `[server].trusted_proxies` |
| `BACKUP_ENCRYPTION` | 覆盖 `[backup].encryption`，`off` / `aes256gcm` / `sm4gcm` |
| `BACKUP_ENCRYPTION_KEY` / `BACKUP_ENCRYPTION_KEY_PREVIOUS` | 备份加密主密钥与轮换旧密钥（开启加密时主密钥 ≥32 随机字符且过弱密钥校验） |

**数据加密与迁移口径**：

- 默认 `aes256gcm` 与存量部署逐字节兼容：配置/敏感列信封 `enc3:k1:...`、备份魔数 `SBEN1`。
- 显式切换 `sm4gcm` 后新写入配置/敏感列（`EncryptedString`、`sys_config` 密封键、TOTP 密钥等）使用
  `enc4:k1:<base64(salt16||nonce12||SM4-GCM ct+tag)>`（KDF=PBKDF2-HMAC-SM3 5 万次），备份产物使用
  `SBEN2`；读侧按前缀/魔数自动分派 AES 与国密，存量 `enc:`/`enc2:`/`enc3:`、`enc3:k0`、`SBEN1`
  在迁移前仍可读。启动回填会按当前算法把存量信封统一重写为 `enc3:k1` 或 `enc4:k1`；支持 AES↔SM4
  双向切换（旧数据自动解密并重写），不需要数据库迁移脚本。
- `sm4gcm` 必须配置强 `CONFIG_ENC_KEY`；轮换期用 `CONFIG_ENC_KEY_PREVIOUS` 解密旧信封并在启动回填迁移，
  确认日志无回填失败后再清空旧密钥。备份密钥独立轮换（`BACKUP_ENCRYPTION_KEY_PREVIOUS`），旧备份不会
  自动重写，退役旧密钥前需确认旧备份已重生成/归档。
- 加密算法与备份加密取值非法、弱/占位密钥、开启 sm4gcm 缺主密钥、`require_https=true` 但
  `trusted_proxies` 为空时均**启动期拒绝**（fail-closed），不静默回落 AES 或明文。

**入站 HTTPS 强约束**：`require_https=true` 时，`/health`、`/ready` 探活豁免；其余请求必须来自
`[server].trusted_proxies` 指定的对端 IP 且 `X-Forwarded-Proto: https`（多段头取紧邻可信代理的末段），
否则返回 403 `error.security.https_required`（按 `Accept-Language` 本地化），响应带 HSTS 与
`Connection: close`，且不进入业务监控/操作日志。反代必须用**自身终止的协议**覆盖写入
`X-Forwarded-Proto $scheme`，不可透传客户端原值；前端 Nginx 的 `/prod-api/`、`/oauth2/`、`/ws`、
`/uploads/`、`/health`、`/swagger-ui` 均已接线该头。后端端口应仅对可信反代网络开放，应用层只校验
可信对端 + 转发协议头，不替代网络隔离。

**部署矩阵**：

| 场景 | 入口协议 | `[security]` | 入口要求 |
|------|---------|--------------|---------|
| 本地开发 / 内网 HTTP | HTTP | 默认 `aes256gcm` + `require_https=false` | 存量行为不变 |
| 标准 HTTPS | 入口 Nginx/Ingress 终止 TLS | `aes256gcm`（或 `sm4gcm`）+ `require_https=true` | `trusted_proxies` 覆盖反代网段；反代覆写 `X-Forwarded-Proto: https`；后端端口不直连公网 |
| 国密 TLCP / SM2 双证书 | 外部国密网关或 Tongsuo Nginx 终止 TLCP | `sm4gcm` + `require_https=true` | 证书、双证书握手、密码套件与国密合规由国密网关承担；网关到后端写入可信对端与 `X-Forwarded-Proto: https`；应用内不伪装 TLCP 握手 |
| 任意外部扫描/直连后端 HTTP | 直连后端 | `require_https=true` | 非可信对端或无 `X-Forwarded-Proto=https` 返回 403（探活除外） |

**边界说明**：应用内 SM4-GCM/SM3 为纯 Rust 算法实现（不引入 OpenSSL/Tongsuo 原生依赖，不改变既有
rustls 出站链），不等同于商用密码产品认证；正式等保/密评所需的国密 TLS（TLCP）、SM2 证书体系与硬件
密钥管理（KMS/HSM）应部署在外部国密网关/KMS。数据库/Redis/出站 TLS 与密钥托管等价接入见 4.1.3；
硬件 KMS/HSM 不直连厂商 SDK，由外部代理写盘或 Vault 承接。

### 4.1.3 密钥外部化与基础设施 TLS / mTLS（b649）

本批把 `CONFIG_ENC_KEY(_PREVIOUS)` / `BACKUP_ENCRYPTION_KEY(_PREVIOUS)` 四个受管密钥槽从环境变量
扩展为三种来源，并统一数据库、Redis、出站（HTTP/SMTP/Vault）TLS 配置。**默认档 `env` / `url` /
`system` 与改造前逐行为等价（零 I/O、零行为变化）**；切换后任何配置冲突、证书缺失/不匹配/非法
均在启动期 fail-closed 拒绝，不静默回落。

```toml
[secrets]
provider = "env"          # env（默认）| file | vault
file_dir = ""             # file：挂载密钥目录（四个可选文件见下）
vault_addr = ""           # vault：Vault 地址；远程必须 https，回环允许 http
vault_token = ""          # 与 vault_token_file 二选一；推荐后者或环境变量
vault_token_file = ""     # Vault Agent 写盘的 token 文件（64KiB 上限）
vault_namespace = ""      # 可选 X-Vault-Namespace
vault_mount = "secret"    # KV v2 挂载名
vault_path = "stepby"     # KV v2 密钥路径（GET /v1/{mount}/data/{path}）
vault_timeout_secs = 5    # 1..=60

[database.tls]            # 默认 url：沿用连接串 sslmode/ssl-mode
mode = "url"              # url | disable | verify_full
ca_file = ""
client_cert_file = ""
client_key_file = ""

[redis.tls]               # 默认 url：沿用 redis:// / rediss://
mode = "url"              # url | disable | verify_full（redis:// 强制升级 rediss://）
ca_file = ""
client_cert_file = ""
client_key_file = ""

[egress_tls]              # 统一作用于全部出站 HTTP 客户端、SMTP 与 Vault 客户端
mode = "system"           # system | custom_ca | mtls
ca_file = ""
client_cert_file = ""
client_key_file = ""
```

| 环境变量 | 说明 |
|---------|------|
| `SECRETS_PROVIDER` / `SECRETS_FILE_DIR` | 密钥来源 `env` / `file` / `vault` 与 file 目录 |
| `VAULT_ADDR` / `VAULT_TOKEN` / `VAULT_TOKEN_FILE` / `VAULT_NAMESPACE` / `VAULT_MOUNT` / `VAULT_PATH` / `VAULT_TIMEOUT_SECS` | Vault KV v2 接入参数（token 与 token 文件二选一；远程 HTTP 拒绝启动） |
| `DATABASE_TLS_MODE` / `DATABASE_TLS_CA_FILE` / `DATABASE_TLS_CLIENT_CERT_FILE` / `DATABASE_TLS_CLIENT_KEY_FILE` | 数据库 TLS（PG/MySQL；SQLite 带材料或 verify_full 启动拒绝） |
| `REDIS_TLS_MODE` / `REDIS_TLS_CA_FILE` / `REDIS_TLS_CLIENT_CERT_FILE` / `REDIS_TLS_CLIENT_KEY_FILE` | Redis TLS（启用 rediss 与 mTLS/自定义 CA） |
| `EGRESS_TLS_MODE` / `EGRESS_TLS_CA_FILE` / `EGRESS_TLS_CLIENT_CERT_FILE` / `EGRESS_TLS_CLIENT_KEY_FILE` | 出站 TLS（HTTP/SMTP/Vault 共用） |

**密钥外部化口径**：

- `file` 档从 `file_dir` 读取四个可选文件：`config_enc_key`、`config_enc_key_previous`、
  `backup_encryption_key`、`backup_encryption_key_previous`（去首尾空白，64KiB 上限，空文件拒绝）。
  K8s Secret 卷、Vault Agent 模板或云 KMS/HSM 的 CSI secret-sync 写盘都走这一档（**等价接入**，
  应用不直接集成云厂商 KMS SDK，也不接触 HSM 私钥）。
- `vault` 档走 HashiCorp Vault KV v2 HTTP API：`GET {vault_addr}/v1/{vault_mount}/data/{vault_path}`，
  请求头 `X-Vault-Token` 与可选 `X-Vault-Namespace`，从 `data.data` 读取同名四个键；复用出站客户端的
  `[egress_tls]` 配置（远程 Vault https 可配 custom_ca/mTLS）。禁止跟随重定向（防长期 Token 外泄），
  响应流式读取上限 256KiB，失败/空响应/0 个受管键一律拒绝启动；日志只记解析到的键名，不记密钥值或
  Token。解析结果写回既有 `config_enc_key` 等字段，后续加密注入、启动回填与备份加解密消费点不变。
- 启动日志输出 `密钥外部化解析完成（只记录键名，不记录密钥值）` 与键名列表，可用于确认外部源生效。

**基础设施与出站 TLS 口径**：

- `[database.tls]`：`url` 档沿用连接串（PostgreSQL `sslmode`、MySQL `ssl-mode`）；`verify_full`
  强制证书链 + 主机名校验并挂载 `ca_file`/`client_cert_file`/`client_key_file`（PG 用
  `ssl_root_cert` 等，MySQL 用 `ssl_ca` 等）；`disable` 显式关闭 TLS。模式与连接串要求冲突、
  SQLite 配置 verify_full 或任何证书材料、`disable` 带材料、文件不可读/不匹配都启动拒绝。
- `[redis.tls]`：`url` 档带证书材料但连接串不是 `rediss://` 拒绝（避免证书静默不生效）；
  `verify_full` 将 `redis://` 升级为 `rediss://` 并用统一 rustls 配置校验证书链/主机名，支持
  自定义 CA 与客户端证书；`disable` 拒绝 `rediss://`。依赖 redis-rs `tokio-rustls-comp` feature。
  **b687**：rustls 依赖图同时启用 `aws-lc-rs` 与 `ring`，进程启动入口（`AppInitializer::run`）与
  `build_redis_client` 都会幂等安装进程级 `aws-lc-rs` CryptoProvider，避免 redis-rs 默认
  `ClientConfig::builder()` 在真实 TLS 建连时 panic；已用 3 台真实 Redis 7 TLS/mTLS 容器完成
  8 场景握手级联调（认证成功、mTLS、错 CA/错主机名/缺客户端证书/无 CA 拒绝、disable 冲突）。
- `[egress_tls]`：`system`（默认）保持"系统根证书 + 内嵌 webpki 回落"；`custom_ca` 只信任
  `ca_file`（必填，不混入系统根），不得携带客户端证书；`mtls` 必填 `client_cert_file` +
  `client_key_file`，`ca_file` 为空时用内嵌 webpki 根。统一覆盖 HTTP 出站客户端（AI、OAuth、S3、
  WebHook、OTLP、短信/IM 等）、SMTP（`lettre`：custom_ca/mtls 按 STARTTLS/隐式 TLS 与
  `starttls` 配置分派）以及 Vault 客户端；证书与私钥在本进程启动期真解析并校验证书匹配，
  错误文案只输出配置项/文件名，不落绝对路径或私钥内容。
- 原生集成 harness 需要本机 Redis 6379，本机未运行；真实 PostgreSQL/MySQL TLS 服务器、
  外部 Vault 集群与云 KMS/HSM 在本机不具备，运行态探针用本地真实组件验证等价真实代码路径
  （file 目录/Local HTTPS+强制客户端证书 Collector/回环 Vault KV v2 HTTP 服务/真实备份加密
  与解密下载/启动拒绝矩阵），外部环境项的最终验收需在预发或生产同构环境执行。
  Redis TLS/mTLS 已在 b687 用本机临时 Docker 真实 Redis 7 容器完成握手级联调（单机三端点，
  含 mTLS 与负向拒绝矩阵），多主机跨网络 Redis Cluster/Sentinel 拓扑仍未验证。

编辑 `config/config.toml`：

```toml
[server]
host = "0.0.0.0"
port = 8080
# CORS 允许的 Origin 白名单（生产环境必须显式配置）
cors_origins = ["https://your-domain.com"]
# 可信代理 IP 白名单（CIDR 或精确 IP）
trusted_proxies = ["127.0.0.1"]
# 是否启用 API 文档（生产环境建议 false）
docs_enabled = false

[database]
url = "mysql://stepby:password@127.0.0.1:3306/stepby"
max_connections = 10
min_connections = 1
connect_timeout = 10
idle_timeout = 600

[redis]
url = "redis://:password@127.0.0.1:6379/0"
max_connections = 10

[jwt]
secret = "your_strong_secret_at_least_32_characters_long"
expire_hours = 24
issuer = "stepby"

[log]
level = "info"
sql_logging = false

[upload]
avatar_dir = "uploads/avatar"
avatar_url_prefix = "/uploads/avatar"
avatar_allowed_exts = ["jpg", "jpeg", "png", "gif"]
avatar_max_size = 5242880

[ip_location]
mmdb_path = "data/GeoLite2-City.mmdb"
```

### 4.2 环境变量覆盖

敏感配置支持通过环境变量注入（优先级高于配置文件）：

| 环境变量 | 说明 | 示例 |
|---------|------|------|
| `DATABASE_URL` | 数据库连接串 | `mysql://user:pass@host:3306/db` |
| `REDIS_URL` | Redis 连接串 | `redis://:pass@host:6379/0` |
| `JWT_SECRET` | JWT 签名密钥（≥32 字符） | `my-super-secret-key-32chars!!` |
| `JWT_EXPIRE_HOURS` | JWT 过期小时数 | `24` |
| `SERVER_HOST` | 监听地址 | `0.0.0.0` |
| `SERVER_PORT` | 监听端口 | `8080` |

### 4.3 安全校验

启动时会自动校验以下配置：
- `jwt.secret` 不能包含 `CHANGE_ME` 占位符
- `jwt.secret` 长度必须 ≥ 32 字符
- `database.url` 不能包含 `CHANGE_ME` 占位符

校验失败将拒绝启动，防止生产环境使用不安全配置。

### 4.4 使用 .env 文件

在项目根目录创建 `.env` 文件（已被 `.gitignore` 排除）：

```env
DATABASE_URL=mysql://stepby:password@127.0.0.1:3306/stepby
REDIS_URL=redis://:password@127.0.0.1:6379/0
JWT_SECRET=your_strong_secret_at_least_32_characters_long
```

---

## 5. 数据库初始化

迁移已在 [3.4 节](#34-执行数据库迁移) 完成。初始账号：

| 字段 | 值 |
|------|-----|
| 用户名 | admin |
| 密码 | admin123 |
| 角色 | 超级管理员 |

**首次登录后请立即修改密码。**

---

## 6. IP 归属地数据库

登录日志和操作日志会自动记录 IP 归属地，需要 MaxMindDB 离线数据库。

### 6.1 下载

```bash
mkdir -p data
# 方式一：MaxMind 官方（需注册账号）
# https://dev.maxmind.com/geoip/geolite2-free-geolocation-data

# 方式二：P3TERX 开源镜像
# 国内用户建议通过代理下载
curl -L -o data/GeoLite2-City.mmdb \
  "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"

# 国内加速
curl -L -o data/GeoLite2-City.mmdb \
  "https://gh-proxy.com/https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
```

### 6.2 验证

文件大小约 60-70 MB。放置于 `data/GeoLite2-City.mmdb`。

若文件不存在，IP 归属地查询会优雅降级（返回空字符串），不影响业务流程。

### 6.3 更新

建议每月更新一次 mmdb 文件以获取最新的 IP 归属数据。可直接覆盖 `data/GeoLite2-City.mmdb`。

覆盖文件后**不必重启服务**：管理端「监控 → IP 归属地库」的「热加载」按钮走 `POST /system/ipLocation/reload`（权限 `monitor:iplocation:edit`），成功后新的库立即生效；页面顶部的状态区会实时反映文件是否存在与已加载库的大小。

也可以让系统自己更新：同一页面把「更新源」选为 `p3terx`（开源镜像，无需凭据）或 `maxmind`（官方下载接口，需要 Account ID + License Key），并打开自动更新开关。凭据以 `enc3:k1` 信封加密存于 `sys_config`，**加密主密钥来自环境变量 `CONFIG_ENC_KEY`**（≥32 字符）：

- 未配置 `CONFIG_ENC_KEY` 时**拒绝保存新凭据**（fail-closed，不会落明文）；只想改开关或更新源而不带凭据，不受这条限制。
- 更换 `CONFIG_ENC_KEY` 会让库里**已存储的旧凭据解不开**。此时页面把该凭据显示为「已存储但无法解密」，而**不是**「未填写」——这两种情况的处置动作相反（前者要恢复旧密钥或重填，后者才是要去填）。按「未填写」处理会把你本来还有的密文冲掉，所以保存接口对"未带该字段"与"带空串"做了区分：**不带 = 不动那一列**，清空只走页面上的「清空已存储凭据」复选框。
- 若整个配置读不出来（数据库抖动），页面显示「配置未取到」并保留文件信息那一半事实，而不是回落到默认档假装「没开启自动更新」。

> 直接覆盖文件而不点热加载时，内存里的 `Reader` 仍指向旧数据——需要热加载或重启两者之一才能换库。

---

## 7. 启动服务

### 7.1 直接启动

```bash
# 设置环境变量（或通过 .env 文件）
export DATABASE_URL="mysql://stepby:password@127.0.0.1:3306/stepby"
export REDIS_URL="redis://:password@127.0.0.1:6379/0"
export JWT_SECRET="your_strong_secret_at_least_32_characters_long"

# 启动
./target/release/stepby-axum
```

输出：
```
2026-07-12T10:00:00Z INFO 服务启动于 http://0.0.0.0:8080
```

### 7.2 Systemd 服务

创建 `/etc/systemd/system/stepby.service`：

```ini
[Unit]
Description=Stepby Axum Backend
After=network.target mysql.service redis-server.service

[Service]
Type=simple
User=stepby
Group=stepby
WorkingDirectory=/opt/stepby
EnvironmentFile=/opt/stepby/.env
ExecStart=/opt/stepby/stepby-axum
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable stepby
sudo systemctl start stepby

# 查看日志
sudo journalctl -u stepby -f
```

### 7.3 健康检查

```bash
curl http://localhost:8080/health
# 期望: {"code":200,"msg":"操作成功","data":"ok"}
```

### 7.4 API 文档

开发环境可访问 Swagger UI（需 `docs_enabled = true`）：
- Swagger UI: `http://localhost:8080/swagger-ui`
- OpenAPI JSON: `http://localhost:8080/api-docs/openapi.json`

---

## 8. 反向代理配置

### 8.1 Nginx 配置

```nginx
server {
    listen 80;
    server_name api.your-domain.com;

    # 前端静态资源
    location / {
        root /opt/stepby/frontend/dist;
        try_files $uri $uri/ /index.html;
    }

    # API 反向代理（与前端 .env.production 的 VITE_APP_BASE_API='/prod-api' 对齐）
    # 必须配置 /prod-api/ location，否则 /prod-api/uploads/avatar/xxx.png 等请求会落入 location /
    # 导致前端头像加载 404（FE-AVATAR-001）
    location /prod-api/ {
        proxy_pass http://127.0.0.1:8080/;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 文件上传大小限制
        client_max_body_size 10m;

        # 超时设置
        proxy_connect_timeout 30s;
        proxy_read_timeout 60s;
    }

    # 上传文件直连访问（保留作为 fallback，主路径已通过 /prod-api/ 转发）
    location /uploads/ {
        proxy_pass http://127.0.0.1:8080/uploads/;
    }
    # OAuth 授权/回调端点（b627）：默认 redirect_uri 为 ${scheme}://${host}/oauth2/callback，
    # 没有 /prod-api 前缀；必须反代到后端根路径 /oauth2/*，否则回调会落入 location / 的 SPA fallback。
    # Host 透传 $http_host 保留外部端口；https 下后端按 trusted_proxies 采信 X-Forwarded-Proto
    # 才会下发 Secure Cookie 并生成 https 回调地址。
    location /oauth2/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }

}
```

### 8.2 HTTPS 配置

```bash
# 使用 Let's Encrypt 获取免费 SSL 证书
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d api.your-domain.com
```

### 8.3 可信代理配置

使用反向代理时，必须在 `config.toml` 中配置 `trusted_proxies`：

```toml
[server]
trusted_proxies = ["127.0.0.1"]
```

否则后端无法正确获取客户端真实 IP（会取到 Nginx 的 IP）。

**多租户必读（2026-09-26）**：`trusted_proxies` 还决定**租户域名链路**是否生效——
`X-Tenant-Code` / `Host → 租户` 的解析**仅**在直连 peer ∈ 白名单时采信 header；
未配置会让域名链路**静默失效**（全部回落平台租户且无任何报错）。启动自检
`initialize::tenant_host_chain_self_check` 会在"**已存在租户域名绑定但白名单为空**"时打 **WARN**
（仅告警不阻断）⇒ **上线后确认日志中无该 WARN**。完整上线检查清单见 `deploy/README.md §7.1`
（含 ACME 证书、pg/mysql 索引执行计划口径、多实例 `[flow].scan_lock_enabled`、SSO 告警规则）。

---

## 9. Docker 部署

### 9.1 Dockerfile

```dockerfile
FROM rust:1.96-slim AS builder

WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/stepby-axum .
COPY --from=builder /app/config/config.toml.example ./config/config.toml

EXPOSE 8080
CMD ["./stepby-axum"]
```

### 9.2 docker-compose.yml

```yaml

services:
  backend:
    build: ./stepby-axum
    ports:
      - "8080:8080"
    environment:
      - DATABASE_URL=mysql://stepby:password@db:3306/stepby
      - REDIS_URL=redis://redis:6379/0
      - JWT_SECRET=your_strong_secret_at_least_32_characters_long
    depends_on:
      - db
      - redis
    volumes:
      - ./data:/app/data
      - uploads:/app/uploads

  db:
    image: mysql:8.0
    environment:
      - MYSQL_DATABASE=stepby
      - MYSQL_USER=stepby
      - MYSQL_PASSWORD=password
      - MYSQL_ROOT_PASSWORD=root_password
    volumes:
      - mysql_data:/var/lib/mysql

  redis:
    image: redis:7-alpine
    command: redis-server --requirepass your_redis_password
    volumes:
      - redis_data:/data

volumes:
  mysql_data:
  redis_data:
  uploads:
```

```bash
docker-compose up -d
```

---

## 10. 生产环境检查清单

部署前请逐项确认：

### 安全配置
- [ ] `config.toml` 已从模板复制并修改所有 `CHANGE_ME` 占位符
- [ ] `JWT_SECRET` 通过环境变量注入，长度 ≥ 32 字符
- [ ] `DATABASE_URL` 通过环境变量注入，密码非弱口令
- [ ] `REDIS_URL` 包含 Redis 密码
- [ ] `cors_origins` 仅包含生产域名，不含 `*`
- [ ] `docs_enabled = false`（关闭 Swagger UI）
- [ ] `sql_logging = false`（关闭 SQL 日志）
- [ ] `trusted_proxies` 配置为反向代理真实 IP（**多租户域名链路前置**，见 `deploy/README.md §7.1`）
- [ ] MySQL 用户仅授权 `stepby.*` 数据库
- [ ] Redis 已设置密码并禁用危险命令

### 数据
- [ ] 数据库迁移已执行（全新库由启动自动迁移；手工核对用 `cargo run -p migration`）
- [ ] 默认 admin 密码已修改
- [ ] `data/GeoLite2-City.mmdb` 已下载（可选但推荐）

### 运维
- [ ] Systemd 服务已配置并设置开机自启
- [ ] Nginx 反向代理已配置 HTTPS
- [ ] 日志收集已配置（journalctl / ELK）
- [ ] 数据库备份策略已制定
- [ ] Redis 持久化已配置（如需）
- [ ] 监控告警已配置（Prometheus / Grafana）

### 网络
- [ ] 防火墙仅开放 80/443 端口
- [ ] 8080 端口不对外暴露（仅 Nginx 可访问）
- [ ] MySQL 3306 端口不对外暴露
- [ ] Redis 6379 端口不对外暴露

---

## 11. 故障排查

### 11.1 启动失败

**错误：`jwt.secret 不能使用默认占位符`**

配置中的 `JWT_SECRET` 仍为 `CHANGE_ME`，请通过环境变量注入真实密钥。

**错误：`jwt.secret 长度不足 32 字符`**

JWT 密钥长度不足，请使用至少 32 字符的强密钥。

**错误：`连接数据库失败`**

检查 `DATABASE_URL` 格式：`mysql://user:password@host:3306/database`，确认 MySQL 服务运行中且网络可达。

**错误：`连接 Redis 失败`**

检查 `REDIS_URL` 格式：`redis://:password@host:6379/0`，确认 Redis 服务运行中。

### 11.2 运行时问题

**登录返回 503 "认证服务暂时不可用"**

Redis 连接异常，登录限流和黑名单校验采用 fail-closed 策略。检查 Redis 连接和密码。

**IP 归属地显示为空**

`data/GeoLite2-City.mmdb` 文件不存在或格式错误。下载文件并重启服务。

**头像上传失败 "无法识别的图片格式"**

文件 magic bytes 不匹配允许的格式（jpg/jpeg/png/gif）。确认上传的是真实图片文件。

**Swagger UI 无法访问**

`docs_enabled = false` 或通过非本地访问。生产环境默认关闭，开发环境设为 `true`。

**CORS 错误**

`cors_origins` 未包含前端域名。在 `config.toml` 中添加前端域名。

### 11.3 日志查看

```bash
# Systemd 日志
sudo journalctl -u stepby -f --since "1 hour ago"

# 按级别过滤
sudo journalctl -u stepby -p err

# Docker 日志
docker-compose logs -f backend
```

### 11.4 性能调优

| 参数 | 配置位置 | 建议值 | 说明 |
|------|---------|--------|------|
| `max_connections` | `[database]` | 20-50 | 根据 DB 连接池调整 |
| `max_connections` | `[redis]` | 10 | 当前使用单连接多路复用，此值暂不生效 |
| `expire_hours` | `[jwt]` | 2-24 | 短过期时间更安全 |
| `avatar_max_size` | `[upload]` | 2-5 MB | 根据需求调整 |
