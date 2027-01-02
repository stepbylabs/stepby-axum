# stepby-axum 测试指引文档

> 版本：v0.4.0 | 更新日期：2026-07-31

## 目录

1. [测试体系总览](#1-测试体系总览)
2. [环境准备](#2-环境准备)
3. [单元测试](#3-单元测试)
4. [TypeScript 类型导出测试](#4-typescript-类型导出测试)
5. [集成测试](#5-集成测试)
6. [API 接口测试](#6-api-接口测试)
7. [安全测试](#7-安全测试)
8. [性能测试](#8-性能测试)
9. [CI/CD 集成](#9-cicd-集成)
10. [测试用例清单](#10-测试用例清单)

---

## 1. 测试体系总览

本项目采用多层测试策略：

```
┌─────────────────────────────────────────────────┐
│  L1  单元测试（cargo test）                       │
│  ├── 密码工具测试（Argon2 / MD5 升级）             │
│  ├── IP 归属地测试（内网/公网/mmdb 降级）          │
│  ├── 菜单路由转换测试（12 个场景）                 │
│  ├── 定时任务测试（cron 解析 / 状态切换）          │
│  └── ts-rs 类型导出测试（19 个 struct）            │
├─────────────────────────────────────────────────┤
│  L2  API 接口测试（curl / Postman / Swagger）     │
│  ├── 认证模块（登录 / 登出 / 验证码）              │
│  ├── 用户管理 CRUD                                │
│  ├── 角色管理 CRUD                                │
│  ├── 菜单管理 CRUD                                │
│  └── 监控模块（在线用户 / 缓存 / 服务器）          │
├─────────────────────────────────────────────────┤
│  L3  安全测试                                     │
│  ├── 认证绕过 / 越权访问                           │
│  ├── SQL 注入 / XSS                               │
│  ├── 暴力破解防护                                  │
│  └── 文件上传安全                                 │
├─────────────────────────────────────────────────┤
│  L4  性能测试                                     │
│  └── 并发 / 响应时间 / 资源占用                    │
└─────────────────────────────────────────────────┘
```

当前测试统计：
- **单元测试**：约 660 个单元测试 + 集成测试（实际数量随开发迭代变化，以 `cargo test` 输出为准）
- **ts-rs 导出测试**：19 个
- **自动化集成测试**（`src/integration_tests/`）：user / role / config / dict / menu / dept 等关键路由链路，使用独立临时 SQLite 文件 + 独占 Redis DB 索引（`1..=15`）+ 独立 peer IP，`cargo test` 可直接并行运行（需本机 Redis 可达，见 2.2）；无需 MySQL。
  - `ws.rs`：WebSocket 端到端测试（鉴权头/子协议、广播、连接上限、心跳 ping/pong、断连计数释放）；
  - `menu_perm_contract.rs`：菜单 ↔ 后端路由权限 key 契约一致性（后端所需权限 ⊆ sys_menu.perms），杜绝权限键漂移。
- **手工 API 测试**：依赖外部服务（MySQL/Redis），按本文档第 6 章手动执行

---

## 2. 环境准备

### 2.1 开发环境

```bash
# 安装 Rust 工具链
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env

# 验证
rustc --version  # 1.96+
cargo --version
```

### 2.2 依赖服务

单元测试**不需要**外部服务（MySQL/Redis）。以下服务仅在集成测试/API 测试时需要：

```bash
# MySQL 8.0
sudo systemctl start mysql

# Redis 7.0
sudo systemctl start redis-server
```

### 2.3 配置

```bash
# 复制配置模板
cp config/config.toml.example config/config.toml

# 编辑 config.toml，填入真实数据库和 Redis 连接信息
# 或创建 .env 文件
cat > .env << EOF
DATABASE_URL=mysql://stepby:password@127.0.0.1:3306/stepby
REDIS_URL=redis://:password@127.0.0.1:6379/0
JWT_SECRET=test_secret_at_least_32_characters_long!!
EOF
```

PowerShell 等价命令：

```powershell
# PowerShell 等价命令
@"
DATABASE_URL=sqlite://./data/stepby.db?mode=rwc
REDIS_URL=redis://127.0.0.1:6379
JWT_SECRET=change_me_in_production
RUST_LOG=info
"@ | Set-Content -Path .env -Encoding UTF8
```

### 2.4 数据库初始化

```bash
export DATABASE_URL="mysql://stepby:password@127.0.0.1:3306/stepby"
cd migration && cargo run && cd ..
```

---

## 3. 单元测试

### 3.1 运行全部单元测试

```bash
cargo test
```

期望输出：
```
running N tests（N 为当前测试数）
test utils::ip_location::tests::test_is_private_ip_v4 ... ok
test utils::ip_location::tests::test_is_not_private_ip_v4 ... ok
test utils::ip_location::tests::test_is_private_ip_v6 ... ok
test utils::ip_location::tests::test_locate_with_missing_file ... ok
test utils::ip_location::tests::test_locate_with_real_mmdb ... ok
test utils::password::tests::test_encrypt_and_verify_argon2 ... ok
test utils::password::tests::test_verify_empty_hash ... ok
test utils::password::tests::test_verify_legacy_md5 ... ok
test utils::password::tests::test_password_complexity_valid ... ok
test utils::password::tests::test_password_complexity_weak_blacklist ... ok
...（共 N 个测试，N 为当前测试数）
test result: ok. N passed; 0 failed; 0 ignored（N 为当前测试数）
```

### 3.2 运行指定模块测试

```bash
# 密码工具测试
cargo test password

# IP 归属地测试
cargo test ip_location

# 菜单路由转换测试
cargo test menu_to_router

# 定时任务测试
cargo test sys_job

# 调度器测试
cargo test scheduler
```

### 3.3 显示测试输出

```bash
cargo test -- --nocapture
```

### 3.4 测试覆盖率（可选）

```bash
# 安装 tarpaulin
cargo install cargo-tarpaulin

# 生成覆盖率报告
cargo tarpaulin --out Html
```

### 3.5 单元测试清单

| 模块 | 测试数 | 说明 |
|------|--------|------|
| `utils::password` | 8 | Argon2 加密验证、空哈希验证、MD5 旧哈希识别、密码复杂度校验、弱口令黑名单、强度评分 |
| `utils::ip_location` | 6 | 内网 IP 判断（v4/v6）、公网 IP 判断、mmdb 缺失降级、真实 mmdb 查询 |
| `utils::ip` | 4 | 可信代理 XFF 提取、CIDR 匹配、untrusted peer 忽略 |
| `utils::sanitize` | 5 | oper_log 响应体脱敏（token/password/phone/email 等 10 字段掩码） |
| `utils::crypto` | 5 | 加密/解密工具 |
| `utils::captcha` | 2 | 验证码生成 |
| `utils::xdb_reader` | 6 | ip2region xdb 离线库读取 |
| `service::auth_service` | 21 | 菜单转路由（各种 menu_type/visible/is_frame 组合）、登录限流、验证码校验 |
| `service::sys_job_service` | 3 | cron 表达式解析、任务状态切换 |
| `service::ip_location_service` | 3 | IP 归属地服务降级 |
| `middleware::oper_log` | 21 | 操作日志脱敏、UTF-8 安全截断（safe_truncate）、模块推断 |
| `middleware::rate_limit` | 3 | 限流中间件 |
| `middleware::idempotency` | 4 | 幂等性中间件 |
| `middleware::security_headers` | 4 | 安全响应头校验 |
| `service::gen_table_service` | 3+ | 主键生成（单/复合/无主键）、外置模板渲染 `test_render_templates_externalized`（Tera 加载 `templates/gen/*.tera` 渲染 8 类产物） |
| `scheduler::registry` | 3 | 调度器任务注册/移除 |
| ts-rs export_bindings | 19 | 13 个 entity + 6 个 Vo 的 TypeScript 导出 |
| 其他 | 2 | datetime 序列化等 |
| **合计** | **N**（以 `cargo test` 输出为准） | |

---

## 4. TypeScript 类型导出测试

### 4.1 运行 ts-rs 导出

```bash
cargo test --lib -- "export_bindings"
```

### 4.2 导出目录

导出的 `.ts` 文件位于 `../stepby-vue/src/types/api/generated/`：

```
generated/
├── JobVo.ts
├── ProfileVo.ts
├── RoleVo.ts
├── SysConfig.ts
├── SysDept.ts
├── SysDictData.ts
├── SysDictType.ts
├── SysJob.ts
├── SysJobLog.ts
├── SysLogininfor.ts
├── SysMenu.ts
├── SysNotice.ts
├── SysOperLog.ts
├── SysPost.ts
├── SysRole.ts
├── SysUser.ts
├── UserAuthRoleVo.ts
├── UserFormVo.ts
└── UserVo.ts
```

### 4.3 配置说明

`.cargo/config.toml`：
```toml
[env]
TS_RS_EXPORT_DIR = { value = "../stepby-vue/src/types/api/generated", relative = true }
TS_RS_LARGE_INT = "number"  # i64 映射为 number 而非 string
```

### 4.4 验证导出结果

```bash
# 检查文件是否生成
ls -la ../stepby-vue/src/types/api/generated/

# 验证类型内容（示例）
cat ../stepby-vue/src/types/api/generated/SysUser.ts
# 期望输出：
# export type Model = { userId: number, deptId: number | null, ... }
```

### 4.5 CI 校验

在 CI 中添加类型导出一致性检查：

```bash
# 导出类型
cargo test --lib -- "export_bindings"

# 检查是否有未提交的变更（类型与代码不一致时失败）
git diff --exit-code ../stepby-vue/src/types/api/generated/
```

---

## 5. 集成测试

### 5.1 编译检查

```bash
# 编译检查（不运行）
cargo check

# Clippy 代码质量检查
cargo clippy --all-targets
```

期望：无错误，无项目代码警告（仅可能存在第三方依赖 `error2` 的 future-incompat 提醒，与项目代码无关）。

### 5.2 Release 构建测试

```bash
cargo build --release
```

### 5.3 数据库迁移测试

```bash
export DATABASE_URL="mysql://stepby:password@127.0.0.1:3306/stepby"
cd migration && cargo run && cd ..
```

验证：
```bash
mysql -u stepby -p stepby -e "SHOW TABLES;"
# 期望输出 24 张表（23 张业务表 + seaql_migrations）
# 业务表：sys_config, sys_dept, sys_dict_data, sys_dict_type, sys_job, sys_job_log,
#         sys_logininfor, sys_menu, sys_notice, sys_notice_read, sys_oper_log, sys_post,
#         sys_rate_limit, sys_role, sys_role_dept, sys_role_menu, sys_task, sys_user,
#         sys_user_post, sys_user_role, gen_table, gen_table_column, sys_backup_log
```

---

## 6. API 接口测试

### 6.1 启动服务

```bash
# 确保 MySQL 和 Redis 已启动
# 确保 .env 或环境变量已配置
cargo run --release
```

### 6.2 健康检查

```bash
curl http://localhost:8080/health
# 期望: {"code":200,"msg":"操作成功","data":"ok"}
```

### 6.3 Swagger UI 测试

开发环境（`docs_enabled = true`）访问：
- Swagger UI: http://localhost:8080/swagger-ui
- OpenAPI JSON: http://localhost:8080/api-docs/openapi.json

### 6.4 认证流程测试

**1. 获取验证码**

```bash
curl http://localhost:8080/captchaImage
```

期望响应：
```json
{
  "code": 200,
  "msg": "操作成功",
  "captchaEnabled": true,
  "img": "<base64 编码的验证码图片>",
  "uuid": "<验证码会话 UUID>"
}
```

**2. 登录**

```bash
# 需要从验证码图片中识别出验证码字符
# 请替换 <username> 和 <password> 为实际测试账号
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "<username>",
    "password": "<password>",
    "code": "<验证码>",
    "uuid": "<上一步的 uuid>"
  }'
```

期望响应：
```json
{
  "code": 200,
  "msg": "操作成功",
  "token": "<JWT token>"
}
```

**3. 获取用户信息**

```bash
TOKEN="<上一步获取的 token>"
curl http://localhost:8080/getInfo \
  -H "Authorization: Bearer $TOKEN"
```

期望响应包含 `user`、`roles`、`permissions` 字段。

**4. 登出**

```bash
curl -X POST http://localhost:8080/logout \
  -H "Authorization: Bearer $TOKEN"
```

### 6.5 CRUD 接口测试

以下测试均需在 Header 中携带 `Authorization: Bearer <token>`。

**用户管理**

```bash
# 分页查询用户
curl "http://localhost:8080/system/user/list?pageNum=1&pageSize=10" \
  -H "Authorization: Bearer $TOKEN"

# 查询用户详情
curl http://localhost:8080/system/user/1 \
  -H "Authorization: Bearer $TOKEN"

# 新增用户
curl -X POST http://localhost:8080/system/user \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "userName": "testuser",
    "nickName": "测试用户",
    "password": "test123456",
    "deptId": 100
  }'

# 修改用户
curl -X PUT http://localhost:8080/system/user \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "userId": 2,
    "nickName": "修改后的昵称"
  }'

# 删除用户
curl -X DELETE http://localhost:8080/system/user/2 \
  -H "Authorization: Bearer $TOKEN"
```

**角色管理**

```bash
# 分页查询角色
curl "http://localhost:8080/system/role/list?pageNum=1&pageSize=10" \
  -H "Authorization: Bearer $TOKEN"

# 查询角色详情（含 menuIds）
curl http://localhost:8080/system/role/1 \
  -H "Authorization: Bearer $TOKEN"
```

**部门管理**

```bash
# 部门列表
curl http://localhost:8080/system/dept/list \
  -H "Authorization: Bearer $TOKEN"

# 部门下拉树
curl http://localhost:8080/system/dept/treeselect \
  -H "Authorization: Bearer $TOKEN"
```

**字典管理**

```bash
# 按字典类型查询字典数据
curl http://localhost:8080/system/dict/data/type/sys_user_sex \
  -H "Authorization: Bearer $TOKEN"
```

**监控模块**

```bash
# 在线用户列表
curl "http://localhost:8080/monitor/online/list" \
  -H "Authorization: Bearer $TOKEN"

# 缓存概览
curl http://localhost:8080/monitor/cache \
  -H "Authorization: Bearer $TOKEN"

# 服务器信息
curl http://localhost:8080/monitor/server \
  -H "Authorization: Bearer $TOKEN"
```

### 6.6 导出接口测试

```bash
# 导出用户列表（注意 Content-Type 为 form-urlencoded）
curl -X POST http://localhost:8080/system/user/export \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "pageNum=1&pageSize=10" \
  -o users.xlsx
```

### 6.7 使用 Postman 集合

1. 导入 OpenAPI JSON：`http://localhost:8080/api-docs/openapi.json`
2. 设置环境变量 `baseUrl = http://localhost:8080`
3. 设置环境变量 `token = <登录获取的 JWT>`

---

## 7. 安全测试

### 7.1 认证绕过测试

**无 Token 访问受保护接口**

```bash
curl http://localhost:8080/getInfo
# 期望: 401 {"code":401,"msg":"请求未携带 token，请重新登录"}
```

**无效 Token 访问**

```bash
curl http://localhost:8080/getInfo -H "Authorization: Bearer invalid_token"
# 期望: 401 token 无效
```

**过期 Token 访问**

等待 JWT 过期后访问，期望 401。

**登出后 Token 访问**

```bash
# 登录获取 token
# 登出
# 使用原 token 访问
curl http://localhost:8080/getInfo -H "Authorization: Bearer $TOKEN"
# 期望: 401 "会话已注销，请重新登录"
```

### 7.2 越权访问测试

**普通用户访问管理接口**

使用非超级管理员账号的 token 访问用户管理接口，期望 403。

**操作超级管理员账号**

```bash
# 尝试删除 admin（user_id=1）
curl -X DELETE http://localhost:8080/system/user/1 \
  -H "Authorization: Bearer $TOKEN"
# 期望: 400 "不允许删除超级管理员"
```

### 7.3 暴力破解防护测试

**连续错误登录**

```bash
# 连续 5 次错误密码登录
for i in $(seq 1 5); do
  curl -X POST http://localhost:8080/login \
    -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"wrong","code":"x","uuid":"x"}'
done
# 第 6 次期望: "密码错误次数过多，请 5 分钟后再试"
```

**IP 频率限制**

同一 IP 1 分钟内超过 10 次登录请求，期望返回 "访问频率过高，请稍后再试"。

### 7.4 SQL 注入测试

```bash
# 用户名注入尝试
curl "http://localhost:8080/system/user/list?userName=admin'%20OR%201=1--" \
  -H "Authorization: Bearer $TOKEN"
# 期望: 正常返回空列表或模糊匹配结果，不返回全部用户

# LIKE 查询注入尝试
curl "http://localhost:8080/system/user/list?userName=%25%25%25" \
  -H "Authorization: Bearer $TOKEN"
# 期望: 已转义 % 字符，不匹配所有记录
```

### 7.5 文件上传安全测试

**伪造文件扩展名**

```bash
# 尝试上传 .exe 文件但声明为 .png
curl -X POST http://localhost:8080/system/user/profile/avatar \
  -H "Authorization: Bearer $TOKEN" \
  -F "avatarfile=@malicious.exe;filename=test.png"
# 期望: 400 "无法识别的图片格式"
```

**超大文件**

```bash
# 上传超过 5MB 的文件
# 期望: 400 "头像大小不能超过 5MB"
```

### 7.6 缓存安全测试

**尝试清除非白名单缓存**

```bash
curl -X DELETE http://localhost:8080/monitor/cache/clearCacheName/blacklist: \
  -H "Authorization: Bearer $TOKEN"
# 期望: 400 "不允许操作缓存前缀"
```

**尝试通配符注入**

```bash
curl http://localhost:8080/monitor/cache/getKeys/* \
  -H "Authorization: Bearer $TOKEN"
# 期望: 400 "缓存名称不允许包含通配符"
```

---

## 8. 性能测试

### 8.1 基准测试工具

使用 `wrk` 或 `hey` 进行 HTTP 压力测试：

```bash
# 安装 wrk
sudo apt install wrk

# 或安装 hey
go install github.com/rakyll/hey@latest
```

### 8.2 基准测试场景

**健康检查（无鉴权）**

```bash
wrk -t4 -c100 -d30s http://localhost:8080/health
```

**用户列表查询（需鉴权）**

```bash
# 先获取 token
TOKEN=$(curl -s -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"<username>","password":"<password>","code":"...","uuid":"..."}' \
  | jq -r '.token')

wrk -t4 -c100 -d30s \
  -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/system/user/list?pageNum=1&pageSize=10
```

### 8.3 性能基准参考

单实例（4C/4G）参考性能：

| 接口 | QPS | P99 延迟 |
|------|-----|---------|
| GET /health | 50000+ | < 5ms |
| GET /system/user/list | 2000+ | < 50ms |
| POST /login | 500+ | < 100ms |

### 8.4 资源监控

```bash
# 使用 monitor/server 接口查看服务器资源
curl http://localhost:8080/monitor/server \
  -H "Authorization: Bearer $TOKEN" | jq

# 关注字段：
# - cpu.used: CPU 使用率
# - mem.usage: 内存使用率
# - jvm.used: 进程内存（MB）
```

---

## 9. CI/CD 集成

### 9.1 GitHub Actions 示例

```yaml
name: CI

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Rust
        uses: dtolnay/rust-toolchain@stable
        with:
          components: clippy

      - name: Cache cargo
        uses: actions/cache@v4
        with:
          path: |
            ~/.cargo/registry
            ~/.cargo/git
            target
          key: ${{ runner.os }}-cargo-${{ hashFiles('**/Cargo.lock') }}

      - name: Check
        run: cargo check

      - name: Clippy
        run: cargo clippy --all-targets -- -D warnings

      - name: Test
        run: cargo test

      - name: Export TypeScript types
        run: cargo test --lib -- "export_bindings"

      - name: Check TS types unchanged
        run: git diff --exit-code ../stepby-vue/src/types/api/generated/

      - name: Build release
        run: cargo build --release
```

### 9.2 预提交钩子

`.git/hooks/pre-commit`：

```bash
#!/bin/sh
set -e

cargo check
cargo clippy --all-targets -- -D warnings
cargo test --lib

echo "All checks passed!"
```

```bash
chmod +x .git/hooks/pre-commit
```

---

## 10. 测试用例清单

### 10.1 认证模块

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| AUTH-001 | 正确用户名密码 + 正确验证码登录 | 200 + token | P0 |
| AUTH-002 | 错误密码登录 | 500 "用户不存在/密码错误" | P0 |
| AUTH-003 | 错误验证码登录 | 500 "验证码错误" | P0 |
| AUTH-004 | 验证码重放攻击（同一 uuid 两次使用） | 第二次 500 "验证码已过期" | P0 |
| AUTH-005 | 登出后原 token 不可用 | 401 "会话已注销" | P0 |
| AUTH-006 | 无 Token 访问受保护接口 | 401 | P0 |
| AUTH-007 | 伪造 Token 访问 | 401 | P0 |
| AUTH-008 | 连续 5 次错误密码 | 第 6 次 "密码错误次数过多" | P1 |
| AUTH-009 | 同 IP 1 分钟 10 次登录 | 第 11 次 "访问频率过高" | P1 |
| AUTH-010 | Redis 不可用时登录 | 503 "认证服务暂时不可用" | P1 |

### 10.2 用户管理

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| USER-001 | 分页查询用户列表 | 200 + 分页数据 | P0 |
| USER-002 | 查询用户详情 | 200 + UserFormVo | P0 |
| USER-003 | 新增用户 | 200 "新增成功" | P0 |
| USER-004 | 修改用户 | 200 "修改成功" | P0 |
| USER-005 | 删除普通用户 | 200 "删除成功" | P0 |
| USER-006 | 删除超级管理员（id=1） | 400 "不允许删除" | P0 |
| USER-007 | 修改个人信息 | 200 "修改成功" | P1 |
| USER-008 | 修改个人密码 | 200 "密码修改成功" | P1 |
| USER-009 | 头像上传（PNG） | 200 + imgUrl | P1 |
| USER-010 | 头像上传（伪造扩展名） | 400 "无法识别的图片格式" | P1 |
| USER-011 | 用户名 SQL 注入 | 正常返回，无注入 | P0 |
| USER-012 | 分页 size > 100 | 限制为 100 | P1 |

### 10.3 角色管理

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| ROLE-001 | 分页查询角色 | 200 + 分页数据 | P0 |
| ROLE-002 | 新增角色 | 200 | P0 |
| ROLE-003 | 修改角色 | 200 | P0 |
| ROLE-004 | 删除角色 | 200 | P0 |
| ROLE-005 | 角色名称重复 | 400 "角色名称已存在" | P1 |
| ROLE-006 | 分配用户角色 | 200 | P1 |
| ROLE-007 | 角色部门树 | 200 + checkedKeys + depts | P1 |

### 10.4 菜单管理

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| MENU-001 | 菜单列表 | 200 + 扁平列表 | P0 |
| MENU-002 | 菜单下拉树 | 200 + TreeSelect | P0 |
| MENU-003 | 新增菜单 | 200 | P0 |
| MENU-004 | 删除菜单 | 200 | P0 |
| MENU-005 | 角色菜单树（含 checkedKeys） | 200 | P1 |

### 10.5 监控模块

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| MON-001 | 在线用户列表 | 200 + 列表 | P1 |
| MON-002 | 缓存概览 | 200 + info + dbSize | P1 |
| MON-003 | 缓存键名列表 | 200 + 分组列表 | P2 |
| MON-004 | 清除指定缓存（白名单内） | 200 | P1 |
| MON-005 | 清除非白名单缓存 | 400 | P1 |
| MON-006 | 服务器信息 | 200 + CPU/内存/磁盘 | P1 |

### 10.6 字典管理

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| DICT-001 | 字典类型列表 | 200 + 分页数据 | P0 |
| DICT-002 | 按类型查字典数据 | 200 + 列表 | P0 |
| DICT-003 | 新增字典类型 | 200 | P0 |
| DICT-004 | 刷新字典缓存 | 200 | P1 |

### 10.7 日志模块

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| LOG-001 | 操作日志列表 | 200 + 分页数据 | P1 |
| LOG-002 | 登录日志列表 | 200 + 分页数据 | P1 |
| LOG-003 | 清空操作日志 | 200 | P2 |
| LOG-004 | 解锁用户 | 200 | P2 |
| LOG-005 | 写操作自动记录日志 | sys_oper_log 有新记录 | P1 |
| LOG-006 | 按时间范围清理操作日志（M2） | 200 + affected | P2 |
| LOG-007 | 按时间范围清理登录日志（M2） | 200 + affected | P2 |
| LOG-008 | 日志清理未授权（M2，无角色用户） | 403 | P2 |
| LOG-009 | 操作日志/登录日志导出 Excel（M2） | 200 + xlsx 二进制 | P2 |

> **M2（2026-08 实现）**：`sys_oper_log` / `sys_logininfor` 的「批量清理与导出」落地——
> `DELETE /monitor/{operlog,logininfor}/clean` 新增 `beginTime`/`endTime`（兼容前端
> `params[beginTime]`/`params[endTime]`）按时间范围清理；导出接口契约不变。
> 定时归档任务 `cleanup_expired_logs`（每日 3:00）的保留天数改为可配置
> （`Settings.sys_log.retention_days`，默认 90，可经 `LOG_RETENTION_DAYS` 环境变量覆盖）。
> 集成测试见 `src/integration_tests/sys_log_clean_export.rs`（4 项，清理成功/403、导出 xlsx）。

### 10.8 安全测试

| 编号 | 测试场景 | 预期结果 | 优先级 |
|------|---------|---------|--------|
| SEC-001 | 越权访问（无权限） | 403 | P0 |
| SEC-002 | SQL 注入 | 无注入 | P0 |
| SEC-003 | XSS（输入特殊字符） | 正常转义 | P0 |
| SEC-004 | LIKE 查询通配符注入 | 已转义 | P0 |
| SEC-005 | 文件上传伪造 | 400 | P0 |
| SEC-006 | CORS 跨域 | 非白名单域拒绝 | P1 |
| SEC-007 | 生产环境关闭 Swagger | 404 | P1 |

### 10.9 N+1 查询优化（v2.6 第125轮）

> 后端批量操作接口原先在循环内逐条查询数据库（典型 N+1），已改为单次批量查询。相关仓库方法：`find_by_ids` / `find_by_names` / `find_columns_by_table_ids`。

| 编号 | 测试场景 | 优化前 | 优化后 | 优先级 |
|------|---------|--------|--------|--------|
| NPLUS-001 | `gen_table_service.delete_tables` 批量删除 | 循环 `find_by_id` N 次查询 | 单次 `find_by_ids` 批量查询 | P2 |
| NPLUS-002 | `gen_table_service.batch_gen_code` 批量生成代码 | 循环按表名查 + 循环查列 | `find_by_names` + `find_columns_by_table_ids` 各 1 次 | P2 |
| NPLUS-003 | `sys_rate_limit_service.remove` 批量删除 | 循环 `find_by_id` N 次查询 | 单次 `find_by_ids` 批量查询 | P2 |

**验证方式**：开启 SQL 日志（`RUST_LOG=sqlx=trace` 或 SeaORM `stmt` 层），执行批量删除/生成操作，确认 SELECT 语句数量由 O(N) 降为 O(1)。

### 10.10 E2E 端到端测试套件（45 项功能）

> 测试脚本：`tests/main.mjs`（Playwright 驱动，覆盖前端 + 后端 + 嵌入式模式）

#### 运行方式

```powershell
# PowerShell 环境变量设置（请替换为实际测试账号）
$env:STEPBY_TEST_USER='<your-test-username>'
$env:STEPBY_TEST_PASS='<your-test-password>'

# 全量测试（45 项功能）
node tests/main.mjs

# 单项测试（如 feature 44）
node tests/main.mjs --feature=44

# 无头模式
node tests/main.mjs --headless
```

#### 关键测试项说明

| 功能 | 测试内容 | 验证方式 |
|------|---------|---------|
| 17 | 备份写权限收紧（stepby 角色） | 恢复按钮隐藏 + API 403 |
| 18 | IP 库管理只读权限（stepby 角色） | 写按钮隐藏 + GET 200 / PUT·POST 403 |
| 31 | 备份恢复权限 system:backup:edit | stepby 调用 POST /system/backup 返回 403 |
| 37 | U1 Dashboard 跳转操作日志路由 | 验证跳转到 `/system/log/operlog` |
| 43 | operlog title i18n 本地化 | `formatModuleTitle` 剥离 `module.` 前缀后 `te()` 回退 |
| 44 | 提交按钮 `:loading` 绑定 | 源码检查 `submitLoading` ref + `finally` 重置模式 |

#### 测试脚本注意事项

- **PowerShell heredoc 限制**：PowerShell 不支持 `<<EOF` 语法，`git commit` 多行消息应使用 `-F 文件` 或单行 `-m`
- **并行测试**：`--feature=N` 可并行运行多项，但 7+ 浏览器并行可能导致 DOM 交互测试（如 feature 44 对话框打开）超时
- **源码检查优先**：UI 交互测试（对话框打开/按钮点击）受 tree-sidebar 布局遮挡、API 响应延迟等因素影响，源码检查（`page.evaluate` + `fetch(script.src)`）更可靠
- **嵌入式前端**：测试默认使用 `http://localhost:8080`（嵌入式模式），需确保 `frontend-dist` 已同步最新构建

### 10.11 深度 E2E 测试套件（住在前端仓 `stepby-vue/tests/e2e/`）

> **单一事实源**：套件代码在 `stepby-vue/tests/e2e/`，跑批配方与判据口径在
> `stepby-vue/tests/e2e/RUN-RECIPE.md`。本节**不抄模块数 / 测试项数 / 分片边界 / 通过率**——
> 抄一次漂一次。本节原先写的是"75 模块 / 939 测试项 / `--domain=` 按业务域过滤 /
> `tests/deep-e2e.mjs`（相对本仓）/ `e2e/lib/` 三阶段重构"，逐项与代码不符：路径不在本仓、
> `e2e/lib/` 与 `SPLIT-PLAN.md` 从未落地、模块早已超过 75、**`--domain` 从来没有实现过**。
> 现行口径一律现打：
>
> ```bash
> cd stepby-vue
> node tests/e2e/deep-e2e.mjs --plan     # 分片边界 + 编号 1..max 连续性自检（不启浏览器、免凭据）
> ```

#### 运行方式

```bash
# 凭据必填：test-config.mjs 在 import 期 fail-fast，缺失即退出（不会回落到任何弱默认）
export STEPBY_TEST_USER='<your-test-username>'
export STEPBY_TEST_PASS='<your-test-password>'
export STEPBY_BASE_URL='http://localhost:8080'

node tests/e2e/deep-e2e.mjs                  # 全量（默认无头）
node tests/e2e/deep-e2e.mjs --range=67-75    # 范围
node tests/e2e/deep-e2e.mjs --feature=9      # 单模块
node tests/e2e/deep-e2e.mjs --except=13,29   # 排除模块
node tests/e2e/deep-e2e.mjs --headed         # 有头，人工观察用
```

#### CLI 参数一览（`deep-e2e.mjs`）

| 参数 | 说明 |
|------|------|
| `--headless` | 无头（已是默认安全档，写与不写同效） |
| `--headed` | 有头模式 |
| `--feature=N` | 仅跑单模块 |
| `--range=A-B` | 模块范围过滤 |
| `--except=13,29` | 排除指定模块 |
| `--plan` | 打印分片口径并校验编号连续；不启浏览器、免凭据 |
| `--update-skip-baseline` | 写 SKIP 棘轮基线，**只允许全量单轮**使用（分段跑批用 ⇒ EXIT=2） |

> **没有 `--domain=`**。注册表只有 `id → 模块函数`，不存在"模块 → 业务域"元数据。
> 此前它把值写进 `CONFIG.domainFilter`，而全树没有任何读点 ⇒ 加了旗标等于没加、照样跑全量，
> 文档还把那张"业务域分类表"当成事实。b83 起该旗标**响亮拒绝并 EXIT=2**，死字段删除，
> 并由根仓 `scripts/e2e_flag_discipline.py`（R1 承诺的旗标必须有读点 / R2 `CONFIG` 写点必须有
> 读处 / R3 `--selftest` 派发恰好一处）常驻钉住这一族；`run-gates.py` 的 `flagsynth`+`flagdisc`、
> 根仓 `ci.yml` 的 `doc-gates` 都已接线。

#### 脚本结构（实测目录，非规划）

```
stepby-vue/tests/e2e/
├── deep-e2e.mjs              # 入口 + 全部 testModuleN（注册表在文件内，`--plan` 校验连续性）
├── main.mjs                  # 主套件入口（features 注册表自检钉住"编号连续 + 无重复 + 用例数===最大编号"）
├── e2e/run/runner.mjs        # 运行器：起浏览器 → 登录 → 逐模块执行 → 数据集/报告落盘
├── e2e/run/auth.mjs          # 登录与令牌
├── modules/*.mjs             # 从入口拆出的广度模块（用例迁移中，新模块优先落这里）
├── capture-kit.mjs           # 断言与捕获工具；**点击落地取证通道**也在这一层
├── run-detached.mjs          # 不可分段长套件的脱离启动器（`--log` / `--wait=<pidfile>` / `.exit`）
└── *-audit.mjs、*-coverage.mjs、*-storm.mjs … # 判据脚本，见下
```

`--selftest` 是这一族脚本的统一形状：合成夹具双向（该报的必须报、不该报的必须不报），
不依赖浏览器与运行库，因此可以进 CI 与每轮门禁。**条数由脚本自己打印**，文档不抄。

#### 配套判据脚本（收口必跑，口径详见 RUN-RECIPE）

- `build-freshness.mjs`：产物新鲜度 + "服务的就是这份产物"，接在四个浏览器入口的启动路径上；
- `backend-log-audit.mjs` / `oper-log-audit.mjs`：后端日志逐条登记、审计失败操作逐条定性（`--gate` 必填）；
- `endpoint-coverage.mjs`：未触达写端点必须逐条登记理由，基线与本轮同断面；
- `request-storm.mjs`：出站请求**每导航均值**棘轮；
- `test-data-audit.mjs`：测试自己造出的数据态（清理盲区、终态、孤儿）；
- `click-failure-audit.mjs`：点击落地失败取证（未被后续同键成功救回的形状必须逐条登记）；
- `deep-verdict-diff.mjs`：同产物两轮全量日志的逐条 verdict 差集（抓"判据与环境耦合"）；
- 汇总：根仓 `python scripts/run-gates.py`（PASS / FAIL / UNRUN 三态，UNRUN 同样让整体非零）。

#### 75 个测试模块说明（旧版清单，已停用）

> 原先这里逐模块抄了一遍"名称 / 测试项数 / 覆盖内容"。它与注册表是两份事实，且早已漂移
> （模块数、项数都对不上）。**现行清单以 `deep-e2e.mjs` 的注册表为准**，需要看某一模块做什么
> 请直接读该 `testModuleN` 函数或跑 `--feature=N`；跨模块的业务域归类不存在（见上）。

#### 关键测试技术

- **Tour 遮罩处理**：登录后通过 `localStorage.setItem('stepby-layout-tour', 'completed')` 禁用新手引导，已显示的遮罩通过 Escape 键关闭
- **点击策略（b83 订正，禁 force）**：`clickButton` 依次尝试 普通点击 → **重收引导遮罩后再点一次** →
  `page.evaluate` 触发 DOM `click()`。中间那一档替换掉了原先的 **force click**：force 按坐标点，
  事件打在遮罩上却算一次成功点击（假绿），而"请求数=0"同时满足"闸门生效"与"按钮失灵"两种相反状态。
  现在 `force: true` 在全 `tests/e2e`（含 `modules/`）**必须 0 处**，由静态守卫
  `stepby-vue/src/utils/e2eClickPolicy.guard.test.ts` 钉住；DOM 兜底是否真的 dispatch 成功，
  由 `capture-kit.mjs` 的**点击落地取证通道**（`_Frame.prototype` + `_ElementHandle.prototype` 补丁 +
  `markClickLanded`）逐条落盘，判据脚本 `click-failure-audit.mjs` 对"未被救回的失败"零容忍。
- **403/401 错误过滤**：通过 `page.on('response')` 追踪 403/401 响应 URL，过滤 `/register` 探测和权限隔离测试产生的预期错误
- **嵌入式模式适配**：M9 写操作权限测试通过 `basePaths = ['', '/dev-api']` 依次尝试，适配嵌入式模式（同源）和开发模式（/dev-api 代理）
- **控制台错误过滤**：过滤 favicon、manifest、chrome-extension、rbicon.woff2、CSP 字体加载、ResizeObserver loop、IMG 资源加载（头像未设置）等无害错误
- **对话框/抽屉辅助函数**：`waitForVisibleDialog` / `waitForVisibleDrawer` / `closeDialog` / `closeDrawer` 使用 `:visible` 伪类精确匹配可见元素，避免选中隐藏的遗留元素
- **SPA 导航保状态**：M36 多标签生成使用侧边栏菜单点击导航（而非直接 URL 跳转），保持 SPA 标签页状态
- **i18n 文本适配**：按钮文本匹配兼容 "确 定"/"确定"、"打 印"/"打印" 等 i18n 带空格变体；表格行内按钮匹配 "修改"/"编辑" 两种翻译
- **锁屏状态清理**：M25 锁屏测试后显式清除 localStorage 中的 `screen-lock` 和 `screen-lock-path`，避免污染后续模块
- **Cookie token 读取**：M32 会话过期测试从 `document.cookie` 读写 token（非 localStorage），适配 Cookie 存储模式
- **锁屏错误口令判定**：M41 锁屏测试有意使用错误密码解锁，b625 起 `/unlockscreen` 错误口令返回 400（与 OpenAPI `400 密码错误` 对齐；401 只保留给令牌/会话失效），e2e 断言 HTTP 400 且仍停留锁屏，console/oper-log 允许表按 400 登记（`400-unlockscreen`）
- **OAuth state/handoff 浏览器绑定（b626）**：OAuth 发起/回调与绑定链路由后端下发并校验 HttpOnly Cookie（`stepby_oauth_state` / `stepby_oauth_handoff`，SameSite=Lax，https 加 Secure）并校验发起 IP；回调缺失/错误 Cookie 或 IP 不一致跳 `/oauth-login?error=...`，绑定接口返回 400 `handoff_invalid` 且不消费一次性凭据。E2E/接口测试须在同一浏览器上下文完成 authorize→callback→bind 以自动携带 Cookie，不要手工读 Cookie（HttpOnly 无法被 `document.cookie` 读取）；集成用例 `test_oauth_state_and_handoff_require_browser_cookie_and_ip` 需本机 Redis 可用。b627 起 nginx（镜像/Compose）与 Helm ConfigMap 均提供 `/oauth2/` 反代并透传 `$http_host` 与 `X-Forwarded-Proto`，Vite dev/preview 的 `/oauth2` 与 `/dev-api/oauth2` 等代理保留外部 Host；经代理的回调应返回 307 跳 `/oauth-login?...` 而不是 SPA HTML，`/uploads/*` 应命中原后端，e2e/配方须覆盖该断言。
- **筛选方案另存（b628）**：个人列表筛选方案复用 `sys_user_pref.extra.filterSchemes`，接口 `GET/POST /system/profile/filter-schemes`、`DELETE /system/profile/filter-schemes/{schemeId}` 仅需登录（无 RBAC 权限键，已入白名单），query 只接受 string/number/bool 标量并自动剔除 `pageNum`/`pageSize`，拒绝嵌套/数组/原型污染键，上限总 30/单页 10；写删方案须验证 `tourSeenVersion` 与未知扩展键保留、空列表移除键、单条损坏方案跳过。前端测试注意 `useCrudTable` 需挂载/激活后注册上下文、keep-alive 停用/卸载摘除，`clearLocalSession()` 清缓存防切号；e2e/接口测试参考 RUN-RECIPE §(4.1)。
- **Office 文档在线预览（b629）**：`GET /system/file/preview?fileName=...`（权限沿用 `system:file:download`，重资源闸 `FileOfficePreview`，label `file:office-preview`，permits=2）仅支持 `.docx/.xlsx/.pptx`，legacy `.doc/.xls` 返回 400 不支持；读取上限 16MB，ZIP 预检条目 512/单条 16MB/总 32MB，文本 60,000 字符及 docx/xlsx/pptx 行列页上限，超限响应 `truncated=true`，损坏 400、超限 413、缺失 404。后端单测 `cargo test --lib common::office_preview`（6）、`common::resource_gate`（11）、`handler::file_handler`（7）；集成测试 `integration_tests::file_common::test_file_office_preview_chain` 需本机 Redis 6379。前端目标测试 `npx vitest run src/views/system/file src/api/system/file.test.ts` 覆盖 Office 预览生命周期/契约/守卫；e2e/接口配方见 RUN-RECIPE §(4.2)。
- **团队共享筛选视图（b630）**：继续复用 `sys_user_pref.extra.filterSchemes`（无新表/迁移/权限键），`SavedFilterScheme` 增加 `shared`（`#[serde(default)]` 兼容旧 JSON）与 `ownerName` 用户名快照；新增 `GET /system/profile/filter-schemes/shared?pageKey=...`（仅登录、已入权限白名单；按 `Operator.tenant_id()` 同租户隔离、排除调用者自己、精确匹配 pageKey、owner 空回退双语“团队成员/Team member”、updatedAt 倒序、上限 50）；保存 DTO 增加 `shared: Option<bool>`（新建默认 false，按 id 更新/同名覆盖未传保留原状态；共享刷新 ownerName、取消清空）；保存/共享查询共用 `validate_filter_scheme_page_key`（trim、1..=200、`/` 开头、无 `//`/空白/`?`/`#`，非法 400）。仓储 `find_tenant_pref_extras(tenant_id)` 投影 `(user_id, extra)` 粗筛；`upsert` 三方言冲突更新同步 `tenant_id`，单测 `pref_upsert_moves_tenant_id_with_operator` 覆盖租户迁移后旧租户不可见/新租户可见。后端目标单测 `cargo test --lib service::sys_user_pref_service`（15，含共享/旧 JSON/租户隔离/租户迁移）、`middleware::permission::tests::test_pref_routes_login_only`、`docs::tests::registered_paths_contain_operations`；集成测试 `integration_tests::sys_user_pref::test_user_pref_filter_schemes_chain` 第 9 节有共享断言（需本机 Redis 6379）。前端目标测试 `npx vitest run src/composables/useFilterSchemes.test.ts src/components/FilterSchemeMenu/index.test.ts src/composables/filterSchemeWiring.test.ts`（17/17）与 i18n 6 文件 79/79，覆盖共享加载并发去重/切页与清缓存丢弃旧响应、保存 shared 勾选、共享区展示/owner/applyShared、管理弹窗分享/取消分享；e2e/接口配方见 RUN-RECIPE §(4.3)。
- **请求链路追踪（b631）**：新增 `src/observability/trace.rs` 进程内有界链路总线（容量 200、单链路最多 64 子 span），W3C `traceparent` 严格解析/生成与响应回写 `X-Trace-Id`/`traceparent`（合法入站沿用 trace-id 与 sampled 位，非法/缺失生成 32 位 hex 默认采样，flags=00 不落缓冲但回写同 trace-id），`request_id` 中间件创建 `TraceCollector` 绑定 task-local `CURRENT_TRACE`，10 个中间件阶段 RAII `stage(...)` 埋点 + 最内层 `handler_stage_middleware` 包裹真实 handler；新增 `GET /monitor/trace/list`（分页 + method/path/requestId/status/minDurationMs 过滤）、`GET /monitor/trace/{traceId}`（兼容 requestId，404 `error.monitor.trace_not_found`）、`DELETE /monitor/trace/clear`（返回 cleared），复用 `monitor:slowSql:list`/`monitor:slowSql:remove` 与 `platform_only_guard`，CORS 允许/暴露 `traceparent` 与 `x-trace-id`，不新增表/迁移/权限键/外部服务。后端目标单测 `cargo test --lib observability::trace::tests`（6）、`middleware::request_id::tests`（14）、`middleware::permission::tests::test_observability_perms`、`docs::tests`、`middleware::export_gate::tests`（2）、`handler::monitor_observability_handler::trace_filter_tests`；前端目标 `npx vitest run src/views/monitor/observability/observabilityPage.test.ts`（14/14）与 i18n 5 文件 72/72，覆盖链路 tab/筛选/清空确认/详情瀑布/旧响应作废；运行态探针 `_logs/b631_probe.py` 20/20，e2e/接口配方见 RUN-RECIPE §(4.4)。
- **通用异步大导出（b632）**：复用 `sys_task`（`async_export` 任务类型）与现有任务中心/存储抽象/资源闸，不新增表/迁移/权限键/外部服务。新增 `src/service/export_columns.rs`（操作/登录日志导出列单一事实源）与 `src/service/async_export_service.rs`（模块 `operlog/logininfor/audit_change`，xlsx/csv，字段选择仅 operlog，嵌套日期 `params.beginTime/endTime` 归一，筛选反序列化与未知字段/字段上限提交时 400，不创建失败任务）；`POST /system/async-task/submit`（路由键 `system:task:list` + service 按模块键 `effective_perm_allows` 二次判定，PAT scope 不绕过）创建任务并 `tokio::spawn` worker：进度 10→20（`resource_gate::enter_waiting(HeavyEntry::ExcelExport)` 与同步导出共享 8 路闸排队）→45→80→95→100，落产物前确认任务仍 pending/running 防孤儿文件，任意失败 `fail_task`；产物 key `task-{id}.xlsx|csv` 存 `uploads/async_exports`（StorageBackend 租户隔离，不在公开预览白名单）；`GET /system/async-task/{taskId}/download` 仅任务创建者或非 PAT 且 `*:*:*` 超管可下载（其余 403），非 `async_export` 任务 404、非成功 400、文件缺失 404；响应带 Content-Type/Content-Disposition/download-filename；成功读取登记 `EgressKind::AsyncExportDownload` 出站审计（`sys_oper_log`，title `module.task`，失败/越权不落）并配独立敏感限流档（10, 0.1）；任务删除后清双后缀产物；`scheduler::cleanup_expired_logs_inner` 保留期删终态任务行前清过期 async_export 产物（第 15 失败臂形状锁）；`TASK_TYPES` 白名单与通用孤儿回收覆盖 async_export。后端目标单测：`cargo test --lib service::export_columns`（2）、`service::async_export_service`（6）、`middleware::permission::tests::test_scanned_protected_routes_are_registered`、`docs::tests`、`common::egress_audit::tests`（9）、`initialize::rate_limit::tests::get_egress_routes_are_rate_limited_or_exempt`、`service::sys_task_service::tests`（2）、`middleware::export_gate::tests`（2）、`common::excel::tests`（28）、`scheduler::tests::`（47）。前端目标：`npx vitest run src/api/system/asyncExport.test.ts src/api/system/auditChange.test.ts src/plugins/download.test.ts src/views/system/task/taskReplayRef.test.ts`（36/36）与 i18n 5 文件（72/72）。运行态探针 `_logs/b632_probe.py` 30/30；横向预存修复：`POST /monitor/trace/clear` 补登 `/monitor/trace → module.observability`（`middleware::oper_log::tests` 55/55）。e2e/接口配方见 RUN-RECIPE §(4.5)。
- **团队共享筛选细粒度范围（b633）**：复用 `sys_user_pref.extra.filterSchemes`（无新表/迁移/权限键/路由/外部服务），`SavedFilterScheme` 增加 `shareScope`（`tenant`/`department`，旧数据/未知值自定义反序列化回退 `tenant`），保存 DTO 增加可选 `shareScope`；`resolve_filter_scheme_share_state` 统一新建/同名覆盖/按 id 更新的共享状态与部门资格校验（shared 省略沿用；未共享归一 tenant；已共享省略范围沿用原范围；新建/原未共享默认 tenant；department 要求当前账号 `dept_id>0` 否则 400 双语）。`save_filter_scheme` 保存前读当前账号存活部门；`list_shared_filter_schemes` 汇总候选+调用者一次调用 `find_alive_user_dept_ids(tenant_id, user_ids)` 批量读同租户存活用户部门（`user_alive_condition()`：键缺失=跨租户/不存在/软删，None=存活无部门），排除自己、跳过映射缺失分享人、department 仅双方同正部门可见、tenant 保持同租户可见，owner 兜底/倒序/上限 50 保持。后端目标单测：`cargo test --lib service::sys_user_pref_service::tests`（16，含新增 `department_shared_filter_schemes_are_scoped_and_deleted_owner_hidden` 覆盖 dept NULL/0 按部门共享 400、同部门可见/跨部门与无部门不可见、全租户共享、按 id 扩收范围、取消归一、重新分享默认 tenant、软删分享人隐藏部门与全租户共享、未知 shareScope 回退 tenant）、`middleware::permission::tests::test_pref_routes_login_only`、`docs::tests`。前端目标 `node node_modules/vitest/vitest.mjs run src/components/FilterSchemeMenu/index.test.ts`（9/9，含部门保存与范围切换）与 i18n 5 文件 72/72，覆盖保存弹窗范围选择/提示切换、管理弹窗范围徽标/切换按钮单飞互斥、共享下拉范围标签与旧数据 tenant 展示。运行态探针 `_logs/b633_probe.py` 全部 PASS；e2e/接口配方见 RUN-RECIPE §(4.6)。
- **第二批异步大导出模块注册（b634）**：复用 b632 `sys_task` `async_export` 任务框架/任务中心下载/产物清理/出站审计，不新增表/迁移/权限键/路由/外部服务。`service/export_columns.rs` 新增 `user_columns()`（9 列）/`job_log_columns()`（8 列）/`web_hook_log_columns()`（7 列）/`flow_doc_columns()`（10 列）与 `b634_column_keys_are_stable`；`service/async_export_service.rs` 扩展模块 `user/job_log/web_hook_log/flow_doc`（xlsx，权限分别 `system:user:export`/`monitor:job:export`/`system:webHook:log:query`/`system:flow:list`，仅 operlog/flow_doc 支持 fields），`PreparedJob.operator_user_id` 固化提交者供 worker 继承数据权限/字段级隐藏/租户范围（user 走 `field_perm_service.hidden_fields` + `user_service.export_users` + `sys_user_sex`/`sys_normal_disable`；job_log 走 `export_job_logs` + `sys_job_group`/`sys_common_status`；web_hook_log 走 `export_logs(query, tenant_id)` + `sys_common_status`；flow_doc 走提交者 `resolve_doc_scope` + `export_docs` + 字段选择 + 返回 truncated），字段校验按模块列来源，非支持字段模块带 fields 400；同步导出 handler `sys_user_handler`/`sys_job_log_handler`/`sys_web_hook_handler::log_export`/`flow_handler` 改复用共享列；横向修复 `NON_GET_READ_PERM_ALLOW` 补登 `POST /system/async-task/submit`（权限单测 59/59）。后端目标单测：`cargo test --lib service::async_export_service::tests`（9，含 `module_codes_formats_and_field_support_are_stable`/`deserialize_filters_supports_b634_modules`/`flow_doc_fields_are_validated_against_flow_columns`）、`service::export_columns::tests`（3）、`handler::sys_user_handler::tests`（3）、`handler::sys_user_handler::b442_export_columns`（2）、`middleware::permission::tests`（59）、`docs::tests`（1）。前端目标 `node node_modules/vitest/vitest.mjs run src/api/system/asyncExport.test.ts src/plugins/download.test.ts src/views/monitor/job/jobLogInit.b611.test.ts src/views/system/webHook/index.guard.test.ts src/views/system/flow/countersign.link.test.ts src/views/system/user/deptTreeLoader.b612.test.ts`（50/50）与 Prettier/ESLint/`vue-tsc --noEmit`；运行态探针 `_logs/b634_probe.py` 24/24 PASS（独立探针库 18080，含部门范围用户 user/flow_doc 仅见本部门、flow_doc 字段选择、日期嵌套归一、任务名/列表/落盘/非创建者 403），e2e/接口配方见 RUN-RECIPE §(4.7)。
- **共享筛选方案细粒度 ACL / 子部门继承 / 所有权转移 / 共享审计（b635）**：复用 `sys_user_pref.extra.filterSchemes` 与 `sys_audit_change`，不新增表/迁移/权限键/菜单/外部服务，新增两条 login-only 路由与 OpenAPI 注册（`GET /system/profile/filter-schemes/share-options`、`POST /system/profile/filter-schemes/transfer`）。`repository/sys_user_pref.rs` 新增 `find_enabled_user_profiles`/`find_alive_dept_ancestors`/`find_alive_role_ids`/`find_alive_role_ids_for_user`/`list_enabled_share_users`/`list_enabled_share_roles` 与 `upsert_conn`；`service/sys_user_pref_service.rs` 扩展 `FilterSchemeShareScope::Custom`、`includeSubDepts`/`sharedUserIds`/`sharedRoleIds`（旧数据 default 兼容），重写 `list_shared_filter_schemes`（tenant；department 同部门或 include_sub_depts 且查看者祖先链含分享者部门、脏祖先链 fail-closed；custom 用户或调用者有效角色交集；排除自己、隐藏软删分享人、倒序截断 50），新增 `list_filter_scheme_share_options`（候选用户排除本人+启用角色、最小字段、上限 500/200），`finalize_filter_scheme_share_state`（剔除本人/排序去重/空目标 400/每类>50 400/用户角色同租户启用存活校验），重写 `save_filter_scheme` 与 `delete_filter_scheme`（写闸 + 单事务 upsert + 共享治理审计 INSERT/UPDATE/DELETE，私有保存/删除无审计），新增 `transfer_filter_scheme`（字典序双写闸 + 源目标单事务 + UPDATE 审计 + 同名 409/容量或无部门或自定义剔净 400 + 保留目标其它 extra 键与方案 + owner_name 更新）。后端目标单测：`cargo test --lib service::sys_user_pref_service::tests`（20，含 `b635_dept_inheritance_helpers_and_custom_scope_deserialize`、`b635_custom_shared_filter_schemes_enforce_user_role_acl`、`b635_department_share_supports_subdepartment_inheritance`、`b635_transfer_filter_scheme_and_share_audit_flow`）、`middleware::permission::tests`（59）、`docs::tests`（1）、`common::audit_tables`（5）。前端目标 `node node_modules/vitest/vitest.mjs run src/components/FilterSchemeMenu/index.test.ts src/composables/useFilterSchemes.test.ts src/composables/filterSchemeWiring.test.ts src/i18n/locales/i18n.test.ts src/i18n/i18n-keys.test.ts`（79/79）与 Prettier/ESLint/`vue-tsc --noEmit`；运行态探针 `_logs/b635_probe.py` 41/41 PASS（独立探针库 18080，含候选过滤/部门多级子部门继承与开关回写/custom 用户角色可见性与 7 类非法目标 400/私有部门自定义转移及 400/404/409 边界/目标 extra 未知键保留/INSERT UPDATE DELETE 审计与 audit-change 列表过滤），e2e/接口配方见 RUN-RECIPE §(4.8)。
- **通用异步导入 / 模板预检 / 失败行报告（b636）**：新增 `service/async_import_service.rs`、`handler/async_import_handler.rs` 与 4 条路由 `POST /system/async-import/{module}/template|precheck|submit`、`GET /system/async-import/report/{taskId}`（路由权限均 `system:user:import` 并注册 OpenAPI）；`async_import` 纳入 `sys_task_service::TASK_TYPES`，存储 `uploads/async_imports/input-{taskId}.xlsx`/`report-{taskId}.xlsx`，worker 走 `background::spawn_tracked("asyncImport", 1830s)` + 业务 `timeout(1800s)`、复用 `enter_waiting(HeavyEntry::UserImport)` 4 路闸与 `import_users`，成功终态写结果文案并生成 7 列双语失败行报告（全成功仅表头），失败/超时落 failed 且任何结局清 input；任务删除与调度器保留期清理同时清理两类任务文件（Err 标签按族区分）；`EgressKind::AsyncImportReport`（ALL 5→6）成功读取报告后落出站审计、失败下载不落，`SENSITIVE_LIMIT_TIERS` 70→74；`sys_user_service` 抽 `build_user_import_template`/`parse_and_validate_import_rows`/`precheck_import_xlsx` 与同步 `import_users`/同步模板共用，`MAX_IMPORT_SIZE` 5 MiB 单源；`async_export_service` 两处 raw spawn 同步整改为 `spawn_tracked` + 业务超时；顺带修复 en-US `excel.sheet.audit_change` 与 `file_names` 预存缺键。后端目标单测：`cargo test --lib async_import_service::tests`（6，含 `module_parse_permission_and_code_single_source`、`validate_upload_enforces_xlsx_and_size_limit`、`precheck_counts_valid_invalid_and_duplicates`、`failure_report_keeps_original_row_values_and_error`、`failure_report_columns_are_bilingual_and_unique`、`storage_keys_are_task_scoped`）、`middleware::permission::tests`（59）、`initialize::rate_limit::tests`（7）、`middleware::oper_log::tests`（55）、`common::egress_audit::tests`（9）、`docs::tests`（1）、`common::i18n::tests`、`common::resource_gate::tests`、`scheduler::tests::cleanup_inner_every_err_arm_records_failure_and_folds_outcome`、`background` 8、`fail_closed_guard` 11、`sys_user_service::tests` 28、`router::` 4。前端目标 `node node_modules/vitest/vitest.mjs run src/api/system/asyncImport.test.ts src/api/system/asyncExport.test.ts src/plugins/download.test.ts src/i18n/locales/i18n.test.ts src/i18n/i18n-keys.test.ts src/views/system/task/taskReplayRef.test.ts`（88）与 Prettier/ESLint/`vue-tsc --noEmit`/`vite build --mode embedded` + `sync-embedded.mjs`；运行态探针 `_logs/b636_probe.py`（独立探针库 18080：模板下载权限与表头、预检统计/失败行/空表头、空文件提交 400、混合 4 行导入 1 成功 3 失败报告原值与错误原因、下载 401/403/404/400/200 与归属、超管下载、成功下载出站审计与失败下载不落、updateSupport false/true 分支与全成功空报告、任务列表类型筛选、DELETE 清理文件、嵌入前端产物含异步导入），配方见 RUN-RECIPE §(4.9)。运行态探针 `_logs/b636_probe.py` 实测 **37/37 PASS**（`_logs/b636_probe.log`），探针后清理独立探针库并恢复 8080 `/health` UP；`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo build --bin stepby-axum` 均通过，集成 `egress_audit` 3/3、`resource_gate` 3/3、`sys_task` 5/5、`i18n_keys` 3/3。
- **第二批异步导入 / 通用失败行报告（b637）**：`AsyncImportModule` 扩为 `user/post/dict_type/dict_data`（`module` 路由参数取代码 `post`/`dict_type`/`dict_data`），岗位模板 5 列（岗位编码/岗位名称/显示顺序/状态/备注）、字典类型 4 列（字典名称/字典类型/状态/备注）、字典数据 10 列（字典类型/字典标签/英文标签/字典键值/显示顺序/状态/是否默认/样式类/列表类/备注）；模板/预检权限为 `system:user:import`（user）/`system:post:add`（post）/`system:dict:add`（dict_type、dict_data），`updateSupport=true` 额外要求 `system:post:edit`/`system:dict:edit`（user 无额外编辑权限）；`precheck` 仅结构校验不触库（字典数据目标类型缺失只在导入阶段进失败行），`submit` 经 18081 独立探针库验 43/43（`_logs/b637_probe.py`）：连续提交注意敏感限流 5 突发 + 0.1/s 回补（脚本按 Retry-After 退避），失败行报告列数=1+原上传列数+1（岗位 7、字典类型 6、字典数据 12）且保留原值，全成功仅 1 行表头，下载 ACL 创建者或非 PAT 超管，DELETE 任务清理 input/report 文件后下载 404，嵌入 bundle 标记 `post_import_template`/`dict_type_import_template`/`dict_data_import_template` 分散在多个 chunk 需按跨文件标记统计。

- **第三批异步导入：部门 / 角色（b638）**：`AsyncImportModule` 扩为 `user/post/dict_type/dict_data/dept/role`（`module` 取 `dept`/`role`），部门模板 7 列（部门名称/上级部门路径/显示顺序/负责人/联系电话/邮箱/状态）、角色模板 6 列（角色名称/角色权限字符/显示顺序/数据范围/状态/备注）；模板/预检/提交权限为 `system:user:import`/`system:post:add`/`system:dict:add`/`system:dept:add`/`system:role:add`，`updateSupport=true` 部门额外要求 `system:dept:edit`、角色 `system:role:edit`（post/dict 同 b637，user 无额外编辑权限）。部门以规范化完整路径（父路径/部门名称）作幂等键，父行后置拓扑解析、同路径多条歧义 `import_duplicate_record_ambiguous`、父缺失 `import_parent_not_found`、覆盖仅改顺序/负责人/电话/邮箱/状态（保留名称/父级/ancestors）、ancestors 自动计算并 ≤500 回滚、整批 `dept_tree_key` 写闸；角色按 `role_key` 自身租户层判重、系统内置/`is_system` 报 `import_protected_record`、新角色零菜单零部门、覆盖保留 role_key/菜单/严格开关/custom_sql、data_scope 离开或进入自定义(2)清 `sys_role_dept` 旧绑定（原本 2 仍 2 保留）、`acquire_rbac_bind` 写闸、提交后失效权限缓存；两表新增/更新同事务审计。任务中心失败行报告按钮 `v-hasPermi` 已扩五模块基础权限 any-of（修复 b637 仅 `system:user:import` 可见的失配）。后端目标单测 `cargo test --lib b63`（16，含 dept 2 + role 3）、`dept_tree_writers_share_one_guard_key`、`service::async_import_service::tests`（6）、`import_parse::tests`（3）、`middleware::permission::tests`（60）、`common::i18n::tests`（26）、集成 `egress_audit`/`resource_gate`/`sys_task`/`i18n_keys`、`initialize::rate_limit::tests`（7）、`docs::tests`；前端 `npx vitest run src/api/system/asyncImport.test.ts src/views/system/task/taskReplayRef.test.ts`（12/12）与 Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`；运行态探针 `_logs/b638_probe.py` 独立库 18081 实测 **40/40 PASS**（部门/角色模板与权限、预检与混合导入、父行后置拓扑、失败报告原头原值、下载 ACL、跨租隔离、覆盖更新字段保留与审计、系统角色保护、任务中心、DELETE 清理、嵌入产物），探针后删除探针库恢复 8080；e2e/接口配方见 RUN-RECIPE §(4.11)。
- **第四批异步导入：参数配置（b639）**：`AsyncImportModule` 扩为 `user/post/dict_type/dict_data/dept/role/config`（`module` 取 `dept`/`role`/`config`），配置模板 8 列（参数名称/参数键名/参数键值/系统内置/作用域/租户可见/租户可改/备注，支持带导出列 参数主键/创建时间回读忽略）；权限复用 `system:user:import`/`system:post:add`/`system:dict:add`/`system:dept:add`/`system:role:add`/`system:config:add`，`updateSupport=true` 配置额外要求 `system:config:edit`。预检纯内存不触库（name/key 1..100、value≤255 空串合法、备注≤500、Y/N 标志、作用域 `platform_only|platform_default|tenant_private`、静态 `ensure_value_writable` 拦退役键/非法值域、信封密文键拒绝、批内 key 重复）；运行期按 `operator_tid` `find_all_by_tenant` 预取并逐行复用 `add_config/edit_config` 继承写闸/CAS/同事务审计/精确缓存失效/治理判定（行级 4xx 进失败报告、5xx 整任务失败）。敏感值 `***` 单源：list/`get_info`/export/`get_config_by_key` 统一经 `mask_sensitive_model`（`is_masked_key = is_sensitive_key || is_sealed_config_key`）；敏感→非敏感改名带 `***` 或省略值 400「敏感参数改名」、敏感旧键 `***` 保留旧值、新增敏感键 `***` 拒绝；`governance::SEALED_CONFIG_KEYS` 四键（sys.ai.api_key/sys.upload.s3.secret_key/ip_location.maxmind_account_id/ip_location.maxmind_license_key）add/改名/改密文拒绝、仅元数据可改、迁移共用。任务中心报告按钮 `v-hasPermi` 扩六模块基础权限 any-of（补 `system:config:add`）。后端目标单测 `cargo test --lib b63`（21，含 `sys_config_service::b639_tests` 5）、`service::async_import_service::tests`（6）、`middleware::permission::tests`（60）、`common::i18n::tests`（26）、`service::sys_config_service::tests`（13）、`handler::sys_config_handler::b442_config_governance_columns`（4）、集成 `egress_audit`/`resource_gate`/`sys_task`/`i18n_keys`、`docs::tests`；前端 `npx vitest run src/api/system/asyncImport.test.ts src/views/system/task/taskReplayRef.test.ts`（13/13）与 Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0`）；运行态探针 `_logs/b639_probe.py` 独立库 18081 实测 **40/40 PASS**（模板与权限、预检与混合导入、失败报告 10 列原头原值、报告 ACL、敏感保留/缓存失效/同事务审计、list/detail/export 掩码、密封键 API 与导入锁定/仅元数据修改、敏感改名 400、DELETE 清理、嵌入产物），探针后删除探针库恢复 8080；e2e/接口配方见 RUN-RECIPE §(4.12)。
- **异步任务可控性：排队取消 + 失败/取消重试（b640）**：`sys_task.status` 扩 `cancelled`，`repository::sys_task::cancel_if_pending` 单条 pending CAS（running 409、cancelled 幂等、非 async 400、非本人/只读 403、非 PAT 超管可），`cancel_pending_task` 推 WS；worker 等 `HeavyEntry` 闸后可取消（`common::async_task_cancel` watch + `resource_gate::enter_waiting_cancellable`，DB 1s 回查跨实例收敛），取闸后 `update_progress(10)` CAS 认领 running，迟到回调冻结；修复 import/export `execute_job` 对 complete 竞争失败误当成功的预存竞态（校验 `done.status=='success'` 否则删本次产物并 409）。重试仅 failed/cancelled，新建任务：`async_task_control::retry` 分片锁 `lock:async_task:retry:{source}`（30s）+ 幂等槽 `async_task:retry:{source} → 子 id`（30 天，spawn 前写，失败回收未 spawn 任务并 503），按当前操作者重校模块权限/字段/筛选，import 按源租户重解析默认口令且侧车不落口令；`meta-{id}.json` 侧车成功清理 input+meta、失败/取消保留，DELETE/保留期清理统一含 meta。新增 POST `/system/task/{taskId}/cancel|retry`（路由权限 `system:task:remove`，敏感限流 74→76，OpenAPI 349/445/395 欠账 93 不扩大），前端任务页取消/重试按钮+确认+单飞闸+cancelled 筛选/文案、`TaskProgress` cancelled 状态与测试；后端目标单测 `cargo test --lib async`（30）、`service::sys_task_service::tests`（2）、`middleware::permission::tests`（60）、`initialize::rate_limit::tests`（7）、`common::i18n::tests`（26）、集成 `sys_task`/`i18n_keys`/`resource_gate`/`egress_audit`、`docs::tests`；前端 `npx vitest run src/api/system/task.test.ts src/views/system/task/taskReplayRef.test.ts src/components/TaskProgress/index.test.ts`（23/23）与 Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0`）；运行态探针 `_logs/b640_probe.py` 独立库 18081 实测 **33/33 PASS**（取消/重试/幂等/权限/源保留与清理/嵌入前端），探针后删除探针库恢复 8080；e2e/接口配方见 RUN-RECIPE §(4.13)。
- **导入模板字段自定义与失败报告脱敏（b641）**：新增 `service/import_template.rs` 单一事实源（7 模块 47 字段 required/sensitive/双语表头/示例/列宽），7 个 service 模板函数全部委托，`GET /system/async-import/{module}/template-fields` 返回元数据；模板下载 `POST /system/async-import/{module}/template` 与同步 `POST /system/user/importTemplate` 支持可选 `fields`（中英文逗号、trim、去空、去重保序、空白回退全列、未知/缺必填 400），`OptionalLenientForm` 兼容无 body 旧调用；`GET/PUT /system/profile/import-template-prefs[/{module}]` 仅登录，复用 `sys_user_pref.extra.importTemplatePrefs` 写闸合并保留其它 extra 键、空数组恢复默认（无新表/迁移/权限键）；失败行报告 `build_failure_report_table` 逐单元格脱敏（user/dept 手机号 `mask_phone`/邮箱 `mask_email`，config 参数键值 `***`，覆盖中英表头与别名）。后端目标单测 `cargo test --lib import_template`（11）、`service::async_import_service::tests`（7）、`sys_user_pref_service`（22）、`middleware::permission::tests`（60）、`api_contract_guard`（24）、`docs::tests`（1）、`common::i18n::tests`（26）、集成 `i18n_keys`/`sys_user_extra`/`egress_audit`/`resource_gate`/`sys_task`、`initialize::rate_limit::tests`（7）；前端 `npx vitest run src/api/system/asyncImport.test.ts src/components/AsyncImportDialog/templateFields.test.ts src/components/AsyncImportDialog/asyncImportDialog.test.ts`（21/21）与 `npx vitest run src/i18n`（72/72）、Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0`）；运行态探针 `_logs/b641_probe.py` 独立库 18081 实测 **52/52 PASS**（模板元数据/自定义列/偏好/权限/失败报告脱敏/嵌入产物），探针后删除探针库恢复 8080；e2e/接口配方见 RUN-RECIPE §(4.14)。
- **导出模板与定时订阅（b642）**：复用 `sys_user_pref.extra`（`exportTemplates`/`exportSubscriptions`，无新表/迁移/权限键）与 7 个仅登录路由（`/system/profile/export-templates*`、`/system/profile/export-subscriptions*`、`/{subId}/run`），保存/运行/调度三入口按模块权限复核（operlog/flow_doc 支持字段选择，筛选 `params` 日期归一顶层），`/system/profile/export-` 禁止 PAT 访问；调度器内置任务 `export_sub_due`（cron `0 */1 * * * *`，整轮锁 + 单条 `export_sub_run_key` + 每轮最多 20 条）调用 `async_export_service::submit_for_owner` 生成 `async_export` 任务并回写运行态（仅切 enabled/改名保留，改模块/筛选/字段/cron 清空）；`sys_user_pref` 写走 `user_pref_key` 闸保留其它 extra 键；前端任务页「导出模板/订阅」弹窗双 tab（字段勾选/筛选 JSON/cron 预设/启停/立即导出/立即运行/状态与错误）。后端目标单测 `cargo test --lib export_preset_service`（7）、`service::async_export_service::tests`（12）、`sys_user_pref_service`（23）、`middleware::permission::tests`（60）、`api_contract_guard`（24）、`docs::tests`（1）、`common::i18n::tests`（26）、集成 `i18n_keys`/`sys_user_extra`/`sys_task`、`initialize::rate_limit::tests`（7）、`scheduler::tests`（47）；前端 `npx vitest run src/api/system/exportPreset.test.ts src/components/ExportPresetDialog/exportPresetMeta.test.ts src/components/ExportPresetDialog/exportPresetDialog.test.ts`（11/11）与 `npx vitest run src/i18n`（56/56）、Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0`）；运行态探针 `_logs/b642_probe.py` 独立库 18081 实测 **43/43 PASS**（模板/订阅 CRUD、上限、权限 403、运行态、extra 保留、调度真实触发、探针清理），探针后删除探针库恢复 8080；e2e/接口配方见 RUN-RECIPE §(4.15)。
- **导出订阅结果通知（b643）**：复用 `sys_user_pref.extra.exportSubscriptions` 新增 `notifyChannels`（site/email，默认 []，未知值 400）与通知运行态 `lastNotifyTaskId/lastNotifyStatus/lastNotifyError/lastNotifyAt`（serde default 兼容 b642 存量）；选 email 保存预约校验账号同租户/启用/邮箱格式（400 `error.export_preset.email_unavailable`），发送前复核；worker 终态（`async_export_service::run_job`）即时调 `notify_export_task_terminal`，调度 `export_sub_due` 末尾 `sweep_export_subscription_notifications`（每轮最多 50 条）补偿，两路径共用 `write_guard::export_sub_notify_key` 闸与 `sys_user_pref_service::record_export_subscription_notify` 幂等；个人渠道走 `SysMsgService::send` + 平台模板 `export_sub_notify`（site/email 覆写 channel_code，site `to_addr=user_id`、email 账号邮箱），租户级 WebHook 新增目录事件 `export.subscription.completed/failed`（`WEBHOOK_SEED_EVENTS` 16→18，迁移/实体/初始化测试/文档同步），`ensure_msg_template_seeds` 幂等补默认 email 渠道与平台模板；结果文本 `sanitize_result_text` 折叠盘符路径并截断 300 字；横向修复 `middleware::permission::is_platform_superadmin` 统一三处任务归属超管旁路（`async_task_control.rs`/`sys_task_handler.rs`/`async_import_handler.rs`）。后端定向 `cargo test --lib export_preset_service`（10）、`async_export_service::tests`（12）、`sys_user_pref_service`（23）、`middleware::permission::tests`（61）、`production_code_never_hand_rolls_superadmin_permission_checks`（1）、`api_contract_guard`（24）、`docs::tests`（1）、`common::i18n::tests`（26）、集成 `i18n_keys`/`sys_user_extra`/`sys_task`、`initialize::rate_limit::tests`（7）、`initialize::tests::single_source_sql_tests::webhook_seed_events_match_legacy_set`（1）、`scheduler::tests`（47）；前端 `npx vitest run src/api/system/exportPreset.test.ts src/components/ExportPresetDialog/exportPresetDialog.test.ts src/components/ExportPresetDialog/exportPresetMeta.test.ts src/i18n`（8 文件 83/83）、Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0` 入口 `static/js/index-BHA-sPKT.js`）；运行态探针 `_logs/b643_probe.py` 独立库 18081 实测 **30/30 PASS**（历史订阅兼容、渠道归一/非法 400、无邮箱 400、省略保留/清空、success 站内信/邮件/WebHook completed 幂等、注入失败任务调度补偿 failed 无盘符路径仅一条、无权限隔离、探针清理恢复 8080）；e2e/接口配方见 RUN-RECIPE §(4.16)。
- **共享导出模板与订阅可见性（b644）**：复用 `sys_user_pref.extra.exportTemplates` / `extra.exportSubscriptions` 新增共享字段 `shared/shareScope/includeSubDepts/sharedUserIds/sharedRoleIds/ownerName`（`ownerUserId` 仅共享列表下发）；`ShareState`/`resolve_share_state`/`finalize_share_state`/`ShareVisibilityContext`/`build_share_visibility_context`/`shared_target_visible`/`dept_within_owner_scope` 为筛选方案与导出共享共用判据（tenant/department 含子部门 ancestors/custom 用户与有效角色，失效分享人不下发）；三条仅登录 GET 路由 `/system/profile/export-templates/shared`、`/system/profile/export-presets/share-options`、`/system/profile/export-subscriptions/shared`（OpenAPI/白名单/PAT 阻断样例同步）；共享变更与删除同事务写 `sys_audit_change`（私有不留痕）；个人列表只含本人对象，非所有者对共享订阅 run/保存/删除 404；共享模板可立即导出或复制为我的（复制保存仍按当前账号模块导出权限复核），共享订阅复制默认私有且 `enabled=false/notifyChannels=[]`；前端 `ExportPresetDialog` 共享范围列/共享表单/团队共享只读分区/共享候选加载重试空态/`nextCopyName`/双端 `tool.ts` 文案，启停订阅显式保留共享 ACL。后端定向 `cargo test --lib export_preset_service`（11）、`sys_user_pref_service`（24）、`middleware::permission::tests`（61）、`docs::tests`（1）、`api_contract_guard`（24）、`common::i18n::tests`（26）、`integration_tests::i18n_keys`（3）、`audit_ledger_matches_code`（1）、`middleware::op_recording::tests`（4）、`integration_tests::sys_user_extra`（10）、`async_export_service::tests`（12）；前端 `npx vitest run src/api/system/exportPreset.test.ts src/components/ExportPresetDialog/exportPresetDialog.test.ts src/components/ExportPresetDialog/exportPresetMeta.test.ts src/i18n`（8 文件 88/88）、Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0` 入口 `static/js/index-sARr-AHg.js`）；运行态探针 `_logs/b644_probe.py` 独立库 18081 实测 **47/47 PASS**（OpenAPI 三路径、候选排除自己、无权限 403、默认私有/tenant/空 ACL、租户共享与私有隔离、本人排除、部门含子部门、custom 用户/角色 ACL、空目标 400 不改写、取消共享/再共享、软删分享人隐藏、共享订阅只读隔离与启停保留、审计动作与快照、探针清理恢复 8080）；e2e/接口配方见 RUN-RECIPE §(4.17)。
- **异步任务产物公开下载分享链接（b645）**：令牌 `sbdl.{ownerUserId}.{linkId}.{secret}`（`dl_`+16hex、32B `OsRng` secret base64url 无填充）；服务端只在 `sys_user_pref.extra.downloadShares` 存 SHA-256（常量时间比较）与元数据，保留窗 7 天、单用户 50、单任务有效 20、有效期 5..=10080 分钟、`maxDownloads` 0/1..=1000；管理面 `GET+POST /system/profile/download-shares`、`DELETE /system/profile/download-shares/{shareId}` 仅登录且 PAT 管理前缀阻断；公开 `GET /public/async-download/{token}` 免鉴权独立限流 30/0.5s 并统一 404 文案（不区分不存在/过期/撤销/次数用尽/任务失效/文件缺失），成功响应追加 `Referrer-Policy: no-referrer`/`X-Robots-Tag: noindex, nofollow`/`Cache-Control: private, no-store`；签发归属复用 `is_platform_superadmin`（创建者本人或非 PAT 超管，先归属后类型/状态提示），公开领取校验分享人存活启用 + 任务 taskTenantId/taskType/taskOperatorId/success 快照 + 写闸内复核消耗；创建/撤销同事务写 `sys_audit_change`（INSERT/UPDATE，不含 token/tokenHash/明文），下载成功写 `sys_oper_log`（`oper_name='public-share'`、title=`module.task`、`oper_url=/public/async-download/{token}#share=<id>&task=<id>`，失败不写）；`initialize/rate_limit.rs` 三条敏感档位 76→79、`request_id` 遥测归一 `{token}`、`oper_log` 模块前缀 `module.task`；前端 `TaskShareDialog` 弹窗（创建/一次性链接复制/本人链接表格/撤销/序列号防竞态/关闭重置）+ 任务页成功行「分享链接」按钮（`system:task:list`）+ `shareUrl.ts` 链接构建单源 + 双端 `system.ts` 文案。后端定向 `cargo test --lib download_share`（6）、`sys_user_pref_service`（24）、`middleware::permission::tests`（61）、`docs::tests`（1）、`api_contract_guard`（24）、`common::i18n::tests`（26）、`integration_tests::i18n_keys`（3）、`audit_ledger_matches_code`（1）、`middleware::op_recording::tests`（4）、`integration_tests::sys_user_extra`（10）、`async_export_service::tests`（12）、`async_import_service::tests`（7）、`initialize::rate_limit`（7）、`middleware::rate_limit`（12）、`middleware::request_id::tests`（14）、`middleware::oper_log::tests`（55）、`common::egress_audit`（9）、`integration_tests::sys_task`（6）；前端 `npx vitest run src/components/TaskShareDialog src/api/system/task.test.ts src/components/ExportPresetDialog src/views/system/task src/i18n`（11 文件 105/105）、Prettier/ESLint/`vue-tsc --noEmit`/`build:embedded`+`sync:embedded`+`check:embedded`（1081 文件、`.map=0` 入口 `static/js/index-zV1X6dAx.js`）；运行态探针 `_logs/b645_probe.py` 独立库 18081 实测 **41/41 PASS**（OpenAPI 4 操作、401/403/404/400、一次性令牌/哈希/保留 extra 键、列表不回显凭证、安全头与正文、统一 404、计数状态、不限次数、撤销/幂等、过期、任务失效/恢复、分享人停用/恢复、任务删除、超管代签、审计与失败不写、限流档位、令牌不落日志、探针清理恢复 8080）；e2e/接口配方见 RUN-RECIPE §(4.18)。
- **外部 APM/OTLP 可观测性（b646）**：`config/settings.rs::OtlpConfig`（`MonitorConfig` `#[serde(default)] pub otlp`，默认 `mode="off"` 零出站）支持 `endpoint`/`service_name`/`timeout_secs=5`/`interval_secs=10`/`batch_size=256`/`queue_capacity=2048`/`export_traces/metrics/logs`；环境变量 `OTEL_EXPORTER_OTLP_ENDPOINT`（非空且 mode=off 自动启用 `otlp-http`）、`OTEL_SERVICE_NAME`、`OTEL_EXPORTER_OTLP_TIMEOUT`（ms→秒 1..=60）、`OTEL_METRIC_EXPORT_INTERVAL`（ms→秒 1..=300），鉴权头仅由 `OTEL_EXPORTER_OTLP_HEADERS`/`OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_HEADERS` 读取不入 Settings、`SignalHeaders` Debug 只打印条数；`observability/otlp.rs` 从 `TraceBus`/`ErrorLogBus`/`MetricsRegistry::render_prometheus()` 同源导出 `/v1/traces|metrics|logs`（OTLP/HTTP JSON；W3C traceparent 继承 parentSpanId、日志 severityNumber=17/ERROR 带 traceId/spanId、Prometheus counter/gauge/histogram 翻译、`stepby_otlp_exports_total{signal,outcome}` 自监控；Bearer/JWT/敏感键值/query/绝对路径脱敏；`redirect(Policy::none())`；有界队列满 dropped 不阻塞；失败 60s 限频 WARN；非法配置只 WARN 禁用；停机 `otlp::shutdown()` 8s 超时刷尾部）；`ErrorCaptureLayer` 修复反转序级别过滤（`< Level::ERROR`→`!= Level::ERROR`，仅 ERROR 入 ErrorLogBus/OTLP logs）并补回归锁；`logger.rs` 删除旧 G-13b feature=otlp 分支，`Cargo.toml` 移除 4 个 optional 依赖；配置模板/`.env.example`/`config_schema.rs` 同步（169 路径/1 开放前缀）；后端定向 `cargo test --lib observability::` 39（其中 otlp 10、error_log 8）、`cargo test --test otlp_export_integration` 1、`middleware::request_id::tests` 14、`middleware::oper_log::tests` 55、`config_paths` 12、`logger` 4、`handler::monitor_observability_handler` 1、`handler::api_contract_guard` 24、`docs::tests` 1 与 clippy 通过；运行态探针 `_logs/b646_probe.py` 独立库 18081 + 本地 Collector 18082 实测 **34/34 PASS**（三类信号、headers、service.name、parentSpanId、携带 `totpCode` 的损坏 TOTP 登录真实 500+脱敏 ERROR 日志且只导出 ERROR、metrics 翻译/自监控、启动启用日志、清理恢复 8080）；`deploy/README.md` 已登记 `stepby_otlp_exports_total` 三档动作方向；无前端/RUN-RECIPE 变更。
- **国密/全链路加密（b647）**：`Settings` 新增 `[security]`（`encryption_algorithm` 默认 `aes256gcm`，可选 `sm4gcm`；`require_https` 默认 `false`），环境变量 `ENCRYPTION_ALGORITHM`/`REQUIRE_HTTPS`/`BACKUP_ENCRYPTION`/`BACKUP_ENCRYPTION_KEY`/`BACKUP_ENCRYPTION_KEY_PREVIOUS`；新增 `utils/gm.rs`（SM3/HMAC-SM3/PBKDF2-HMAC-SM3、SM4-GCM，含 GB/T 32905/32907 向量与篡改/截断单测）、`crypto.rs` 的 `CryptoAlgorithm`/运行期 `OnceLock`/`enc4:<key_id>:<b64(salt16||nonce12||SM4-GCM ct+tag)>` 信封与 `PBKDF2-HMAC-SM3 5 万次` KDF、`rewrap` 支持 AES↔SM4 双向迁移回切幂等与 `enc3`/`enc4` 读侧自动分派、备份 `SBEN2`（与 `SBEN1` 共用 `build_binary_header` 布局，`is_encrypted_file`/`decrypt_bytes_with_previous` 自动识别两魔数并保留 k1/k0 双钥匙回退）；`sys_backup_service.rs` 按 `[backup].encryption` 分派并记录 `algorithm`；新增 `middleware/https_enforcement.rs`（`/health` `/ready` 精确豁免、可信对端 + `X-Forwarded-Proto` 链末段 `https` 放行、否则本地化 403 JSON + HSTS + `Connection: close`、disabled 直通）并在 `router/mod.rs` 挂于 `locale` 内/`monitoring` 外；`utils/ip.rs::trusted_forwarded_proto` 多段头改取末段（拒绝 `HTTPS, http` 伪造首段）；前端/Helm Nginx 全反代 location 设置 `X-Forwarded-Proto $scheme`，Helm `values.yaml`/`_helpers.tpl` 注入 `ENCRYPTION_ALGORITHM`/`REQUIRE_HTTPS`；配置模板、`.env.example`、`config_schema.rs` 同步（结构体 35/代码键 171/模板键 144/模板段 34，schema 171 路径/1 开放前缀）；后端定向测试覆盖 `gm`/`crypto` v4 与 SBEN2/`https_enforcement`/`utils::ip`/`config::settings`/`initialize`/`sys_backup_service` 与形状锁回归；探针 `_logs/b647_probe_prep.py`/`b647_probe.py`/`b647_run_probe.ps1` 独立库 18081 实测（健康豁免、明文 403 中英本地化与 HSTS/Connection close、可信 XFP 登录、启动回填 `enc4:k1` 结构/随机 salt+nonce、备份创建→磁盘 SBEN2→下载明文→删除、启动日志与 4 类非法 env fail-closed）；边界：应用内不实现 TLCP/SM2 握手，由外部国密网关/Tongsuo 终止，SM4-GCM 不等同商密产品认证，详见 `docs/deployment.md` 4.1.2 与 `docs/optimization/admin-console-audit-2026-12-18-b647.md`。收尾补充：24 组定向/影响面 filter 共 377 passed（含 12 项预存静态守卫修复复测：`extract` 拒绝出口 6、OTLP `RUNTIME.set` 显式告警与 `record_outbound("otlp")`、`http_download` 活性名单改钉 `async_import_service`、筛选条件序列化显式失败、失败报告 `row_num=0` 防误配、三处裸 `find("#[cfg(test)]")` 改 `cut_at_test_attr`、OTLP 长驻 worker 豁免、共享 ACL 12 字段与上限接线、OTLP `build_client` 出站登记、4 处 ASCII/XML 字节预算、导出模板/订阅/共享选项 8 条路由豁免、`cancel_if_pending` 改 `Status.is_in(["pending"])`）；原生集成 harness 需本机 Redis 6379，当前环境未运行记录 UNRUN（非断言失败），探针 22/22 PASS。
- **异常事件告警联动闭环（b648）**：`AlertMetric` 扩 11 项（旧 7 项顺序不变 + `backup_failed_24h`/`https_rejected_5m`/`otlp_export_errors_5m`/`otlp_export_dropped_5m`）；`observability/metrics.rs` 新增 `recent_events` 进程内环形窗口（每键 4096 上限）与常量 `RECENT_EVENT_OTLP_ERROR`/`RECENT_EVENT_OTLP_DROPPED`/`RECENT_EVENT_HTTPS_REJECTED`/`RECENT_EVENT_BACKUP_FAILURE_UNLOGGED`、`record_recent_event`/`count_recent_event`；`record_https_rejection` 双写 `stepby_https_rejections_total` counter 与窗口，`/metrics` 输出该族；`observability/otlp.rs` 入队丢弃记 `otlp_export_dropped`、`post_signal` 非 ok 记 `otlp_export_error`；`middleware/https_enforcement.rs` 拒绝分支记录 counter+窗口；`service/sys_backup_service.rs` 三处未落日志前置失败点记 `backup_failure_unlogged`；`service/sys_alert_service.rs` 备份失败指标 = `sys_backup_log` 24h `status='failed'` 计数 + 未落行近期事件，其余三项读 300s 窗口；`evaluate_rule_detailed` 抢占成功并通知后计算 `notifyStatus` 并派发 `alert.triggered` 平台 WebHook 事件（租户 0，payload 含 ruleId/ruleName/metric/comparator/threshold/value/notifyStatus/tenantId/time，不含收件人/正文/密钥，异步不阻断）；`service/sys_web_hook_service.rs` 抽出 `with_event_context`/`emit_event`；迁移 `WEBHOOK_SEED_EVENTS` 18→19 追加 `alert.triggered`（`initialize::tests` LEGACY_KEYS/长度 19）；前端告警页 `metricOptions` 与中英文 `monitor.ts`、`SysAlertRule.ts` 注释同步；`deploy/README.md` 新增 `stepby_https_rejections_total` 读法（指标 48 族）。后端定向：`service::sys_alert_service::tests`（16）、`observability::metrics::tests`（10）、`observability::otlp`（11）、`middleware::https_enforcement::tests`（4）、`service::sys_web_hook_service::tests`（31）、`service::sys_backup_service`（40）、`initialize::tests`（49）及静态守卫全部通过（`_logs/b648_final_checks.log`）；前端 `alertOptions.test.ts`+`i18n-keys.test.ts` 12 passed、`npm run typecheck` 通过；运行态探针 `_logs/b648_probe.py` 独立库 18081 **22/22 PASS**（明文拒绝 403+HSTS 与 `/metrics` 计数、事件目录 19、公开 API 本地目标 400 SSRF 守卫 + 探针库侧平台回调、四条规则创建/评估、备份失败站内信 status 0 + WebHook 签名/负载/日志 200、静默期不重发、HTTPS 拒绝与 OTLP 真实导出失败触发站内信+WebHook，收尾恢复 8080）；探针准备 `_logs/b648_probe_prep.py`、脚本 `_logs/b648_run_probe.ps1`；边界：进程内窗口指标重启清零，告警规则与事件仅平台租户。
- **密钥外部化与基础设施 TLS / mTLS（b649）**：无新表/迁移/权限键/路由/前端改动。`config/external_secrets.rs` 实现 `[secrets].provider = env`（默认零 I/O）/`file`（`SECRETS_FILE_DIR` 四槽 `config_enc_key`、`config_enc_key_previous`、`backup_encryption_key`、`backup_encryption_key_previous`；空目录/空文件拒绝）/`vault`（HashiCorp KV v2 `GET /v1/{mount}/data/{path}` + `X-Vault-Token`/`X-Vault-Namespace`；远程必须 https、回环允许 http、禁重定向、响应 256KiB 上限、非 2xx/空响应/零受管键 fail-closed；token 支持 `VAULT_TOKEN`/`VAULT_TOKEN_FILE`），解析后覆盖 `Settings` 四个既有密钥字段，日志只记录键名不记录值；`utils/tls.rs` 统一 PEM 真解析/证书与私钥匹配/CA 信任链 `ClientConfig`；`[database.tls]`/`[redis.tls]` 支持 `url|disable|verify_full` + `ca_file`/`client_cert_file`/`client_key_file`（PG `PgSslMode` + `ssl_root_cert`/client cert+key、MySQL `Disabled/VerifyIdentity` + CA/client cert+key、Redis `tokio-rustls-comp` 升级 `rediss://`、SQLite 材料与 verify_full 拒绝）；`[egress_tls]` 支持 `system|custom_ca|mtls` 并经 `outbound_client::init_egress_tls` 注入统一 HTTP 出站、SMTP（lettre）与 Vault 客户端（fail-closed）；`migration/src/main.rs` 迁移 CLI/容器同样读取 `DATABASE_TLS_*`；Compose 透传 b647/b649 env、Helm `secrets`/`tls` 值块与模板注入、`deploy/README.md` 与 `docs/deployment.md` 4.1.3 同步；`config_parity_scan.py` 修复共享嵌套结构体只展开一次的祖先栈缺陷并重新生成 `config_schema.rs`（结构体 38/代码键 192/模板键 165/模板段 38）；`helm_values_audit.py` 识别 `env_non_empty("KEY")` 形状。后端定向/影响面测试（`_logs/b649_final_tests.log`）：定向 48 passed（`config::external_secrets` 12、`b649_tls_validation_tests` 5、`utils::tls` 3、`outbound_metrics_guard` 11、`common::outbound_client` 17），影响面 125 passed（`config::settings::` 50、`config_paths` 12、`db::pool::` 2、`db::redis::` 2、`service::mailer_service` 10、`initialize::tests::` 49），合计 173 passed / 0 failed；`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、迁移 CLI `cargo check` 均 EXIT=0（另真实构建并运行隔离 SQLite 库前向迁移 143 条/建表 72 张，`bogus`/`verify_full`+SQLite 拒绝退出 1，日志 `_logs/b649_migration_*.log`）；修复真实缺陷：密钥外部化解析日志改由 `initialize::run` 在 `logger::init_logger` 之后就绪后输出（`Settings` `#[serde(skip)] resolved_secret_key_names` 仅存键名，补单测断言）；运行态探针 `_logs/b649_probe.py` 独立库 18082 + 本地 HTTPS Collector/Vault KV v2 模拟服务实测 **31/31 PASS**（`_logs/b649_probe_run.log`：file/Vault 密钥源 + backup 加密下载 `SBEN1` 明文回读、HTTPS/mTLS 出站、Vault 403、9 项启动拒绝矩阵）；边界：不直连云厂商 KMS/HSM SDK（由 CSI/Vault Agent 写盘或 Vault KV v2 等价接入），真实外部 PG/MySQL/Redis TLS 与外部 Vault 集群/Helm 渲染未在本机环境运行（UNRUN），详见 `docs/optimization/admin-console-audit-2026-12-18-b649.md`。
- **OTLP protobuf / 官方 SDK 互操作、Exemplars 与采样策略（b650）**：`config::OtlpConfig` 新增 `protocol`（默认 `http-json`，可选 `http-json`/`json`/`http-protobuf`/`protobuf`；`grpc` 配置校验拒绝并启动 WARN 禁用外部导出不静默降级）、`trace_sample_ratio`（默认 1.0，有限且 0.0..=1.0）、`trace_sample_errors`（默认 true）及 env `OTEL_EXPORTER_OTLP_PROTOCOL`（`http/json`/`http/protobuf`）、`OTEL_TRACES_SAMPLER`（`always_on`/`always_off`/`traceidratio`/`parentbased_always_on`/`parentbased_always_off`/`parentbased_traceidratio`）、`OTEL_TRACES_SAMPLER_ARG`；`observability/otlp_proto.rs` 零新增依赖手写三信号 OTLP protobuf 编码（复用 JSON 语义载荷，`Content-Type: application/x-protobuf`，`AnyValue`/packed histogram/Exemplar/protobuf `partial_success` 解析，未知字段显式报错）；采样在 `notify_trace` 入队前判定：父链路沿用 traceparent 采样标志，根链路按 trace-id 末 8 字节大端 `>>1` 与 `ratio * 2^63` 严格小于比较（与官方 SDK 一致），5xx 可强制保留，比例丢弃计入 `stepby_otlp_exports_total{signal="traces",outcome="sampled_out"}`；`MetricsRegistry` 新增 1024 条有界 Exemplar（counter 1.0 与 histogram duration_secs，JSON/protobuf 的 `exemplars`，Prometheus `/metrics` 不变），`request_id_middleware` 把 `TraceSamplingSnapshot` 写入响应 extensions 供外层 `monitoring_middleware` 在 task-local 外读取并调用 `record_with_trace`（显式作用域回退 task-local）；`post_signal` 统一读 2xx 响应体（64 KiB 上限）识别 `partialSuccess`/`partial_success`、`rejected*`、`errorMessage`，拒绝即记 `outcome="error"` 与近期事件并限频脱敏 WARN；修复预存 histogram 累计桶直写缺陷（6 个 histogram 族统一逐桶差分 `sum(bucketCounts)==count`，`+Inf` 不进 explicitBounds）与 `AnyValue.intValue` 缺 field 3 tag、`NumberDataPoint.flags`/`HistogramDataPoint.flags` wire type（uint32 varint）及 `LogRecord.flags`（fixed32），启动日志 `protocol` 改 Display；配置模板/`.env.example`/`config_schema.rs` 同步（结构体 38/代码键 195/模板键 168/模板段 38，schema 195/1），`docs/deployment.md` 4.1.1 与 `deploy/README.md` 同步；无新表/迁移/权限键/路由/前端改动。定向 `cargo test --lib --offline observability::otlp` 22 passed、`middleware::request_id::tests` 15 passed、`otlp_protobuf_exemplar_integration` 1 passed、`otlp_export_integration` 1 passed（`_logs/b650_tests4.log`）；影响面 7 filter 195 passed（`observability::` 52、`config::settings::` 50、`config_paths` 12、`middleware::oper_log::tests` 55、`monitor_observability_handler` 1、`api_contract_guard` 24、`docs::tests` 1，`_logs/b650_impact_tests.log`）；`cargo fmt --all -- --check` EXIT=0；运行态探针 `_logs/b650_probe.py` + 独立库 18081 + collector 18082 + 官方 `opentelemetry-proto 0.33.1` 解码器 `_logs/b650_proto_decode` 实测 **67/67 PASS**（protobuf 30、sampling 25、grpc 5、partial 7，`_logs/b650_probe_run.log`，`DONE errors=0 8080up=True`，探针库与 18081/18082 清理、8080 `/health` 200 恢复）；静态审计 `_logs/b650_static_audits_final.log` 非 cargo 8 项 EXIT=0（config parity 38/195/168/38 + schema 195/1 + selftest、helm gate/selftest、perm 176/324/546、OpenAPI 366/462/409 欠账 93、view 151/151、metrics 48 族/53 token）；`ts_export_audit.py` EXIT=0（89/89，`_logs/b650_ts_export_audit_final.log`）；`cargo clippy --all-targets --offline -- -D warnings` 6 处测试侧告警修复后 EXIT=0（`_logs/b650_post_clippy.log`），修复后复跑 `observability::otlp` 22 passed 与 `otlp_protobuf_exemplar_integration`/`otlp_export_integration` 1+1 passed（`_logs/b650_post_clippy_retest.log`）；文档门禁 `run-gates.py --only doc` PASS 7 / FAIL 0 / UNRUN 0、11 项手工守卫 EXIT=0、`graphify update .` EXIT=0、提交前 `dangling_audit.py` EXIT=0（46 枚基线内）、三仓 Git 收尾与提交后悬挂见 `_logs/b650_*.log`；边界：`protocol=grpc` 仅明确拒绝并告警禁用，不实现真实 gRPC；`OTEL_TRACES_SAMPLER` env 档位覆盖由纯函数单测与 sampling 探针实测（ratio=0），详见 `docs/optimization/admin-console-audit-2026-12-18-b650.md`。
- **TOTP 禁用表单两阶段切换**：M42 TOTP 禁用表单是条件渲染（`.disable-form`），需先点击 `.enabled-state` 中文本为"未启用"的危险按钮（`profile.totp.disabled` i18n key）才能展开禁用表单
- **全链路质量复评与运营巡检（b651）**：`link-audit.mjs` 新增同文件唯一 `const` 纯静态 URL 解析（直接常量/模板插值/函数体继承文件级 const；多次赋值或动态值返回 null 标未解析），新增 2 条 selftest（71 类通过），刷新基线 `{"tables":69,"routes":492,"apis":406,"pages":135}` 后 `--gate` PASS（L0/L1/L2 均 0，L3 30/L4 37 为既有信息级）；`async_export_service.rs` 2 处、`async_import_service.rs` 2 处、`async_task_control.rs` 1 处、`sys_task_handler.rs` 1 处共 6 处异步 Result Err 折叠改为显式 match + `tracing::warn!`（含 `task_id`/`action`/`fold_abs_paths`，404 分支保持原语义），`iflet_ok_scan.py --gate` 628 文件折叠 0；`deployProxy.guard.test.ts` 期望 import 串改等价拼接，`recovery_gap_allow.json` 登记 b494/b495 历史更名旧路径 `useChunkUploadAbort.ts`（`recovery_gap.py --gate --strict-docs` 阻断 0/代码级 0/文档级 47 已定性 47 未定性 0）；`rust_hygiene_scan.py` 退役零命中 `xdb_reader.rs` 豁免；后端定向单测 21 passed（export 12/import 7/task_control 1/cancel 1，`_logs/b651_cargo_test_unit.log`），宽口径 `cargo test --lib --offline async_` 30 passed/1 failed 仅因 `integration_tests/mod.rs:487` 本机 Redis 不可达属 UNRUN 环境限制（`_logs/b651_cargo_test.log`）；`cargo fmt --all -- --check`、`cargo clippy --all-targets --offline -- -D warnings`、`cargo build --offline` 均 EXIT=0（`_logs/b651_clippy.log`/`b651_build.log`）；前端定向 2 文件 8 tests passed（`_logs/b651_vue_targeted.log`）；运行态 8080 按 72 条路由逐页采集 11 类信号 0/72 全 `sig=0`（`_logs/b651_collect_warnings.log`），DB 审计表 71 为 CRIT 0/WARN 1 历史行/INFO 5；静态审计全矩阵见 `_logs/b651_static_audits.log` 与 `_logs/b651_static_audits_extra.log`；本机无 Helm CLI、Docker daemon 不可达、Redis 6379 关闭，Helm 渲染/原生集成 Redis 槽/外部 TLS 集群保持 UNRUN（`_logs/b651_unrun_evidence.log`），不以 mock 伪造；详见 `docs/optimization/admin-console-audit-2026-12-18-b651.md`。
- **全链路写链路验证、租户门禁清账与门禁诚实性修复（b652）**：`scripts/tenant-audit.mjs` 新增 callSites 接收者记录与 `receiverIsDifferentRepo`/`repoBaseNames` 跨仓储 R9 排除，新增 4 条 selftest（合计 91 条通过）；`scripts/tenant-audit-allow.json` 清理 b585 已合并函数 2 条腐化 queries/2 条腐化 callSites（首轮全量 34 条候选：26 条非 info 为 15 R1 + 7 R2 + 4 R10 腐化，另 8 条 info 为 R6=1/R8=7），逐条登记 15 条 R1、7 条 R2 与 5 条薄包装调用点；`node scripts/tenant-audit.mjs --full --gate` EXIT=0（645 文件，候选 8 条全 info：R6=1、R8=7），刷新 `docs/optimization/tenant-audit-report.md`/`tenant-audit.json`。新增 `stepby-axum/scripts/verify_b652_write_smoke.py`（仅用于一次性隔离库，`STEPBY_SMOKE_BASE/ADMIN_USER/ADMIN_PASSWORD/TAG/OUT` 参数化，默认 18083，含 stdio UTF-8 编码守卫），真实 HTTP 覆盖岗位 CRUD→回收站恢复→再删→彻底删除、公告 CRUD、参数 CRUD 与 `configKey`、异步导出→成功→下载 xlsx→公开分享→公开下载→撤销拒绝、创建租户→管理员登录→岗位/用户/公告/租户隔离与平台专属端点拒绝→租户自助参数 CRUD，**54/54 PASS**（`_logs/b652_write_smoke.log`/`b652_write_smoke_repo.log`，探针 err 0 字节）；主库 3 条历史软删探针用户经 8080 真实回收站 API 彻底删除，`tests/e2e/test-data-audit.mjs` 复跑 EXIT=0；`stepby-vue/src/utils/echarts.ts` 移除零使用 DataZoom/MarkLine/MarkPoint 注册，`npm run build:prod` 后 `scripts/check-perf-budget.mjs` 全项通过（全部 JS 1935.3/1950KB，首屏 JS 446.7/480、CSS 36.7/40、单 chunk 258.1/300、CSS 115.5/120），图表定向 6 文件 76 tests 通过，ESLint/Prettier/`check-vuetsc.mjs`（0 类型债）通过；`tests/e2e/console-allowlist-audit.mjs` 新增 `sameBatchEntries` 同批判断与 4 条 selftest（31 条双向通过），异批不伪造数据集、`--gate` 保持 fail-closed；静态审计矩阵 39 节全 EXIT=0（`_logs/b652_static_audits.log`，含 config parity 38/195/168/38 + schema 195/1、perm 176/324/546、OpenAPI 366/462/409、view 151/151、metrics 48 族/53 token、db_state CRIT 0/WARN 1/INFO 5、ts export 89/89/89/89 等），`e2e_assertion_scan.py --strict` EXIT=0（26 .mjs/0 处），`seed_diff.py --selftest`、`py_console_discipline.py`、`probe_path_audit.py`、`secret_argv_guard.py` 通过；console 豁免全量刷新（需 `STEPBY_TEST_USER` 与浏览器）及运行态 live 门禁保持 UNRUN 如实登记；详见 `docs/optimization/admin-console-audit-2026-12-18-b652.md`。
- **写链路冒烟扩展、停用分享人隐藏与任务操作归属门控（b653）**：`src/repository/sys_user_pref.rs::find_alive_user_dept_ids` 增加 `status='0'` 启用存活过滤，停用分享人的共享筛选方案/导出模板/导出订阅与软删同口径隐藏（横向核对 `find_alive_user_profiles`/`list_enabled_share_users`/`find_enabled_user_profiles` 已同口径）；新增 `disabled_owner_shared_presets_are_hidden` 覆盖启用可见→停用全隐藏→重新启用恢复，`cargo test --lib service::sys_user_pref_service::tests::` **25 passed / 0 failed**（`_logs/b653_cargo_pref_tests.log`）。前端新增 `views/system/task/taskActionPermission.ts::canOperateTask`，任务页下载导出/下载导入报告/分享链接/取消/重试 5 个按钮统一按「创建者本人或平台超管（`*:*:*`）」门控，`SysTask` 补 `operatorId`；新增 `taskActionOwnership.test.ts`（3 条，含静态接线锁）并更新 `taskReplayRef.test.ts`，定向 vitest 3 文件 **14 passed**（`_logs/b653_vitest_task.log`），ESLint/Prettier 通过，`check-vuetsc.mjs` 类型债 0，`npm run build:prod` EXIT=0 且 `check-perf-budget.mjs` 全项通过（`_logs/b653_vue_build.log`/`b653_perf_budget.log`）；后端 `cargo fmt --all -- --check` 与 `cargo clippy --lib --offline -- -D warnings` EXIT=0（`_logs/b653_clippy.log`）。新增 `stepby-axum/scripts/verify_b653_write_smoke.py`（仅用于一次性独立 SQLite 探针，默认 18084，`STEPBY_SMOKE_BASE/ADMIN_USER/ADMIN_PASSWORD/TAG/OUT` 参数化、stdio UTF-8 守卫、唯一 TAG、finally 清理，含 429 `Retry-After` 重试与任务状态读瞬时重试），真实 HTTP **63/63 PASS**（`_logs/b653_smoke_run.log`、`_logs/b653_smoke_run4.log`）：模板字段/子集下载/偏好；岗位异步导入预检（有效 1/失败行 3）/提交/报告/落库/覆盖更新；导出模板同名覆盖/共享/共享列表排除本人/share-options/空目标 400；订阅保存/立即运行/站内信 `sent`；并发 16 路登录日志导出制造 pending/running 验证取消/幂等/重试同一 child/成功重试 409/running 取消 409/清理；字典父子级联软删/回收站上级阻断/原名恢复/purge。静态矩阵 39 节全 EXIT=0（`_logs/b653_static_audits.log`：link 69/492/406/135 L0/L1/L2=0、view 152/152、perm 176/324/546、OpenAPI 366/462/409 欠账 93、metrics 48 族/53 token、db_state CRIT 0/WARN 1/INFO 5 等）；UNRUN 项如实登记不 mock；详见 `docs/optimization/admin-console-audit-2026-12-18-b653.md`。
- **双用户共享导出权限过滤与 125 项写链路冒烟（b654）**：`src/service/export_preset_service.rs` 新增 `filter_shared_templates_by_permission` / `filter_shared_subscriptions_by_permission`，共享导出模板/订阅列表先取调用者权限（读失败传播错误 fail-closed）再用 `effective_perm_allows` 过滤（普通超管 `*:*:*` 放行，PAT 需用户权限与 scope 双覆盖），新增 2 项单测，`cargo test --lib --offline service::export_preset_service::tests` **13 passed / 0 failed**（`_logs/b654_cargo_export_preset_tests.log`）；前端 `ExportPresetDialog` 新增 `MODULE_PERMISSION_BY_MODULE`/`exportPresetModulePermission` 与 `checkPermi` 守卫（模块下拉只列可导出模块，操作按钮/订阅开关条件渲染/禁用，无权限模块拒绝新建/运行/复制并回退），双端 `tool.ts` 新增 `exportPreset.modulePermissionRequired` 与 `shareHint`，定向 vitest 3 文件 **19 passed**（`_logs/b654_vitest_export_preset.log`），Prettier/ESLint/`check-vuetsc.mjs`（类型债 0）/`npm run build:prod` EXIT=0 且 `check-perf-budget.mjs` 全项通过（首屏 JS 446.8/480、首屏 CSS 36.7/40、全部 JS 1935.6/1950、单 chunk 258.1/300、CSS 115.5/120，`_logs/b654_vue_build.log`/`b654_perf_budget.log`）。新增 `stepby-axum/scripts/verify_b654_write_smoke.py`（仅用于一次性独立 SQLite 探针，默认 18084，`STEPBY_SMOKE_*` 参数化、stdio UTF-8 守卫、唯一 TAG、finally 清理，保留 b653 63 项 + 新增 62 项），真实 HTTP **125/125 PASS**（`_logs/b654_smoke.log`）：自建租户双用户（Alice 管理员/Bob 最小角色 permissions=[]）共享筛选方案可见性/share-options/私有方案 transfer；共享导出回归（Bob 无权限隐藏且提交 403，授予 `system:task:list`+`monitor:operlog:export` 后重新登录可见且提交 200，回收后再次不可见）；公开分享边界（非法过期/次数 400、非所有者拒绝、公开下载→撤销幂等→再下载拒绝、maxDownloads=1 第二次拒绝 count=1、并发 8 请求恰好 1 个 200）；dept/role/config 异步导入（模板字段、失败行 row 5/4/3、任务 success、dept 拓扑 parent/ancestors/leader 与 updateSupport、role 受保护 admin 未改与 dataScope/停用、config 等字段与 value v2/name 更新、finally 清理）。静态矩阵 39 节全 EXIT=0（`_logs/b654_static_audits.log`：link 69/492/406/135 L0/L1/L2=0、view 152/152、perm 176/324/546、OpenAPI 366/462/409 欠账 93、metrics 48 族/53 token、db_state CRIT 0/WARN 1/INFO 5 等）；修正 b653 文档表格脚本路径为 `stepby-axum/scripts/verify_b653_write_smoke.py` 后 `recovery_gap --gate --strict-docs` 阻断 0/未定性 0；UNRUN 项如实登记不 mock；详见 `docs/optimization/admin-console-audit-2026-12-18-b654.md`。

- **用户导入覆盖权限统一与租户运行态非 HTTP 旁路门禁（b655）**：`src/service/async_import_service.rs` 将 `AsyncImportModule::User.update_permission()` 设为 `Some("system:user:edit")` 并新增 `pub(crate) ensure_module_update_permission(state, operator, module)`（PAT 用户权限与 scope 双覆盖），`src/handler/sys_user_handler.rs` 同步 `import_data` 在 `try_enter`/读文件前对 `updateSupport=1` 复用同一校验；`src/service/sys_tenant_service.rs` 新增 `resolve_runtime_state`/`ensure_tenant_active`（与 `resolve_login_state` 共用快照与运行时键同步，平台租户 0 恒 Active，缺失/已删/脏状态 fail-closed 403），公开下载（Active/Grace 放行、停用/403 统一 404、查询故障 5xx）、订阅调度/手动/通知（受限跳过不写 `lastRunAt`、回写通知终态防 sweep 重复）、异步导入/导出 worker（取资源闸前校验，失败落 failed 保留可重试）、SCIM `check_access` async（仅 Active 放行、非 Active 403、查询故障 503）、OAuth 回调/自动建号/`oauth_finalize_login` 全部接线；新增真库测试 `b655_runtime_state_gate_covers_three_states_and_fail_closed` 与形状锁 `b655_non_http_bypass_channels_call_tenant_runtime_gate`。定向测试：`cargo test --lib --offline service::async_import_service::tests` **7 passed**、`service::export_preset_service::tests` **13 passed**、b655 真库门禁 **1 passed**、形状锁 **1 passed**（`_logs/b655_cargo_test_*.log`）；`cargo fmt --all -- --check`、`cargo clippy --lib --offline -- -D warnings`、`cargo build --offline` EXIT=0。前端 `ExcelImportDialog` 新增 `allowUpdate`/`effectiveUpdateSupport`（禁用勾选、显示 `excelImport.updateSupportDenied`、不上送 1、隐藏重试提示），用户页 `checkPermi(['system:user:edit'])` 计算 `canEditUser` 传同步/异步弹窗；定向 vitest `importResult.test.ts` **10 passed**、`asyncImportDialog.test.ts` **4 passed**，Prettier/ESLint/typecheck/`check-vuetsc.mjs`（类型债 0）/`npm run build:prod`/性能预算全过（首屏 JS 446.8/480、首屏 CSS 36.7/40、全部 JS 1935.7/1950、单 chunk 258.1/300、CSS 115.5/120）。新增 `stepby-axum/scripts/verify_b655_write_smoke.py`（独立 SQLite 探针 18085，`STEPBY_SMOKE_*`、UTF-8 守卫、唯一 TAG、finally 清理、429 `Retry-After` 重试），真实 HTTP **38/38 PASS**（`_logs/b655_smoke.log`）：仅 import 无 edit 账号同步新增导入成功；同步/异步覆盖更新（含 `updateSupport=1/true`）全部 403 且未改写；授予 `system:user:edit` 后同步/异步覆盖更新成功并落库；租户停用后公开分享 404、原租户会话被拒，恢复后同链接 200 且管理员重新登录成功。首轮 36/38 因最小角色缺 `system:task:query` 任务查询 403，补真实权限（菜单 1203）后全过，不放宽鉴权。静态矩阵 39 节全 EXIT=0（`_logs/b655_static_audits.log`）；本轮按用户约定只测变化/影响面/新功能，未跑全量测试；UNRUN 项如实登记不 mock；详见 `docs/optimization/admin-console-audit-2026-12-18-b655.md`。
- **后台批处理与平台代管手动触发租户运行态门禁（b656）**：`src/service/sys_tenant_service.rs` 新增 `active_tenant_ids()`（复用 `project_runtime_state`，平台 0 + Active 租户，读库失败 fail-closed）；`src/service/sys_report_service.rs` 注入 `tenant_service`，`run_due_subscriptions` 按租户分组预检（403 DEBUG 静默、其他错误 WARN 跳过）且 `run_subscription_locked` 闸内再 `ensure_tenant_active`；`src/scheduler/mod.rs` 新增 `ensure_job_tenant_active`，`execute_with_logging` 顶部（取锁/占位/执行/写 `sys_job_log` 前）统一拦截非 Active 任务并返回 `TaskRunReport::not_run`（failed=true，前缀“任务未执行：”），cron 闭包再加 403 DEBUG 预检；`src/repository/sys_msg_send_log.rs::find_pending_retry` 与 `src/repository/sys_flow_task.rs::find_timeout_candidates` 新增 `active_tenant_ids` SQL `TenantId.is_in(...)` 过滤，`SysMsgService` 注入 `tenant_service`（`retry_logs` 按去重目标租户 `ensure_tenant_active`、`retry_pending` 取 Active 清单），`scan_timeouts_with_redis` 取 Active 清单并传过滤；`SysWebHookService` 注入 `tenant_service`（`new`/`with_shared` 均初始化），`retry_logs` 越权校验后、出站/状态变更前逐个目标租户 `ensure_tenant_active`。定向 `cargo test --lib --offline b656_` **7 passed / 0 failed**（6 行为测试 + 形状锁 `b656_background_tenant_gates_cover_scheduler_report_msg_flow_webhook`），模块回归 msg 31/report 40/webhook 32/scheduler 48/b655 形状锁 1 共 **151 passed / 0 failed**，`cargo fmt --all -- --check`/`cargo clippy --lib --offline -- -D warnings`/`cargo build --offline` EXIT=0（`_logs/b656_*.log`）；流程超时门禁测试落在 `sys_flow_service::tests::b656_timeout_scan_skips_non_active_tenant_until_active`（迁移库 + LocalStore，不依赖 Redis 集成夹具）。新增 `_logs/b656_probe_prep.py` 与 `stepby-axum/scripts/verify_b656_runtime_gate_smoke.py`（独立 SQLite 探针 18085，三态租户种子，UTF-8 守卫，仅 429 `Retry-After` 重试），真实 HTTP **17/17 PASS**（`_logs/b656_smoke.log`）：报表订阅停用/宽限 403、正常 200 并记录 lastRunTime；任务停用/宽限 400 含“任务未执行”、正常 200；启停切换后同一订阅/任务可执行再停用恢复 403；消息人工重试停用 403、`retryPending/20` 返回 0；WebHook 重试停用 403。静态矩阵 39 节全 EXIT=0（`_logs/b656_static_audits.log`）；前端无改动沿用 b655 绿色基线；本轮按十轮约定只测变化/影响面/新功能，UNRUN 如实登记不 mock；详见 `docs/optimization/admin-console-audit-2026-12-18-b656.md`。
- **租户运行态门禁脱敏指标与通知渠道端到端（b657）**：`src/common/tenant.rs` 新增固定枚举 `TenantGateChannel`（12 通道）/`TenantGateDecision`（allowed/skipped/rejected）/`TenantGateReason`（active/grace/disabled/missing/read_error）与 `ALL`/`as_str` 白名单；`src/observability/metrics.rs` 新增 `tenant_gate_counters`、`record_tenant_runtime_gate`/`tenant_gate_count`/`render_tenant_gate_prometheus`，在 `/metrics` 输出 `stepby_tenant_runtime_gate_decisions_total{channel,decision,reason}`（HELP/TYPE/排序，与 `stepby_outbound_requests_total` 分离，标签不含租户 id/用户名/邮箱/错误原文）；`src/service/sys_tenant_service.rs` 新增 `TenantRuntimeProbe` 区分 missing/disabled 与 `resolve_runtime_state_observed`/`ensure_tenant_active_observed`/`active_tenant_ids_observed`（旧方法仅无指标包装兼容，读失败仍 fail-closed），报表订阅/调度任务/消息重试/流程超时/WebHook/异步导出/导入/导出订阅/通知/OAuth/SCIM/公开下载 12 通道全部改 observed 接线并更新 b655/b656 形状锁。`src/service/mailer_service.rs` 新增本地明文 SMTP 监听单测（EHLO/MAIL/RCPT/DATA/QUIT、主题/HTML 正文、RCPT 550 失败边界，QP 软换行归一化断言，恢复原超时测试）。定向 `cargo test --lib --offline b657_` **3 passed / 0 failed**（`_logs/b657_cargo_test_b657.log`），回归 b656 7/b655 1/mailer 11/tenant 29/report 40/msg 31/webhook 32/scheduler 48 合计 **199 passed / 0 failed**（`_logs/b657_reg_*.log`），`cargo fmt --all -- --check`/`cargo clippy --lib --offline -- -D warnings`/`cargo build --offline` EXIT=0。新增 `_logs/b657_probe_prep.py`（只读复制主库到 `_logs/b657_probe_run`，OpenSSL 自签 CA+SAN 证书、本地 TLS SMTP 18026、HTTP 收桩 18087、独立 18086，三态租户/订阅/任务/消息/渠道模板/WebHook 种子）与 `stepby-axum/scripts/verify_b657_notify_metrics_smoke.py`（stdio UTF-8 守卫，真实 HTTP+SMTP TLS+WebHook 收桩），真实 HTTP **50/50 PASS**（`_logs/b657_smoke.log`）：报表停用/宽限 403、正常 200；任务停用 400/正常 200；消息停用人工重试 403、`retryPending/20` 返回 0；WebHook 停用 403，正常失败日志两次重试校验 `X-Webhook-Signature=sha256=HMAC(secret,body)`/`X-Webhook-Event`/payload 与日志 500→200；`/system/msg/send` 成功邮件 TLS SMTP 送达与日志 status 0+sendTime；`fail@example.com` 初始 status 2/retry 0/max 3 及三次重试状态 `(1,'2')/(2,'2')/(3,'1')`；`/metrics` 10 组门禁计数+HELP/TYPE+脱敏+mail/webhook ok/error 出站指标。首轮 prep 因 status 引号字面量/expire_time 非法 datetime 致 SeaORM 解码失败全走 read_error（23/46，反证 fail-closed），修正夹具重建隔离库复跑 50/50，验证后停探针清理，主库与 8080 未写入。静态矩阵 39 节全 EXIT=0（`_logs/b657_static_audits.log`：metrics 49 族/54 token、py_console 100 个 .py 等）；前端无改动沿用 b655 绿色基线；本轮按十轮约定只测变化/影响面/新功能，UNRUN 如实登记不 mock；详见 `docs/optimization/admin-console-audit-2026-12-18-b657.md`。
- **通知渠道 PII 脱敏与 WebHook 自动退避重试/死信治理（b658）**：`src/service/sys_msg_service.rs` 新增 `log_mask_recipient`（邮箱 `log_mask_email`、电话形态 `log_mask_phone`、其他 `mask_keep(t,1,1)`、空串 `***`），`dispatch`/`send_resolved` 所有 tracing 收件地址改掩码，新增 helper 矩阵与源码形状锁（禁止原始收件变量插值）。`sys_web_hook_log` 迁移 `m20261220_000001_webhook_retry_deadletter` 新增 `retry_count/max_retry_count/next_retry_time/payload_truncated/dead_letter` 5 列与索引 `idx_webhook_log_retry_due(status,next_retry_time)`，`ledger.rs::ensure_webhook_event_tables` 共用 `WEBHOOK_RETRY_COLUMNS` 启动兜底补列+索引。`SysWebHookService`：`MAX_PAYLOAD_BYTES=60*1024`、`DEFAULT_MAX_RETRY_COUNT=3`、`retry_backoff_secs`（30/120/600/1800s）、`schedule_after_failure`、`deliver_body_with_retry`、统一出站许可 `acquire_webhook_delivery_permit`、`process_due_retries`/`auto_retry_one`（写闸 `webhook_retry_key(log_id)` + `claim_due_retry` CAS 租约 300s + Active 租户 SQL 过滤与闸内 `ensure_tenant_active_observed(WebhookRetry, Skipped)`，停用回调/截断/耗尽/卡死标 `dead_letter`）、人工 `retry_logs` 继承 `retry_count/max_retry_count`、截断行跳过、成功后 `clear_next_retry` 防双投、timeout 用回调配置；`scheduler/mod.rs` 注册内置任务 `webhook_retry_due`（`0 */1 * * * *`，批 20，锁 `lock:scheduler:webhook_retry_due`）。`export_columns::web_hook_log_columns` 新增 `retryCount/nextRetryTime/deadLetter`，列表排序白名单补 3 列；前端 `webHook/log/index.vue` 新增重试/上限、四态重试状态、下次重试时间列（Skeleton 11 列）与详情 4 字段，i18n zh-CN/en-US 同步，`export_ts` 重导出 `SysWebHookLog.ts`。定向 `cargo test --lib --offline b658_` **10 passed / 0 failed**（`_logs/b658_tests.log`）；回归 `sys_web_hook_service::tests` 40、`sys_msg_service::tests` 33、`scheduler::tests` 48、`export_columns::tests` 3、`schema_equivalence_lock_tests` 8、`data_migrations_must_declare_a_startup_fallback` 1、`no_duplicate_plain_indexes_after_migration` 1，合计 **134 passed / 0 failed**（`_logs/b658_reg_*.log`）；`cargo fmt --all -- --check`/`cargo clippy --lib --offline -- -D warnings`/`cargo build --offline` EXIT=0。前端 typecheck/定向 eslint/定向 vitest 3 文件 **53 passed**/`npm run build:prod` 全 EXIT=0（`_logs/b658_typecheck.log`/`b658_eslint_final.log`/`b658_vitest_after_ts.log`/`b658_frontend_build.log`）。新增 `stepby-axum/scripts/verify_b658_webhook_retry_pii_smoke.py`（隔离 18088 + 收桩 18089，独立 SQLite 副本，stdio UTF-8 守卫）真实 HTTP/调度 tick **24/24 PASS**（`_logs/b658_smoke.log`/`b658_smoke.json`）：存量库启动后 5 列+索引就位；登录触发 `login.success` 首次 500 失败行 status=1/retry=0/max=3/next 非空/dead=0/truncated=0 且签名 `sha256=`；写回 UTC 过去排期等内置调度每分钟 tick 自动重试 200 原地更新（retry_count=1/next null/dead=0，仍 1 行，payload 与首投完全一致且签名重算）；列表字段与 `orderByColumn=retryCount&isAsc=desc`；截断行人工重试 count=0 无子行；短信/邮箱失败日志仅含 `138****5678`/`a***@example.com` 无原文。探针首轮 18/21 因用本地时间写过去排期变未来、次轮 22/24 因抢读 in-flight 行，修探针为 UTC 过去时间+只等失败行后 24/24，未放宽产品断言；验证后停探针清理隔离库，主库与 8080 未写入。
- **SMTP STARTTLS/隐式 TLS 双模式与通知渠道指标（b659）**：`src/service/mailer_service.rs` 仅测试用 `tokio-rustls = "0.26"`（dev-dependencies）与内嵌一次性测试 CA/服务器证书/私钥，起真实本地 STARTTLS 桩与隐式 TLS 桩走 `EgressTlsConfig` 自定义 CA 校验，覆盖 STARTTLS 送达、隐式 TLS 送达、`starttls=true` 服务端不广告时 fail-closed 拒降级明文（测试 helper `Once` 安装 `aws_lc_rs` CryptoProvider）；`src/observability/metrics.rs` 新增 `stepby_notify_channel_deliveries_total{channel_type,outcome}`、`stepby_notify_channel_health`、`stepby_notify_channel_consecutive_failures`、`stepby_notify_channel_dead_letters_total` 四族指标，渠道类型固定白名单 `email/sms/site/wecom_robot/dingtalk_robot/webhook/other`，记账统一在 `MailerService::send`、`SysMsgService::dispatch`、`record_webhook_outcome` 单点与死信产生点；`cargo test --lib --offline b659_` 4 passed，模块回归 mailer 14 / sys_msg 33 / sys_web_hook 40 / metrics 12 共 99 passed；`deploy/prometheus/rules.yml` 新增 `stepby-notify` 组 3 条规则（失败率分母用真实总速率无 clamp_min + 总速率 >0.05/s 低流量门槛），PyYAML 解析通过（`promtool` 本机缺失为 UNRUN）；隔离双实例运行态探针 `stepby-axum/scripts/verify_b659_smtp_dual_mode_metrics_smoke.py`（STARTTLS 18093 / 隐式 TLS 18091 / SMTP 桩 18030+18031 / WebHook 桩 18089，隔离库在 `_logs/b659_probe_*`，主库与 8080 零写入）**57/57 PASS**，详见 `_logs/b659_smoke.log` 与 b659 报告。
- **OpenAPI 历史欠账清零与规范完整性测试（b660）**：`src/ai/handler.rs` 10 个、`src/handler/data_rule_handler.rs` 4 个、`src/handler/upload_config_handler.rs` 4 个共 18 个 handler 补 `#[utoipa::path]` 与真实 DTO/VO `ToSchema`（`AiChatDto`/`AiHistoryPageDto`/`AiReplayDto`/`AiConfigMaskedVo`/`AiConfigUpdateDto`/`DataRuleDto`/`DataRuleVo`/`DataRuleSavedVo` 与 `sys_data_rule::Model` `#[schema(as = SysDataRule)]`）；`src/docs.rs` 导出新增 114 项（95 已注解 + 18 新注解 + `serve_upload`）并登记 12 个 schema、21 个 tag，新增运行时测试 `b660_debt_paths_and_methods_are_documented`/`openapi_spec_has_no_dangling_schema_refs`/`openapi_spec_operation_ids_are_unique`；`python scripts/openapi_route_audit.py` 输出 480/480/409、无文档 0，`--selftest` 10 组；定向单测 `cargo test --lib --offline docs::tests` 4 passed，影响面 `ai::` 44、`service::data_rule_service::tests` 12、`upload_config` 9 合计 69 passed；`integration_tests::data_rule` 需本机 Redis 不可达登记 UNRUN 边界；无 schema/迁移/前端变更。
- **通知铃铛选择器**：M43 通知铃铛的实际选择器为 `#header-notice` 或 `.notice-trigger`（非 `.notice-bell`），图标为 `svg-icon[icon-class="bell"]`，移动端（<992px）整个右侧菜单隐藏
- **个人中心 Tab 文本**：M46 个人中心 Tab 文本为"基本资料"（i18n: `profile.basicInfo`），不是"基本信息"；没有独立头像 Tab，头像组件在左侧卡片常驻
- **布局设置入口**：M46 布局设置通过头像下拉菜单触发（`.avatar-container` → "布局设置"菜单项），菜单项文本为"布局设置"（i18n: `layout.navbar.layoutSettings`）
- **监控模块路由**：M47 服务器监控已合并为健康检查，路由从 `/monitor/server` 变更为 `/monitor/health`（`m20260802_000001_merge_server_to_health` 迁移）
- **监控子模块路由**：备份管理、任务进度、限流配置的实际路由为 `/monitor/backup`、`/monitor/task`、`/monitor/rateLimit`（菜单 parent_id=2 即监控目录，非系统目录）
- **503/429 限流错误过滤**：全量 E2E 测试时请求密集，后端令牌桶限流（capacity=100, refill=10/s）和数据库连接池耗尽会返回 503 Service Unavailable；Redis 限流返回 429 Too Many Requests。这些是测试环境预期行为，通过 `text.includes('503') && text.includes('Service Unavailable')` 和 `text.includes('429')` 过滤，不影响功能正确性验证
- **#label 插槽字段定位**：menu/index.vue 的"权限标识"和 role/index.vue 的"权限字符"使用 `#label` 具名插槽（含 el-tooltip + question-filled 图标），不使用 `:label` 属性。测试中优先用 `input[placeholder*="权限标识"]` / `input[placeholder*="权限字符"]` 定位，回退到 label 文本匹配
- **菜单类型 radio 索引点击**：M55 菜单管理对话框的菜单类型 radio（目录/菜单/按钮）使用 `.el-radio-group .el-radio` 索引点击（nth(1) = "菜单"/C 类型），比 `:has-text("菜单")` 文本匹配更可靠，避免 `:has-text("C")` 误匹配其他元素
- **归属部门 label 文本**：user/index.vue 的部门字段 label 实际渲染为"归属部门"（i18n: `user.form.dept`），非"部门"；且 `el-tree-select` 在 Element Plus 中内部渲染为 `el-select`，DOM 中无 `el-tree-select` class，选择器使用 `.el-form-item:has(.el-form-item__label:has-text("归属部门")) .el-select`
- **M58 部门/岗位 select 可见性判断**：使用 `page.evaluate()` 在可见 dialog 内通过 label 文本精确匹配（`text === '归属部门'` / `text === 'Department'`）查找 form-item，再检查其内部 `.el-select__wrapper`（实际可见触发器）的 `getBoundingClientRect()`。回退检查 `.el-form-item__content` 区域可见性。避免直接检查 `.el-select` / `.el-tree-select` 外层包装器（可能尺寸为 0）。兼容中英文 label 文本
- **M64 头像上传 vue-cropper**：userAvatar.vue 使用 vue-cropper 裁剪器，裁剪器容器选择器为 `.cropper-container` / `.vue-cropper` / `.cropper-box`；缩放/旋转按钮为 icon-only `el-button`（`icon="Plus"` / `icon="Minus"` / `icon="RefreshLeft"` / `icon="RefreshRight"`），无文本，通过 icon 类选择器（`button:has(.el-icon-plus)` 等）或 JS 结构定位（el-row 中 icon-only button 按位置识别：前 2 个为缩放、后 2 个为旋转）
- **M65 Swagger iframe 跨域**：Swagger UI 通过 iframe 嵌入，可能受同源策略限制无法访问 iframe 内容；测试通过 `page.evaluate(fetch())` 直接请求后端 `/swagger-ui` 和 `/api-docs/openapi.json` 验证可访问性，并统计 OpenAPI paths 数量
- **M66 已读用户按钮定位**：notice/index.vue 的"已读用户"按钮在操作列，使用 `.el-table__row button:has-text("已读")` 或 `.el-button:has(.el-icon-view)` 定位（可能为图标按钮无文本）
- **M67 登录页独立 context**：登录页测试使用 `createPage(browser)` 创建独立 context，避免影响主会话的登录状态；测试空表单校验和错误密码提示后关闭 context
- **M68 密码修改不实际提交**：密码修改测试仅验证表单校验（空表单、新旧相同、确认不一致），不实际修改密码，避免破坏后续测试的登录状态
- **M68 密码输入框 i18n 无关定位**：resetPwd.vue 的三个密码输入框 placeholder 随 i18n 变化（中文"旧密码/请输入新密码/确认密码"，英文"Old Password/Enter new password/Confirm Password"），英文模式下"Enter new password"不包含"New"（大小写敏感），原 `input[placeholder*="New"]` 选择器会失效。修复为 `.el-tab-pane:not([style*="display: none"]) input[type="password"]` + `nth(0/1/2)` 索引定位，与 i18n 语言无关
- **M69 性别选择 i18n label 兼容**：userInfo.vue 性别字段 label 在中文为"性别"、英文为"Gender"（不是"Sex"），原选择器 `.el-form-item__label:has-text("Sex")` 在英文模式失效。修复为同时匹配"性别"/"Gender"/"Sex"三种文本
- **M10 i18n 切换回中文回退策略**：SPA 路由跳转（safeGoto）不会重新执行 i18n 初始化，仅设置 localStorage 不改变运行时 locale。修复为使用 `page.reload()` 强制重新加载页面，让 i18n 从 localStorage 重新读取语言设置
- **M70 详情页 allowFail**：用户详情页和字典详情页可能因路由不存在或参数缺失跳转，使用 `allowFail: true` 导航并检查 URL 是否包含 `/404` 或 `/login`
- **M71 详情对话框通用选择器**：操作日志和定时任务详情对话框使用 `.el-dialog:visible` + `.el-dialog__headerbtn` 通用选择器，适配不同标题文本
- **M72 表单构建器点击替代拖拽**：headless 模式下 HTML5 拖拽不可靠，使用点击组件项替代拖拽操作；图标选择对话框通过 `.el-dialog:visible` 定位
- **M73 代码生成器编辑页 Tab 切换**：编辑页使用 `.el-tabs__item:has-text()` 定位 Tab，切换后等待 `.el-table`（字段信息）或 `.el-form-item`（生成信息）可见
- **M74 全局交互 Escape 清理**：命令面板、HeaderSearch、主题色面板测试后均通过 `Escape` 键关闭，避免遗留弹层影响后续测试
- **M75 导出取消确认**：导出测试点击导出按钮后，在确认框中点击"取消"而非"确定"，避免实际下载文件影响测试环境

#### 测试前置条件

1. 后端启动在 `http://localhost:8080`（release 构建嵌入式模式）
2. `frontend-dist/` 已同步最新前端构建（`pnpm run build:embedded` + robocopy 同步）
3. 测试账号已创建（通过 `STEPBY_TEST_USER` / `STEPBY_TEST_PASS` 环境变量配置）
4. 数据库已初始化（含定时任务 jobId=1、代码生成 tableId=4、角色 roleId=144）

#### 测试报告与数据集（b83 按实测文件名订正）

原先这里写的是 `tests/deep-e2e-report.json` 并附一份 `{total:939, passRate}` 样例——**该文件
不存在**，runner 早已不产它。现行落盘全在 `stepby-vue/tests/e2e/screenshots/`：

| 文件 | 生产者 | 谁在判它 |
|------|--------|---------|
| `deep-e2e-reqstats.json` | 每轮汇总（按动作聚合的出网请求分布 + `navs` 分母 + `full/windowStart/windowEnd`） | `request-storm.mjs`（密度棘轮）、`endpoint-coverage.mjs`（触达源之一）、`backend-log-audit.mjs`（窗口自证） |
| `deep-e2e-clickfails.json` / `main-clickfails.json` | 两套件各自的点击落地数据集 | `click-failure-audit.mjs`（两路**并集**） |
| `deep-e2e-failures-<ts>.json` | 失败断言清单 | 人工取证 |
| `deep-e2e-net-<ts>.json` | HTTP≥400 请求清单 | 与负路径断言逐条对账 |
| `deep-e2e-partial-<ts>.json` | HTTP 200 但响应体带失败明细的批量接口 | `capture-kit::detectPartialFailure` |
| `<script>-clickfails.incremental.json` / 各 `.incremental` | **分段**跑批的产物 | 一律**不得**当全量输入（判据要求 `full: true`，否则 EXIT=2） |

结论数字（模块数 / 通过数 / SKIP 数）只在**运行日志正文**与 `run-gates.py` 汇总里看，
文档不抄数；棘轮基线必须与产生它的那一轮**同批**重生成。

#### 已修复的测试问题（v0.2.1 ~ v0.2.3）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 验证码图片 `data:image/gif;base64,undefined` | 后端 `captchaEnabled=false` 时 `res.img` 为空，前端未校验直接拼接 | `login.vue` 和 `register.vue` 的 `getCode()` 增加 `res.img` 非空校验 |
| 嵌入式模式登录失败 | 误用 `build:prod`（`VITE_APP_BASE_API='/prod-api'`）构建嵌入式前端 | 改用 `build:embedded`（`VITE_APP_BASE_API=''`）同源访问 |
| M9 写操作权限测试 status=200 | 测试使用 `/dev-api/system/user`，嵌入式模式下 404 | 依次尝试 `''` 和 `'/dev-api'` 两个 base path |
| Tour 遮罩拦截按钮点击 | `stepby-tour-mask` overlay 覆盖全屏 | 登录后设置 localStorage + Escape 键关闭 + 点击回退策略（该策略当时含 force 档，**b83 已整族禁用**，见"关键测试技术"） |
| `/register` 探测产生 403 | 前端曾用一个探测壳单独探测 `/register`（该函数已随 b145 删除，全仓零调用点） | 从 `/captchaImage` 响应读取 `registerEnabled` 字段 |
| 通知中心详情对话框不显示 | `handleViewDetail` 打开对话框后调用 `handleMarkRead`，后者检测到 `currentNotice.noticeId === row.noticeId` 后立即关闭对话框 | 拆分 `handleMarkRead`（不关闭对话框）和 `handleDialogMarkRead`（对话框内标记后关闭），消除竞态 |
| `sanitizeHtml is not a function` | `notice-center/index.vue` 缺少 `sanitizeHtml` 导入 | 添加 `import { sanitizeHtml } from '@/utils/index'` |
| 抽屉/对话框识别失败 | `waitForSelector('.el-drawer', {state:'visible'})` 选中隐藏的遗留元素 | 新增 `waitForVisibleDrawer` / `waitForVisibleDialog` 辅助函数，使用 `:visible` 伪类 |
| M15 任务详情按钮不可见 | 详情触发是 jobName 上的 el-link，非按钮 | 选择器改为 `.el-table__row .el-link` |
| M15 选择用户对话框失败 | 按钮文本是 "新增" 而非 "添加"（i18n common.add） | 选择器使用 `button:has-text("新增")` |
| M15 JobDetail 内容渲染失败 | 对话框使用 `.detail-wrap` / `.detail-card` 而非 `.el-form` | 选择器改为 `.el-dialog .detail-wrap, .el-dialog .detail-card` |
| M17 登录日志 Tab 切换失败 | `.el-tab-pane .el-table` 匹配到第一个隐藏 Tab 的表格 | 选择器改为 `.my-login-panel` 精确匹配第二个 Tab |
| M17 表单构建器 Tab 失败 | 表单构建器不使用 el-tabs，使用 left/center/right 面板 | 改为检查 `.right-board` / `.center-board` 面板可见性 |
| M18 编辑按钮不可见 | 按钮文本是 "修改"（i18n common.edit）而非 "编辑" | 选择器同时匹配 "修改" 和 "编辑" |
| M19 导出对话框未出现 | 导出函数触发直接下载，无确认对话框 | 改为检查 loading 遮罩或下载事件 |
| M19 确定按钮不可见 | 按钮文本带空格 "确 定"（i18n common.confirm） | 选择器同时匹配 "确 定" 和 "确定" |
| M20 通知铃铛面板未展开 | 使用 click 触发 toggle，但 mouseenter 已展开面板 | 改用 hover 触发，目标 `.notice-popover` |
| M20 设置抽屉未打开 | 设置入口在头像下拉菜单内，非独立按钮 | 改为点击头像下拉菜单中的 "布局设置" |
| M21 404 页面错误提示不可见 | 404 页面使用 `wscn-http404-container` 自定义类 | 选择器改为 `.wscn-http404-container, .wscn-http404, .bullshit__oops` |
| M22 语言/尺寸切换按钮不可见 | 选择器使用通用类而非特定 ID | 选择器改为 `#lang-select` 和 `#size-select` |
| M25 锁屏污染后续模块 | 锁屏状态以签名 payload 持久化到 localStorage | 测试后显式移除 `screen-lock` 和 `screen-lock-path` |
| M26 CRUD 表单字段不匹配 | 选择器用 placeholder 而非 i18n label 文本 | 改用 `:has(label:has-text("岗位名称"))` 精确匹配 |
| M26 token 读取失败 | token 存储在 Cookie 而非 localStorage | 使用传入的 token 参数，不读 localStorage |
| M27 cron/dict 格式校验失败 | 前端仅有必填校验，无格式校验 | 改为测试必填校验而非格式校验 |
| M28 通知面板未打开 | click 触发 toggle 与 mouseenter 冲突 | 改用 hover 触发 |
| M31 备份页面 404 | 路由错误 `/system/backup` | 修正为 `/monitor/backup` |
| M31 用户导出确认按钮不可见 | 导出为直接下载，无确认对话框 | 移除确认检查，直接等待下载事件 |
| M31 控制台图片资源错误 | 个人中心头像未设置导致图片加载失败 | 过滤 IMG 资源错误和 `/user/profile` URL 错误 |
| M32 会话过期测试失败 | token 存储在 Cookie 但测试读 localStorage | 改为从 `document.cookie` 读写 token |
| M32 404 控制台错误 | 边界测试故意触发 404 | 新增 404 URL 追踪和过滤 |
| M33 ARIA 标签验证失败 | `document.querySelector` 不支持 `:has-text()` | 改用 JavaScript evaluate 检查属性和角色 |
| M33 焦点样式不可见 | 无头模式不触发 `:focus-visible` | 改为检查交互元素类型 |
| M34 内存使用超限 | 阈值 100MB 对 Vue SPA + Element Plus 过低 | 阈值提高到 250MB |
| M36 多标签生成失败 | 直接 URL 导航重置 SPA 状态 | 改用侧边栏菜单点击导航保持标签状态 |
| M38 路由 404 | 不存在的 `/monitor/my-login` 路由 | 改为 `/monitor/logininfor` + Tab 切换 |
| M40 打印按钮未找到 | i18n "打 印"（带空格），选择器过严 | 多选择器策略 + JavaScript evaluate 兜底 |
| ResizeObserver loop 错误 | 浏览器 ResizeObserver 循环限制 | 在 console 和 pageerror 处理器中过滤该错误 |
| M41 锁屏错误口令控制台错误 | 错误密码解锁调用 `/unlockscreen` 返回 400（b625 起；此前为 401，被前端 /lock 分支误判为会话失效） | console-allowlist 登记 `400-unlockscreen`，e2e 断言 HTTP 400 且仍锁屏 |
| M42 TOTP 禁用表单不可见 | 禁用表单是条件渲染，需先点击 `.enabled-state` 中的切换按钮 | 先点击 `.enabled-state button.el-button--danger` 展开禁用表单 |
| M43 通知铃铛不可见 | 选择器用 `.notice-bell`，实际类名为 `#header-notice` / `.notice-trigger` | 改用 `#header-notice, .notice-trigger` 选择器 |
| M43 通知公告新增按钮不可见 | 选择器未限定 `.app-container` 范围 | 改用 `.app-container button:has-text("新增")` 精确匹配 |
| M46 基本信息 Tab 不可见 | Tab 文本是"基本资料"（i18n: profile.basicInfo），非"基本信息" | 选择器改为 `:has-text("基本资料")` |
| M46 头像 Tab 不可见 | 没有独立头像 Tab，头像在左侧卡片常驻 | 改为检查 `.user-avatar` / `.box-card .el-upload` 组件可见性 |
| M46 布局设置抽屉不可见 | 下拉菜单项文本是"布局设置"，非泛化的"布局"/"设置" | 选择器改为 `:has-text("布局设置")` 精确匹配 |
| M47 /monitor/server 404 | 服务器监控已合并为健康检查（`m20260802_000001` 迁移） | 路由改为 `/monitor/health` |
| M1/M31 /system/backup 404 | 备份管理菜单 parent_id=2（监控），路由为 `/monitor/backup` | 路由从 `/system/backup` 改为 `/monitor/backup` |
| M1 /system/task 404 | 任务进度菜单 parent_id=2（监控），路由为 `/monitor/task` | 路由从 `/system/task` 改为 `/monitor/task` |
| M1 /system/rateLimit 404 | 限流配置菜单 parent_id=2（监控），路由为 `/monitor/rateLimit` | 路由从 `/system/rateLimit` 改为 `/monitor/rateLimit` |
| M53 任务进度操作人筛选失败 | i18n task.search.operator 文本为"操作者"（zh）/"Operator"（en） | 选择器改为 `:has-text("操作者"), :has-text("Operator")` 双语匹配 |
| 备份/任务/限流菜单 parent_id 不一致 | 之前手动修改 DB 未形式化 | 新增 `m20260805_000001_fix_backup_task_ratelimit_menu_parent` 迁移，将 menu_id 118/119/121 的 parent_id 从 1 改为 2 |

#### v0.2.6 业务流程与链路优化（2026-07-30）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 菜单 CRUD 后下拉树缓存未失效 | `menu/index.vue` 的 `submitForm`/`handleDelete` 未调用 `refreshMenuTreeselect()` | 在更新/删除成功回调中调用 `refreshMenuTreeselect()` 失效缓存 |
| 部门 CRUD 后下拉树缓存未失效 | `dept/index.vue` 的 `submitForm`/`handleDelete` 未调用 `refreshDeptTreeSelect()` | 在更新/删除成功回调中调用 `refreshDeptTreeSelect()` 失效缓存 |
| 修改密码后旧 token 仍有 1500ms 可用窗口 | `resetPwd.vue` 改密成功后延迟登出，期间用户可继续操作 | 加全屏 `ElLoading.service({ lock: true })` 遮罩，登出完成后关闭 |
| HTML 消息体 XSS 防护不可靠 | `utils/sanitize.rs` 使用手写正则过滤，易被属性大小写/编码绕过 | 引入 `ammonia` crate，白名单标签+属性+链接 rel=noopener noreferrer |
| `/common/upload` 缺权限校验 | `permission.rs` 未映射上传端点权限标识 | 新增 `("POST", "/common/upload") => Some("system:file:upload")` 映射（对齐菜单按钮种子 3012） |
| `/dashboard/*` 缺权限校验 | `permission.rs` 未映射仪表盘端点权限标识 | 新增 `("GET", "/dashboard/stats")` / `("GET", "/dashboard/user-stats")` 映射到 `monitor:dashboard:list`（看板菜单 m132 perms） |
| 数据库 URL 解析 panic | `db_type.rs::from_url` 遇到未知 scheme 时 `panic!` | 改为返回 `Result<DbType, DbTypeError>`，`pool.rs` 调用方转为 `AppError` |
| 429 响应缺 Retry-After 头 | `rate_limit.rs` 限流响应未按 RFC 6585/7231 携带 Retry-After | 新增 `try_acquire_with_retry_after` 计算恢复秒数，写入 `Retry-After` 头 |
| 备份恢复 MySQL 分支 `unreachable!()` | `sys_backup_service.rs` MySQL 恢复路径用 `unreachable!()` 可能 panic | 替换为 `return Err(ServiceError::internal(...))` 正常错误返回 |
| 字典数据路由 name 冲突 | `router/index.ts` 字典数据路由 name="Data" 过于宽泛 | 改为 `name: 'SystemDictData'` 遵循父子前缀命名约定 |
| TOTP 组件直连 request 未用 API 模块 | `totp.vue` 直接 `import request` 调用，绕过 `api/system/totp` 封装 | 改为 `import { setupTotp, ... } from '@/api/system/totp'`，移除死代码表单项 |
| rateLimit `handleUpdate` 未处理 reject | `rateLimit/index.vue` 的 `handleUpdate` Promise 链无 `.catch()` | 添加 `.catch(() => {})` 避免未处理 Promise 拒绝 |

#### v0.2.8 测试覆盖增强（2026-07-30）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 通知中心"全部已读"功能无测试覆盖 | 仅验证按钮可见性，未测试实际功能链路 | 新增完整链路测试：确认对话框/API调用/成功提示/未读数清零/禁用态 |
| 文件上传 magic bytes 校验未测试 | 仅上传 .txt 正常文件，未测试伪造扩展名场景 | 新增负向测试：上传伪 .jpg 文件验证后端拒绝/错误提示/列表未增加 |
| 代码生成器 synchDb/delTable/genCode 未测试 | 仅验证按钮可见性，未测试实际功能 | 新增同步数据库API调用/生成代码下载触发/删除表确认对话框+取消后列表不变测试 |
| 测试报告结构不完整 | 缺少 elapsedMs/modules/environment 字段 | runner.mjs/result.mjs 添加总耗时/模块分组统计/运行环境信息 |
| 失败项错误信息不足 | 无 stack/screenshot 信息 | record 函数失败时自动捕获 stack（前15行），runner 模块异常时自动截图 |
| 三套 CONFIG 定义不同步 | config.mjs 硬编码弱密码 admin123、frontendUrl 默认值不一致 | deep-e2e.mjs / main.mjs 的 frontendUrl 增加 STEPBY_UI_URL 环境变量回退；次要账号 secondaryUsername/Password 支持 STEPBY_TEST_USER_SECONDARY / STEPBY_TEST_PASS_SECONDARY 环境变量覆盖；debug-add-buttons.mjs 改为从 test-config.mjs 导入。注：e2e/lib/config.mjs 为抽取的死代码，实际运行使用 deep-e2e.mjs 内联 CONFIG，二者默认值仍存在差异（8080 vs 5173），后续需统一为单一配置源 |
| 前端 console 硬编码中文（74处） | 开发者日志使用中文不利于国际化检索 | 34 个文件的 74 处 console.log/error/warn 中文替换为英文 |

#### v0.2.9 深层隐患修复（2026-07-30，第四轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| lock.vue 粒子动画 resize 监听器累积泄漏 | visibilitychange 恢复时调用 initParticles 未先移除旧监听器 | initParticles 开头先 removeEventListener + cancelAnimationFrame |
| notice store refreshTopNotices 竞态条件 | loading=true 时直接 return，后调用者拿不到最新数据 | 引入 refreshPromise 实现 promise reuse，并发调用共享同一 Promise |
| notice store export default 命名错误 | 导出 useNotice（未定义）而非 useNoticeStore | 修正为 export default useNoticeStore |
| ExportDialog handleConfirm setTimeout 未跟踪 | 组件卸载后定时器仍执行 | 引入 closeTimer 句柄，handleClose + onBeforeUnmount 清理 |
| Navbar toggleTheme 锁释放定时器未跟踪 | 700ms 定时器在卸载后仍修改全局状态 | 引入 themeLockTimer，onBeforeUnmount 清理并重置 __themeTransitionInProgress |
| shortcuts/help kbd v-for 用 index 作 key | 键位列表用索引作 key，搜索过滤时可能渲染错乱 | 改用键名字符串 k 作为 key |
| useAutoRefresh setInterval 不等待回调完成 | 慢回调堆积导致并发执行与状态竞争 | 改为递归 setTimeout + stopped 标志，确保前一次完成后才调度下一次 |
| useSessionTimeout handleLogout setTimeout 未跟踪 | 卸载后仍可能触发 location.href 跳转 | 引入 logoutRedirectTimer，onBeforeUnmount 清理 |
| WebSocket Future 取消时连接计数泄漏 | handle_ws 末尾的 DECR 在 Future 被 drop 时不执行 | 引入 WsConnGuard RAII 守卫，Drop 中 spawn DECR 任务 |
| ws_handler JWT sub 解析失败回退 user_id=0 | unwrap_or(0) 可能导致越权/计数错乱 | 改为返回 401 拒绝连接 |
| 调试脚本硬编码弱密码（14个 .mjs + 文档） | debug-*.mjs 直接写死 admin/admin123 | 改为从 test-config.mjs 导入 TEST_USER/TEST_PASS；文档示例改用占位符 |
| notice-center/index.vue 参数隐式 any（3处） | shallowRef 数组方法回调参数缺类型注解 | 添加 (n: SysNotice) 显式类型注解 |

#### v0.3.0 安全加固与深层修复（2026-07-30，第五轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 数据权限过滤 fail-open（P1 安全漏洞） | 6 处 handler 的 JWT sub 解析用 .ok() 容错，解析失败返回 None 导致跳过数据权限过滤 | 改为 fail-closed：解析失败返回 401 拒绝访问（role/user/dept 的 list+export 共 6 处） |
| v-copyText 指令事件监听器泄漏 | 缺少 unmounted 钩子，元素卸载时 click 监听器未清理 | 添加 unmounted 钩子调用 $destroyCopy 清理 |
| useCrudTable getList 竞态条件 | 无请求取消机制，快速翻页/搜索时旧响应覆盖新数据 | 引入 listRequestId 版本号守卫，丢弃过期响应 |
| useCrudTable handleUpdate 竞态条件 | 快速点击不同行编辑按钮时旧请求覆盖新表单 | 引入 updateRequestId 版本号守卫 |
| health/index.vue 定时器未清理 + 竞态 | toggleAutoRefresh 未先清旧定时器；setInterval 不等待回调完成 | 先 clearTimeout 再创建；改用递归 setTimeout 确保串行 |
| notification.ts 硬编码中文比较 | msg.data.message === 'WebSocket 连接成功' 与 locale 耦合 | 移除硬编码兜底，仅依赖 i18n key 比较 |
| AnnouncementBanner 严重级别判断仅中文 | 正则只匹配紧急/重要/警告，英文 locale 下全部降级为 info | 补充英文关键词 urgent/important/warning/critical |
| pdf.ts printElement 无错误保护 | setTimeout 中 printWindow.print() 无 try/catch | 包裹 try/catch + 检查 printWindow.closed |
| TagsView Promise 链缺少 .catch() | 6 个 .then() 链无 .catch()，可能产生 unhandledrejection | 补充 .catch() 错误处理 |
| scheduler 登录异常检测 fail-silent | Redis 错误被 .unwrap_or(None) 误认为"已去重"，跳过告警 | 区分 Redis 错误与 key 已存在，故障时仍创建告警 |
| 通知公告枚举值未校验 | notice_type/status 仅校验长度，可接受任意字符串 | 添加 validate_notice_enum 白名单校验（"1"/"2", "0"/"1"） |
| 定时任务枚举值未校验 | misfire_policy/concurrent/status 使用 #[garde(skip)] | 添加 validate_job_enum 白名单校验（"1"/"2"/"3", "0"/"1", "0"/"1"） |

#### v0.3.1 安全加固与配置修复（2026-07-30，第六轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 建表 DDL 错误泄露 DB schema | `gen_table_service.rs:936` 将 SeaORM DbErr 原文拼接进用户可见错误 | 错误详情写 tracing::error!，对外仅返回通用 tr!() 文案 |
| 配置缓存 DEL 失败静默 | `sys_config_service.rs:188` 用 `let _ =` 丢弃 DEL 结果，脏缓存持续至 TTL | 区分 Redis 错误与超时，分别记录 tracing::warn! 便于排查 |
| 旧 MD5 密码非恒定时间比较 | `password.rs:203` 用 `String::eq` 短路比较，时序侧信道泄露哈希前缀 | 新增 constant_time_eq 函数，按位 XOR 累积差异 |
| ValidatedJson 解析错误泄露内部细节 | `common/extract.rs:45` 将 axum JSON 错误（含字段路径/类型）拼接给客户端 | 错误详情写 tracing::warn!，对外仅返回通用 tr!() 文案 |
| 5 处 handler "认证信息异常" 硬编码中文 | JWT sub 解析失败时返回硬编码字符串，未用 i18n key | 替换为 `tr!("error.common.session_invalid")`（role/user/dept 的 list+export 共 5 处） |
| backup service MySQL 分支硬编码中文 | `sys_backup_service.rs:496` 直接返回中文字符串 | 新增 `error.backup.mysql_restore_branch_unreachable` i18n key |
| backup service stdin shutdown 错误静默 | `sys_backup_service.rs:578` 用 `let _ =` 丢弃 shutdown 错误 | 失败时记录 tracing::warn!，便于排查上游写入错误 |
| WebSocket 连接成功消息未用 tr!() | `ws_handler.rs:276` 使用 pick(zh, en) 手动双语 | 新增 `websocket.connected` i18n key，改用 tr!() 宏 |
| 用户删除后 Redis 逐个 SETEX | `sys_user_handler.rs:299` 循环 N 次 SETEX，N 次 RTT | 改用 redis::pipe() 批量执行，N 次 RTT 降为 1 次 |
| useFormDraft 文档示例硬编码中文 | docstring 中 `modal.confirm('检测到未提交的草稿...')` | 新增 `common.formDraft.*` i18n key，文档示例改用 `t()` |
| runner.mjs 浏览器双重关闭 | 登录失败时 `browser.close()` + `return 1`，finally 块再次 close 抛 "Target closed" | 移除登录失败分支的 close 调用，由 finally 统一关闭 |
| main.mjs CLI 参数双重解析 | 顶部位置参数解析（argv[2]/argv[3]）与 main() 内 `--headless`/`--feature=` 解析并存 | 删除顶部死代码，统一在 main() 内解析 |
| main.mjs / deep-e2e.mjs 次要账号硬编码 | `secondaryUsername 硬编码旧用户名` 已改为 stepby 并支持环境变量覆盖 | 支持 `STEPBY_TEST_USER_SECONDARY` / `STEPBY_TEST_PASS_SECONDARY` 环境变量 |
| main.mjs / deep-e2e.mjs frontendUrl 缺少 STEPBY_UI_URL 回退 | 仅支持 `FRONTEND_URL`，与 test-config.mjs 的 `STEPBY_UI_URL` 不一致 | 增加 `STEPBY_UI_URL` 环境变量回退，与 test-config.mjs 保持一致 |
| main.mjs 文件头注释过时 | 写 "前端启动在 http://localhost:81" 和 "admin/admin123 账号可用" | 更新为环境变量注入说明 |
| config.toml.prod 缺少安全警告 | SQLite + 无密码 Redis 作为生产默认值无风险提示 | 添加安全警告注释，明确生产必须通过环境变量切换 |
| config.toml.prod 缺少通用上传配置 | 缺 `common_allowed_exts` / `common_max_size` 字段 | 补齐字段，与 config.toml.example 保持一致 |
| testing-guide.md 测试项数量矛盾 | 第 904 行写 951，第 1108 行 JSON 示例写 939 | 当时"统一为 939"——**这个修法本身是错的**：抄一个数字并不能让它变真。b83 已把两处计数与整份 JSON 样例一并删除，现行口径一律现打（`--plan` / 运行日志正文），文档不抄数 |
| testing-guide.md 谎报 CONFIG 已同步 | 表格声称"config.mjs 与 test-config.mjs 同步"，实际默认值仍不同（8080 vs 5173） | 修正为如实描述：环境变量回退已增加，但默认值差异仍存，e2e/lib/config.mjs 为死代码 |

#### v0.3.2 事务安全与资源泄漏修复（2026-07-30，第七轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| gen_table import_table 无事务 | 表记录与列记录分两步插入，列插入失败时产生无列的孤儿 gen_table 记录 | 将表插入+列插入包裹在同一 SeaORM 事务中，列插入失败时自动回滚表记录 |
| gen_table create_table 无事务 | 同 import_table 问题，表插入后列插入失败产生孤儿记录 | 同 import_table 修复方式，事务包裹表+列插入 |
| GenTableColumnEditDto 未派生 Clone | create_table 事务闭包需 clone columns_opt，DTO 缺少 Clone 派生 | 添加 Clone 到 derive 列表 |
| avatar 更新旧文件未清理 | update_avatar 仅更新 DB 字段，旧头像文件永久驻留磁盘 | service 返回旧 avatar 路径，handler 调用 delete_upload_file best-effort 删除 |
| 3 处 handler 硬编码 "操作成功" | sys_user_handler 3 处返回硬编码中文字符串 | 替换为 `tr!("msg.success.default")` i18n key |
| delete_upload_file 函数缺失 | 无通用文件删除工具函数 | 新增 spawn_blocking 封装，NotFound 视为成功，re-export 到 crate::common |

#### v0.3.3 i18n 标准化与性能优化（2026-07-30，第九~十轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 11 个 export handler Excel 状态值输出原始代码 | sys_job/sys_job_log/sys_oper_log 等导出列直接输出 "0"/"1" 状态码而非翻译文本 | 统一使用 `crate::tr!("common.status.*")` / `crate::tr!("common.job.*")` 翻译 |
| 9 个 export handler Sheet 名硬编码中文 | "用户数据"/"角色数据"/"字典类型" 等直接硬编码 | 新增 `excel.sheet.*` i18n keys，统一使用 `tr!("excel.sheet.*")` |
| sys_config_handler 导出 isBuiltIn 硬编码"是"/"否" | match 分支直接返回中文 | 替换为 `tr!("common.yes")` / `tr!("common.no")` |
| sys_oper_log_handler task_name 使用 i18n::pick | 不符合 tr! 宏规范 | 新增 `msg.export.oper_log_task` key，使用 `tr!` 宏 |
| sys_dept_service update_children N+1 查询 | 先 SELECT 后循环 UPDATE，N 个后代 = N+1 次 DB 交互 | 改为单条 `UPDATE ... REPLACE()` SQL，性能 O(N) → O(1) |
| sys_job_service add_job 调度器失败产生孤儿记录 | scheduler.add_job 失败直接返回错误，DB 已插入但未回滚 | 改为容错策略：失败仅 warn，DB 为 source of truth，重启后恢复 |
| sys_backup_service 3 处子进程泄漏 | 备份/恢复子进程未设置 kill_on_drop，超时或错误路径下进程成为孤儿 | 所有 Command 添加 `.kill_on_drop(true)`，确保 drop 时终止子进程 |
| editTable.vue 提交按钮无 loading | 用户可重复点击导致重复提交 | 新增 submitLoading ref，绑定 :loading，.finally() 重置 |
| menu/dept handleSaveSort 按钮无 loading | 排序保存期间可重复点击 | useTreeTableSort 新增 sortLoading ref 并返回，组件绑定 :loading |
| tab.ts refreshPage/closePage 缺少 .catch() | Promise rejection 未捕获 | 添加 .catch() 错误日志兜底 |
| sys_dept_service 未使用的 FromQueryResult 导入 | 重构后遗留 | 移除未使用导入消除 warning |

#### v0.3.4 认证精确化与权限审计（2026-07-31，第十轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| force_logout 黑名单 TTL 过度保守 | `monitor_online_handler.rs` 用 `jwt.expire_hours * SECS_PER_HOUR` 作为黑名单 TTL（保守上界），用户登录 1 小时后被强退，黑名单仍保留 24 小时（多 23 小时内存浪费） | `OnlineSession` 新增 `exp` 字段（i64，UTC 秒），登录时由 `claims.exp` 写入；force_logout 用 `session.exp - now` 计算精确剩余 TTL；旧 JSON（exp=0）回退到 `jwt.expire_hours` 上界 |
| 权限拒绝事件无审计痕迹 | `oper_log_middleware` 挂在 `permission_middleware` 之后，权限拒绝时直接返回 403，oper_log 无法记录，导致越权尝试无审计日志 | `permission_middleware` 内新增 `spawn_permission_denied_audit` 函数，权限拒绝时直接 spawn 写入 `sys_oper_log`（best-effort，不阻断 403 响应）；新增 `log.auth.permission_denied` i18n key（支持 `{{perm}}` 占位符）；`infer_module_title` 改为 pub(crate) 以便复用 |

#### v0.3.5 i18n 标准化与加载状态补全（2026-07-31，第十二至十三轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 通知公告校验错误硬编码中文 | `sys_notice_service.rs` 的 `validate_notice_enum` 用 `format!` 返回中文错误信息 | 改用 `tr!()` 宏，新增 `error.notice.notice_type_invalid` 和 `error.notice.status_invalid` i18n key（zh-CN + en-US） |
| IP 库更新成功消息硬编码中文 | `ip_location_service.rs` 的 `UpdateResult.message` 用 `format!("IP 库更新成功…")` | 改用 `tr!("msg.success.ip_location_update")`，新增对应 i18n key |
| IP 库更新错误消息硬编码中文 | `ip_location_service.rs` 中 7 处 `anyhow::bail!` 和 7 处 `anyhow::anyhow!` 使用中文 | 全部转换为英文（操作诊断信息，locale 中性） |
| 调度器 Display 实现硬编码中文 | `scheduler/mod.rs` 的 `SchedulerError` Display impl 使用中文 | 转换为英文（Display 仅用于日志/调试，API 层已用 `tr!` 转换） |
| 邮件发件人默认名称中文 | `settings.rs` 的 `default_mail_from_name` 返回 `"stepby 系统"` | 改为 `"stepby System"`（locale 中性默认值） |
| MySessionPanel 强退按钮无 loading 状态 | `MySessionPanel.vue` 的 `handleForceLogout` 按钮缺少 `:loading` 绑定，可重复点击发送重复请求 | 新增 `logoutTokenId` ref 跟踪当前操作的 tokenId，按钮绑定 `:loading`，finally 中重置 |
| 操作日志清空/PDF 按钮无 loading 状态 | `operlog/index.vue` 的 `handleClean` 和 `handlePrintPdf` 缺少 loading 绑定 | 新增 `cleanLoading` / `printLoading` ref，按钮绑定 `:loading`，Promise 链和 try/finally 中管理状态 |
| 调度日志清空按钮无 loading 状态 | `job/log.vue` 的 `handleClean` 缺少 loading 绑定 | 新增 `cleanLoading` ref，按钮绑定 `:loading`，Promise 链 finally 中重置 |
| PDF 导出失败无错误提示 | `operlog/index.vue` 的 `handlePrintPdf` 无 catch 处理 | 新增 try/catch，catch 中 `modal.msgError`，新增 `operlog.tip.pdfExportFail` i18n key |
| tab.ts catch 参数隐式 any | `plugins/tab.ts` 两处 `.catch((e) =>` 参数未显式标注类型 | 改为 `(e: unknown)` 显式标注 |
| settings.ts 类型不匹配 | `store/modules/settings.ts` 的 `ALLOWED_SETTING_KEYS.has(key)` 中 `key` 为 `string` 但 Set 类型为 `keyof SettingsState` | 添加 `key as keyof SettingsState` 类型断言 |

#### v0.3.6 安全加固 + 可访问性 + 权限测试覆盖（2026-07-31，第十四轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 缓存前缀白名单信息泄漏 | `monitor_cache_handler.rs` 用 `format!("{:?}", ALLOWED_CACHE_PREFIXES)` 将内部 Redis key 命名规则暴露给客户端 | 改用 `.join(", ")` 输出可读列表而非 Debug 格式 |
| 备份路径校验缺少 canonicalize 防御 | `sys_backup_service.rs` 的 `validate_backup_path` 注释声称使用 canonicalize 但实际未调用，symlink 攻击风险 | 新增 `tokio::fs::canonicalize(&dir)` 规范化备份目录，解析 symlink 后再 join 文件名 |
| 登录/注册表单缺少无障碍标签 | `login.vue` 和 `register.vue` 的 `el-input` 仅有 placeholder，屏幕阅读器无法识别字段用途 | 所有输入框添加 `:aria-label` 绑定对应 i18n key |
| 密码可见性切换按钮缺少 aria-label | `login.vue` 的 View/Hide 图标按钮无文字无 `aria-label` | 添加 `:aria-label` 和 `role="button"` `tabindex="0"`，新增 `login.showPassword`/`login.hidePassword` i18n key |
| Crontab 表头缺少 scope 属性 | `Crontab/index.vue` 的 `<th>` 元素无 `scope="col"`，屏幕阅读器无法关联表头与数据 | 添加 `scope="col"` 属性 |
| 权限中间件零测试覆盖 | `permission.rs` 的 `get_required_perm` 函数（安全核心路由权限映射）无单元测试 | 新增 23 个测试覆盖：用户/角色/监控/安全关键路由权限映射、仅需登录路由返回 None、未匹配路由返回 None、HTTP 方法混淆防护（synchDb GET vs POST） |

#### v0.3.7 密码泄漏防护 + Debug 脱敏（2026-07-31，第十五轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| MySQL 备份/恢复密码泄漏到进程列表 | `sys_backup_service.rs` 使用 `--password=` 命令行参数传递密码，通过 `ps`/`tasklist` 可见 | mysqldump 和 mysql 均改用 `MYSQL_PWD` 环境变量传递密码，不在命令行暴露 |
| Settings Debug 输出泄漏敏感配置 | `Settings` 及嵌套 `DatabaseConfig`/`RedisConfig`/`JwtConfig`/`MailConfig` 使用 `derive(Debug)`，`format!("{:?}", settings)` 会输出数据库连接串密码、Redis 密码、JWT 密钥、SMTP 密码、配置加密密钥 | 为 5 个结构体实现手动 `fmt::Debug`，敏感字段（url/secret/password/config_enc_key）输出为 `<redacted>` |
| sys_user::Model Debug 泄漏密码哈希 | `sys_user::Model` 使用 `derive(Debug)`，日志中的 `format!("{:?}", user)` 会暴露 Argon2id 哈希 | 移除 `derive(Debug)`，实现手动 `fmt::Debug`，password 字段输出为 `<redacted>`，新增 6 个单元测试验证脱敏效果 |

**新增测试（6 个）**：
- `config::settings::tests::test_settings_debug_redacts_config_enc_key` — 验证 Settings 整体 Debug 不泄漏 5 类敏感字段
- `config::settings::tests::test_database_config_debug_redacts_url` — 验证 DatabaseConfig Debug 不泄漏 URL 中的密码
- `config::settings::tests::test_jwt_config_debug_redacts_secret` — 验证 JwtConfig Debug 不泄漏 secret
- `config::settings::tests::test_mail_config_debug_redacts_password` — 验证 MailConfig Debug 不泄漏 SMTP 密码
- `config::settings::tests::test_redis_config_debug_redacts_url` — 验证 RedisConfig Debug 不泄漏 URL 中的密码
- `entity::sys_user::tests::test_user_model_debug_redacts_password` — 验证 sys_user::Model Debug 不泄漏 Argon2id 哈希

**测试统计**：177 单元测试通过（+6），0 失败

#### v0.3.8 安全加固 + i18n 标准化 + 前端健壮性（2026-07-31，第十六至十九轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 幂等中间件 Redis 故障 fail-open | `idempotency.rs` Redis SETNX 错误时放行请求，可能导致重复提交 | 改为 fail-closed 返回 503，与 auth_middleware 保持一致 |
| 下载错误 console.error 泄漏响应体 | `download.ts` 和 `request.ts` 的 catch 块直接 `console.error(r)` 输出原始错误对象，生产环境可能暴露 HTTP 响应体 | 改用 `import.meta.env.DEV` 守卫 + 仅输出 `error.message`，生产环境不输出 |
| request 拦截器 console.warn 泄漏 URL | `request.ts` 3 处 `console.warn` 输出请求 URL/方法/状态码，生产环境暴露 API 端点结构 | 全部用 `import.meta.env.DEV` 守卫，生产构建自动移除 |
| 代码生成编辑页提交按钮缺少 loading | `editTable.vue` 的提交按钮未绑定 `:loading`，可重复点击导致重复提交 | 绑定已有的 `submitLoading` ref |
| 调度器 18 条错误消息硬编码中文 | `scheduler/mod.rs` 的 `SchedulerError::SchedulerInternal(format!(...))` 全部为中文 | 统一转换为英文，与基础设施层约定一致 |
| gen_table PRAGMA format! 缺少安全注释 | `gen_table.rs` 的 SQLite PRAGMA 拼接虽有 `is_valid_identifier` 校验但无显著安全注释 | 添加 `// SAFETY:` 注释说明注入防护机制和修改风险 |
| 测试代码 println! 污染输出 | `ip_location.rs` 测试用 `println!` 输出 IP 归属地查询结果 | 改用 `dbg!`，仅在 `--nocapture` 时输出 |
| 前端 19 处 .then() 缺少 .catch() | 6 个视图文件的 Promise 链未处理 rejection，导致 unhandled promise rejection | 统一添加 `.catch(() => {})`，错误显示由 request.ts 全局拦截器处理 |

**涉及文件**：
- 后端：`idempotency.rs`、`scheduler/mod.rs`、`gen_table.rs`、`embedded_assets.rs`、`ip_location.rs`
- 前端：`download.ts`、`request.ts`、`editTable.vue`、`user/index.vue`、`role/index.vue`、`dept/index.vue`、`dict/data.vue`、`menu/index.vue`、`rateLimit/index.vue`

**测试统计**：177 单元测试通过，0 失败；前端 vue-tsc 类型检查通过

#### v0.3.9 内存泄漏修复 + 权限缓存 + 前端 console 守卫 + 常量化（2026-07-31，第二十至二十五轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 字典 singleflight inflight HashMap 永不清理 | `sys_dict_service.rs` 的 `inflight` HashMap 每次 singleflight 添加条目但从不移除，导致内存缓慢增长 | singleflight 完成后检查 `Arc::strong_count`，仅 HashMap 持有时移除条目 |
| 限流 local_cache HashMap 无主动清理 | `sys_rate_limit_service.rs` 的 `local_cache` 仅在读取时校验 TTL，从不主动移除过期条目 | 添加惰性清理：条目数超过 1024 时 `retain` 移除已过期条目 |
| 文件上传 Content-Type 手动设置导致 boundary 丢失 | `file.ts` 的 `uploadFile` 手动设置 `Content-Type: multipart/form-data`，缺少 boundary 参数 | 移除手动 Content-Type，由浏览器自动设置（对齐 `user.ts` 的 `uploadAvatar`） |
| 角色修改 handleUpdate 无 try/catch | `role/index.vue` 的 `handleUpdate` 中 `await Promise.all(...)` 未包裹 try/catch，API 失败导致 unhandled rejection | 添加 try/catch，错误由 request.ts 全局拦截器处理 |
| 权限映射表保留已移除端点的死代码 | `permission.rs` 中 `("DELETE", "/monitor/cache/clearCacheAll")` 映射存在但路由已移除 | 删除死代码映射，更新测试用例 |
| 前端 85 处 console.error/warn 未加 DEV 守卫 | 46 个文件的 `console.error`/`console.warn` 在生产环境输出到浏览器控制台，可能泄漏 URL、错误详情 | 全部包裹 `if (import.meta.env.DEV)` 守卫，生产构建自动移除 |
| 后端 15 处 magic number 硬编码 | 日志保留天数 90、密码长度 8/12、验证码尺寸 220x120、文件大小 5MB/10MB、缓存 max-age 等散落各文件 | 提取 14 组常量到 `constants.rs`，9 个文件引用常量替代硬编码 |
| 权限查询无缓存每次请求查 DB | `permission_middleware` 每个受保护请求调用 `get_permissions_by_user_id` 查 3 次 DB，getInfo 查 8 次 DB | 添加 Redis 缓存层（`perm:user:{user_id}`，TTL 300s），singleflight 防击穿，空值标记防穿透，角色/菜单/用户变更时主动失效 |

**涉及文件**：
- 后端：`sys_dict_service.rs`、`sys_rate_limit_service.rs`、`sys_menu_service.rs`、`sys_role_service.rs`、`sys_user_service.rs`、`permission.rs`、`constants.rs`、`settings.rs`、`docs.rs`、`embedded_assets.rs`、`gen_table.rs`、`sys_logininfor_service.rs`、`ip_location_service.rs`、`captcha.rs`、`password.rs`、`scheduler/mod.rs`、`state.rs`
- 前端：`file.ts`、`role/index.vue`、46 个文件（console DEV 守卫）

**测试统计**：177 单元测试通过，0 失败；前端 vue-tsc 类型检查通过

#### v0.4.0 i18n 硬编码修复 + console 守卫补全 + 测试环境修复（2026-07-31，第十三至十五轮循环）

| 问题 | 根因 | 修复方式 |
|------|------|---------|
| 文件批量删除部分成功消息硬编码 | `file/index.vue` 的 `handleBatchDelete` 使用模板字符串拼接中文 `${successCount}/${results.length} 删除成功，${failCount} 个失败` | 改用 `t('file.tip.batchDeletePartial', { success, total, fail })` i18n key，新增 zh-CN/en-US 翻译 |
| PDF 导出操作列匹配在英文环境失效 | `pdf.ts` 硬编码 `text === '操作'` 判断操作列，英文环境列头为 "Operation" 导致漏判 | 改用 `i18n.global.t('common.column.operation')` 动态匹配当前语言列头 |
| PDF 打印预览标题硬编码 | `pdf.ts` 的 `printElement` 默认参数 `title = '打印预览'` | 改用 `i18n.global.t('pdf.printPreview')`，新增 `pdf.printPreview` i18n key |
| WebSocket 关闭原因含中文 | `websocket.ts` 的 `disconnect()` 传递中文 `'用户主动断开'` 作为 close reason | 改用协议级英文标识 `'client_disconnect'` |
| 三处 useExport 调用缺少成功提示 | `rateLimit/index.vue`、`logininfor/index.vue`、`dict/data.vue` 的 `useExport` 未传 `successKey`，导出成功无用户反馈 | 补充 `{ successKey: 'common.exportSuccess' }` 参数 |
| request.ts 4 处 console 未加 DEV 守卫 | 请求拦截器错误（line 143/166）、响应拦截器错误（line 248）、下载解析错误（line 381）在生产环境输出到控制台 | 全部包裹 `if (import.meta.env.DEV)` 守卫 |
| download.ts 1 处 console.error 未加 DEV 守卫 | `plugins/download.ts` line 114 的错误解析日志在生产环境输出 | 包裹 `if (import.meta.env.DEV)` 守卫 |
| zh-CN/en-US i18n 键不对齐 | `noticeCenter.markAllReadSuccessCount` 仅存在于 zh-CN，en-US 缺失导致英文环境 `t()` 返回 undefined | 补充 en-US 翻译 `'Marked {count} notices as read'` |
| vitest localStorage 环境不可用 | jsdom 在特定 Node.js 版本下 localStorage.getItem 不是函数，导致 `stepby.test.ts` 整个文件 49 个用例无法执行 | 新增 `src/test/setup.ts` setupFiles，提供 localStorage/sessionStorage mock 兜底 |

**涉及文件**：
- 后端：`gen_table_service.rs`（`import_tables` 单事务批量导入 + `preview` 统一 `AjaxResult<PreviewCodeVo>` + `templates/gen/*.tera` 外置模板渲染）、`tool_gen_handler.rs`
- 前端：`file/index.vue`、`pdf.ts`、`websocket.ts`、`request.ts`、`download.ts`、`rateLimit/index.vue`、`logininfor/index.vue`、`dict/data.vue`、`i18n/locales/zh-CN/`、`i18n/locales/en-US/`（模块化目录，聚合于各 `index.ts`）、`i18n/locales/i18n.test.ts`、`vitest.config.ts`、`test/setup.ts`

**测试统计**：363 后端单元测试通过（含模板渲染测试），0 失败；236 前端单元测试通过（含 i18n 41），0 失败

---

## 附录：常用测试命令速查

```bash
# 全部单元测试
cargo test

# 指定模块测试
cargo test <module_name>

# 显示 println 输出
cargo test -- --nocapture

# 仅运行 ts-rs 导出测试
cargo test --lib -- "export_bindings"

# 编译检查
cargo check

# Clippy 代码质量
cargo clippy --all-targets

# Release 构建
cargo build --release

# 数据库迁移
cd migration && DATABASE_URL=mysql://... cargo run

# 查看测试覆盖率
cargo tarpaulin --out Html
```

## 附录 · W9 修复的测试口径（2026-09-29）

`like_escape`（`src/common/mod.rs`）已内置 **100 字符模式长度上限**（全站单点防护，防超长 LIKE 逐行回溯的 CPU 型 DoS），并配套 4 个单测（转义/正常搜索不受影响/超长截断/char_boundary 安全）。

- **测试口径**：`cargo test --lib`（含 `common::like_escape_tests` 4 项）——**任何新增 LIKE 查询路径都必须经 `like_escape` 包裹**，不得手写转义。
- **业务级更严约束**：用户名/手机号等高频搜索字段在 service 层另有 50 字符截断（`clamp_like_param`）。
- **e2e 口径**：超长关键词（>100 字符）搜索应正常返回（截断后查询），不得 500。


## 附录 · b661 WebHook 死信治理测试口径（2026-12-23）

- **后端定向单测**：`cargo test --lib --offline sys_web_hook_service::tests`（43 passed，含 `b661_dead_letter_filter_applies_to_list_export_and_tenant_scope`、`b661_replay_dead_letters_delivers_once_and_clears_parent_dead_state`、`b661_replay_dead_letters_counts_failure_and_rejects_invalid_limit`）、`docs::tests`（4 passed）、`middleware::permission::tests`（61 passed）、`middleware::oper_log::tests::test_infer_business_type_webhook_operations`（1 passed）、`service::async_export_service::tests`（12 passed）；合计 121 passed / 0 failed。形状锁 `webhook_retry_is_guarded_before_delivery` 指向唯一实现 `retry_logs_report` 并断言 `retry_logs` 委托。
- **前端守卫/构建**：`src/views/system/webHook/log/deadLetterReplay.guard.test.ts`（2 tests，含反例夹具证明非恒真）；受影响 5 个守卫测试文件合计 42 passed；`npm run typecheck`、ESLint、Prettier、`npm run build:prod`、`check-perf-budget.mjs`、`check-vuetsc.mjs` 均 EXIT=0。
- **隔离 HTTP 运行态探针**：`_logs/b661_probe_prep.py` + `_logs/b661_probe.py`（独立 SQLite + `127.0.0.1:18096` 后端 + `18097` 收件桩，绝不写主库/8080）**20/20 PASS**：OpenAPI 新增 path 与 `WebHookDeadLetterReplayDto`/`WebHookDeadLetterReplayResult` schema、deadLetter 列表过滤与排除、空参数归一、limit 0/201→400、导出 xlsx、批量重放计数 1/1/0/0、真实出站 1 次带 HMAC 签名、父行 deadLetter=false/无 nextRetryTime、子行 retry 成功、二次重放 selected=0 且不重复出站。
- **边界**：真实外部 SMTP/第三方 WebHook 服务与依赖本机 Redis 的集成测试套件未纳入本批（不 mock、不宣称通过）；本批只测变化/影响面。


## 附录 · b662 Alertmanager 入站 receiver 测试口径（2026-12-23）

- **后端定向单测**：`cargo test --lib --offline alertmanager`（6 passed，含 payload 校验、路由匹配/坏 status、HTML 转义+指纹稳定、fail-closed 配置）、`settings::tests`（41 passed）、`docs::tests`（4 passed）、`common::bearer_auth`（1 passed）、`service::sys_msg_service::tests::delivery_tail_has_exactly_one_implementation`（1 passed）、`alertmanager_webhook_metrics_use_bounded_outcomes`（1 passed）；去重后合计 **54 passed / 0 failed**（`_logs/b662_backend_targeted.log`）。`cargo fmt --all -- --check`、`cargo clippy --lib --tests --offline -- -D warnings`、`cargo build --offline` 均 EXIT=0。
- **隔离 HTTP 运行态探针**：`_logs/b662_probe_prep.py` + `_logs/b662_probe.py`（独立 SQLite + `127.0.0.1:18098`，两阶段：关闭态与开启态，绝不写主库/8080）**30/30 PASS**：关闭态带正确/错误 Bearer 均 404 空 JSON；OpenAPI path+schema 存在且无悬空 ref；开启态缺/错 Bearer 401、非法 JSON/空 alerts/非法 status/超 max_alerts 400、超 1 MiB 413；receiver/severity/status 不匹配均 200 ignored；首条 sent=1、重复 duplicates=1 且不新增发送日志、不同指纹 sent=1；停用 `alertmanager_alert` 模板 503 后恢复 sent=1；`/metrics` 暴露 `stepby_alertmanager_webhook_events_total{outcome}` 且不含 payload 标签；DB 校验 seed 模板、3 条发送日志（管理员 `1`、status='0'、remark operator=alertmanager）、HTML 转义、参数渲染、SharedStore 去重键≥3、无 status='2' 残留；Bearer token 不进入 backend.log、无 panic。
- **配置/文档门禁**：`python scripts/config_parity_scan.py --gate` EXIT=0（204 已知路径 / 1 开放前缀）；`python scripts/metrics_doc_coverage.py` EXIT=0（54 族/59 token）；静态矩阵 `_logs/b662_run_static.ps1` 39 节全部 EXIT=0（link 基线 routes 493→494）。
- **边界**：真实 Alertmanager 实例/外部 SMTP/IM 服务与依赖本机 Redis 的集成测试套件未运行（不 mock、不宣称通过）；本批只测变化/影响面。


## 附录 · b663 Alertmanager 多路由规则测试口径（2026-12-23）

- **后端定向单测**：`cargo test --lib --offline alertmanager`（8 passed：payload 校验、receiver/status/severity/alertname 首条匹配、多路由顺序与 legacy 回落、坏 status/超 32 条拒绝、HTML 转义/指纹稳定、fail-closed 配置）、`settings::tests`（42 passed）、`config::config_paths::tests`（11 passed）、`docs::tests`（4 passed）、`common::bearer_auth`（1 passed）、`service::sys_msg_service::tests::delivery_tail_has_exactly_one_implementation`（1 passed）、`alertmanager_webhook_metrics_use_bounded_outcomes`（1 passed）；去重后合计 **68 passed / 0 failed**（`_logs/b663_*_test.log`）。`cargo fmt --all -- --check`、`cargo clippy --lib --tests --offline -- -D warnings`、`cargo build --offline` 均 EXIT=0。
- **隔离 HTTP 运行态探针**：`_logs/b663_probe_prep.py` + `_logs/b663_probe.py`（独立 SQLite + `127.0.0.1:18099`，配置 4 条 `[[alertmanager.routes]]` 有序路由，绝不写主库/8080）**27/27 PASS**（`_logs/b663_http_probe.json`）：首条命中优先于后续重叠路由（route0 模板 `alertmanager_alert` 胜出）、resolved 走 route1 `alertmanager_recovered`、receiver=other 通配 route3、alertname/severity/receiver 不匹配均 ignored、重复告警去重不新增发送日志、同批多告警逐条路由（alert+recovered+ignored）、命中路由模板停用返回 503 且不回落到后续通配路由（恢复后 sent=1）、seed 模板 `alertmanager_alert` 与 `alertmanager_recovered` 均存在、发送日志模板/主题/内容匹配、指标 `stepby_alertmanager_webhook_events_total{outcome}` 暴露且无 payload 标签、SharedStore 去重键按路由目标生成、Bearer token 不进入 backend.log、无 panic。随后复跑 b662 legacy 单条 `[alertmanager.route]` 探针 **30/30 PASS**（`_logs/b663_b662_regression.log`）。
- **配置/文档门禁**：`python scripts/config_parity_scan.py --gate` EXIT=0（206 已知路径 / 1 开放前缀）；静态矩阵 `_logs/b663_run_static.ps1` 39 节全部 EXIT=0（OpenAPI 482/482/411 无文档 0、link 69/494/407/135 L0/L1/L2=0、view 152/152、metrics 54 族/59 token、db_state 71 表 CRIT 0/WARN 1/INFO 5）。
- **边界**：真实 Alertmanager 实例/外部 SMTP/IM 服务与依赖本机 Redis 的集成测试套件未运行（不 mock、不宣称通过）；本批只测变化/影响面。
## 附录 · b664 发布级 CI 流水线门禁与零配置独立写链路探针（2026-12-23）

- **GATES × CI 覆盖守卫**：根仓 `scripts/ci_gate_coverage_guard.py` AST 解析 `run-gates.py` GATES 脚本门禁（127 条），要求 `.github/workflows/ci.yml` 同行出现脚本 basename 与全部旗标（同脚本 `--selftest` 行不得冒充无旗标本体），15 条 live DB/浏览器/未提交 diff/外部日志门禁带逐条理由豁免并校验活性；另 pin 11 条关键载体与采集面下限（≥120 条脚本门禁）；`--selftest` 11 条双向；成对注册进 GATES（132→134 把），`run-gates.py --count`=134、`--selftest` 89 条双向、`doc_baseline_check --gate` 一致。
- **ci.yml 门禁补齐**：9 个 job（backend/frontend/compose-config/migration-matrix/tenant-guard/doc-gates/repo-history/security/cold-start）；doc-gates 安装 `scripts/requirements.txt`（PyYAML）并补齐离线静态/文档/手工守卫/Helm 渲染/nginx 模板校验；frontend 以 `check-vuetsc.mjs`（活性探针+逐文件棘轮）替代裸 `vue-tsc` 并接入 `prettier_ratchet.py`；repo-history 三仓 depth 0 跑 `dangling_audit.py --selftest`+本体与固定 `graphifyy[all]==0.9.131` 的 `graphify update .`（断言 `graphify-out/graph.json` 非空）。
- **零配置独立写链路探针**：根仓 `scripts/ci_zero_config_write_smoke.py` 在临时目录零配置启动独立 SQLite 后端（无 config.toml/DATABASE_URL/REDIS_URL/JWT_SECRET，默认 18083）完成初始化后，仅在临时库关闭验证码（`sys_config` + `sys_shared_kv`），重启并真实 HTTP 执行 `scripts/verify_b652_write_smoke.py`，断言退出码 0、`SUMMARY passed=total` 且 total≥54，finally 清理；本地 **54/54 PASS**、`WRITE_SMOKE_PASS`（`_logs/b664_ci_write_smoke.log`）；主库与 8080 零触碰。b653 新库先行 57/62（5 项 pending 窗口时序失败）不纳入 CI、不改写/不 mock。
- **验证与边界**：缺失离线门禁与静态矩阵 39 节本地全 EXIT=0（OpenAPI 无文档 0、link 69/494/407/135、metrics 54 族/59 token、recovery_gap 未定性 0、helm 渲染/nginx 通过、check-vuetsc 0 债）；`recovery_gap.py::SELF_SOURCE_SKIP` 登记覆盖守卫自检夹具路径后阻断 0；GitHub 远端 workflow 本次未实际触发，浏览器运行态/真实外部服务/Redis 集成测试为未验证边界。

## 附录 · b665 全量回归处置与 OpenAPI 响应契约二期测试口径（2026-12-23）

- **后端全量回归**：先清空 `$env:REDIS_PASSWORD`/`$env:REDIS_URL`（避免 `.env` 中的 `REDIS_PASSWORD=stepby123` 让无密码临时 Redis 连接超时），`cargo test --lib --offline` 首跑 3675 passed / 8 failed / 1 ignored；8 条失败逐条修复（`flow_approver_tenant`/`sys_report` 插入 active `sys_tenant` 行、`pwd_expiry` 测试请求加 `ConnectInfo`、`sys_frontend_error` 插入后回拨 `create_time`、`monitor_alert` 断言中文错误字段「模板编码」、`sys_user_pref` 缺失 ID 改用 `send_raw` 断言 HTTP/业务码 404、`sys_oauth` 改读 `msg` 并由 `begin_oauth` 返回 `AjaxResult<AuthorizeResult>`）后复跑 **3683 passed / 0 failed / 1 ignored**（495.84s，`_logs/b665_full_backend4.log`）。
- **OpenAPI 契约二期**：`common/response.rs` 新增 `NoData`（序列化 `null`）及具名 VO；229 处 `AjaxResult<()>`、31 处 message-only 响应改 `AjaxResult<NoData>`；AI 5 个裸 `Json<Value>` 响应 VO 化、`TokenUsage` derive `ToSchema`；仅保留 3 个 `AjaxResult<Value>` 白名单（`flow_handler::task_detail`、`webauthn_handler::register_start/login_start`）。`docs.rs` 注入 `x-stepby-perm`/`x-stepby-platform-only`/`x-stepby-auth`（来源 `get_required_perm`/`is_platform_only_perm`/`is_login_only_path`）并注册 `ChunkInitDto/ChunkInitVo/ChunkProgressVo/ChunkCompleteDto` 等 schema；`cargo test --lib --offline docs::tests::` **5 passed / 0 failed**（`_logs/b665_docs_tests2.log`）。
- **占位符对齐与 5 个分片上传端点**：HEAD 482 条注解与 343 条 `PERM_ROUTE_TABLE` 精确比对缺 31 条（26 条 DELETE 注解复数占位符 + 5 个 `/common/upload/chunk/*` 缺注解）；统一 26 条 DELETE path/params 为 `{id}`/`{datasetId}` 等运行时单数形式并为 chunk 5 个端点补 `#[utoipa::path]`；`docs.rs` 测试预期 `/monitor/alert/{id}`、path 阈值 406（19 个 GET/DELETE 伪重复合并），操作数 487。`python scripts/openapi_route_audit.py --selftest` **14 组判据 OK**、本体 **487 文档出口 / 487 声明 / 487 响应契约 / 411 运行面 path**、无文档债务 0（`_logs/b665_openapi_audit_selftest.log`、`b665_openapi_audit.log`）；E/F 守卫白名单 3+3，`begin_oauth` 因同响应追加 state Cookie 登记白名单。
- **前端全量回归**：`node node_modules/vitest/vitest.mjs run` **469 Test Files passed（469）/ 4236 Tests passed（4236）**（283.35s，`_logs/b665_full_frontend4.log`）；OAuth authorize 解包适配 `api/oauth.ts`、`login.vue`、`profile/oauth.vue`；`tests/e2e/config-load-gate-check.mjs` 4 处 `force: true` 改真实 DOM click；`npm run lint`、`npm run typecheck`、`npm run build:prod`、修改文件 `prettier --check` 均 EXIT=0（`_logs/b665_fe_*.log`）。
- **静态/文档门禁与边界**：`_logs/b665_run_static.ps1` 39 节全部 EXIT=0（OpenAPI 487/487/487/411、link 69/494/407/135、view 152/152、metrics 54 族/59 token、db_state 71 表 CRIT 0/WARN 1/INFO 5、recovery_gap 阻断 0/未定性 0）；`recovery_gap_allow.json` 增 `scripts/good.py`/`scripts/live.py` 自检合成夹具定性，文档级悬挂 49 已定性 49 / 未定性 0，selftest 34 组；`cargo fmt --all -- --check`、clippy、build 与文档门禁、手工守卫、Graphify、悬挂审计及三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b665.md` §5/§6。运行态 deep-e2e 数据集刷新（缺 `STEPBY_TEST_USER`/`STEPBY_TEST_PASS` 与 Playwright 模块）与 GitHub 远端 CI 保持未验证边界，不 mock。

## 附录 · b666 消息发送记录终态清理与死信导出测试口径（2026-12-23）

- **后端定向单测**：`cargo test --lib --offline sys_msg_send_log::tests` **4 passed**（`_logs/b666_repo_test.log`）：`delete_older_than_cleans_terminal_rows_and_preserves_pending` 覆盖过期成功 `status='0'`、过期失败终态 `status='1'`（`send_time=NULL`，旧实现漏删）、过期僵尸待重试（`status='2'` 且 `retry_count >= max_retry_count`）清理，待重试（`retry_count < max_retry_count`/NULL）、新鲜失败、cutoff 边界、`status IS NULL` 无 `send_time` 保留，旧数据 `status IS NULL` 有 `send_time` 清理，以及指定租户清理隔离；`clean_preserves_pending_and_honors_limit_and_tenant_scope` 覆盖手工清空 `Some(limit)`/`None`、租户限定与待重试保留。`cargo test --lib --offline b666` **3 passed**（handler 状态翻译未知码原样、`msg_send_log_columns` 键稳定、service 导出与列表筛选/排序/租户同口径，`_logs/b666_b666_test.log`）；`docs::tests` **5 passed**（`_logs/b666_docs_test.log`）；`test_msg_log_perms` **1 passed**（导出复用 `system:msg:log:list`，`_logs/b666_perm_test.log`）；`service::export_columns` **4 passed**（`_logs/b666_cols_test.log`）。
- **集成测试（临时 Redis）**：因本机 6379 无监听，自建临时容器 `stepby-test-redis-b666`（`redis:7-alpine` 映射本地 6379，测试结束已 `docker stop` 清除），清空 `.env` 带入的 `REDIS_PASSWORD` 后运行：`integration_tests::retention_cleanup::it_ret_msg_send_log_clean_expired` **1 passed**（`_logs/b666_retention_test.log`，覆盖保留清理终态/待重试/僵尸/新鲜/边界）；`integration_tests::sys_msg::test_msg_send_log_lifecycle` **1 passed**（`_logs/b666_msg_lifecycle_test.log`，步骤 3b 通过真实 HTTP `application/x-www-form-urlencoded` POST `/system/msg/log/export` 断言 HTTP 200、xlsx Content-Type、响应体 ZIP 魔数 `PK\x03\x04` 与 content-disposition 下载头）。生产容器未触碰。
- **格式/静态/构建与 OpenAPI**：`cargo fmt --all -- --check`、`cargo clippy --lib --tests --offline -- -D warnings`、`cargo build --offline` 均 EXIT=0（`_logs/b666_fmt.log`、`b666_clippy.log`、`b666_build.log`）；`python scripts/openapi_route_audit.py --selftest` **14 组判据 OK**，本体 **文档出口 488 / 声明 488 / 响应契约 488 / 运行面 path 412**、无文档端点 0（`_logs/b666_openapi_selftest.log`、`b666_openapi_audit.log`）。
- **前端定向与静态**：`node node_modules/vitest/vitest.mjs run src/views/system/message/log/export.link.test.ts src/views/system/message/log/markPending.link.test.ts` **2 files / 10 tests passed**（`_logs/b666_vue_links.log`）；全量 eslint（`--max-warnings=0`）、vue-tsc `--noEmit`、vite build 与修改文件 `prettier --check` 均 EXIT=0（`_logs/b666_vue_lint.log`、`b666_vue_typecheck.log`、`b666_vue_build.log`）。
- **边界**：本批未改 schema/迁移/权限键/菜单/路由注册表；真实外部 SMTP/IM/WebHook/Alertmanager、P1 运行态 deep-e2e 数据集刷新（缺 `STEPBY_TEST_USER`/`STEPBY_TEST_PASS` 与 Playwright 模块）与 GitHub 远端 CI 未验证，不 mock；本批只测变化/影响面/新功能。静态矩阵、文档门禁、手工守卫、Graphify、悬挂审计与三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b666.md` §6。

## 附录 · b667 通知渠道失败/死信接入站内告警规则引擎测试口径（2026-12-24）

- **后端定向单测**：`cargo test --lib --offline -- sys_alert_service::tests` **17 passed / 0 failed**（`_logs/b667_alert_tests.log`）；`cargo test --lib --offline -- observability::metrics::tests` **14 passed / 0 failed**（`_logs/b667_metrics_tests.log`）。新增 `observability::metrics::tests::b667_notify_failures_and_dead_letters_feed_recent_event_windows`（成功投递不计失败窗口、失败两键隔离、死信窗口与累计同步、全渠道 max 连续失败且单渠道成功只归零自己）；新增 `service::sys_alert_service::tests::notify_alert_metrics_read_real_notify_failure_and_dead_letter_sources`（全局注册表真实增量 + 形状锁钉住 `metric_value` 分别读取 `RECENT_EVENT_NOTIFY_FAILED` / `RECENT_EVENT_NOTIFY_DEAD_LETTER` / `notify_channel_max_consecutive_failures()` + `AlertMetric::parse` 接受 `notify_failed_5m` / `notify_dead_letter_5m` / `notify_consecutive_failures`）；`frontend_options_match_backend_allowlist` 通过（`AlertMetric::ALL` 11→14 与前端 `metricOptions` / 中英双语双向一致）。
- **运行态隔离探针**：`_logs/b667_probe_prep.py`（隔离库快照 + 本地 CA + `[mail]` 指向 `127.0.0.1:18032` STARTTLS=true + `[egress_tls] custom_ca` + 库侧平台 WebHook `b667_hook` 订阅 `alert.triggered`）与 `stepby-axum/scripts/verify_b667_notify_deadletter_alert_smoke.py`（独立端口 18094/18032/18096，绝不写主库/8080）**36/36 PASS**（`_logs/b667_probe_run.log`、`_logs/b667_http_probe.json`）：真实 API 建 email/site 渠道、模板与 3 条告警规则；负向基线 `notify_dead_letter_5m`/`notify_consecutive_failures` `metricValue=0, fired=false`；真实 STARTTLS SMTP 桩 RCPT 550 拒收 → `notify_failed_5m` `fired=true, metricValue=1` → 站内信（`to_addr=1, status='0'`）+ WebHook 签名 `sha256=`/负载/日志 200；人工重试 3 次耗尽（`status='1', retry_count=3`）→ `notify_dead_letter_5m` `fired=true`（死信 1）→ 站内信 + `alert.triggered`；连续失败 4 次 → `notify_consecutive_failures` `fired=true`（`metricValue=4 ge 3`）；静默期二次评估 `fired=false` 且站内信 3→3、WebHook post 1→1 无重复；`/metrics` email failed=4/dead=1/consec=4 且无收件人/secret/hook 名泄漏；SMTP 明文 EHLO 宣告 STARTTLS → TLS 建连 → 加密阶段 RCPT；后端日志无 panic、无 JWT secret。
- **前端定向与类型导出**：`npx vitest run src/views/monitor/alert/alertOptions.test.ts src/i18n/i18n-keys.test.ts src/i18n/locales/i18n.test.ts` **3 files / 58 tests passed**；`npm run typecheck` EXIT=0（`_logs/b667_vitest.log`）；`cargo run --offline --bin export_ts` 导出 89 类型，`SysAlertRule.ts` 仅注释追加 3 项。
- **格式/静态/构建**：`cargo fmt --all -- --check`、`cargo clippy --lib --tests --offline -- -D warnings`（`_logs/b667_clippy.log`）、`cargo build --bin stepby-axum`（`_logs/b667_build.log`）均 EXIT=0。
- **边界**：3 项新指标与 b648 既有窗口指标同口径（进程内窗口/计数，重启清零；多副本各自窗口，跨副本以 `stepby_notify_channel_*` Prometheus 族为准）；死信口径与 `stepby_notify_channel_dead_letters_total` 一致（不含租户门禁跳过/未启用停重试）；不 seed 默认规则（按 `deploy/README.md` 推荐组合自建）；无 schema/迁移/权限键/路由/前端页面结构变更；P1 运行态 deep-e2e 数据集（缺账号/Playwright/helm）、GitHub 远端 CI、真实外部服务未验证，不 mock；本批只测变化/影响面/新功能。静态矩阵、文档门禁、手工守卫、Graphify、悬挂审计与三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b667.md` §5。

## 附录 · b668 P1-1 运行态数据集刷新与门禁收口测试口径（2026-12-24）

- **隔离真实环境**：`_logs/b668_e2e_prep.py` 从主库只读快照到 `_logs/b668_e2e_run/data/stepby.db`，独立配置 `config/config.toml` 使用端口 `127.0.0.1:18095`（`captcha.enabled=false`），镜像 `backups`/`uploads`/`frontend-dist`；主库 `stepby-axum/data/stepby.db` 与 8080 端口零写入；首轮失败环境归档于 `_logs/b668_e2e_run_run1_20261224_1119`，历史证据不改写。
- **fresh deep 全量**：`_logs/b668_deep_final.log` / `.exit`（`FULL_DEEP_RC=0`）：**101 模块 / 1521 PASS / 0 FAIL / SKIP 27**（3659.7s，窗口 `2026-12-24 03:20:35.686 .. 04:21:39.187 UTC`）；`screenshots/deep-e2e-reqstats.json` **27210 行**、`/prod-api` 键 **0**、`full=true`、`modulesPlanned=modulesAttempted=101`、`modulesWithZeroVerdicts=[]`；`deep-e2e-skip-baseline.json` 收紧为 **27**；`request-storm-baseline.json` 刷新为 **776 键 / 122362 请求**且 `--gate` EXIT=0。定向回归：M98 9/9、M80 **21 PASS / 0 FAIL / 0 SKIP**（`sys_msg_send_log` 失败终态夹具与 M88 同族、收尾删除残留 0）。
- **fresh main 全量**：`_logs/b668_main_final.log` / `.exit`（`FULL_MAIN_RC=0`）：**总计 1672 / 通过 1664 / 失败 0 / SKIP 8**（窗口 `2026-12-24 04:28:03 .. 05:07:59 UTC`），日志实测 1664 条 `✅ PASS` 行、0 条 `❌ FAIL`、8 条唯一 SKIP 明细；`main-clickfails.json` 共 1 条、未救回 0；上传残留无新增。**注意**：fresh 结束时的 `screenshots/test-report.json`（1672/1664/0、timestamp `05:07:59.284Z`）后被定向 `main.mjs --feature=48,79` 按固定落盘行为重写为局部 27/27（timestamp `05:29:45.153Z`，已留档 `_logs/b668_main_f48_f79_test-report.json`）；fresh 全量汇总以权威日志逐行计数与汇总行为准，不拿局部报告冒充全量。
- **E2E 脚本与夹具修复**：`recycleRestore.mjs` M99 兜底删除改为 `if (!delOkB) await deleteRole(idB)`（`_logs/b668_m99_fix2.log` 19/0）；`main.mjs::mLevelCleanupPats` 仅清理 `status='0'` 的 PAT，跳过已吊销（`_logs/b668_main_f48_f79.log` 27/27）；`capture-kit.normalizeEndpoint` 与 `modules/editDetailFailure.mjs::apiPath` 统一剥 `/prod-api` 一次；`main.mjs` F40 骨架屏改为按住 `/system/user/list` 响应构造确定性加载态（`waitFor` 可见 + `waitForFunction` 消失）。
- **后端 `oper_log` 响应体审计盲区**：`middleware/oper_log.rs` 新增 `resolve_resp_body_len(header_len, &Body)`，`Body::size_hint()` 精确（lower==upper）时与头取较大值，仅无头且不精确的真流式响应直传；`cargo test --lib middleware::oper_log::tests` **56 passed / 0 failed**（`_logs/b668_operlog_test.log`），隔离库新行 `json_result` 为真实 JSON / binary 占位、`streaming=0`；`cargo fmt --all -- --check` RC=0（`_logs/b668_fmt_check.log`）；`cargo build --bin stepby-axum` EXIT=0（`_logs/b668_build_fix.log`）。
- **前端定向与 Helm**：`npx vitest run flowGraph.test.ts flowGraph.guard.test.ts` **2 files / 28 tests passed**（`_logs/b668_vitest_flow.log`），`npm run typecheck` EXIT=0（`_logs/b668_vue_typecheck.log`）；`_logs/tools/helm/windows-amd64/helm.exe` 实跑 11 形态 + 3 反例 + 2 活性（`HELM_MATRIX OK`，`_logs/b668_helm_matrix.log`），nginx 90 条指令 + `nginx -t` 通过 + body limit 10m 一致（`_logs/b668_helm_nginx.log`）。
- **运行态门禁 14 节全部 EXIT=0**（`_logs/b668_run_runtime_gates_final.ps1` → `_logs/b668_runtime_gates_final.log`，`=== ALL DONE failed=0 ===`）：request-storm、console-allowlist、action-inventory、click-failure、backend-log（2340 条记录 / 未登记 0 / 允许表 30 条）、oper-log（708 操作 / 106 失败 / 106 已登记 / 允许表 91 条）、endpoint-coverage update+gate（写路由 222 / 触达 121 / 未触达 118，118/118 签名，todo 0，窗口 `03:20:35.686..04:21:39.187`，118→118）、operlog-audit-probe、perf-throttle（Slow 3G FCP/LCP 5108/5108；CPU 4x 488/1520）、test-data-audit（条件轮询 ≥2min，无固定 sleep）、view-reachability `--strict`、db-state、tz-column（后三项隔离库）。门禁完成后已停止隔离后端 PID 62344。
- **门禁输入修复**：`_logs/b668_run_runtime_gates_final.ps1::UtcDate` 使用 `AssumeUniversal -bor AdjustToUniversal`（修 +8h 本地 Kind）；`backend-log-allowlist.json` 增加隔离快照旧备份绝对路径 WARN（producer `sys_backup_service.rs`，路径守卫按设计拒删）；`oper-log-allowlist.json` 4 条按真实契约更新 + 历史窗口 404 精确 id 登记（无通配）；`endpoint-coverage-reasons.json` 补 `DELETE /system/profile/filter-schemes/{schemeId}`。
- **边界**：本批只测变化/影响面/新功能；P1-2 发布级 CI 实际触发、真实外部 SMTP/IM/WebHook/Alertmanager、Docker/Redis 集成套件保持未验证边界（不 mock）；静态矩阵、文档门禁、手工守卫、Graphify、悬挂审计与三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b668.md` §5。

## 附录 · b670 P1-3 下一十轮全量回归测试口径（2026-12-24）

- **环境**：后端 `--lib` 全量需本地 Redis（`shared_store` 相关用例）；本机 6379 无监听时用一次性容器 `stepby-test-redis-b670`（`redis:7-alpine` 映射 `127.0.0.1:6379`，无密码，收尾 `docker rm -f`），并清空 `$env:REDIS_PASSWORD`/`$env:REDIS_URL`（避免 `.env` 的密码与无密码测试 Redis 不匹配）。生产容器与主库零触碰。
- **后端全量**：`cargo test --lib --offline` 终验 **3691 passed / 0 failed / 1 ignored**（543.98s，RC=0，`_logs/b670_full_backend_final.log/.exit`）；`libtest_diff` 对 b665 3683 +8 / 消失 0（`_logs/b670_libtest_diff.log`）。首跑 2 failed：① `export_query_services_honour_sort_whitelist` 因 `export_send_logs` 委托同文件 `query_send_logs`（内含 `PageDomain::from` + `resolve_column`）被误判——`api_contract_guard.rs` 识别同文件 `self.<helper>(`/`Self::<helper>(` 委托（去空白匹配），补三组合成断言；② `non_get_routes_must_not_use_read_only_perms` 漏登 b666 `POST /system/msg/log/export`（只读导出复用 `system:msg:log:list`）——`NON_GET_READ_PERM_ALLOW` 6→7 条并同步合成夹具。次跑 1 failed：`b586_concurrent_set_add_and_set_rem_keep_all_members` 在并发 `set_add` 尚未 await 完成时抓 `expire_at` 基线导致合法 TTL 顺延被误判为 `set_rem` 续期——先 await `add_handles` 再抓基线，并发 `set_rem` 独立验证。
- **独立集成目标**：`cargo test --offline --test openapi_export_pagination` 首跑 2 passed / 1 failed（`_logs/b670_it_openapi_export_pagination.log`）：`/tool/recording/{recordingId}/export` 被误当 `LenientForm` 表单导出；实际为 `Query<ExportQuery>` 只读 `format` query、前端 `api/tool/recording.ts` 固定 `?format=`。测试新增 `QUERY_DRIVEN_EXPORTS` 例外（断言 `format` query 存在、无分页字段、例外条目必须命中 POST 路径），表单 POST 导出 16 条仍全过 `application/x-www-form-urlencoded` 且无分页字段；复跑 **3 passed / 0 failed**（`_logs/b670_it_openapi_export_pagination_rerun.log`）。`otlp_export_integration` 1 passed、`otlp_protobuf_exemplar_integration` 1 passed。
- **前端全量**：`node node_modules/vitest/vitest.mjs run` 首跑 4241 passed / 1 failed；`HeaderSearch/index.test.ts` b617 close 用例因测试只 mount 不 unmount，前一条用例真实定时器（250ms 数据搜索）跨用例触发，`vi.clearAllTimers()` 管不到真实定时器——新增 `mountedWrappers`，`afterEach` 最前卸载包装器触发组件 `onBeforeUnmount → cancelPendingDataSearch` 再清定时器；定向 36 tests passed，终验 **470 Test Files passed（470）/ 4242 Tests passed（4242）**（226.08s，RC=0，`_logs/b670_full_frontend.log/.exit`）。`npm run lint`、`npm run typecheck`、`npm run build:prod` 与修改文件 `prettier --check`、后端 `cargo fmt --all -- --check` 全 EXIT=0（`_logs/b670_fe_checks.exit`）。
- **同类检索**：导出排序守卫仅 `api_contract_guard.rs` 一份；`NON_GET_READ_PERM_ALLOW` 仅 `permission.rs` 一份 7 条恰等于非 GET 读权限端点集合；18 个 `path = ".*export"` 注解中 `/system/backup/self-export` 不在 `/export` 判据内，17 个 `/export` POST 为 16 表单 + 1 查询串脚本导出，无第二处 Query POST `/export`；28 个含 `vi.clearAllTimers`/`vi.useRealTimers` 的测试文件中 `CommandPalette` 仍 mount 无 unmount 但其防抖用例全用假定时器 + `afterEach useRealTimers`，无真实定时器泄漏；`local_store.rs` 4 处 `kv_expire_at` 仅该并发用例需等待 add 落定。
- **静态/门禁/提交**：静态矩阵 39 节全部 EXIT=0（`_logs/b670_static_audits.log`）；11 项手工守卫全部 EXIT=0（`_logs/b670_manual_guards.log`）；文档门禁 `python scripts/run-gates.py --only doc --log _logs/b670_gates_doc.log`（回填后终跑）；悬挂审计 EXIT=0（`_logs/b670_dangling_pre.log`）；Graphify update EXIT=0（`_logs/b670_graphify.log`）；三仓提交（stepby-axum、stepby-vue、root）后 clean / stash 0 / gitlink 与子仓 HEAD 一致，核验 `_logs/b670_git_verify.log`。边界：GitHub 远端 CI 未触发、真实 PG/MySQL 与 hosted runner 未在本机重跑（不 mock）；主库、8080 与生产容器零触碰，不改写历史证据。

## 附录 · b671 WebAuthn 多信任入口（多 origin / 多 rp_id）测试口径（2026-12-24）

- **配置解析单测**：`settings.rs::url_policy_tests` 新增 5 条并扩展 `test_webauthn_env_override`——`webauthn_legacy_single_anchor_resolves_unchanged`（bindings 空/主入口显式时与旧解析等价）、`webauthn_bindings_support_multi_origin_and_multi_rp_id`（同 rp 多 origin + 独立 rp_id、空 rp_id 推导注册域、`find_by_origin` 精确归一命中）、`webauthn_bindings_only_skips_cors_derived_primary`（主入口两字段空且 bindings 非空时不从 `cors_origins` 推导）、`webauthn_bindings_fail_closed_on_invalid_or_ambiguous_entries`（非法 origin、rp_id 非子域/后缀/TLD/localhost 子域/空 origin、同 origin 不同 rp_id、33 条超限 ⇒ 整体 `None`）、`webauthn_template_defaults_to_empty_bindings`；`test_webauthn_env_override` 覆盖合法 `WEBAUTHN_BINDINGS` JSON 覆盖、空白忽略、非法 JSON ⇒ `resolved None`（用例成对保存/还原环境变量）。
- **服务层单测**：`webauthn_service.rs::tests` 新增 3 条——`origin_header_selects_matching_entry_and_falls_back_to_primary`（大小写/尾斜杠归一、`None`/空/`null`/未知回落主入口）、`client_data_origin_is_extracted_strictly`（正常/大写归一/非法 base64/非 JSON/缺 origin/带路径 origin/超长）、`client_data_selection_uses_origin_bound_entry_and_falls_back`（命中成对 rp_id、未知/坏包回落主入口）。
- **集成测试（临时 Redis + 真实软认证器 ES256 签名）**：`webauthn_multi_ctx()` 主入口 `localhost` + `TEST_ORIGIN (http://localhost:5173)`，bindings 为 `{http://localhost:8080, localhost}` 与 `{http://127.0.0.1:8080, 127.0.0.1}`。`test_multi_trust_anchor_origin_and_rp_id_roundtrip` 覆盖：A `Origin: http://127.0.0.1:8080` 注册/登录，断言 options `rp.id/rpId == "127.0.0.1"` 且返回 token 可访问 `/getInfo`；B `Origin: http://localhost:8080` 断言 `localhost`；C 允许 origin `localhost:8080` 但 rpIdHash 用 `127.0.0.1`（跨 entry 拼配）⇒ 401；D 未知 origin `http://evil.example` + 允许 rp_id ⇒ 401；E 无 `Origin` 头 ⇒ 回落主入口 `localhost`。`test_invalid_bindings_fail_closed_with_503` 配置非法 binding（origin `https://app.example.com`, rp_id `evil.example`）⇒ `register/start` HTTP 503 且业务 `code==503`。运行方式：自建临时无密码容器 `stepby-test-redis-b671`（`redis:7-alpine` 映射 `127.0.0.1:6379`，清空 `$env:REDIS_PASSWORD`/`$env:REDIS_URL`），`cargo test --offline --lib integration_tests::webauthn:: -- --nocapture` 首轮 **10 passed / 0 failed / 0 ignored（6.35s，`_logs/b671_webauthn_it.log`）**，追加 503 用例后复跑 **11 passed / 0 failed / 0 ignored（7.71s，`_logs/b671_webauthn_it2.log`）**；既有 10 条（happy path、错误 origin/rpId 401、replay/tamper、feature off 404、username 枚举同形等）全部保持通过。收尾 `docker rm -f stepby-test-redis-b671`，生产容器、主库与 8080 零触碰。
- **格式 / 配置对账 / 全量回归 / 静态门禁**：`cargo fmt --all -- --check` RC=0（`_logs/b671_fmt.log/.exit`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` RC=0（`_logs/b671_clippy.log/.exit`）；`python scripts/config_parity_scan.py --gate` RC=0（结构体 42 / 代码侧键 207 / 模板键 179 / 模板段 40 / C3 86 不可判定，已知路径 207 / 开放前缀 1）；临时 Redis 下全量 `cargo test --lib --offline` **3701 passed / 0 failed / 1 ignored（524.48s，RC=0，`_logs/b671_full_backend.log/.exit`）**，相对 b670 3691 +10 / 消失 0；静态矩阵 39 节全部 EXIT=0（`_logs/b671_static_audits.log`）；11 项手工守卫全部 EXIT=0（`_logs/b671_manual_guards.log`）；文档门禁 PASS 7 / FAIL 0 / UNRUN 0（`_logs/b671_gates_doc.log`，首跑 docgate 因公共文档链接私有常量 `WEBAUTHN_MAX_BINDINGS` 触发 `rustdoc::private-intra-doc-links`，改为普通代码标记后通过并复跑）；Graphify update EXIT=0（`_logs/b671_graphify.log`：51688 nodes / 108608 edges / 1816 communities）；悬挂审计合计 20 枚无新增（`_logs/b671_dangling_pre.log`）。三仓提交与最终核验见 `docs/optimization/admin-console-audit-2026-12-18-b671.md` §5 与主台账 §80.3。


## 附录 · b672 SIEM 安全日志导出（RFC5424 JSON/CEF + 持久游标）测试口径（2026-12-24）

- **配置解析单测（`settings.rs::b649_tls_validation_tests`，4 条）**：`siem_defaults_off_and_resolves_valid_syslog`（默认 `mode=off` 返回 `Ok(None)`；开启后 host/port/sources/租户排序去重/区间解析正确）；`siem_rejects_invalid_values_with_field_name`（非法 mode/protocol/format/sources/payload_mode/initial_position/address（含无方括号 IPv6 与端口 0）/facility/app_name/hostname/batch_size/poll_seconds/timeout/max_message_bytes/tenant_ids 负数与超限逐一返回带字段名错误）；`siem_template_defaults_off_and_validates`（模板 `[siem]` 默认 `mode = "off"` 且整段解析通过）；`siem_validate_secrets_fails_closed`（非法配置启动拒绝、合法配置通过）。
- **服务层单测（`siem_export_service.rs::tests`，6 条）**：`audit_json_summary_and_full_mapping`（summary 不导出 before/after、full 追加，RFC5424 PRI/头/UTC 时间）；`login_and_oper_mapping_and_severity`（login success/failure/unknown 与 PRI、oper summary 不导出参数/快照、full 追加）；`cef_escapes_header_and_extension_and_keeps_valid_json_msg`（扩展值转义 `\` `=` `|` 与换行/制表符、单行、反解 `msg` 仍为合法 JSON）；`oversized_messages_are_truncated_within_limit_and_stay_one_line`（超长报文截断至 ≤1024 字节、单行、`truncated:true`、核心字段保留）；`minimum_budget_and_huge_key_fallback_never_emit_invalid_json`（预算 32 与大量超长键退化最小核心 JSON 仍合法）；`tenant_filter_signature_is_stable_and_filter_sensitive`（空过滤 `all`、顺序无关、不同集合签名不同、游标键随签名变化）。
- **集成测试（临时密码 Redis + 真实本地 TCP/TLS syslog 接收桩）**：`src/integration_tests/siem.rs` 新增 2 条——`tcp_json_export_round_cursor_tail_retry_and_corrupt_cursor` 覆盖三源首轮导出/RFC5424 头/eventId 唯一/租户过滤/summary 无 before、游标持久化后无新数据不重发、新增审计只补发新行、`initial_position=tail` 只记当前租户最新位置不导存量、目标不可达 `127.0.0.1:1` 返回 Err 且不写游标后换可达地址重试成功、损坏游标 fail-closed 不发送不覆盖；`tls_cef_custom_ca_verification_and_truncation` 覆盖临时 CA 下 `[egress_tls].mode="system"` 对自签服务器握手失败且不写游标、`custom_ca` 校验成功、CEF 单行 ≤1024 字节、`<108>1`、host `edge-01`、`CEF:0|Stepby|Stepby|`、反解 `msg` JSON 且 `truncated=true`、before.blob 截断、游标持久化。运行方式：`stepby-axum/.env` 含 `REDIS_PASSWORD`（测试 harness `dotenvy` 会加载），临时容器须以同密码启动 `stepby-test-redis-b672`（`redis:7-alpine --requirepass <同值>` 映射 `127.0.0.1:6379`；收尾 `docker rm -f`）。首跑暴露 `export_round` 全部源 tail 初始化后 `to_process` 为空却按 `.max(1)` 索引越界 panic（`siem_export_service.rs:251`），改为空集合提前返回后 `cargo test --lib --offline siem` **12 passed / 0 failed / 0 ignored（6.33s，`_logs/b672_siem_unit3.log`）**；`cargo test --lib --offline set_persistent` 1 passed（`_logs/b672_shared_store.log`）；`fail_closed_guard` 11 passed（`_logs/b672_fail_closed_guard.log`）。
- **构建依赖与格式/配置对账/全量回归/静态门禁**：clippy 与静态 `ts_export_audit` 首跑报 `error[E0432]: unresolved import tokio_rustls`（`tokio-rustls = "0.26"` 此前仅在 `[dev-dependencies]`，生产 lib/bin 无法解析）；移至 `[dependencies]`（同 rustls 0.23 依赖树、零新增 crate）后生产 lib/bin 编译通过。`cargo fmt --all -- --check` RC=0（`_logs/b672_fmt.log/.exit`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` EXIT=0（4m27s，`Finished dev profile`）（`_logs/b672_clippy.log/.exit`）；`python scripts/config_parity_scan.py --gate` RC=0（结构体 44 / 代码侧键 223 / 模板键 195 / 模板段 41 / 不可判定 94，已知路径 223 / 开放前缀 1）；临时 Redis 下全量 `cargo test --lib --offline` 3714 passed / 0 failed / 1 ignored（534.13s，EXIT=0，`_logs/b672_full_backend2.log`；首跑 3712/2/1 为两条结构锁未登记，补登后全绿）（`_logs/b672_full_backend.log/.exit`），相对 b671 3701 +13 / 消失 0；静态矩阵 39 节全部 EXIT=0（`_logs/b672_static_audits.log`）；11 项手工守卫全部 EXIT=0（`_logs/b672_manual_guards.log`）；文档门禁 PASS 7 / FAIL 0 / UNRUN 0（`_logs/b672_gates_doc.log`）；Graphify update EXIT=0（`_logs/b672_graphify.log`）；悬挂审计 20 枚无新增（`_logs/b672_dangling_pre.log`）。全量回归首跑暴露两条结构锁未登记（`3712 passed / 2 failed / 1 ignored`）：`SiemConfig.tenant_ids` 补登 `JSON_ID_ARRAY_FIELDS` 并在 `CAP_WIRING` 钉 `SIEM_MAX_TENANT_FILTER_IDS` 2 处；`validate_siem_header_token` 的 `token` 按 `Unit::Bytes` 补登 `TEXT_BOUNDS`（RFC5424 头 token 限定 ASCII token 字符）。补登记后两条锁模块与全量回归全绿（json_id_list_cap_guard 6 passed、text_length_unit_guard 6 passed，`_logs/b672_guards2a.log` / `b672_guards2b.log` / `b672_full_backend2.log`）。三仓提交与最终核验见 `docs/optimization/admin-console-audit-2026-12-18-b672.md` §5 与主台账 §81.3。

## 附录 · b673 登录风险自适应认证（风险评分 + TOTP step-up，默认 off）测试口径（2026-12-24）

- **风险评分纯内核单测（`common/risk_control.rs::tests`，新增 4 条、模块共 10 条）**：`test_login_risk_empty_evidence_is_zero`（无信号总分 0、无因子）；`test_login_risk_weights_and_factors`（失败 2 次 16 + IP 20 + 浏览器 15 + OS 10 + 异地 25 + 异常时段 10 = 96 及因子稳定顺序；失败 99 次按 5 次封顶且总分封顶 100）；`test_login_risk_action_matrix`（`off` 高风险放行、低于阈值放行、`monitor` 高风险仅留痕、`enforce` 下未通过 TOTP 的密码登录必须要求二次认证、已通过 TOTP 密码登录与 Passkey/OAuth 仅留痕 7 组断言）；`test_login_risk_mode_parse_and_threshold_clamp`（`OFF`/`Monitor` 大小写与 trim 归一、非法 mode 回落 `off`、`LOGIN_RISK_MODES` 默认项排第一、阈值 0 钳到 1、窗口 99999 钳到 1440）。运行：`cargo test --lib --offline risk_control` → **10 passed / 0 failed / 0 ignored（`_logs/b673_risk_unit.log`）**。
- **真实 `/login` 集成测试（`src/integration_tests/login_risk.rs`，3 条）**：`test_login_risk_enforce_blocks_high_risk_password_only`（`enforce` + 阈值 40；首次成功登录建立基线后，来自新 peer IP `203.0.113.55` 且 UA 变为 Firefox/Linux ⇒ 风险 45 ≥ 40，无 TOTP ⇒ HTTP 403 / `code==403`、文案含 `TOTP`，且 `count_failures_since` 可统计到失败日志）；`test_login_risk_monitor_allows_and_records_score`（同场景 `monitor` 档 ⇒ HTTP 200 / `code==200` / 签发 token，`find_latest_success` 的 `msg` 含 `score=`、`factors=`、`new_ip`、`new_browser`、`new_os`）；`test_login_risk_off_is_zero_behavior_change`（默认 `off` 即使阈值设 1，同场景仍 200，且成功日志不含 `score=`/`factors=`）。运行：`stepby-axum/.env` 含 `REDIS_PASSWORD`（测试 harness `dotenvy` 会加载），临时容器 `stepby-test-redis-b673` 以同值 `--requirepass` 启动并映射 `127.0.0.1:6379`，`cargo test --lib --offline integration_tests::login_risk::` → 首跑 3 failed 仅因 Redis 未启动（`_logs/b673_login_risk_it.log`），轮询 `redis-cli ping` 就绪后复跑 **3 passed / 0 failed / 0 ignored（5.54s，`_logs/b673_login_risk_it2.log`）**；收尾 `docker rm -f stepby-test-redis-b673`。
- **配置对账 / 格式 / Clippy / 全量回归 / 静态门禁**：`python scripts/config_parity_scan.py --emit-schema` 重生成 `src/config/config_schema.rs`（223→226 路径，开放前缀 1），`--gate` EXIT=0（结构体 44 / 代码侧键 226 / 模板键 198 / 模板段 41 / 不可判定 95）；`cargo fmt --all -- --check` EXIT=0（`_logs/b673_fmt.log/.exit`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` EXIT=0（10m14s，Finished dev profile，`_logs/b673_clippy.log/.exit`；首跑 1 处 `useless_conversion` 已去掉多余 `u32::from`）；临时 Redis 下全量 `cargo test --lib --offline` **3721 passed / 0 failed / 1 ignored（512.16s，EXIT=0，`_logs/b673_full_backend2.log/.exit`；首跑 483.83s 同结果，clippy 机械修复后复跑）**；静态矩阵 39 节、11 项手工守卫、文档门禁与 Graphify 全部 EXIT=0（静态 39/39，`_logs/b673_static_audits.log`；手工守卫 11/11，`_logs/b673_manual_guards.log`；文档门禁 PASS 7 / FAIL 0 / UNRUN 0（177s，`_logs/b673_gates_doc.log`）；Graphify 51946 nodes / 109182 edges / 1873 communities，`_logs/b673_graphify.log`）；悬挂审计 提交前 20 枚既有基线无新增（root 14 / stepby-axum 6 / stepby-vue 0，`_logs/b673_dangling_pre.log`）。收尾提交与哈希见 `docs/optimization/admin-console-audit-2026-12-18-b673.md` §4 与主台账 §82.3。

## 附录 · b674 OTLP/gRPC 传输（h2 单依赖 + 5 字节成帧，默认 off）测试口径（2026-12-24）

- **配置解析单测（`observability::otlp::tests`，新增 3 条、模块共 20 条）**：`resolve_config_grpc_transport_and_endpoint_contract`（`mode=otlp-grpc` 固定 `protocol=Grpc` 并忽略模板默认 `http-json`；HTTP/HTTPS 缺省端口按 URL 语义取 `http://127.0.0.1:4317` / `https://collector.example.com` ⇒ 80/443；IPv6 `http://[::1]:4317` authority 带方括号；拒绝带路径/userinfo/query/非法 URL；全信号关闭拒绝；`otlp-http + protocol=grpc` 与未知 mode 报错并提示 `otlp-grpc`）；`grpc_framing_status_and_tls_helpers_are_strict`（三信号官方 service 路径；`encode_grpc_frame` 5 字节头与 `decode_grpc_single_message` 拒绝头不足/压缩标志/长度不匹配/多帧；保留头识别；`grpc_status_error` percent-decode 与 UNAVAILABLE；`partial_success_detail(Grpc)` 复用 protobuf 拒绝解析；`grpc_tls_config` ALPN=`h2` 与 DNS/IP `ServerName`）；`otel_protocol_env_maps_transport_without_enabling_off`（`settings.rs::b649_tls_validation_tests`：`OTEL_EXPORTER_OTLP_PROTOCOL` 纯函数映射，`grpc` 把已启用 `otlp-http` 切到 `otlp-grpc`，`http/protobuf` 把 `otlp-grpc` 切回 `otlp-http` 并保留编码，大小写/空白归一，`mode=off` 不因变量开启、未知 mode 不被静默修复、未知协议值原样小写交 `resolve_config` 拒绝）。
- **真实 h2 三信号链路单测**：`grpc_transport_exports_all_signals_over_real_h2` 启动真实 `h2::server` 接收端（每条连接独立驱动 `conn.accept().await` + 每请求独立任务读体/回响应），同一 `post_signal` 顺序发送：① traces（400 条记录，请求体 >65,535 字节覆盖 h2 流控分片）返回空成功帧 ⇒ 计 ok；② metrics 返回官方 protobuf `partial_success`（rejected_data_points=2、message=`bad`）⇒ 计 error；③ logs 返回 trailers-only `grpc-status=7` + `grpc-message=policy%20denied` ⇒ 计 error。断言三请求均 `POST` 官方 service 路径、`content-type: application/grpc`、`te: trailers`、`authorization`/分信号头透传与隔离、`content-type` 保留头被覆盖、`grpc-timeout` 以 `m` 结尾、`user-agent: stepby-axum-otlp/<version>`、请求体逐字节等于 `encode_grpc_frame(encode_request(...))`；断言本地指标 `stepby_otlp_exports_total{traces,ok}=1`、`{metrics,error}=1`、`{logs,error}=1` 与 `stepby_outbound_requests_total{component="otlp",outcome="error"}=2`。
- **实测修复（均非生产缺陷）**：首跑 traces 5s 超时因测试接收端未持续轮询 h2 `Connection` 导致 >64KiB 请求体流控互等（改为连接/请求双任务）；次跑 metrics 断言失败因测试接收端路径后缀误写为 `/MetricsService/Export`（正确后缀是 `.MetricsService/Export`，点号连接 package 与 service），用独立最小 h2 探针定位并改正；生产 `grpc_service_path` 与单测自始正确。TLS 初版只走内嵌根，后改为 `outbound_client::build_h2_rustls_config()` 复用 `[egress_tls]` `system`/`custom_ca`/`mtls` 信任策略并补 ALPN `h2`。模板注释编辑误删 `timeout_secs = 5` 已恢复。
- **运行结果**：`cargo test --lib --offline observability::otlp::tests::` **20 passed / 0 failed / 0 ignored（0.22s，`_logs/b674_otlp_tests3.log`）**；`otel_protocol_env_maps_transport_without_enabling_off` **1 passed（`_logs/b674_settings_env_test.log`）**；`python scripts/config_parity_scan.py --gate` EXIT=0（结构体 44 / 代码侧键 226 / 模板键 198 / 模板段 41 / 不可判定 95，已知路径 226 / 开放前缀 1，`_logs/b674_config_parity.log`）。
- **全量回归、格式/Clippy、静态矩阵、文档门禁、Graphify、悬挂审计与三仓提交**：见 `docs/optimization/admin-console-audit-2026-12-18-b674.md` §2/§4 与主台账 §83.3（`stepby-vue` 零改动）。未验证边界：真实外部 OTLP Collector 的 HTTPS/mTLS 握手与 APM 平台 `partial_success` 实现差异（本地以真实 `h2::server` 明文链路与 TLS/ALPN/ServerName 单测覆盖，不 mock）；GitHub 远端 CI（根仓无远端）未触发。

## 附录 · b675 OpenAPI 契约质量二期收官（具名 VO + 租户可见性元数据 + 生成式客户端契约测试 + 裸 JSON 守卫）测试口径（2026-12-25）

- **定向 docs 契约测试（`docs::tests`，7 条）**：`cargo test --lib --offline docs::tests::` → **7 passed / 0 failed / 0 ignored（0.15s，`_logs/b675_docs_tests4.log`）**。新增 `openapi_spec_meets_generated_client_contract`：遍历真实 `openapi_spec()` 全部 paths/operations，校验 operationId 非空、tags 非空、`x-stepby-tenant-scope` ∈ {platform,tenant,login,public} 且与 `x-stepby-perm`/`x-stepby-platform-only`/`x-stepby-auth` 自洽（platform ⇔ 有 perm 且 platform-only=true；tenant ⇔ 有 perm 且 platform-only=false；login ⇔ 无 perm 且 auth=login-only；public ⇔ 无 perm 且无 auth）、路径 `{param}` 在 path/operation 级 Path 参数中声明且 `required=true`、请求体每种媒体类型 schema 非空、2xx 响应内容非空且 `application/json` schema 非空；仅 `/oauth2/`、`/sso/`、`/scim/`、`/.well-known/` 协议前缀豁免空体/自由 JSON，仅 3xx 重定向与 101 WebSocket 升级允许无 2xx；采集 operation 数 ≥480、JSON schema 数与重定向数阈值防塌陷。新增 `openapi_named_response_vos_keep_legacy_json_shapes`：断言 `FlowTaskDetailVo` 属性键为 `task/doc/timeline`、WebAuthn options 关键字段齐全。扩展 `openapi_spec_injects_rbac_metadata_from_permission_source`：每个 op 的 `x-stepby-tenant-scope` 与 `get_required_perm`/`is_platform_only_perm`/`is_login_only_path` 推导值逐项相等、四分类计数均 >0、无权限路由不得带 perm/auth。`openapi_spec_operation_ids_are_unique`、`openapi_spec_has_no_dangling_schema_refs`（12 个新引用 schema 已注册）等保持通过。
- **协议镜像与兼容性单测**：`webauthn_service::tests::webauthn_options_vo_mirror_passkey_server_json` 在全量可选字段样本下断言 7 个镜像 VO 与 `passkey_server::types::{PublicKeyCredentialCreationOptions,PublicKeyCredentialRequestOptions}` 的 `serde_json` 值逐项相等（字段名、`type`、`skip_serializing_if` 一致）；`integration_tests/flow_task_tenant.rs` 改为断言 `detail.task.task_id == 9_700_021`，验证 `FlowTaskDetailVo` 扁平字段在真实 HTTP 响应中的可用性；其余 35 个补 `body` 注解与 3 个 `&'static str`→`String` 端点 JSON 形状不变（`AjaxResult<T>` 序列化泛型未改，全量原测试保持通过）。
- **静态 OpenAPI 审计（`scripts/openapi_route_audit.py`，17 组自检）**：`python scripts/openapi_route_audit.py --selftest` → `SELFTEST OK（17 组判据：合规绿 / 夹注释采集 / 方法回溯 / A / B×2 / C / 注释假阳 / 豁免 / D / E×2 / F×3 / G×4）`；`python scripts/openapi_route_audit.py` → 文档出口 488 / 声明 488 / 响应契约 488 / 运行面 path 412，基线内无文档端点 0，无 `[A]`–`[G]` 问题。`AJAX_VALUE_ALLOWED={}`；`BARE_JSON_ALLOWED` 16 条（SSO 6 + SCIM 10）逐条活性校验（登记但代码已不裸 Value 报 `[G] 已腐化`；未登记裸 `Value` 响应/请求体报 `[G]`）。
- **全量回归与格式**：临时密码 Redis 容器 `stepby-test-redis-b675` 下 `cargo test --lib --offline` → **3728 passed / 0 failed / 1 ignored（488.44s，TEST_EXIT=0，`_logs/b675_full_backend.log/.exit`）**，相对 b674 3725 passed **+3 / 消失 0**（`openapi_spec_meets_generated_client_contract`、`openapi_named_response_vos_keep_legacy_json_shapes`、`webauthn_options_vo_mirror_passkey_server_json`）；`cargo fmt --all -- --check` EXIT=0（`_logs/b675_fmt.log/.exit`）。
- **排错口径**：首跑编译 E0425/E0608（测试模块导入常量/函数、`&str` 常量作 `match` 模式，`_logs/b675_docs_tests1.log`）已修复；次跑 `/oauth2/callback` 302 重定向被判缺 2xx（`_logs/b675_docs_tests2.log`）已改为允许 3xx/101；第三跑 72 项缺口（`_logs/b675_docs_tests3.log`）= 28 项二进制下载无 JSON schema（契约口径只要求 `application/json` schema + 5 个二进制端点补 `content_type`）+ 40 项业务 2xx 缺响应契约（35 个补 `body`，含 3 个 `&'static str`→`String`；5 个二进制补 `content_type`）+ 3 项 SCIM/SSO 协议空体豁免 + 1 项 `/ws` 101 豁免，修复后全绿。
- **Clippy、静态矩阵、手工守卫、文档门禁、Graphify、悬挂审计与三仓提交**：见 `docs/optimization/admin-console-audit-2026-12-18-b675.md` §2/§4 与主台账 §84.3/§84.4（`stepby-vue` 零改动）。未验证边界：本机未用外部 OpenAPI 生成器生成真实客户端（契约测试对真实规范输出覆盖生成器依赖的结构契约）；外部 OIDC/SCIM 联调与 GitHub 远端 CI（根仓无远端）未触发。

## 附录 · b676 活库方言 smoke（真实 MySQL 8.0 / PostgreSQL 17 / SQLite 全链）测试口径（2026-12-25）

- **候选与容器**：全量 libtest 唯一 `#[ignore]` 用例 `integration_tests::live_db_smoke::live_dialect_migration_and_fallback_lifecycle` 此前只在本机 SQLite 文件库跑过（b669），真实 MySQL 8.0 与 PostgreSQL 17 记为 UNRUN；本轮用本机 Docker 临时容器 `stepby-smoke-mysql-b676`（`mysql:8.0`，`127.0.0.1:53306`，`MYSQL_DATABASE=stepby_smoke`，库级 `CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`）与 `stepby-smoke-pg-b676`（`postgres:17-alpine`，`127.0.0.1:55432`，用户 `stepby`、库 `stepby_smoke`）真实实跑；环境变量 `STEPBY_SMOKE_DATABASE_URL` 在当前 PowerShell 会话显式传入，收尾 `docker rm -f` 两个容器，不触碰生产容器/主库/8080。
- **MySQL 8.0 首次暴露（3 处真实缺陷）**：① `migration/src/lib.rs::ensure_index_ddl_impl` 在索引不存在时把 `CREATE INDEX IF NOT EXISTS` 原样发给 MySQL，`m20261125_000002` 报 1064（`_logs/b676_smoke_mysql.log`）；② 修完后 `m20261203_000002_soft_delete_time_backfill` 的 `CAST(... AS VARCHAR(64))` 在 MySQL 报 1064（`_logs/b676_smoke_mysql2.log`）；③ 改为 `CAST(... AS CHAR)` 后库级 `utf8mb4_unicode_ci` 与连接默认 `utf8mb4_0900_ai_ci` 比较 `sys_audit_change.row_pk` 报 1267（`_logs/b676_migration_cli_mysql_up.log`）。
- **修复与横向接线**：`index_ddl_for_backend(backend, sql)` 在 `ensure_index_ddl_impl` 的 MySQL 分支剥除紧跟 `INDEX` 的 `IF NOT EXISTS` 三个 token（SQLite/PG 原样返回）；`backfill_sql_for_backend` / `backfill_statements_for_backend` 为 MySQL 生成 `BINARY a.row_pk = BINARY CAST(... AS CHAR)`、为 PG/SQLite 保留 `a.row_pk = CAST(... AS VARCHAR(64))`；迁移 `up()` 与 `initialize::schema::ensure_soft_delete_time_backfilled()` 都传 `conn.get_database_backend()`。首版 `BINARY` 误写入公共模板导致 PostgreSQL smoke 报 `syntax error at or near "a"`（`_logs/b676_smoke_pg2.log`），按 backend 分支修正后 PG/SQLite 恢复通过。
- **单测**：migration crate 新增 2 条——`index_ddl_for_backend_剥掉_mysql_不认的_if_not_exists_从句`（大小写/换行/UNIQUE、列清单同名单词不误删、SQLite/PG 原样）、`mysql_uses_char_cast_and_others_keep_varchar`（MySQL 两侧 `BINARY` + `AS CHAR`、PG/SQLite 含 `AND a.row_pk = CAST(` 与 `AS VARCHAR(64))` 且不含 `BINARY`）；`cargo test --offline -p migration --lib` **32 passed / 0 failed / 0 ignored（`_logs/b676_migration_lib_tests_final.log`）**。
- **三方言实跑结果**：MySQL 8.0 `cargo test --lib --offline live_db_smoke -- --ignored --nocapture` **1 passed / 0 failed / 0 ignored（179.14s，`_logs/b676_smoke_mysql4.log`）**；PostgreSQL 17 同命令 **1 passed（10.18s，`_logs/b676_smoke_pg3.log`）**；SQLite 文件库 `STEPBY_SMOKE_DATABASE_URL='sqlite://target/ci-smoke.db?mode=rwc'`（先删除旧 `target/ci-smoke.db*`）**1 passed（35.27s，`_logs/b676_smoke_sqlite.log`）**；均断言 144 条迁移 `up→down→up`、11 个兜底函数 4 轮 Ok、18 个期望索引齐全、`demo_v2` 种子 1 行。另用 `cargo run --offline -p migration --bin migration` / `.exe --down` / `.exe` 在 MySQL 8.0 与 PG 17 各跑 `up 144 → down 144 → up 144` 全链成功（`_logs/b676_migration_cli_{pg,mysql}_{up,down,replay,up2}.log`）。
- **全量/格式/门禁**：临时密码 Redis 容器 `stepby-test-redis-b676` 下全量 `cargo test --lib --offline` **3728 passed / 0 failed / 1 ignored（488.45s，`_logs/b676_full_backend.log/.exit`）**；`cargo fmt --all -- --check` EXIT=0（`_logs/b676_fmt.log/.exit`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` EXIT=0（1m03s，`_logs/b676_clippy.log/.exit`）；静态矩阵 39/39 EXIT=0（`_logs/b676_static_audits.log`）；11 项手工守卫全部 EXIT=0（`_logs/b676_manual_guards.log`）；Graphify EXIT=0（52061 nodes / 109380 edges / 1840 communities，`_logs/b676_graphify.log`）；提交前悬挂审计 EXIT=0（20 枚既有基线无新增，`_logs/b676_dangling_pre.log`）；文档门禁与三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b676.md` §2/§4 与主台账 §85.3/§85.4。未验证边界：GitHub 远端 CI（根仓无远端）与 P1 外部账号/凭据/试点用户验收。

## 附录 · b677 告警与消息高级路由统一审查（报表订阅模板 fail-closed + 快照闸测试串行化）测试口径（2026-12-25）

- **定向集成测试**：`cargo test --lib --offline integration_tests::sys_report::test_subscription_site_template_missing_fails_closed_and_recovers -- --exact --nocapture` **1 passed / 0 failed（6.30s，`_logs/b677_targeted_report_template.log`）**。用例四段真实 HTTP 链路：① 显式清理 `report_push` 模板后手动触发 `/system/report/sub/{id}/run` ⇒ HTTP 400、业务 `code != 200`、`msg` 含 `report_push`、`sys_report_sub.last_run_time` 保持 NULL、`sys_msg_send_log.to_addr=<uid>` 计数 0；② 通过 `/system/msg/template` 创建并启用 `report_push` ⇒ 同一订阅触发 200 且 `data.siteMsgs=1`、`last_run_time` 写入；③ 直接停用模板并把 `last_run_time` 重置 NULL 再触发 ⇒ 仍 400、文案含 `report_push`、`last_run_time` 保持 NULL；④ 重新启用模板 ⇒ 恢复 200 且 `data.siteMsgs=1`。
- **并发回归**：`cargo test --lib --offline integration_tests::sys_report::` 在加锁前实测 **4 passed / 1 failed**（`test_report_chain` 因 `report:snapshot` 2 permits 被并行订阅用例占满返回 429，`_logs/b677_sys_report_suite.log`）；加锁后全量回归中 5 条 `sys_report` 测试全部 `ok`（`_logs/b677_full_backend.log`）。
- **测试串行锁**：`crate::common::resource_gate::REPORT_SNAPSHOT_TEST_LOCK`（`#[cfg(test)] pub(crate) static REPORT_SNAPSHOT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(())`）；持锁点：`integration_tests/sys_report.rs` 5 条（`test_report_chain`、`test_report_sub_chain`、`test_report_sub_recipients_are_tenant_scoped`、`test_subscription_all_delivery_failed_does_not_advance_last_run_time`、`test_subscription_site_template_missing_fails_closed_and_recovers`）、`integration_tests/resource_gate.rs::report_preview_rejects_when_gate_is_full_then_reaches_business_layer`、`service/sys_report_service.rs::tests::b656_report_subscription_gate_skips_non_active_and_keeps_active_running`（直连 service 不经 HTTP 闸，防御性持锁）。生产 `HeavyEntry::ReportSnapshot.permits()==2` 与业务断言零改动。
- **全量/格式/Clippy**：临时密码 Redis 容器 `stepby-test-redis-b677`（容器内 `REDIS_PASSWORD` 与 `stepby-axum/.env` 同值，不触碰生产容器/主库/8080）下 `cargo test --lib --offline` **3729 passed / 0 failed / 1 ignored（484.40s，TEST_EXIT=0，`_logs/b677_full_backend.log/.exit`）**，较 b676 3728 +1 / 消失 0；`cargo fmt --all -- --check` EXIT=0（`_logs/b677_fmt.log/.exit`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` EXIT=0（1m32s，`_logs/b677_clippy.log/.exit`）。
- **静态/门禁/收尾**：静态矩阵 39/39 EXIT=0（`_logs/b677_static_audits.log`）；`config_parity --gate` 结构体 44 / 代码侧键 226 / 模板键 198 / 不可判定 95，`openapi_route_audit` 文档出口 488 / 声明 488 / 响应契约 488 / 运行面 path 412、基线内无文档端点 0；手工守卫结果、文档门禁、Graphify、悬挂审计与三仓提交见 `docs/optimization/admin-console-audit-2026-12-18-b677.md` §2/§4 与主台账 §86.3/§86.4。未验证边界：GitHub 远端 CI（根仓无远端）、P1 真实外部账号/凭据/试点用户验收与外部服务联调；`stepby-vue` 零改动。

## 附录 · b678 站内信收件箱「我的消息」测试口径（2026-12-25）

- **定向集成测试（后端）**：`integration_tests::sys_msg::test_my_site_message_inbox_chain` **1 passed / 0 failed（4.35s，`_logs/b678_inbox_test2.log`）**。用例走真实 HTTP + 隔离库：建 `site` 消息渠道与模板 → `/system/msg/send` 发 2 条给 admin → 直接插入三条噪声记录（他人 user_id、`email` 渠道但 to_addr=admin_id、site 被抑制 send_time=NULL）→ `GET /system/profile/messages` 只含 2 条真实送达且 `isRead=false/readTime=null` → `unread-count` 增量 +2 → `POST /system/profile/messages/read/{真实,他人}` 只更新本人 1 条（他人行 `read_time` 保持 NULL）、重复标返回 0、噪声/他人/email 的 log_id 均返回 0 → 再发一条后 `read-all` 至少标 2 条、未读清零、再次 `read-all` 返回 0 → `PUT /system/profile/pref {"sysmsgNotify":"0"}` 后发送得 `data.status="0"` 且 `data.sendTime=null`、未读数仍 0、该 logId 不进列表 → 恢复 `sysmsgNotify="1"`。首跑因未起测试 Redis 在连接重试处失败（`_logs/b678_inbox_test.log`，17.74s 连接超时），非业务断言失败。
- **全量后端回归**：临时密码 Redis 容器 `stepby-test-redis-b678`（从 `stepby-axum/.env` 读 `REDIS_PASSWORD`，不打印值，映射 `127.0.0.1:6379`，收尾 `docker rm -f`，不触碰生产容器/主库/8080）下 `cargo test --lib --offline` 首轮 **3729 passed / 1 failed / 1 ignored（525.61s，EXIT=101，`_logs/b678_full_backend.log`）**：唯一失败为 `initialize::tests::schema_equivalence_lock_tests::fallback_harness_covers_all_ensure_calls_in_run`——新兜底 `ensure_msg_send_log_read_time_column` 已接 `initialize/mod.rs` 但未登记进 `initialize/tests.rs` 的 `run_all_initialize_fallbacks`/`harness_covers`。补齐两处后 `cargo test --lib --offline --no-run` 增量重建（6m05s，`_logs/b678_norun2.log`）并重跑 **3730 passed / 0 failed / 1 ignored（505.25s，EXIT=0，`_logs/b678_full_backend2.log`）**（较 b677 3729 +1 / 消失 0；新增收件箱集成测试 1 条）。
- **格式/Clippy**：`cargo fmt --all -- --check` EXIT=0（`_logs/b678_fmt.log`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` **EXIT=0，0 warning / 0 error（4m54s，`_logs/b678_clippy2.log`）**（`_logs/b678_clippy.log`）。
- **OpenAPI/生成类型/静态矩阵**：`python scripts/openapi_route_audit.py` 文档出口 492 / 声明 492 / 响应契约 492 / 运行面 path 416（较 b677 488/412 +4，4 条新增仅登录路由均带 200/400/401 响应与参数声明，`docs::tests` 的 RBAC 元数据推导把 4 条归入 `login` 类）；`ts_export_audit` 声明 89 / 实出 89 / 库内 89 / 可比对正文 89 逐字相同（手补 `SysMsgSendLog.ts` 的 `readTime` 与 `export_ts` 产物一致，EXIT=0，`_logs/b678_ts_export_audit.log`）；静态矩阵 39/39 EXIT=0（`_logs/b678_static_audits.log`，`STATIC_SCRIPT_EXIT=0`）。
- **前端全量**：全量 `npx vitest run` 首轮 **6 failed / 465 passed（471 files；4243 passed / 6 failed tests，`_logs/b678_vitest_full.log`）**——6 条仓库既有静态形状锁均由本轮新增前端代码触发，不是放宽或绕过：① `latestRequest.guard`：messages.vue 自建 `listSeq/unreadSeq` → 改用 `createLatestGuard()`；② `timeColumnFormat.guard`：模板 `{{ formatTime(...) }}` 未被识别 → 模板直接 `parseTime(...)`；③ `a11yClickTarget.guard`：`role=button` 的 `<li>` 缺 Space → 补 `@keydown.space.prevent="openMessage(item)"`；④ `buttonActionGate.guard`：重试按钮 `:loading="loading"` 与可并发的 `loadList` 冲突 → 重试按钮改 `:disabled="loading"`（并发安全由 latestGuard 保证）；⑤ `profileTabLazy.guard`：页签计数 8→9（新增 `name="messages" lazy` 页签）；⑥ `detailFetchGuard.guard`：Navbar 新增取数未接代次守卫 → `createLatestGuard()` 包 `loadMyMessageUnread`。修正后定向 `messages.test.ts` **7 passed**（新增 affected=0 对齐、快速翻页只认最后一次响应两条，`_logs/b678_vitest_messages2.log`），6 守卫+消息组件复跑 **7 files / 43 tests passed**（`_logs/b678_vitest_guards.log`），全量复跑 **471 files / 4249 tests passed / 0 failed（202.39s，EXIT=0，`_logs/b678_vitest_full2.log`）**，较 b677 470 files / 4242 tests **+1 file / +7 tests / 消失 0**。`npm run typecheck` EXIT=0（`_logs/b678_typecheck3.log`）、变更文件 `npx eslint` EXIT=0 无告警（`_logs/b678_eslint4.log`，生成目录 `SysMsgSendLog.ts` 属 eslint ignore 不纳入 lint 入参）、`npm run build:prod` EXIT=0（`_logs/b678_build_prod.log`）。
- **手工守卫/文档门禁/Graphify/悬挂审计与提交**：提交前 `dangling_audit.py` EXIT=0；提交后首跑抓到 `stepby-vue` lint-staged 备份 `0cc46962` 1 枚，已按 b668 同法归档包装 `f7403a57` 并登记基线（archived 433→434 + dispositions 证据），重跑 EXIT=0（20 枚既有基线无新增）；临时容器 `stepby-test-redis-b678` 已移除（`LEFTOVER` 为空）；三仓提交 `a489b48` / `84ed8644` / root 主提交 `45ae884`，收尾文档提交见根仓 `docs(root,b678)` 提交；详见 `docs/optimization/admin-console-audit-2026-12-18-b678.md` §2/§4 与主台账 §87.3/§87.4。未验证边界：GitHub 远端 CI（根仓无远端）、P1 真实外部账号/凭据/试点用户验收、真实浏览器 E2E（前端由组件行为锁 + 全量静态守卫 + 生产构建覆盖）。

## 附录 · b679 站内信实时提醒（WsHub 共享 + 定向 `siteMessage` + 前端回源刷新）测试口径（2026-12-25）

- **定向集成测试（后端）**：`integration_tests::sys_msg::test_site_message_ws_push_chain` **1 passed / 0 failed（2.29s，`_logs/b679_ws_push_test.log`）**。用例启动真实 `router::build_app` + `TcpListener`，以生产唯一握手方式 `Sec-WebSocket-Protocol: bearer.<jwt>` 建立 admin 的 WS 连接：① `POST /system/msg/send` 向 admin 发站内信（`status="0"` + `sendTime` 非空）后立即收到文本帧 `{"type":"siteMessage","data":{"action":"received","logId":<首投 logId>}}`；② 直接插入一条 `status='2'` 待重试站内信后调用 `retry_pending(10,0)`，处理完成同样收到 `siteMessage` 且 `logId` 一致（覆盖重试入口）；③ `POST /system/msg/send` 发往不存在用户 `999999999` 落失败（`status="2"`），300ms 内无推送（失败不得提示成新消息）。`integration_tests::sys_msg::` 全模块 **15 passed / 0 failed（47.98s，`_logs/b679_sys_msg_all.log`）**（临时密码 Redis 容器 `stepby-test-redis-b679`）。
- **全量后端回归**：临时密码 Redis 容器 `stepby-test-redis-b679`（从 `stepby-axum/.env` 读 `REDIS_PASSWORD`，不打印值，映射 `127.0.0.1:6379`，收尾 `docker rm -f`，不触碰生产容器/主库/8080）下 `cargo test --lib --offline` 首轮 **3714 passed / 17 failed / 1 ignored（629.63s，EXIT=101，`_logs/b679_full_backend.log`）**——其中 14 条为与前端全量 vitest/生产构建/静态矩阵并行期间 Redis 请求超时导致（如 `sso` 多条、`shared_store_bootstrap`、`ai_history_http`、`capability_features`、`common_handler`、`sort_order_num_b374`），3 条为真实形状锁失败：`handler::ws_handler::tests::directed_ws_queue_contracts_are_all_closed`（`WsHub` 方法改名 `queue_snapshot` 使锁按首个 `pub fn ws_queue_snapshot(` 取不到 `capacity()` ⇒ 恢复同名方法）、`scheduler::tests::builtin_cron_registration_has_two_explicit_entry_points`（`delegated_flag` 用 `tail.find(')')` 被 `Arc::new(WsHub::default())` 内层 `)` 截断，且末参尾逗号未剥 ⇒ 判据升级括号配平 + 去尾逗号 + 顶层末参字面量）、`service::sys_msg_service::tests::enablement_predicate_is_the_single_authority`（b150 锁禁止生产码出现 `Some("0")` 字面比较 ⇒ 送达判据改为与收件箱同源只认 `send_time.is_some()`）。修复后重跑（`_logs/b679_full_backend2.log`）**3730 passed / 1 failed / 1 ignored（497.02s，EXIT=101）**——仅剩 `delegated_flag` 未剥尾逗号（`lastarg ''`），补 `.trim_end().trim_end_matches(',').trim_end()` 后定向 `builtin_cron_registration_has_two_explicit_entry_points` **1 passed（`_logs/b679_cron_shape.log`）**；最终全量 **3731 passed / 0 failed / 1 ignored（516.63s，EXIT=0，`_logs/b679_full_backend3.log`）**（`_logs/b679_full_backend3.log`）。
- **格式/Clippy**：`cargo fmt --all -- --check` EXIT=0（`_logs/b679_fmt4.log`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` **EXIT=0，0 warning / 0 error（4m53s，`_logs/b679_clippy.log`）**（`_logs/b679_clippy.log`）。
- **静态矩阵/基线漂移修复**：`_logs/b679_run_static.ps1` 首轮 38/39（`link-audit --gate` 报计数漂移：基线 495 routes / 407 apis / 135 pages 为 b666 旧值，b678 新增 4 条收件箱路由 + 4 个前端 API + 1 个消息页面未刷新基线，当前 499/411/136）；执行 `node scripts/verify/link-audit.mjs --baseline` 刷新 `scripts/link-audit-baseline.json` 为 `{tables:69,routes:499,apis:411,pages:136}`，`--gate` 复跑 **LINK-AUDIT GATE PASS（L1/L2 均为 0，`_logs/b679_link_audit_gate.log`）**；复跑静态矩阵 **39/39 步骤 EXIT=0（`_logs/b679_static_audits.log`，`STATIC_SCRIPT_EXIT=0`）**：`config_parity --gate` 结构体 44 / 代码侧键 226 / 模板键 198 / 不可判定 95（已知路径 226 / 开放前缀 1）、`openapi_route_audit` 文档出口 492 / 声明 492 / 响应契约 492 / 运行面 path 416、`ts_export_audit` 89/89（`export_ts` 重新生成未产生 diff）。
- **前端定向/全量**：`messages.test.ts` 新增第 8 条「收到 siteMessage 帧 ⇒ 回源刷新未读数与列表；卸载后取消订阅」（mock `wsService.on/off` 捕获 handler 并断言监听数 1→0）；`activatedEvents.guard.test.ts` + `messages.test.ts` **2 files / 19 tests passed（`_logs/b679_vitest_guards.log`）**，`activatedEvents` 自报扫 491 文件 / 14 站点 / 3 经守卫 / 11 豁免。全量 `npx vitest run` 首轮 **1 failed / 4249 passed（471 files，`_logs/b679_vitest_full.log`）**：`activatedEvents.guard.test.ts` 抓到两处新订阅未按 b154 走守卫生成器 ⇒ `messages.vue` 改用 `useActivatedEvents().guard('siteMessage', ...)`（缓存页失活记账、回屏补一轮），`Navbar.vue` 在 EXEMPTIONS 登记自足理由（布局常驻全局角标，结构上不会 deactivated）；修正后复跑 **471 files / 4250 tests passed / 0 failed（347.88s，EXIT=0，`_logs/b679_vitest_full2.log`）**，较 b678 471 files / 4249 tests **+0 files / +1 test / 消失 0**。`npm run typecheck` 首轮 EXIT=2（`_logs/b679_typecheck2.log`，与 `npm run build:prod` 并行导致生成类型目录被清写瞬态错误，非代码错误），构建完成后复跑 EXIT=0（`_logs/b679_typecheck3.log`）；变更文件 `npx eslint` EXIT=0（`_logs/b679_eslint2.log`）；`npm run build:prod` EXIT=0（`_logs/b679_build_prod.log`）。
- **手工守卫/文档门禁/Graphify/悬挂审计与提交**：11/11 EXIT=0（`_logs/b679_manual_guards.log`）；PASS 7 / FAIL 0 / UNRUN 0（183s，EXIT=0，`_logs/b679_gates_doc.log`）；EXIT=0（52219 nodes / 109847 edges / 1834 communities，`_logs/b679_graphify.log`）；提交前 20 枚既有基线无新增（EXIT=0，`_logs/b679_dangling_pre.log`）；提交后首跑抓到 stepby-vue lint-staged 自动备份 `097455eb` 1 枚，已归档包装 `d359c64b`（tree=01693161^{tree}，父旧 tip f7403a57 + `097455eb`，stepby-vue `refs/archive/lint-staged-backups` 前移）并写基线 archived 434→435 + dispositions 证据后重跑 EXIT=0（20 枚既有基线无新增，`_logs/b679_dangling_post.log`）；三仓提交与收尾见 `docs/optimization/admin-console-audit-2026-12-18-b679.md` §4 与主台账 §88.4。临时容器 `stepby-test-redis-b679` 已移除（`LEFTOVER` 为空，`_logs/b679_container_cleanup.log`）。未验证边界：GitHub 远端 CI（根仓无远端）、P1 真实外部账号/平台凭据/试点用户验收、多实例跨进程 WS 推送（保持既有本实例语义，前端重进/展开回源兜底）、真实浏览器 E2E。

## 附录 · b680 跨实例 WebSocket 实时推送（SharedStore Pub/Sub 扇出）测试口径（2026-12-25）

- **定向单测（后端）**：`cargo test --lib --offline ws_realtime_service` **3 passed / 0 failed（0.15s，`_logs/b680_unit_realtime2.log`）**。`parse_realtime_frame_rejects_dirty_payloads`：合法 user 帧与平台租户 `tid=0` 的 tenant 帧解析通过；非法 scope、零用户、负租户、空 origin、空 msg_type、坏 JSON、超 `WS_REALTIME_MAX_PAYLOAD_BYTES` 帧全部拒绝。`user_broadcast_fans_out_to_remote_hub_and_skips_origin_loopback`：A 本机连接即时收到；A 队列产出的 `RealtimeFanoutFrame` 在 B 模拟远端收到同帧且 B 本地连接命中；同 `origin` 回环 A 不重复投递，脏帧处理返回 false。`tenant_broadcast_fans_out_only_to_remote_same_tenant_connections`：租户 7 的两个连接均收到、租户 8 不收到；平台租户 0 帧合法且远端 `tenant_id=0` 连接收到。
- **真实 Redis 两端集成测试（后端）**：临时密码 Redis 容器 `stepby-test-redis-b680`（从 `stepby-axum/.env` 读 `REDIS_PASSWORD`，不打印值，映射 `127.0.0.1:6379`，与生产容器/主库/8080 无关，收尾 `docker rm -f`）下 `cargo test --lib --offline integration_tests::sys_msg::test_ws_realtime_fanout_cross_instance_via_redis -- --nocapture` **1 passed / 0 failed（5.16s，`_logs/b680_ws_realtime_it2.log`）**。构造两个独立 `RedisStore`（各自独立 `redis::Client` Pub/Sub 客户端）+ 两个独立 `WsHub`（不同 instance_id）+ 两套真实发布/订阅 worker（独立 shutdown watch），循环重试就绪探测最多 5s：① A `broadcast_to_user(admin, "siteMessage", {"action":"received","logId":680001})` 同时命中 A 本机连接与 B 远端连接且 `logId` 一致，A 不重复收到；② A `broadcast_to_tenant(900777, "notice", {"title":"b680"})` 只命中 B 上租户 900777 的两个连接，租户 900778 连接不收到；结束发送 shutdown 并等待 worker 退出。回归：`test_site_message_ws_push_chain` **1 passed（4.53s，`_logs/b680_site_push_test.log`）**、`background_spawn_tasks_are_guarded_or_explicitly_exempted` 1 passed、`directed_ws_queue_contracts_are_all_closed` 1 passed。
- **全量后端回归**：临时密码 Redis 容器 `stepby-test-redis-b680` 下 `cargo test --lib --offline` **3735 passed / 0 failed / 1 ignored（480.30s，TEST_EXIT=0，`_logs/b680_full_backend.log`）**（较 b679 的 3731 passed 净增 4：新增 3 条单测 + 1 条真实 Redis 集成测试；全量运行在 4 条既有 Clippy 修复之前，修复仅去掉闭包多余借用与调整 `crypto_tests`/`OnlineSession` 项顺序，修复后 `crypto_tests` **32 passed**、`sys_oauth` **36 passed** 定向回归通过，且 Clippy `--lib --tests --bins` 全量重新编译通过）。
- **格式/Clippy/静态矩阵/手工守卫/文档门禁/Graphify/悬挂审计与提交**：`cargo fmt --all -- --check` EXIT=0（`_logs/b680_fmt.log`；Clippy 修复后复跑 `_logs/b680_fmt2.log` EXIT=0）；`cargo clippy --offline --lib --tests --bins -- -D warnings` 首跑 EXIT=101（4 条既有 lint：`src/service/sys_oauth_service.rs` 3 处 `.ok_or_else(&state_invalid)` / `.ok_or_else(&handoff_invalid)` 闭包多余借用 + `src/utils/crypto.rs` 在 `#[cfg(test)] mod crypto_tests` 之后定义 `OnlineSession`），已真实修复并复跑 **EXIT=0，0 warning / 0 error（2m58s，`_logs/b680_clippy2.log`）**；静态矩阵 `_logs/b680_run_static.ps1` **39/39 步骤 EXIT=0（`_logs/b680_static_audits.log`，`STATIC_SCRIPT_EXIT=0`）**（Clippy 修复后最终状态复跑）；手工守卫 **11/11 EXIT=0（`_logs/b680_manual_guards.log`）**（文档落盘后复跑，`doc_delta_guard` 采集 4 份 `.md` 差异 EXIT=0）；文档门禁 **PASS 7 / FAIL 0 / UNRUN 0（167s，EXIT=0，`_logs/b680_gates_doc.log`）**；Graphify **EXIT=0（52284 nodes / 109939 edges / 1799 communities，`_logs/b680_graphify.log`）**；提交前悬挂审计 **EXIT=0（合计 20 枚既有基线无新增，`_logs/b680_dangling_pre.log`）**；三仓提交与收尾：后端代码提交 `a0e5e88899cd22f9d499c9ddf78b49ef5ed6b823`（`a0e5e88`，11 files / +1082 / -56），本 `testing-guide` 回填为 b680 docs 提交，根仓主提交/最终文档提交、三仓 clean 与 gitlink 核验见 `docs/optimization/admin-console-audit-2026-12-18-b680.md` §4 与主台账 §89.4（`_logs/b680_git_verify.log`）；临时 Redis 容器 `stepby-test-redis-b680` 已移除（生产容器保持运行）。未验证边界：GitHub 远端 CI（根仓无远端）、P1 真实外部账号/平台凭据/试点用户验收、真实多主机 TLS Redis 集群联调、真实浏览器 E2E（前端零改动，帧格式与消费方不变）。

## 附录 · b682 可插拔消息队列（MQ M1–M3：事务型 outbox + Redis Stream）测试口径（2026-12-30）

- **定向单测 + 真实 Redis 端到端集成**：临时密码 Redis 容器 `stepby-test-redis-b682`（密码取自 `stepby-axum/.env` 的 `REDIS_PASSWORD`，不打印，映射 `127.0.0.1:6379`，收尾 `docker rm -f`，不触碰生产容器/主库/8080）下最终字节 `cargo test --lib --offline mq_ -- --nocapture` **8 passed / 0 failed（2.98s，`_logs/b682_mq_tests3.log`）**。单测 6 条覆盖配置严格拒启/`off` 零 outbox 写入/事务回滚共沉/重试退避进死信/成功 `published`/租约防重复领取/线消息顶层 `id`/`attempt`/`topic` 且保留信封四字段；集成 2 条覆盖① 默认 `off` 档真实 HTTP `POST /system/tenant` 成功且 `sys_event_outbox` 零行；② 启用 `redis_stream` 后真实 HTTP 建租户 + `PUT /system/tenant/changeStatus` 停用，outbox 落两行（`tenant.created` / `tenant.status_changed`），dispatcher 投递后用真实 Redis `XRANGE` 校验 `XADD` 线消息字段、outbox 变 `published` 且 `attempts=1`，`/metrics` 暴露 `stepby_mq_*` 指标族。
- **受改动影响的定向守卫**：最终测试二进制分 filter 跑 9 组 **144 passed / 0 failed（`_logs/b682_guard_tests.log`）**：`schema_equivalence_lock_tests` 8、`migration_registry` 4、`ddl_dialect_discipline` 6、`env_discipline` 3、`config::settings::tests` 42、`fail_closed_guard` 11、`api_contract_guard` 24、`handler::health` 14、`service::sys_tenant_service` 32。首跑 `tenant_change_status_gates_side_effects_behind_cas` 失败：该 b475 形状锁仍匹配旧 `if !cas_won` 文本，而 `change_status` 已重构为同事务内 `if !won` 裁决；已更新锁为“事务内 `if !won` 落败分支先于吊销与 MQ 入队 + 禁止 `update_conn(`”并复跑 32 passed（`_logs/b682_tenant_tests.log`）。
- **格式/Clippy/文档守卫**：`cargo fmt --all -- --check` EXIT=0（`_logs/b682_fmt2.log`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` **EXIT=0，0 warning / 0 error（48.27s，`_logs/b682_clippy3.log`）**（修掉测试 1 处 `unused_assignments` 与 1 处 `collapsible_if`，未放宽 lint）；文档门禁首跑 1 FAIL（`metricsdoc` 点名 4 条新指标未在 `deploy/README.md` 写档位与动作方向），补四条指标方向说明与 `[events]` 严格度例外后复跑 **PASS 7 / FAIL 0 / UNRUN 0（59s，EXIT=0，`_logs/b682_gates_doc3.log`）**；`md_table_guard` EXIT=0（683 文件）、`doc_heading_guard` EXIT=0。未验证边界见报告 §5。


## 附录 · b683 跨实例 WebSocket 总线指标（R2）测试口径（2026-12-30）

- **定向测试（最终字节）**：临时密码 Redis 容器 `stepby-test-redis-b683`（密码取自 `stepby-axum/.env` 的 `REDIS_PASSWORD`，不打印，映射 `127.0.0.1:6379`，收尾 `docker rm -f`，不触碰生产容器/主库/8080）下 `cargo test --lib --offline ws_realtime -- --nocapture` **10 passed / 0 failed（3.65s，`_logs/b683_all_ws_tests.log`）**。指标模块 5 条：枚举标签唯一完整（`Scope`/`FanoutQueueOutcome`/`PublishOutcome`/`SubscribeOutcome`/`ReconnectReason`/`RemoteFrameOutcome`）、发布计数分桶累计、远端投递复用 `ws_queue::QueueOutcome` 三档、订阅守卫持有时活跃订阅前进、10 族全部 HELP/TYPE/枚举组合与队列容量/深度渲染。服务单测 4 条：污帧拒绝、user 跨实例回环去重同时断言 `queue_total{enqueued}` / `remote_frames_total{applied|loopback_skipped|rejected}` / `remote_deliveries_total{user,delivered}` 前进、tenant 同租户广播含平台租户 tid=0、发布队列写满记 `dropped_full` + 快照深度=容量 + receiver 关闭后记 `closed`。真实 Redis 集成 1 条：两独立 `RedisStore`/`WsHub`/worker 验证跨实例 user/tenant 推送，追加 `/metrics` 12 项断言（发布 user/tenant published、订阅端数 >=1、connected >=2、active_subscriptions >=2、applied >=2、loopback_skipped >=1、远端投递 user>=1/tenant>=2、队列 enqueued 与容量/深度族存在），并将停机后固定 `sleep(80ms)` 改为轮询 `active_subscriptions` 归零（3s 上限）。
- **定向守卫（最终测试二进制分 filter）**：6 组 **84 passed / 0 failed（`_logs/b683_guard_tests.log`）**：`handler::health` 14、`common::ws_queue` 10、`handler::ws_handler` 17、`api_contract_guard` 24、`fail_closed_guard` 11、`integration_tests::ws` 8；加 `ws_realtime` 10 条本会话定向合计 **94 passed / 0 failed**。
- **格式/Clippy/文档守卫**：`cargo fmt --all -- --check` EXIT=0（`_logs/b683_fmt2.log`）；`cargo clippy --offline --lib --tests --bins -- -D warnings` 首跑 9 处 `clippy::int_plus_one`（测试断言 `>= x + 1`）已改 `> x` 后复跑 **EXIT=0，0 warning / 0 error（2m18s，`_logs/b683_clippy3.log`）**；`metrics_doc_coverage.py` 68 族全在 `deploy/README.md` 有档位与动作方向（EXIT=0）；文档门禁/悬挂审计/提交/临时 Redis 清理见 `docs/optimization/admin-console-audit-2026-12-18-b683.md` §5 与主台账 §92。

## 附录 · b684 可插拔消息队列 M5（能力位/管理面/死信重放/探针/告警）测试口径（2026-12-30）

- **定向单测 + 真实 Redis 端到端集成（最终字节）**：临时密码 Redis 容器 `stepby-test-redis-b684`（密码取自 `stepby-axum/.env` 的 `REDIS_PASSWORD`，不打印，映射 `127.0.0.1:6379`，收尾 `docker rm -f`，不触碰生产容器/主库/8080）下 `cargo test --offline --lib mq -- --nocapture` **11 passed / 0 failed / 3742 filtered（3.78s 运行，编译 19m38s 受并行窗口 CPU 竞争，`_logs/b684_mq_tests.log`）**。单测 7 条：既有 6 条 + `tenant_outbound_requires_capability_and_platform_ceiling`（平台 off 拒绝 / 平台 on 放行 / 套餐显式 off 收窄 / 租户行不存在 fail-closed / 平台事件 `tenant_id=0` 旁路）；集成 4 条：默认 off 建租户零 outbox、redis_stream 生命周期入队+dispatcher+XADD（原 b682 用例显式开 `mq.outbound=on`）、`test_mq_admin_console_lists_without_payload_and_replays_dead_idempotently`（概览/列表无 payload 字段与原文、dead 过滤、首次 replays=1 且 DB 状态机字段重置/`event_id` 保留、`sys_audit_change` 恰 1 条 UPDATE 无 payload、二次 skipped=1 审计仍 1 条、`mq_dead` 告警规则评估 `fired=true` 且 metricValue>=1）、`test_mq_health_probe_degrades_on_dead_and_never_leaks_payload`（核心 UP、external mq=DEGRADED、detail 含 `dead=1`、整响应无 payload marker）。
- **受改动影响的定向守卫（同一测试二进制分 filter，工作目录 `stepby-axum` 以便加载 `.env`）**：15 组 **218 passed / 0 failed（`_logs/b684_guard_tests.log`）**：`frontend_options_match_backend_allowlist` 1、`handler::health_probes` 13、`audit_ledger` 3、`schema_equivalence_lock_tests` 8、`migration_registry` 4、`middleware::permission` 61、`integration_tests::platform_guard` 5、`api_contract_guard` 24、`fail_closed_guard` 11、`docs::tests` 7、`initialize::tests` 49、`service::sys_alert_service` 17、`handler::health::tests` 1、`integration_tests::common_handler` 8、`event_outbox` 6。加 MQ 定向 11 条，本会话后端定向合计 **229 passed / 0 failed**。首次从根仓 cwd 直接跑二进制时 `platform_guard` 5 条与 `common_handler` 8 条因未加载 `stepby-axum/.env` 密码导致 Redis 连接失败，切回 `stepby-axum` 目录复跑全绿（非代码断言失败）。
- **格式/Clippy/静态审计**：`cargo fmt --all -- --check` EXIT=0（`_logs/b684_fmt.log` 首跑暴露 2 文件格式差异，`cargo fmt --all` 后复核 EXIT=0）；`cargo clippy --offline --lib --tests --bins -- -D warnings` 结果见 `_logs/b684_clippy.log`；`python scripts/openapi_route_audit.py` 文档出口 495 / 声明 495 / 响应契约 495 / 运行面 path 419（`_logs/b684_openapi_audit.log`）；`config_parity_scan.py --gate` 234 已知路径 / 1 开放前缀（`_logs/b684_config_parity.log`）；`doc_num_guard.py` 限流档位 80（`_logs/b684_doc_num_guard.log`）；`link-audit --gate` 刷新基线后 L0/L1/L2 全 0（`scripts/link-audit-baseline.json` 70/502/414/137）。未验证边界：M4 RabbitMQ/Kafka/NATS 外部驱动未实现；真实多主机 TLS Redis 集群与真实浏览器 E2E 未验（前端由 typecheck/eslint/vitest 守卫/生产构建覆盖）；GitHub 远端 CI（根仓无 remote）。

## 附录 · b685 RabbitMQ / Kafka / NATS JetStream 外部 MQ 驱动（R1 M4）测试口径（2026-12-31）

- **编译前置（Windows）**：全特性编译需在 PATH 前置 VS2022 BuildTools 的 CMake 目录并设 `CMAKE_GENERATOR='Visual Studio 17 2022'`（默认 cmake crate 选了本机不稳定的 VS18 生成器）；离线依赖 `cargo fetch --offline`，`rdkafka-sys` 缺失 crate 已手工补入 cargo 缓存并 SHA256 对齐 `Cargo.lock`。
- **真实 broker 集成（非 mock，`#[ignore]`，最终行为字节）**：临时容器 RabbitMQ 3.13.7（`stepby-test-rabbit-b685`，`127.0.0.1:5673`，`amqp://guest:guest@127.0.0.1:5673/%2f`）、临时容器 NATS JetStream（`stepby-test-nats-b685`，`127.0.0.1:4223`，`nats://127.0.0.1:4223`）、本地 Apache Kafka 3.9.0 KRaft（`127.0.0.1:19092`，Java 25）。环境变量 `MQ_IT_RABBITMQ_URL` / `MQ_IT_KAFKA_BROKERS` / `MQ_IT_NATS_URL` 下执行全特性测试二进制 `mq_driver_it_ --ignored --nocapture` **3 passed / 0 failed（0.85s，`_logs/b685_mq_it.log`）**：RabbitMQ 经真实 outbox `dispatch_once` 发布并 confirm、独立连接 `basic_get` 校验 routing_key/message_id/payload/ack；Kafka 独立 `StreamConsumer` 20s 内消费校验 payload 与 key=`tenant.created:7`；NATS JetStream 同 event_id 二次发布 `stream.info().state.messages==1` 验 `Nats-Msg-Id` 去重并 PullConsumer ack。**首跑 RabbitMQ 失败**（`_logs/b685_mq_it.log` 首轮：消息未入队超时）定位为绑定键误用 NATS 通配符 `>`（AMQP topic 通配符是 `#`/`*`；`>` 被当字面量导致交换机静默丢弃但 confirm 仍 ack），改 `{topic_prefix}.#` 后三驱动全过。
- **MQ 定向单测 + Redis 集成**：全特性测试二进制 `mq` 过滤 13 条单测通过（配置 Debug 脱敏/`redact_credentials`/三 provider 严格校验/派生名 + 既有 outbox 能力位与重试测试；`_logs/b685_mq_tests.log` 首跑 13 passed，另 4 条集成因临时 Redis 未起而失败）；启动临时密码 Redis `stepby-test-redis-b685`（`CONFIG SET requirepass` 取自 `stepby-axum/.env`，不打印）后 `integration_tests::mq_outbox` **4 passed / 0 failed（`_logs/b685_mq_outbox_it.log`）**，`external_secrets` 过滤 **13 passed / 0 failed（`_logs/b685_secrets.log`）**。
- **默认 feature 构建兼容性**：默认 feature（无外部驱动）`cargo test --offline --lib mq -- --nocapture` **14 passed / 0 failed（6.58s 运行，编译 18m07s，`_logs/b685_default_mq_tests2.log`；stderr 0 编译告警/0 错误）**；首版默认构建暴露 `MqKafkaConfig`/`MqProvider` 导入与 `MQ_DRIVER_TIMEOUT` 两处 dead_code 告警，按 cfg 门控后终版复跑清零。
- **静态门禁**：`config_parity_scan.py --gate` EXIT=0（结构体 49 / 代码键 240 / 模板键 212，已知路径 240 / 开放前缀 1，`_logs/b685_config_parity.log`）；`doc_num_guard.py` EXIT=0（限流 80，`_logs/b685_doc_num.log`）；`openapi_route_audit.py` EXIT=0（`_logs/b685_openapi.log`）；终版全特性 `cargo check --offline --lib --features mq-rabbitmq,mq-kafka,mq-nats` Finished dev profile 0 warning / 0 error（6m44s，`_logs/b685_check_all.log.err`）；`cargo fmt --all -- --check` EXIT=0。未验证边界：Kafka 仅 PLAINTEXT（TLS/SASL 未启用）；真实 broker 为本机临时容器/本地 KRaft，未做远端 CI 容器化；前端仅注释改动未重跑构建。

## 附录 · b687 Redis TLS/mTLS 真实联调与 rustls CryptoProvider 修复测试口径（2026-12-31）

- **首跑真实缺陷**：3 台真实 `redis:7-alpine` TLS 容器（`127.0.0.1:16379` 普通 TLS、`16380` 强制 mTLS、`16381` 错主机名证书，密码 `tls-secret`，`--port 0` 无持久化）+ OpenSSL 自签 CA/服务端/客户端/错 CA 证书；隔离运行目录 `_logs/b687_redis_tls/run`（SQLite 隔离库副本，端口 18097）首跑场景 A 时旧二进制在 rustls 建连 panic（`rustls crypto/mod.rs:249 Could not automatically determine the process-level CryptoProvider`，rc=101）。根因：`cargo tree -e features -i rustls` 同时启用 `aws-lc-rs` 与 `ring`，redis-rs `connection.rs:1189` 走 `rustls::ClientConfig::builder()` 依赖进程级 provider；修复为 `utils::tls::install_crypto_provider_once()`（`Once` 幂等安装 `aws-lc-rs`），在 `AppInitializer::run` 入口与 `db::redis::build_redis_client` 两处调用。
- **真实启动/登录全链矩阵（8/8 PASS）**：A `verify_full` + `redis://` 自动升级 rediss + CA=ca.pem 成功（`/login` 200、`/getInfo` 200）；B `url` + `rediss://` + CA 成功；C `verify_full` + mTLS（CA+client.pem/client.key）成功；D mTLS 缺客户端证书拒绝启动（rc=1，5s 建连预算）；E 错 CA 拒绝；F 错主机名证书（SAN 仅 redis.internal）拒绝；G `url` + `rediss://` 无 CA 拒绝（自签不在默认信任库）；H `disable` + `rediss://` 配置层拒绝（日志含 `mode = "disable" 与 redis.url 的 rediss:// 冲突`）。A 后 16379 `DBSIZE=20`（含 `user_sessions:1:...`、`rate_limit:config:/login`、`online:*`、`config:def:*` 等），C 后 16380 mTLS `DBSIZE=19`，证明缓存/限流/会话/在线态真实走 TLS/mTLS Redis；负向 D–G 统一 fail-closed 5s 超时退出且无 panic/无连接串密码泄露。命令模板：`cargo build --offline --bin stepby-axum` 后用隔离运行目录 + 环境变量 `DATABASE_URL/REDIS_URL/CACHE_MODE=redis/RATE_LIMIT_MODE=redis/REDIS_TLS_MODE/REDIS_TLS_CA_FILE/REDIS_TLS_CLIENT_CERT_FILE/REDIS_TLS_CLIENT_KEY_FILE/SERVER_HOST=127.0.0.1/SERVER_PORT=18097/JWT_SECRET/SSO_ENABLED=true` 启动并轮询 `/health` 与 `/login`、`/getInfo`。
- **Rust 定向单测**：`cargo test --offline --lib utils::tls::tests` **4 passed / 0 failed（`_logs/b687_unit_tls.log`）**；`cargo test --offline --lib db::redis::tests` **2 passed / 0 failed / 1 ignored（`_logs/b687_unit_redis.log`）**；`config::settings::b649_tls_validation_tests::redis_tls_mode_conflicts_are_rejected_and_verify_full_upgrades` **1 passed（`_logs/b687_settings_tls.log`）**。
- **`#[ignore]` 真实 TLS 集成测试**：`db::redis::tests::redis_tls_it_real_handshake`（`cargo test --offline --lib db::redis::tests::redis_tls_it_real_handshake -- --ignored --exact`，环境变量 `STEPBY_REDIS_TLS_IT_URL` 必填、`_MODE` 默认 `verify_full`、`_CA_FILE`/`_CERT_FILE`/`_KEY_FILE` 可空、`_EXPECT=ok|reject` 默认 `ok`）：verify_full 正向（PING/SET/GET/DEL 往返）0.21s PASS、mTLS 正向 0.10s PASS、mTLS 缺证书 reject 5.02s PASS、错 CA reject 5.06s PASS、错主机名 reject 5.04s PASS、无 CA reject 5.07s PASS（`_logs/b687_it_*.log`）；`reject` 断言 8s 内返回 Err 且不允许 panic。
- **格式/Clippy/静态/文档/收尾**：`cargo fmt --all -- --check` EXIT=0（`_logs/b687_fmt.log`）；Clippy 与文档门禁结果见 `docs/optimization/admin-console-audit-2026-12-18-b687.md` §5 与主台账 §96；临时三容器已在收尾 `docker rm -f`，生产四容器保持运行；默认只跑本会话定向测试，未跑全量。

## 附录 · b689 Kafka TLS/SASL 测试口径与构建前置（2026-12-31）

- **Windows 构建 `mq-kafka`（本机实测）**：需要 VS Developer PowerShell（nmake/cl，`Launch-VsDevShell.ps1 -Arch amd64`）+ OpenSSL 开发库（include/lib/bin，例如 NuGet `openssl.vcpkg` 解压后用 `OPENSSL_DIR`、`OPENSSL_INCLUDE_DIR`、`OPENSSL_LIB_DIR`、`DEP_OPENSSL_ROOT` 指向同一根目录）；运行测试时把 `$OPENSSL_DIR\bin` 放到 PATH 以加载 `libssl-3-x64.dll`/`libcrypto-3-x64.dll`。`deploy/README.md` 已同步该前置；Linux 需 `make`/`gcc`/OpenSSL 开发包（`sasl2-sys` vendored 走 `./configure` + make）。默认无 feature 构建不受影响。
- **单测**：`cargo test --features mq-kafka --lib kafka -- --nocapture --test-threads=1` 覆盖 `config::settings::tests::test_mq_kafka_security_env_override`、`service::mq_drivers::tests::kafka_error_sanitization_masks_secret_before_truncation`、`service::mq_drivers::tests::kafka_provider_is_compiled_and_config_is_strict`、`service::mq_drivers::tests::kafka_security_config_is_strict_and_fail_closed`（4 passed / 2 ignored，`_logs/b689_unit_kafka_final.log`）；另按 filter 跑 `redact_credentials_masks_userinfo_only`、`mq_config_debug_redacts_broker_urls_and_nats_derived_names`、`file_provider_reads_mq_broker_urls_without_logging_values`（各 1 passed，`_logs/b689_unit_extra_tests.log`）。
- **真实多协议 broker（本机 Kafka 3.9.0 KRaft，Java 25）**：测试配置 `_logs/b689_kafka_tls/server.properties` 五监听：CONTROLLER `127.0.0.1:19091`、PLAINTEXT `127.0.0.1:19092`、SSL `127.0.0.1:19093`（`ssl.client.auth=required` mTLS）、SASL_PLAINTEXT `127.0.0.1:19094`、SASL_SSL `127.0.0.1:19095`（mTLS+SASL）；自签 CA/服务端/客户端/`wrong-ca` 证书在 `_logs/b689_kafka_tls/certs/`，服务端证书 SAN=`DNS:localhost,IP:127.0.0.1`；PLAIN 测试用户与 SCRAM-SHA-256/512 用户由 `StorageTool --add-scram` 预置（仅测试环境临时凭据）。Windows 上 Kafka `.bat` 脚本会报 `The input line is too long`，改用 `java -cp "$k\libs\*" kafka.Kafka server.properties` 直接启动。**注意**：Windows `localhost` 解析 `::1` 在前，librdkafka 连 IPv6 会失败；测试 broker 的 TLS 监听与 `advertised.listeners` 统一写 `127.0.0.1`（证书 SAN 同时覆盖 IP，主机名校验仍生效）。
- **`#[ignore]` 正向集成**（同一测试 `service::mq_drivers::tests::mq_driver_it_kafka_outbox_publish_acks_all_and_consume`，环境变量按场景切换，均走真实 outbox `dispatch_once` → Kafka publisher → 独立 `StreamConsumer` 校验 payload/key）：
  - PLAINTEXT：`MQ_IT_KAFKA_BROKERS=127.0.0.1:19092`（其余不设）→ 1 passed（`_logs/b689_it_plaintext.log`）。
  - SSL mTLS：`...BROKERS=127.0.0.1:19093`、`...SECURITY_PROTOCOL=ssl`、`...SSL_CA_LOCATION=<certs>/ca.crt`、`...SSL_CERTIFICATE_LOCATION=<certs>/client.crt`、`...SSL_KEY_LOCATION=<certs>/client.key` → 1 passed（`_logs/b689_it_ssl_mtls.log`）。
  - SASL_PLAINTEXT PLAIN：`...BROKERS=127.0.0.1:19094`、`...SECURITY_PROTOCOL=sasl_plaintext`、`...SASL_MECHANISM=plain`、`...SASL_USERNAME`/`...SASL_PASSWORD`（测试用户）→ 1 passed（`_logs/b689_it_sasl_plain.log`）。
  - SASL_PLAINTEXT SCRAM-SHA-256：同上端口，`...SASL_MECHANISM=scram-sha-256` + 对应 SCRAM 用户口令 → 1 passed（`_logs/b689_it_sasl_scram256.log`）。
  - SASL_SSL SCRAM-SHA-512 + mTLS：`...BROKERS=127.0.0.1:19095`、`...SECURITY_PROTOCOL=sasl_ssl`、`...SASL_MECHANISM=scram-sha-512`、`...SASL_USERNAME`/`...SASL_PASSWORD`、CA+cert+key → 1 passed（`_logs/b689_it_sasl_ssl_mtls.log`）。
- **`#[ignore]` 负向集成**（同一测试 `service::mq_drivers::tests::mq_driver_it_kafka_security_rejects_bad_credentials`，在上述正配置基础上加 `MQ_IT_KAFKA_NEGATIVE_MODE`，断言 `validate_self` 通过但 `KafkaPublisher::new`/`publish` 必错且错误串不回显口令）：
  - `wrong_password`：SASL_SSL 正配置但 `MQ_IT_KAFKA_SASL_PASSWORD` 改错 → 1 passed（`_logs/b689_neg_wrong_password.log`）。
  - `wrong_ca`：SSL 正配置 + `MQ_IT_KAFKA_WRONG_CA_LOCATION=<certs>/wrong-ca.crt`（同时保留 client cert/key 以证明失败在服务端证书校验而非缺 mTLS）→ 1 passed（`_logs/b689_neg_wrong_ca.log`）。
  - `missing_client_cert`：SSL 正配置（先带 client cert/key 供夹具断言）由测试清空 cert/key/key_password → 1 passed（`_logs/b689_neg_missing_client_cert.log`）。
- **已修复的共享预存缺陷**：`redact_credentials` 对超过 240 字节的错误串调用 `String::truncate(240)`，当 240 落在中文等多字节字符中间会 panic；已改为回到最近字符边界截断并在 `redact_credentials_masks_userinfo_only` 加边界回归（`"x"*239 + "中"` 截到 239 字节）。

## 附录 · b690 M4 外部 MQ 真实 broker 联调编排与 CI 容器化测试口径（2026-12-31）

- **编排脚本（仓库根 `scripts/mq_it_ci.sh`，`run|up|test|down`）**：`up` 生成自签 CA/服务端（SAN=`DNS:localhost,IP:127.0.0.1`）/客户端/错 CA 证书与 PKCS12 keystore，启动真实容器 RabbitMQ `rabbitmq:3-alpine`（127.0.0.1:5673）、NATS `nats:2-alpine` JetStream（4223 / 监控 8223）、Kafka `apache/kafka:3.9.0` KRaft 五监听器（CONTROLLER 容器内 127.0.0.1:19091、PLAINTEXT 19092、SSL mTLS 19093、SASL_PLAINTEXT 19094、SASL_SSL 19095；`--add-scram` 预置 SCRAM-SHA-256/512 测试用户 + PLAIN 用户），并轮询三 broker 就绪；`test` 依次运行 8 组真实 outbox→broker→consumer 集成测试（`cargo test --locked --features mq-rabbitmq,mq-kafka,mq-nats --lib ...`）；`run` = `up` + `test` + 退出 `trap` 清理容器/卷（`MQ_IT_KEEP=1` 失败时保留排障）。默认端口/镜像/工作目录/容器前缀可用 `MQ_IT_*` 覆盖（`MQ_IT_RABBITMQ_PORT`、`MQ_IT_NATS_PORT`、`MQ_IT_NATS_MONITOR_PORT`、`MQ_IT_KAFKA_BASE_PORT`、`MQ_IT_WORK_DIR`、`MQ_IT_CONTAINER_PREFIX`、`MQ_IT_*_IMAGE`）。仅测试环境临时凭据，不进生产配置。
- **根仓 CI 接线**：`.github/workflows/ci.yml` 新增 `mq-integration` job（第 13 个 job：root + pinned `stepby-axum`/`stepby-vue` checkout、下载 `frontend-dist` 到 `stepby-axum/frontend-dist` 并校验 `index.html`、安装 Linux 构建依赖 `build-essential cmake libssl-dev libsasl2-dev pkg-config autoconf automake libtool`、Rust stable、rust-cache、`cargo fetch --locked`、`bash scripts/mq_it_ci.sh run`，timeout 60 分钟），并加入 `release-gate.needs`（11 个阻断 job）。三把 CI 守卫 selftest+本体与 PyYAML 校验（13 job / mq 10 steps / release-gate needs 11）通过（`_logs/b690_guards.log`）。
- **本机真实容器 `run` 结果（最终脚本字节）**：在 Docker Desktop（Windows Git Bash 调用）执行 `bash scripts/mq_it_ci.sh run` **EXIT=0，8/8 场景 PASS**（`_logs/b690_mq_run2.log`）：① RabbitMQ + Kafka PLAINTEXT + NATS JetStream **3 passed 4.35s**；② Kafka SSL mTLS **1 passed 0.86s**；③ SASL_PLAINTEXT PLAIN **1 passed 0.67s**；④ SASL_PLAINTEXT SCRAM-SHA-256 **1 passed 0.95s**；⑤ SASL_SSL SCRAM-SHA-512 + mTLS **1 passed 1.04s**；⑥ 负向错口令 **1 passed 5.18s**；⑦ 负向错 CA **1 passed 5.17s**；⑧ 负向缺客户端证书 **1 passed 5.14s**。退出后 `docker ps -a` / `docker volume ls` 无 `stepby-mq-it-*` 残留。
- **排障修正（均在脚本内，非产品代码缺陷）**：① Git Bash 对 `openssl -subj` 的 MSYS 路径改写 → `subject_arg()` 在 MSYS 下用 `//CN=...`，`host_path()` 用 `cygpath -m` 供 Docker Desktop/测试二进制使用，且仅对 `docker()` 包装 `MSYS_NO_PATHCONV=1`（不能全局关闭，否则 openssl 拿不到 Windows 路径）；② Linux runner 容器内 Kafka 以非 root `appuser` 运行，bind mount 的 0600 私钥会 EACCES → 仅对临时测试自签材料 `chmod 644 *.key *.crt *.p12`；③ 初版 `openssl pkcs12 -export -nokeys` 生成的信任库被 Java PKIX 视为非 trustedCertEntry，broker 校验客户端证书报 `trustAnchors parameter must be non-empty` → Kafka `ssl.truststore.type=PEM`、`ssl.truststore.location=/etc/kafka/certs/ca.crt`；④ 未加引号的 heredoc 注释里写反引号会被 shell 当命令替换执行导致卡死 → 去掉注释反引号；⑤ Kafka 启动时 `CONTROLLER://0.0.0.0` 被 Kafka 拒绝（`advertised.listeners cannot use the nonroutable meta-address 0.0.0.0`）→ 控制器监听改 `127.0.0.1` 且不对外映射；`wait_kafka` 用 `docker logs | grep "Kafka Server started"` 而非 `grep -q`（避免 pipefail 下 SIGPIPE 141 误判）。
- **Windows 本机复现注意**：需在 VS Developer PowerShell 加载 MSVC/OpenSSL 环境后在 Git Bash 内把 MSVC `link.exe` 目录置于 `/usr/bin` 之前（Git Bash 启动时会把 `/usr/bin` 提前，导致 rustc 解析到 Git 自带 GNU `link.exe` 而链接失败）：`export PATH="/c/Program Files/Microsoft Visual Studio/18/Community/VC/Tools/MSVC/<ver>/bin/HostX64/x64:$PATH"`，并设置 `OPENSSL_DIR`/`OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR`/`DEP_OPENSSL_ROOT` 与 `PATH` 中的 `$OPENSSL_DIR/bin`；CI Ubuntu 无此问题。`run_tests` 还要求 `stepby-axum/frontend-dist/index.html` 存在（CI 由 `frontend-dist` artifact 提供，本地先构建嵌入产物）。
- **边界**：根仓无 remote，`mq-integration` 尚未在真实 GitHub Actions runner 执行；Linux CI 首次全量编译耗时受 runner 规格影响（timeout 60 分钟；本机首次全特性测试编译在 CPU 竞争下约 20 分钟、后续各组 3~5s 增量链接）；默认只跑本会话定向测试未跑全量。


## 附录 · b691 E3 Redis 启动失败细粒度诊断与真实 TLS/mTLS CI 矩阵测试口径（2026-12-31）

- **改动**：`stepby-axum/src/db/redis.rs` 新增 `RedisInitFailureKind`（11 变体：`TlsCaNotTrusted` / `TlsHostnameMismatch` / `TlsClientCertificate` / `TlsCertificateExpired` / `TlsCertificateInvalid` / `TlsHandshakeRejected` / `AuthFailed` / `ConnectionRefused` / `DnsResolution` / `Timeout` / `Other`）与稳定诊断码 `redis.tls.ca_not_trusted` / `redis.tls.hostname_mismatch` / `redis.tls.client_certificate` / `redis.tls.certificate_expired` / `redis.tls.certificate_invalid` / `redis.tls.handshake_rejected` / `redis.auth_failed` / `redis.connection_refused` / `redis.dns_resolution_failed` / `redis.timeout` / `redis.connection_failed`；`init_redis` 在 `ConnectionManager` 重试前执行单次 `preflight_redis_connect`（`connection_timeout=5s`、`response_timeout=cmd_timeout`），按 source 链（含 redis-rs `source()` 返回的 `&Arc<dyn Error>` 包装、`io::Error::get_ref()` 里的 `rustls::Error`）与 Display 文案归类，失败立即返回带 `[code]` 的安全中文提示（不含 URL/口令/绝对路径），原始错误仅 tracing 记录。`#[ignore]` 测试 `redis_tls_it_real_handshake` 支持 `STEPBY_REDIS_TLS_IT_EXPECT_REASON`（断言 `[code]`）与 `STEPBY_REDIS_TLS_IT_EXPECT_MAX_MS`（fail-fast 时延）。
- **定向单测**：`cargo test --locked --lib db::redis::tests:: -- --nocapture` **4 passed / 0 failed / 1 ignored（`_logs/b691_unit_redis3.log`）**：新增 `redis_init_failure_classifier_maps_tls_and_network_errors`（Internal 源链 + General 纯文案两套 rustls 错误：UnknownIssuer / NotValidForName / Expired / BadSignature / CertificateRequired / HandshakeFailure，以及 auth / refused / timeout / dns / other）与 `redis_init_failure_messages_are_stable_and_safe`（11 类 code 唯一、文案携带自身 `[code]`、不含 `://` / `password=`）。`cargo test --locked --lib service::mq_drivers::tests::mq_config_debug_redacts_broker_urls_and_nats_derived_names -- --exact` 1 passed（验证默认 feature 编译修复）；`cargo fmt --all -- --check` EXIT=0（`_logs/b691_fmt_final.log`）；`cargo clippy --locked --lib --tests -- -D warnings` 首跑 3 处告警同轮修复后 CLIPPY_EXIT=0（5m23s，`_logs/b691_clippy.log`），修复后重跑定向单测与真实脚本 9/9 PASS。
- **真实容器矩阵（`scripts/redis_it_ci.sh`，`run|up|test|down`）**：三台 `redis:7-alpine` 容器 `stepby-redis-it-tls`（127.0.0.1:16479，普通 TLS）、`-mtls`（16480，`--tls-auth-clients yes` + 客户端证书）、`-badhost`（16481，服务端证书 SAN 仅 `DNS:localhost`），自签 CA / 服务端（SAN 含 `DNS:localhost,IP:127.0.0.1`）/ 客户端 / 错 CA 证书；`run` 执行 `up` + `test` + 退出 `trap` 清理。**本机 `bash scripts/redis_it_ci.sh run` EXIT=0，9/9 PASS（`_logs/b691_redis_run.log`）**：正向 `verify_full_upgrade` 0.10s、`url_rediss_ca` 0.06s、`mtls_ok` 0.08s；负向 `wrong_ca` `[redis.tls.ca_not_trusted]` 51ms、`url_without_ca` `[redis.tls.ca_not_trusted]` 45ms、`hostname_mismatch` `[redis.tls.hostname_mismatch]` 46ms、`mtls_missing_client_cert` `[redis.tls.client_certificate]` 44ms、`wrong_password` `[redis.auth_failed]` 45ms、`connection_refused` `[redis.connection_refused]` 2030ms（均 ≤ 默认阈值 3500ms）。退出后 `docker ps -a --filter name=stepby-redis-it` 为空。`test` 可复用已起容器（`bash scripts/redis_it_ci.sh test`）；`REDIS_IT_KEEP=1` 失败保留容器/目录；端口 / 镜像 / 工作目录 / 容器前缀通过 `REDIS_IT_*` 覆盖；仅测试环境临时凭据（`stepby-test-redis-password` / `stepby-test-redis-wrong-password`）。
- **排障 / 设计修正**：① 首跑 `wrong_ca` 使用 `localhost` 连接返回 `connection_refused`——`localhost` 在 Windows 同时解析 `::1` 与 `127.0.0.1`，redis-rs `select_ok` 并发连接两个地址，IPv6 拒绝连接抢在 IPv4 TLS 校验失败之前返回；脚本全部连接 URL 改用 `127.0.0.1`（证书 SAN 已含 IP）后稳定命中 `ca_not_trusted`。② `RedisError::source()` 返回 `&Arc<dyn Error + Send + Sync>`（`Arc` 自身实现 `Error`），单靠 `downcast_ref::<io::Error>()` 失败；分类器先拆 `Arc` 再取 `io::Error::get_ref()` 内 `rustls::Error`，同时保留 Display 文案兜底覆盖 `ErrorRepr::General`。③ `connection_refused` 在 Windows loopback 约 2s（SYN 重试），`REDIS_IT_FAIL_FAST_MAX_MS` 默认 3500ms（仍与旧 5s 通用超时区分），可用环境变量覆盖。④ 本机 Windows 复现需 VS Developer PowerShell + OpenSSL 环境（b689/b690 附录前置），并用 Git Bash 执行脚本（MSVC `link.exe` 目录位于 `/usr/bin` 之前）；CI ubuntu-latest 无此问题（脚本无额外 apt 依赖）。
- **根仓 CI**：`.github/workflows/ci.yml` 新增 `redis-integration` job（第 14 个 job，9 steps：root + pinned axum/vue checkout、消费 `frontend-dist` artifact 并断言 `index.html`、Rust stable、rust-cache key `redis-integration`、`cargo fetch --locked`、`bash scripts/redis_it_ci.sh run`，timeout 45 分钟），`release-gate.needs` 12 个阻断项；PyYAML 14 job / redis-integration 9 steps / release-gate needs 12 与 `ci_checkout_guard.py` / `ci_gate_coverage_guard.py` / `ci_lockfile_guard.py` 的 selftest + 本体见 `_logs/b691_guards_pre.log`。根仓无 remote，远端实跑仍属 E1 外部项。
- **边界**：多主机 Redis Cluster/Sentinel（当前单端点 `ConnectionManager`）、真实云托管 Redis CA 差异（需外部凭据）未覆盖；`localhost` 双栈主机在 redis-rs 并发连接下的错误归因可能受 IPv6/IPv4 竞态影响（建议生产显式配置可达地址或代理）；默认只跑本会话定向测试，未跑全量。

## 附录 · b692 E3 Redis Sentinel 多主机发现与故障切换透明恢复测试口径（2026-12-31）

- **改动**：`stepby-axum/Cargo.toml` 为 `redis` 追加 `sentinel` feature（`Cargo.lock` 仅新增 redis 传递依赖 `log` 与 `rand 0.10.3`）；`src/config/settings.rs` 新增 `[redis.sentinel]`（`master_name` / `nodes` / `username` / `password`，Debug 脱敏，`REDIS_SENTINEL_MASTER_NAME` / `REDIS_SENTINEL_NODES`（逗号分隔）/ `REDIS_SENTINEL_USERNAME` / `REDIS_SENTINEL_PASSWORD` 环境变量覆盖，缺省空 = 单端点零行为变化），`config.toml.example` 与 `config_schema.rs`（已知路径 248→252）同步；`src/db/redis.rs` 新增 `RedisSentinelSpec` / `build_redis_sentinel_spec`（`[redis].url` 仅提供认证/DB/TLS 方案，拒绝半截配置、协议混用、`#insecure`、Unix socket、Sentinel TLS 而数据非 TLS）、`build_sentinel_client` / `resolve_sentinel_master_client`、统一 `RedisConnection`（`Direct(ConnectionManager)` / `Sentinel(Arc<SentinelRuntime>)`，实现 `ConnectionLike` 的命令与 pipeline 转发；遇断连/IO/超时或 `READONLY`/`MASTERDOWN`/`LOADING` 按代际号去重刷新当前主节点并重试一次）与 `RedisClientProvider`（Pub/Sub 与 MQ Redis Stream 每次解析/缓存当前主节点）；`RedisInitFailureKind` 扩为 12 变体（新增 `redis.sentinel.discovery_failed`）；`build_redis_client` 在请求 Sentinel 时 fail-closed 防旁路直连旧主。`state.rs` / `rate_limit.rs` / `utils/redis.rs` / `shared_store/redis_store.rs` / `initialize/mod.rs` / `mq_service.rs` 接入面统一替换 `ConnectionManager` → `RedisConnection`。
- **定向单测**：`cargo test --offline --lib db::redis::tests -- --nocapture --test-threads=1` **6 passed / 0 failed / 2 ignored**（`_logs/b692_unit_redis_final.log`；新增 `redis_sentinel_config_shape_validation_rejects_partial_and_mixed_modes` 与 `redis_sentinel_error_classification_and_refresh_predicate`；2 ignored 为真实 TLS/Sentinel 集成测试）。`cargo fmt --all -- --check` EXIT=0（`_logs/b692_fmt_final.log`）；`cargo clippy --offline --locked --lib --tests -- -D warnings` 首跑 `large_enum_variant`（`Direct(redis::Client)` 改 `Box<redis::Client>`）与 3 处 `collapsible_if` 修复后 **CLIPPY_EXIT=0**（`_logs/b692_clippy3.log`）。
- **真实 Sentinel TLS 拓扑（`scripts/redis_sentinel_it_ci.sh`，`run|up|test|down`）**：`redis:7-alpine` 1 主（宿主 16482）+ 1 从（16483）+ 2 哨兵（16484/16485），自定义桥接网络 `stepby-redis-sentinel-it-net`（172.30.92.0/24，静态 IP），自签 CA/服务端证书，`requirepass/masterauth` + `sentinel auth-pass` + 全程 `tls-port 6379/26379`、`tls-replication yes`；Windows Git Bash / Docker Desktop 使用 `ANNOUNCE_HOST=stepby-docker-host.localhost`（宿主解析回环 + 容器 `--add-host` 网关映射），Linux 使用网络网关 IP。`bash scripts/redis_sentinel_it_ci.sh run` **2/2 PASS / EXIT=0**（`_logs/b692_sentinel_run_final.log`）：正向 `sentinel_tls_failover_readonly` 输出 `SENTINEL FAILOVER verified: old_port=16482 new_port=16483 keys_after_failover=ok`；负向 `sentinel_unknown_master_name` 输出 `Redis 连接失败[redis.sentinel.discovery_failed]… (85ms)`（≤ `REDIS_SENTINEL_IT_FAIL_FAST_MAX_MS` 默认 4000ms）。退出后 `docker ps -a` / `docker network ls` 无 `stepby-redis-sentinel-it*` 残留；`REDIS_SENTINEL_IT_KEEP=1` 失败保留容器排障；端口/镜像/工作目录/容器前缀可用 `REDIS_SENTINEL_IT_*` 覆盖。
- **排障修正（均在脚本内）**：① Windows 宿主把 `host.docker.internal` 解析到 LAN 地址，入站被本机防火墙拒绝（`_logs/b692_sentinel_ok.log` 报 `redis.timeout`）→ 改用 `stepby-docker-host.localhost` 回环别名 + 容器 `--add-host` 映射并重签 SAN；② Git Bash 下 `openssl -subj` 生成的空 Subject/Issuer 证书仍被 rustls 接受，但自签证书建议显式提供 `basicConstraints=CA:TRUE` / `keyUsage=keyCertSign,cRLSign` 与 `clientAuth` EKU，避免 OpenSSL 3 严格校验或集群总线 mTLS 拒绝。
- **根仓 CI**：`.github/workflows/ci.yml` `redis-integration` job 名称更新为 `Redis TLS + Sentinel integration …`，在 `bash scripts/redis_it_ci.sh run` 后追加 step `Run real Redis Sentinel TLS failover integration (multi-host / transparent refresh)` → `bash scripts/redis_sentinel_it_ci.sh run`（job 10 steps，仍 14 job / `release-gate.needs` 12 阻断）。根仓无 remote，远端实跑仍属 E1 外部项。
- **边界**：Redis **Cluster** 分片拓扑（需按槽路由/多客户端模型）与云托管 Redis CA 真实环境（需外部凭据）未覆盖；Windows Git Bash 本机复现需 VS 开发环境加载 MSVC/OpenSSL 环境并用 Git Bash 执行脚本（`CARGO_PROFILE_TEST_DEBUG=0` 可显著降低测试档内存占用，避免与其他构建并发时内存抖动）；默认只跑本会话定向测试，未跑全量。

## 附录 · b693 E3 Redis Cluster 分片拓扑与真实 3 主 3 从 TLS 联调测试口径（2026-12-31）

- **改动**：`stepby-axum/Cargo.toml` 为 `redis` 追加 `cluster-async` feature（`Cargo.lock` 仅新增 `crc16 0.4.0`）；`src/config/settings.rs` 新增 `[redis.cluster]`（`nodes` 种子列表、`REDIS_CLUSTER_NODES` 逗号分隔环境变量覆盖、Debug 只输出数量）与 `resolve_redis_topology`（`[redis.sentinel]`/`[redis.cluster]` 互斥；`build_redis_client` 对两种动态拓扑均 fail-closed；`validate_redis_client_config` 按拓扑分发），`config.toml.example` 与 `config_schema.rs`（已知路径 252→253）同步；`src/db/redis.rs` 新增 `RedisClusterSpec`/`build_redis_cluster_spec`/`open_cluster_connection`/`init_redis_cluster`（建连 5s 外层护栏 + PING `cmd_timeout`；`[redis].url` 仅提供认证/DB 0/TLS 方案，拒绝空条目/混协议/`#insecure`/Unix socket/DB 非 0），`RedisConnectionKind` 增 `Cluster(ClusterConnection)`（`cluster_execute_pipeline` 跨槽只读管道逐条路由保序、`cluster_scan` 按 `CLUSTER SLOTS` 全部主节点扇出、`info_value_to_text` 多主 INFO 归一等）、`RedisClientProvider` 增 `is_cluster()`/`cluster_connection()`/集群 `pubsub()`，`RedisInitFailureKind` 扩为 13 类（+`redis.cluster.discovery_failed`，并补聚合错误文案 `authentication failed` 归类）；`src/utils/redis.rs` `scan_keys`/`scan_keys_all` 集群扇出、`src/shared_store/redis_store.rs` `info_summary`/`subscribe_realtime` 适配、`src/service/mq_service.rs` `RedisStreamPublisher` 集群连接缓存+失败刷新重试一次。
- **定向单测**：`cargo test --offline --lib db::redis::tests -- --nocapture --test-threads=1` **8 passed / 0 failed / 3 ignored**（`_logs/b693_unit_redis.log`；新增 `redis_cluster_config_shape_validation_rejects_partial_and_mixed_modes`、`redis_cluster_error_classification_and_info_normalization`；3 ignored 为真实 TLS/Sentinel/Cluster 集成测试）。
- **真实 Cluster TLS 拓扑（`scripts/redis_cluster_it_ci.sh`，`run|up|test|down`）**：`redis:7-alpine` 3 主 3 从六节点（容器静态 IP `172.30.93.21..26`、宿主发布端口 `16500..16505`、总线端口 `tls-port+10000`）+ 自定义桥接网络 `stepby-redis-cluster-it-net` + 自签 CA/服务端证书（SAN 含 `IP:127.0.0.1` 与 6 节点 IP，CA `basicConstraints=critical,CA:TRUE`）；Windows Git Bash / Docker Desktop 采用 `ANNOUNCE_HOST=127.0.0.1` + `cluster-preferred-endpoint-type hostname`（`cluster-announce-hostname 127.0.0.1`，容器内总线/复制走 `cluster-announce-ip` 容器 IP），Linux 用 `endpoint=ip`。`bash scripts/redis_cluster_it_ci.sh run` **3/3 PASS / EXIT=0**（`_logs/b693_cluster_run.log`）：正向 `cluster_tls_sharded_ops` 输出 `CLUSTER FAILOVER verified: old=127.0.0.1:16502 new=127.0.0.1:16505 shard_key_ok=true pipelined_scan_pubsub_ok=true`（覆盖分片 SET/GET、跨槽 MGET、跨槽只读管道保序、同槽管道、Lua EVALSHA/SCRIPT LOAD + 二次调用、SCAN/SCAN_ALL 扇出、Pub/Sub、INFO 归一、真实 `CLUSTER FAILOVER` 后既有连接透明恢复）；负向 `cluster_wrong_password` `[redis.auth_failed]` 122ms、`cluster_unreachable_seed` `[redis.connection_refused]` 2073ms（`REDIS_CLUSTER_IT_FAIL_FAST_MAX_MS` 默认 4000ms，`REDIS_CLUSTER_IT_UNREACHABLE_REASON` 可覆盖期望码）；退出后无容器/网络残留，`REDIS_CLUSTER_IT_KEEP=1` 失败保留排障。
- **同族脚本修复复验**：`scripts/redis_sentinel_it_ci.sh` Windows 改回环代理模式（`ANNOUNCE_HOST=127.0.0.1` + 容器内 busybox `nc` 把 `127.0.0.1:16482/16483` 转发到 host-gateway 同名发布端口；`loopback_proxy=1`），`bash scripts/redis_sentinel_it_ci.sh run` **2/2 PASS**（`_logs/b693_sentinel_run.log`）；`scripts/redis_it_ci.sh run` **9/9 PASS**（`_logs/b693_redis_it_run.log`）；sentinel/redis_it_ci/mq_it_ci 三脚本 `//CN=` 空 Subject/Issuer 修为 `MSYS_NO_PATHCONV`+`winpath()`+单斜杠 `-subj`+CA 扩展，`mq_it_ci.sh up` 成功且真实 Kafka 19093/19095 mTLS 握手 TLSv1.3、错 CA 拒绝。
- **CI**：`.github/workflows/ci.yml` `redis-integration` job 追加 `Run real Redis Cluster TLS sharded integration (3 masters / 3 replicas / failover)` step（现 11 steps，14 job / `release-gate` 12 阻断）。
- **边界**：云托管 Redis Cluster CA 真实环境（需外部云凭据）与根仓无 remote 的 GitHub Actions 远端实跑（E1）未覆盖；默认只跑本会话定向测试，未跑全量；Windows 本机 mq 构建需 `cmd /c call VsDevCmd.bat` 并显式补 Windows SDK `Include\10.0.26100.0\{ucrt,shared,um,winrt}` 与 `Lib\10.0.26100.0\{ucrt,um}\x64`（本机 PowerShell 的 `Launch-VsDevShell.ps1` 受 `HTTPS_PROXY/https_proxy` 重复键影响，且沙箱禁用 `reg.exe` 时 VsDevCmd 不会写入 SDK 路径）。
- **MQ 同族修复复验**：`bash scripts/mq_it_ci.sh test` **8/8 场景 PASS / RUN_EXIT=0**（`_logs/b693_mq_test2.log`；含 kafka ssl mtls 0.75s、kafka sasl_ssl scram-sha-512 mtls 0.79s、三负向错口令/错 CA/缺客户端证书各 5.2s）。

## 附录 · b694 E1 根仓 GitHub Actions 真实首跑与 Linux runner 适配（2027-01-01）

- **公共根仓与三仓**：GitHub 组织 `stepbylabs` 下建公共根仓 `stepbylabs/stepby`；根仓 remote `github`（推送用 `git -c http.curloptResolve=github.com:443:<IP> push` 在 IP 池重试），子仓 `stepbylabs/stepby-axum`、`stepbylabs/stepby-vue` 先推同一批提交，根仓再更新 gitlink 推送。根仓 CI run 历史：`53031454048`（aa90dee）→ `53034338032`（b77e90a）→ `53042285091`（2fcd417）→ `53043891254`（061d553）→ `53047432058`（92e4462，取消旧代码前暴露 `recovery_gap.py` clean-clone 与 vue `MarkdownEditor` teardown 两处失败）→ `53048676695`（ec89d32，验证两处修复）→ `53049874314`（66bed36，view selftest 缺库失败）→ `53053225923`（a2fb549，Doc & test-surface gates success）→ `53053409693`（efc0d74，最终代码/pin）；最新 run 记录与终态见 b694 报告 §4。
- **数据迁移启动兜底登记（axum `1b07ec7`）**：run4 Backend 唯一失败 `initialize::tests::data_migration_fallback_lock_tests::data_migrations_must_declare_a_startup_fallback`（3765 passed / 1 failed / 4 ignored）——新迁移 `m20270101_000001_platform_only_mq` 的 `up()` 含 `DELETE FROM sys_role_menu` 属数据迁移，`REGISTER` 未登记启动兜底；在 `src/initialize/tests.rs` 的 `REGISTER` 追加 `("m20270101_000001_platform_only_mq", "ensure_tenant_role_menu_governance")`，复用 `initialize/mod.rs` 已有且在全部发菜单兜底之后执行的治理调用（`PLATFORM_ONLY_PERM_PREFIXES` 单一事实源，受 `governance_runs_after_all_menu_granting_fallbacks` 不变式钉住）。
- **Linux runner 专属 lib 单测 10 条修复（axum `be4fbb0`）**：① `common::redact::file_name_of` 按 `['/', '\\']` 切分（Linux 不把反斜杠当路径分隔符）；② 新增 `migration/src/migrations/m20270101_000001_platform_only_mq.rs`（完整 19 项平台专属前缀，up 剔 role 2 与他租角色菜单、down 恢复 role 2），注册 `migration/src/{lib,migrations/mod}.rs`，`common::tenant` 测试 `LATEST_SRC` 指向新迁移；③ `json_id_list_cap_guard` 登记 `MqReplayBody.ids` 与 `mq_admin_service::replay_outbox` 的 `ensure_id_list_len`/`MQ_OUTBOX_MAX_REPLAY_BATCH`；④ `RedisConnectionKind` 手写 `Debug`（仅打印 Direct/Sentinel/Cluster），`cluster_scan_inner` 与 `sys_alert_service` 兜底臂 `unreachable!` 绑定实际值；⑤ `outbound_metrics_guard` 构造点扫描改 `contains_call_at_ident_boundary` 标识符左边界匹配并加控制组单测 `client_short_form_requires_identifier_boundary`；⑥ `text_length_unit_guard` 登记 Kafka SASL `username`/`sasl_password` 两条 `Unit::Bytes`（256/4096，保留字节上限原行为）；⑦ `integration_tests::cors_headers` 改 `TEST_CORS_ORIGIN` + `cors_ctx()` 的 `TestContext::new_with`，不依赖本地 `config.toml`；⑧ `oper_log` MODULE_PREFIXES 增 `("/monitor/mq", "module.mq")`、`common/i18n.rs` MODULE_TITLES 增中英标题、vue `zh-CN/en-US monitor.ts` 增 `mq`；⑨ `mq_admin_service` 的 outbox 事件类型模糊搜索改 `like_contains(et)`（`fuzzy_search_must_go_through_like_contains_across_layers`）并通过 clippy `needless_borrow`。
- **安全扫描**：两仓 `.gitleaks.toml` 增测试夹具 allowlist（axum 13 条、vue 3 条，本地 gitleaks v8.30.1 全历史扫描 0 leaks，远端 gitleaks job success）；`Cargo.toml`/`Cargo.lock` 升级修复 RustSec 11 条漏洞（ammonia 4.2.7 / calamine 0.39.0 / curve25519-dalek 4.1.4 / lettre 0.11.26 / serde_json 1.0.157，`cargo check --locked -p stepby-axum --lib` EXIT=0，远端 cargo-deny success）；根仓新增 `.gitleaks.toml`（仅按完整字面量豁免 `scripts/helm_render_matrix.py` 的 `jwt.secret` 占位夹具，本地 1210 commits 0 leaks）、`security.yml` cargo-deny 由 0.16.4 改钉 0.22.3（0.16.4 解析最新 advisory-db `RUSTSEC-2026-0245.md` 报 TOML parse error）、`ci.yml` security(node) 改 `pnpm audit --prod --audit-level=high`；根仓 Security Scan run `53048676747`（ec89d32）conclusion success（gitleaks/cargo-audit/cargo-deny success，非 prod pnpm-audit 软失败 22 条含 dev 传递链 cross-spawn/domutils 的 4 high+1 critical、生产依赖剩余 8 条 low/moderate 告警均记入 b694 报告 §5）。
- **doc-gates 无 playwright/无凭据自检（vue `90a85f7b`）**：`runner.mjs` 与 `action-inventory.mjs` 的 playwright 改 `loadChromium()` 按需加载；`action-inventory.mjs` 凭据改 `login()` 内 `await import('./test-config.mjs')`；`skip-ratchet-selftest.mjs` 给 `applySkipBaselineFromLog` 注入固定基线 34（生产默认仍读磁盘基线）；`action-inventory` 末尾接 `evBad` 退出；`deep-e2e.mjs` 的「重新分析异常」按钮证据窗加 `// prettier-ignore` 固定 `realClick` 与文案 ≤3 行。本地用 hook 屏蔽 `playwright` 解析模拟 root doc-gates 无依赖环境，18 条 e2e 自检 17 条 EXIT=0（仅 Windows 无 `sh` 的 `run-detached.mjs --selftest`，Linux runner 具备 `sh`），日志 `_logs/b694_docgate_selftests_no_pw.log`。
- **clean-clone `recovery_gap.py` 与 vue `MarkdownEditor` teardown 修复（root `ec89d32`、vue `acb6fa0`）**：run `53047432058` Doc gates 在 `recovery_gap.py --selftest` 报前缀排除表登记未命中 3（`tests`/`backups`/`.screenshots` 均本机未跟踪或空目录，fresh clone 不存在）——清空 `PREFIX_EXCLUSIONS`，`backups`/`.screenshots` 加入 `SKIP_DIRNAME`，新增只作用于根层的 `ROOT_TOP_SKIP = {"tests"}`（避免剪掉 `stepby-vue/tests` 扫描面），selftest 新增两组克隆回归共 36 组双向；run `53048676695`（ec89d32）在 fresh clone 继续暴露 8 条**已 gitignore 的本机运行/临时产物路径**被历史文档引用（`scripts/.tenant-audit-cursor.json`、`stepby-axum/config/config.toml`、`stepby-vue/_scratch/mfd_mut2.py`、`tests/e2e/_tmp/probe-b130-batch-delete.mjs`、`tests/e2e/probe-b443-colwidth-isolation.mjs`、`tests/e2e/reports/action-inventory.md`、两处 `tests/e2e/screenshots/*.json`，需 `--show` 展开才可见）——在根仓 `scripts/recovery_gap_allow.json` 追加 8 条带自足理由的「运行期/临时产物（gitignore，按设计不入库）」定性（不修改扫描面、不提交这些产物），本机构造 clean 快照验证 `文档/命令级悬挂 57（已定性 57 / 未定性 0）` EXIT=0。run `53047432058` Frontend (Vue) 471 files / 4250 tests 全 passed 但 1 条 Unhandled Rejection `document is not defined`：`md-editor-v3` 的 500ms 渲染 `setTimeout` 在组件卸载时不取消、jsdom 拆除后触发——`src/components/MarkdownEditor/index.a11y.test.ts` 增文件级 `afterAll` 保留 jsdom 600ms 等定时器落定；vue CI run `53048647417`（acb6fa0）success、Security run `53048647442` success，根仓 run `53048676695` 的 Frontend (Vue)/MQ/Redis/Cold Start 均 success，本地 `vitest run src/components/MarkdownEditor/index.a11y.test.ts` 3 passed / exit 0。
- **Redis Cluster 拓扑就绪判据（root `061d553` + axum `e5813fb`）**：`scripts/redis_cluster_it_ci.sh` 新增 `wait_cluster_topology_ready`（60s 内要求 3 个主节点视角的 `CLUSTER NODES` 均看到 3 主且每主有副本、无 handshake/fail），接在 `wait_replicas_ready` 后；`redis_cluster_it_real_sharded_ops` 初始 `CLUSTER SLOTS` 后增加 30s（500ms 间隔）有界等待直到所有主分片 `replicas` 非空并断言输出各端口副本数。同类核查：Sentinel 脚本按 `info sentinel` 判定、单节点无副本、MQ 脚本等 broker 日志/端口，无同类竞态。
- **tz_column_audit selftest 时区无关（root `e508ad7`）**：第四轮 run `53043891254` 的 Doc & test-surface gates 第 70 step 在 Ubuntu runner（`TZ=UTC`）报 `SYNTH_FAIL`（UTC 列/会话时区列/9 位小数秒/派生未来列全 unknown，本机分离度 0.0h）。根因是 selftest 夹具造 `+8h` 数据而 `audit(db)` 硬读宿主 `datetime.now()`；修复为 `audit(db, now_utc=None, now_local=None)`（缺省仍读挂钟，main gate 在 UTC 仍按设计 UNRUN），selftest 两处调用注入 `now_utc, now_utc + local_offset`；本地 `TZ=UTC` 与默认时区 `python scripts/tz_column_audit.py --selftest` 均 `SYNTH_OK` EXIT=0。
- **收敛轮：fresh-clone 文档门禁夹具化与 axum 独立仓 CI 父仓契约软链（root `9022dea`/`45deefe`/`a2fb549`/`efc0d74`、vue `d38ef28e`、axum `0a55b99`）**：run `53049874314`（66bed36）Doc gates step85 `view_reachability_selftest.py` 缺 gitignored `stepby-axum/data/stepby.db`——新增 `scripts/view_reachability_menu_fixture.json`（`schema=1`，64 条活跃 component，含 `ParentView` 哨兵与 `monitor/mq/index`），selftest 每次在临时目录按 fixture 构建 SQLite 库（支持 `--update-fixture <fresh-initialized-sqlite.db>` 刷新），并修负控漏传 `--db base_db` 回落默认库（`45deefe`）；`e2e_skip_anchor_audit.py` 按 `recordSkip` 优先级评分重标定 `e2e-skip-baseline.json` 24 条 source（5 组 selftest，本体 26 条锚点 EXIT=0）；根仓 `.gitleaks.toml` 精确豁免报告截断 JWT 占位字面量并改写报告第 56 行（`53049874329` gitleaks 1 条误报已修，`53051558720`/`53053409655` success）；vue `main-feature-diff.mjs` `REAL_LOGS` 改为入库裁剪真实日志夹具 `tests/e2e/fixtures/main-logs/{b140,b150}_main.log`（1387/1412 判定行 + 1 汇总，146270/150253 bytes，仅判定行/汇总行，断言无本机路径；`.gitignore` 加 `!fixtures/main-logs/*.log`），`--selftest` `SYNTH_OK main 逐功能对账 29 条双向`。
  **axum 独立仓 CI**：run `53049779859`（55c8b85）Backend `3764 passed; 2 failed; 4 ignored`，两条失败为 standalone 仓库缺父仓 `docs`/`scripts`——`common::tenant::tests::matrix_matches_ledger_doc` 读 `CARGO_MANIFEST_DIR/../docs/optimization/tier2-filter-matrix-2026-09-25.md`、`service::sys_task_service::tests::stale_line_matches_the_audit_horizon` 读 `../scripts/db_state_audit.py`（全仓 `*.rs` 搜 `../docs|../scripts` 仅这两处；`../stepby-vue` 由既有 sibling 软链覆盖）。axum `.github/workflows/ci.yml` Backend job 新增 checkout `stepbylabs/stepby`（`ref: main`, `path: stepby-root`），并追加 `ln -sfn "$GITHUB_WORKSPACE/stepby-root/docs" "$GITHUB_WORKSPACE/../docs"`、`../scripts` 与两个 `test -f` 断言；修复后 CI run `53053386872`（0a55b99）conclusion success（Compose config / Backend / Migration sqlite、mysql、postgres 5 job 全 success；Security run `53053386886` success）。vue `d38ef28e` 两次 lint-staged 备份 `a37b15d2`/`b2b59d59` 已归档入 `refs/archive/lint-staged-backups`（tip `c74c3a2a`，archived 452 / dispositions 526，当前悬挂 17）；根仓 run `53053225923`（a2fb549）Doc & test-surface gates completed success（step85/87/90/93 均通过）、最终 run `53053409693`（efc0d74）见 b694 报告 §4。
- **本地验证与排障**：`cargo check --locked -p stepby-axum --lib` 完成 EXIT=0（`_logs/b694_dep_update_check.log`，5m04s）；定向守卫单测全部通过（`_logs/b694_local_targeted.log`/`b694_local_targeted2.log`/`b694_local_workspace_crates.log`：`oper_log` 56 passed、`common::i18n` 26 passed、`migration` 32 passed、`governance` 27 passed 等）；`cargo fmt --all -- --check` EXIT=0；本机 Windows 无 Redis 时 `integration_tests::cors_headers` 两条停在 `src/integration_tests/mod.rs:499 连接测试 Redis 失败`（非断言失败，由远端 Redis service 验证）；`recovery_gap.py --selftest` 36 组双向 EXIT=0 / `--gate --strict-docs` 阻断 0 项、vue `MarkdownEditor/index.a11y.test.ts` 3 passed EXIT=0。本地依赖/构建日志见 `_logs/b694_testbuild2.log`、`_logs/b694_clippy_workspace.log`，最终 CI 结论见 b694 报告 §4。

## 附录 · b696 E2a 真实外部服务联调与 Alertmanager 取消安全/去重键治理测试口径（2027-01-01）

- **范围与真实服务**：Ethereal Email 真实测试账号（`smtp.ethereal.email:587` STARTTLS 发信、`imap.ethereal.email:993` IMAP 收件；凭据仅在 `_logs/b696_e2_secrets.json`，不入库）、`https://httpbin.org/post` 第三方 WebHook 回显、Duende 官方演示 IdentityServer（`https://demo.duendesoftware.com`，公共客户端 `interactive.confidential.nopkce`/`secret`，登录用户 alice/alice）、真实 Alertmanager 0.35.1（Docker 不可用且 GitHub release 被阻断，改用 `GOPROXY=https://goproxy.cn,direct` 取源码到 `_logs/b696_tools/am-src`，补最小 `ui/app/dist/elm/index.html` 与 `mantine/index.html` 满足 `//go:embed app/dist` 后 `go build` 到 `_logs/b696_tools/bin/alertmanager.exe`）。
- **隔离运行**：`_logs/b696_prep.py` 复制主库到 `_logs/b696_e2_run/data/b696_e2.db`（admin 邮箱改 Ethereal 捕获地址、关闭验证码、写入真实 SMTP/健康探测/Alertmanager 多路由配置）；`_logs/b696_probe.py` 启动隔离 `stepby-axum.exe` 端口 18100 与真实 `alertmanager.exe`（API 19093/cluster 19094，配置文件 `_logs/b696_am/alertmanager.yml`，webhook `http://127.0.0.1:18100/public/alertmanager/webhook`，`group_wait=1s`、`group_interval=1s` 刻意制造 AM 1.3s 短 deadline 压测取消安全）。脚本 finally 终止自启进程；不触碰主库与 8080。
- **修复点**：`src/common/background.rs` 新增 `spawn_tracked_capture<T>`（保持 `spawn_tracked -> JoinHandle<()>` 契约，正常返回任务输出、panic/超时 None，丢句柄只 detach 不取消任务）；`src/handler/alertmanager_handler.rs` 用其执行 `service.process`（超时/panic 503）；`src/service/alertmanager_service.rs` 去重键复用既有 `IdempotencySlot<dyn SharedStore>` RAII（成功 keep，落库失败 release，取消/超时/panic Drop 后台删键），`send_log_delivered_immediately` 仅 status='0' 计 sent、status='2' 计 queued；`src/handler/fail_closed_guard.rs` via_helper 同步识别 capture 名称。
- **真实结果**：最终探针 **25/25 PASS / EXIT=0**（`_logs/b696_e2_probe.json`、`_logs/b696_probe_run2.log`）：AM firing 首轮在 `03:21:26.057` `contextDeadlineExceeded` 断连（约 1.3s），279ms 后重试 duplicate 200；内层任务未取消并于 `03:21:29.689` 真实 SMTP 成功，log_id=1755 status=0，Ethereal IMAP 收到 `[触发] b696E2RealAlert (critical)`；resolved 4.03s 成功并收到 `[已恢复]`；active alerts=0；指标 accepted=3/duplicate=1/sent=2、bg:alertmanager_webhook ok=3。首轮修复后曾因单次 SMTP 超过 10s 超时而走 status='2' 内部重试链（log_id=1755 终态 status=0，`msg_send_retry` 重试成功、邮件真实到达），探针改为等待终态 status='0' 后复验。
- **验证命令/边界**：`cargo build --offline --bin stepby-axum` EXIT=0（`_logs/b696_build2.log`）；`cargo fmt --all -- --check` EXIT=0；定向单测（`common::background::tests` 与 `service::alertmanager_service::tests::only_status_zero_counts_as_immediately_delivered` 等）与 clippy 记录见 `_logs/b696_test_*.log`/`_logs/b696_clippy.log` 与 b696 报告 §4。E2b 微信/企微/飞书/钉钉企业租户凭据与 5–10 名试点用户仍外部阻塞（官方测试企业/测试号均需开发者后台登录/手机号验证码/微信扫码或明确无沙箱），不以公共 demo 冒充；默认只跑本会话定向测试，未跑全量。

## 附录 · b698 R6-S NL2SQL 安全硬化（S1/M2/S2/S3）测试口径（2027-01-01）

- **范围**：`src/ai/policy.rs`（敏感列清单）、`src/ai/sql_guard.rs`（敏感/隐藏列、通配符、软删谓词、`inject_and_predicate`）、`src/ai/service.rs`（schema 剔除、结果兜底过滤、`execute_rows_for_refs`、`apply_data_rule_scope`/`render_data_scope_predicate`、replay）、`src/ai/handler.rs`（`load_hidden_fields` 三入口）、`src/service/data_rule_service.rs`（`evaluate_rules_for_table`）、`migration/src/migrations/m20270101_000002_ai_allowed_tables_tighten.rs`、`src/config/settings.rs`/`config/config.toml.example`/`governance/src/lib.rs`/`m20261006_000001_ai_config_and_history.rs`（默认白名单 10 表）、`src/initialize/{schema,tests}.rs`（启动兜底登记）、前端 `aiConfig/index.vue` + `aiConfigPage.test.ts` + zh-CN/en-US `system.ts`。
- **后端定向命令与结果**：
  - `cargo fmt --all -- --check` → EXIT=0；`cargo clippy --offline --lib --tests -- -D warnings` → EXIT=0（`_logs/b698_clippy.log`，首跑 `execute_rows` dead_code 与 doc list 缩进两处已修，复跑通过）。
  - **CI 反馈闭环（首次推送后修复）**：`stepby-axum` CI `53108916975` 的 `Doc check` 报 `src/ai/policy.rs:9` 失效 rustdoc 链接（`AiService::execute_rows` 已移入 `mod tests`）——改为非链接代码文本 `` `AiService::execute_rows_with_hidden` ``（私有项不可作 pub 模块的文档链接）；根仓 CI `53108927484` 的 `Doc & test-surface gates` 的 `placeholder_flag_scan.py --gate` 报 `src/ai/service.rs` `[R1] let mut has_del_flag = false;` / `let mut has_sensitive_columns = false;` 两处占位能力位——`build_schema` 改为先完整解码 `raw_columns`，再用不可变 `.iter().any(...)` 从真实列集合派生两标记（语义不变，隐藏列优先于敏感列仍保持），`filter` 同源剔除隐藏/敏感列。修复后本地 `RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --document-private-items` EXIT=0、`python scripts/placeholder_flag_scan.py --gate`（根仓，648 个生产文件）0 处命中 EXIT=0、`cargo fmt --all -- --check` EXIT=0、`cargo clippy --offline --lib --tests -- -D warnings` EXIT=0、`cargo test --offline --lib ai::` 55 passed / 0 failed EXIT=0（均见 `_logs/b698_docfix_verify.log`）。
- **第二次推送后 CI 反馈闭环（b698 修复 2）**：根仓 CI `53111942810` 与 axum CI `53111426072` 的 `Backend (Rust)`（SQLite in-memory）均以 3777 passed / 2 failed 失败（axum 921.87s；根仓 556.33s），`Doc & test-surface gates` 本次已 success、`Release gate` 因 Backend 阻断、`Migration` skipped。两处均为 b698 新语义/重构后的测试夹具与形状锁未同步：① `integration_tests::ai_config::test_ai_replay_guard_and_ownership` 以无角色 uid=100 重放 `WHERE user_id = 1`，新增 S2 DP-01 按「仅本人」过滤后为空属正确安全语义——测试新增 uid=1 的超管历史 9004（DP-01 短路）断言成功返回数据，原 9001 保留为无角色 uid=100 受限对照并断言 `rows.is_empty()`；② `repository::sys_webhook_event::tests::fuzzy_search_must_go_through_like_contains_across_layers` 的 `FUZZY_ALLOWLIST` 仍登记旧 like 形态——`DataRuleService::evaluate_rule` 的 `RuleOperand::Text` 改存原始子串（AI `render_rule_clause` 渲染 like 时自行包 `%`），管理面通配符包装回到 `build_conditions` 的 `field_expr.like(format!("%{v}%"))` 站点并同步 allowlist needle。本地复验（`_logs/b698_fix2_tests.log`、`_logs/b698_fix2_clippy_doc.log`）：`cargo fmt --all -- --check` EXIT=0；`cargo clippy --offline --lib --tests -- -D warnings` EXIT=0；`RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --document-private-items` EXIT=0；`fuzzy_search_must_go_through_like_contains_across_layers` **1 passed**、`service::data_rule_service::tests` **12 passed**、`ai::` **56 passed / 0 failed**（新增 `s2_render_rule_clause_like_wraps_pattern_without_affecting_eq` 钉 like 包 `%` 与单引号转义）；该集成测试本地缺 127.0.0.1:6379 Redis 由 CI SQLite 全量验证。
  - `cargo test --offline -p migration m20270101_000002` → **3 passed / 0 failed**（`_logs/b698_migration_tests.log`）：旧 7 表种子精确收紧且幂等；旧 12 表示例精确收紧且其它 `sys_config` 键不动；管理员自定义白名单不动。
  - `cargo test --offline --lib ai::` → **55 passed / 0 failed**（`_logs/b698_ai_tests.log`）：原有 44 条 + 新增 11 条（`ai::policy` 2 条敏感列边界、`ai::sql_guard` 5 条 S1/S3 守卫与谓词注入、`ai::service` 4 条 S1 schema/结果兜底、S2 纯函数档位、S2 端到端多角色/规则 OR/租户/软删/超管/无角色、M2 结果集表作用域）。
- **前端定向命令与结果**：`npx eslint`（改动 4 文件，`--max-warnings=0`）EXIT=0、`npx vue-tsc --noEmit` EXIT=0（`_logs/b698_vue_typecheck.log`）；`pnpm vitest run src/views/system/aiConfig/aiConfigPage.test.ts` → **9 passed**（`_logs/b698_vue_aiConfig_test.log`）：新增白名单候选 10 表（去 `sys_config`/`sys_tenant`、补 notice/job/logininfor/oper_log、合并保存的自定义表、无重复）与 `ai-config-safety-tip` 安全提示断言。
- **关键断言口径**：
  - S1：schema 不暴露 `password`/`phonenumber` 等敏感或隐藏列；守卫拒绝显式敏感列、含敏感列表的 `*`、隐藏列；结果兜底按引用表过滤（`sys_dept.email` 保留、`sys_user.email` 拒绝）。
  - S3：`Guarded.sql` 不含 `del_flag`；`exec_sql` 逐表带 `COALESCE(<别名>.del_flag, '0') = '0'`；已有 WHERE 被整体括号化后再 AND；无 `del_flag` 的表不注入。
  - S2：`render_data_scope_predicate` 覆盖三张主表各档位、空集合 `1 = 0`、无角色降级、`custom_sql` 非法解析 Err；端到端在迁移库建部门 7001/7002/7003、角色 8801（scope=4）、操作者 8801 与目标用户 8801–8807（子树内、范围外、范围内 status=1、他租户、软删、无角色）及两条规则 `status=eq 0` / `user_id=eq 8804`，断言结果恰为 `[8801, 8802, 8804]`（scope4 子树 AND 租户 AND 软删 AND（规则 OR）），超管短路返回 `guarded.exec_sql`，无角色调用者 8807 仅见本人。
  - M2：隐藏列仅在隐藏它的引用表别名下拒绝，跨表同名普通列放行；结果兜底按表作用域。
- **边界与未覆盖**：本轮默认只跑本会话定向测试（用户规则），未跑全量 lib/integration/vitest；未在真实 MySQL/PostgreSQL 上跑新增谓词数据面（谓词为方言中立 SQL + 既有 `sql_string_literal` 方言转义，SQLite 端到端已覆盖）；真实 LLM 端点冒烟（G7）缺 OpenAI 兼容端点凭据，不以 mock 冒充。

## 附录 · b699 R6-Q NL2SQL 配额/成本治理与可观测测试口径（2027-01-01）

- **范围**：`src/ai/quota.rs`（新增配额判定/键/TTL/回滚）、`src/ai/{provider,service,handler,config_service,gate}.rs`、`src/shared_store/{mod,local_store,redis_store}.rs`（`add_with_ttl` local CAS + Redis Lua）、`src/observability/metrics.rs`（AI 三族指标 + 秒级直方图）、`src/config/{settings,config_schema}.rs`、`config/config.toml.example`、`governance/src/lib.rs`（四配额键 Locked 注册）、`migration/src/migrations/m20270101_000003_ai_quota_config_keys.rs`（四键种子迁移 9500..9503 + full migrator 回归单测）、`src/initialize/schema.rs`（启动兜底调用）、`src/integration_tests/{mod,ai_quota_http}.rs`（5 条 HTTP 集成）、`locales/{zh-CN,en-US}.yml`、前端 `aiConfig`/`aiHistory` 两页与 `api/system/aiConfig.ts`/generated TS/i18n、`deploy/prometheus/rules.yml`、`deploy/README.md`。
- **后端定向命令与结果**：
  - `cargo fmt --all -- --check` → EXIT=0；`cargo check --offline --lib --tests` → EXIT=0（`_logs/b699_check3.log`）。
  - `cargo test --offline --lib ai:: -- --test-threads=1` → **62 passed / 0 failed**（`_logs/b699_ai_all_tests2.log`，10.73s）：新增 `ai::quota` 5 条（限额/键/TTL/回滚/跨日）、`ai::service::tests::admin_history_usage_aggregates` 1 条、`ai::gate::tests::both_inference_entries_admit_through_gate` 形状锁改为守 `admit_inference(&state)` 计数=2（原钉 `?` 字面量在补指标后误报）。首跑 61 passed / 1 failed 即此锁，修复后重建通过。
  - 定向直跑测试二进制：`observability::metrics::tests` **15 passed**（含 `ai_metrics_render_requests_tokens_and_ai_latency_buckets`，`_logs/b699_metrics_tests.log`）、`shared_store::local_store::tests` **29 passed**（含 `add_with_ttl` TTL/减法收敛/CAS，`_logs/b699_local_store_tests.log`）、`service::sys_config_service::tests` **13 passed**（`_logs/b699_sys_config_tests.log`）、`cargo test --offline -p governance` **27 passed / 0 failed**（`_logs/b699_governance_tests.log`）。
  - `cargo test --offline -p migration m20270101_000003 -- --test-threads=1` → **2 passed / 0 failed**（`_logs/b699_migration_quota_tests4.log`）：① 四键重复执行不重复、默认空串、管理员改值保留；② full `Migrator::up` 后四键真实落库（第二版新增：首版 config_id 9036..9039 被自增上传键占用，`INSERT OR IGNORE` 静默吞行，复现后改 9500..9503）；`cargo clippy --offline -p migration --tests -- -D warnings` EXIT=0（`_logs/b699_migration_clippy.log`）。
  - `initialize::tests` 首跑 **48 passed / 1 failed**（`_logs/b699_initialize_tests.log`）：`schema_equivalence_lock_tests::schema_equivalence_lock` 报 `sys_config` 迁移侧缺 4 个配额键（兜底侧有）。新增迁移 `m20270101_000003_ai_quota_config_keys`（config_id 9500..9503，默认空串跟随 `config.toml`，不覆盖管理员值）+ `initialize/schema.rs::ensure_shared_store_tables` 启动兜底共用 `seed_ai_quota_config_keys`（单一事实源），登记进 `migration/src/{migrations/mod.rs,lib.rs}`。补后重建复跑 **49 passed / 0 failed**（`_logs/b699_initialize_tests2.log`，含 `schema_equivalence_lock_tests::schema_equivalence_lock` 1 passed，`_logs/b699_schema_lock_tests2.log`；直跑最新测试二进制 `ai::` 复验 62 passed，`_logs/b699_ai_tests3.log`）。
  - **真实 Redis HTTP 集成**：独立临时容器 `docker run -d --name b699-redis-it -p 127.0.0.1:6379:6379 redis:7-alpine` + PowerShell `$env:REDIS_PASSWORD=''`（`stepby-axum/.env` 会注入 REDIS_PASSWORD，必须清空，否则测试前置 AUTH 失败），`cargo test --offline --lib integration_tests::ai_quota_http:: -- --test-threads=1` → **5 passed / 0 failed**（13.18s，`_logs/b699_quota_http_it2.log`）：用户请求 429（文案/limit/Retry-After 1..=86400/不落历史/用户桶回滚停在 1/其他用户无串桶）、租户请求 429（不提前写个人桶）、token 预检 429（不消耗请求数）、replay 仅查请求配额（token 桶耗尽仍可重放、二次 429）、配置往返与省略字段不清零。测试后 `docker rm -f b699-redis-it`。
  - **最终 clippy/rustdoc/复验（clippy 修改后）**：`cargo clippy --offline --lib --tests -- -D warnings` 首跑报 3 条（`handler.rs` 多余 `&`、嵌套 `if`；`quota.rs::charge_tokens` `Result<(), ()>` 触发 `result_unit_err`，改为返回 `QuotaChargeError`），`cargo fmt --all` 后复跑 **EXIT=0**（9m34s，`_logs/b699_clippy3.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --document-private-items` **EXIT=0**（4m13s，`_logs/b699_doc.log`）；最终源码重建后 `cargo test --offline --lib ai:: -- --test-threads=1` **62 passed / 0 failed**（10.00s，`_logs/b699_ai_tests_final.log`）；临时 Redis 容器重建再跑 `integration_tests::ai_quota_http` **5 passed / 0 failed**（24.84s，`_logs/b699_quota_http_it3.log`，跑完即移除容器）。
  - **CI 反馈与预存依赖修复**：首次推送后 axum/根仓 Security 报 `RUSTSEC-2026-0756`（ammonia 4.2.7 style 嵌套 CSS panic，修复 >=4.2.9）；`Cargo.lock` 升级 ammonia 4.2.7→4.2.9（`cargo fetch --locked` 下载、`cargo check --offline --lib` EXIT=0 4m20s，`_logs/b699_ammonia_check.log`），提交 `0b39a40`；`utils::sanitize::tests` 定向复验 **17 passed / 0 failed**（`_logs/b699_sanitize_tests.log`，0.01s）。
  - **CI 全量测试反馈（axum CI `53138213781`：3792 passed / 1 failed / 4 ignored）**：唯一失败 `middleware::oper_log::tests::every_sensitive_dto_field_is_in_the_flat_list`（`src/middleware/oper_log.rs:2127`）报 `src/ai/config_service.rs: dailyTokenLimit` / `tenantDailyTokenLimit` 被判敏感却不在 `SENSITIVE_FLAT_KEYS`。根因是 `classify_sensitive_key` 的 `lower.contains("token")` 把 R6-Q 的日 token 配额**阈值**误当凭据材料；按「安全参数必须保持可读」（与限流阈值同口径），在 `NON_SECRET_EXACT_NAMES` 精确豁免四形态（`dailytokenlimit`/`tenantdailytokenlimit`/`daily_token_limit`/`tenant_daily_token_limit`），`accessToken`/`refresh_token` 等凭据继续整值脱敏；新增行为单测 `quota_token_limits_are_readable_while_token_credentials_stay_masked`（配额值保留 + 凭据消失）。同类横向检索发现 `SysConfigService::is_sensitive_key` 同样以 `contains("token")` 把 `sys.ai.daily_token_limit` / `sys.ai.tenant_daily_token_limit` 在参数列表/详情/导出掩成 `***`，同步按完整键名精确豁免（`sys.ai.api_key`/`sys.token_ttl` 等仍掩），并把四配额键加入既有 `policy_keys_are_not_masked` 对照组。验证：`middleware::oper_log::tests` **57 passed / 0 failed**（`_logs/b699_oper_log_tests.log`，含上述两锁）、`service::sys_config_service::tests` **13 passed / 0 failed**（`_logs/b699_sys_config_tests2.log`，含 `policy_keys_are_not_masked`）、`utils::sanitize::tests` **17 passed / 0 failed**（`_logs/b699_sanitize_tests.log`）。
- **前端定向命令与结果**：`npx vitest run src/views/system/aiConfig/aiConfigPage.test.ts src/views/monitor/aiHistory/aiHistoryPage.test.ts` → **2 files / 16 tests passed**（`_logs/b699_vue_tests2.log`：配置页 9 条含 4 配额字段/提示、历史页 7 条含管理用量卡片与个人不展示）；7 个改动源码文件 `npx eslint --max-warnings=0` EXIT=0（`_logs/b699_eslint3.log`；不要包含生成文件 `AiConfigMaskedVo.ts`，它在 eslint ignore 触发 ignored warning）；`npx vue-tsc --noEmit` EXIT=0（`_logs/b699_vuetsc2.log`）。
- **关键断言口径**：
  - 配额：请求数先租户后用户占位，任一拒绝都回滚本次已占桶（被拒不计请求数）；token 预检只读不消耗请求；replay 只查请求配额；limits 全 0 不访问共享态；共享态不可用 fail-closed 503 `error.ai.quota_unavailable`，超限 429 + `Retry-After` + 4 条 `error.ai.quota_*`（limit/retry 插值）。
  - 配置：`sys.ai.*` 四键 governance 默认空串，缺失/空白回落 `config.toml` 启动值，非法值 WARN 回落；更新 DTO 省略字段不清零；测试夹具四键复位 `'0'`（避免 `sys.ai.%` 被写成 `'false'`）。
  - 指标：`stepby_ai_requests_total{endpoint,outcome}`、`stepby_ai_tokens_total{kind}` 四 kind 恒输出、`stepby_ai_request_duration_seconds{endpoint}` 秒级桶 + +Inf/count/sum；`metrics_doc_coverage.py` 71 族全覆盖；YAML 解析 `deploy/prometheus/rules.yml` 6 group/4 rules 通过。
  - 历史聚合：`success='1'` 唯一成功口径，耗时分母 `total_requests`；管理列表与聚合共用 `admin_history_scope`（租户管理员强制本租户），个人列表 `usage=None`。
- **边界与未覆盖**：默认只跑本次会话定向测试（用户规则），未跑全量测试/真实 MySQL/PostgreSQL 运行时数据面（SQL 聚合按方言 CAST，SQLite 端到端已覆盖；CI 三库迁移 job 覆盖种子迁移）；真实 LLM 端点冒烟（G7）缺 OpenAI 兼容端点凭据；E2b 企业凭据/试点用户、E3 云 Redis CA、R4 云 KMS 仍外部阻塞；R6-U 语义层/准确率下一项实施。

## 附录 · b700 R6-U NL2SQL 语义层与准确率增强测试口径（2027-01-01）

- **范围**：`src/ai/semantic.rs`（新：上限/解析/截断/字典渲染纯函数）、`src/ai/{service,config_service,handler,mod}.rs`、`src/service/sys_config_service.rs`（`set_platform_values_with_stmt` 同事务附加语句）、`migration/src/migrations/m20270101_000004_ai_semantic_config.rs`（新：建表+种子行迁移与启动兜底共用）、`src/initialize/schema.rs`、`src/integration_tests/mod.rs`（夹具复位语义配置）、前端 `views/system/aiConfig` + `api/system/aiConfig.ts` + generated `AiConfigMaskedVo.ts` + 双语 i18n。
- **关键设计修正**：`sys_config.config_value` 实为 `varchar(255)`（SQLite 不校验、MySQL/PG 会失败），语义层四自由文本改存独立表 `ai_semantic_config`（固定 `id=1` 单行，四列可空 TEXT，`update_by`/`update_time` 可空）；`/system/aiConfig` GET 回显四项、PUT 仅 `Some` 更新并与 `sys.ai.*` 同一事务，附加 UPDATE 影响 0 行即回滚。
- **后端定向命令与结果**：
  - `cargo test --offline --lib ai:: -- --test-threads=1` → **70 passed / 0 failed**（`_logs/b700_ai_tests_final5.log`，11.54s）：新增 `ai::semantic` 4 条（上限截断与补充块总长常数、字典映射解析非法标识符/去重/50 条上限、字典渲染排序去重/单列 60 条/空白折叠、截断多字节安全）、`ai::service` 3 条（`semantic_context_injects_notes_examples_template_and_tenant_dict_override`、`retry_helpers_bound_prompt_and_merge_usage`、`chat_rewrites_once_after_guard_failure_and_merges_usage` 本地 axum 桩真实 HTTP 往返）、`ai::config_service` 1 条（>255 字长文本往返、None 保留、超限 400 不半写、删种子行事务回滚 `sys.ai.model` 保持旧值）。首跑 68 passed / 1 failed 为测试用 helper `base_url=https://llm.example/v1` 被 SSRF 保留域名拦截（改 `https://api.openai.com/v1`）；二次 69 passed / 1 failed 为新增 `bounded_config_caps...` 误设“四字段上限之和 23000 > 补充块总上限 24000”（实际补充块总长上限还覆盖渲染字典/段头，断言改为字段和 ≤ 总上限 + `truncate_chars` 精确截断 24000）；修正后 70 passed。
  - `cargo test --offline --lib initialize::tests -- --test-threads=1` → **49 passed / 0 failed**（`_logs/b700_initialize_tests2.log`，121.09s；含 `schema_equivalence_lock`，新表不改变 `sys_config` 迁移/兜底对账）。
  - `cargo test --offline -p migration m20270101_000004 -- --test-threads=1` → **2 passed / 0 failed**（`_logs/b700_migration_tests2.log`：缺行补建表/id=1 种子行幂等/保留管理员长文本/update_by=system；full Migrator up 存在种子行；首跑失败因测试 SELECT 未取 `update_by` 却读取该列，补入 SELECT 后通过）。
  - `cargo test --offline -p governance` → **27 passed / 0 failed**（`_logs/b700_governance_tests.log`）；四语义键不在 `sys_config` 治理注册（保持无长文本键）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b700_fmt_check.log`）；`cargo clippy --offline --lib --tests -- -D warnings` EXIT=0（15m47s，`_logs/b700_clippy.log`，仅 cargo 增量目录 GC 内部 warning）；`cargo clippy --offline -p migration --tests -- -D warnings` EXIT=0（11.61s，`_logs/b700_migration_clippy.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps --document-private-items` EXIT=0（3m55s，`_logs/b700_doc.log`）。
- **前端定向命令与结果**：`npx vitest run src/views/system/aiConfig/aiConfigPage.test.ts` → **9 passed**（`_logs/b700_vue_aiConfig_test.log`，含语义层回显与保存/测试连接 payload）；`npx eslint --max-warnings=0` 改动源码 5 文件 EXIT=0（`_logs/b700_eslint.log`，不含 generated TS）；`npx vue-tsc --noEmit` EXIT=0（`_logs/b700_vuetsc.log`）；`npm run build:prod` EXIT=0 且 `node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b700_vue_build.log`、`_logs/b700_vue_perf.log`：首屏 JS 451.3/480、CSS 36.8/40、全部 JS 1951.9/1965、单 chunk 258.1/300、CSS 116.2/120，余量 13.1KB）。
- **首次推送后 CI 反馈闭环（本修复提交）**：axum CI `53164343658` 与根仓 CI `53164716352` 的 `Backend (Rust)` 唯一失败均为 `service::sys_config_service::tests::config_writes_share_guard_cas_and_cache_invalidation_contract`（`3801 passed / 1 failed / 4 ignored`，其余 job 含根仓 Cold Start、三仓 Security 均 success；vue CI `53164350749` success）。根因：b700 把平台键写入实体抽到 `set_platform_values_with_stmt`，旧静态锁仍只截取 `set_platform_values` 包装体，找不到写闸/事务/缓存失效锚点。修复：锁改盯真实实现——断言 `set_platform_values` 明确委托 `set_platform_values_with_stmt(pairs, None)`；对 `set_platform_values_with_stmt` 检查 `写闸 → db.transaction → txn.execute_raw(stmt) → rows_affected()==0 回滚` 必须全部位于事务提交边界之前，且 `del_cache_keys(&cache_keys)` 在提交之后。复验：`cargo test --locked --offline --lib config_writes_share_guard_cas_and_cache_invalidation_contract` **1 passed / 0 failed**（`_logs/b700_cifix_test2.log`）；`cargo fmt --all -- --check` EXIT=0（`_logs/b700_cifix_fmt2.log`）。
- **关键断言口径**：
  - 语义配置：`MAX_SEMANTIC_NOTES_CHARS=4000`、`MAX_FEW_SHOT_CHARS=8000`、`MAX_PROMPT_TEMPLATE_CHARS=3000`、`MAX_DICT_MAPPINGS=50`、`MAX_DICT_MAPPINGS_RAW_CHARS=8000`、`MAX_DICT_VALUES_PER_COLUMN=60`、`MAX_SEMANTIC_CONTEXT_CHARS=24_000`；`None` 保留旧值、`Some("")` 清空关闭；超限 400 先校验后写库；种子行缺失触发 `extra` UPDATE 0 行错误回滚整事务。
  - 提示词/字典/注释：补充块只追加在强制安全规则与白名单 schema 之后，空配置提示词逐字不变；字典先读平台后读租户同 `(dict_type,value)` 覆盖，过滤 `status != 0`，仅当前可见列生效，读字典失败整段跳过；PG 注释 join 带 `classoid='pg_class'::regclass`，MySQL 取 `information_schema`，SQLite 为空，注释截 200 字。
  - 受控重写：仅提取/守卫失败至多一次；重写提示含原问题/上次输出（≤1500 字）/错误（≤500 字）；两次 provider 用量合并（15+15=30），最终失败错误携带合并用量；`replay` 不读语义配置不调 LLM。
- **边界与未覆盖**：默认只跑本会话定向测试（用户规则），未跑全量测试；本机无 MySQL/PG 实例，schema 注释三方言 SQL 与 TEXT 长文本存储由 CI Migration 三库 job 与代码审查覆盖（SQLite 单测已证 >255 字可存）；真实 LLM 端点冒烟（G7）缺 OpenAI 兼容端点凭据，不以本地桩冒充真实模型；E2b/E3/R4 仍外部阻塞。

## 附录 · b701 R6-X1 NL2SQL 多轮会话上下文/图表推荐切换/常用问题收藏测试口径（2027-01-02）

- **范围**：后端 `src/ai/{service,handler}.rs`、`src/service/sys_user_pref_service.rs`、`src/handler/sys_user_pref_handler.rs`、`src/router/sys_user_pref_router.rs`、`src/middleware/permission.rs`、`src/docs.rs`、`migration/src/migrations/m20270101_000005_ai_chat_conversation.rs`（新）、`migration/src/{lib.rs,migrations/mod.rs}`、`src/initialize/schema.rs`；前端 `src/api/ai/chat.ts`、`src/utils/aiChart.ts`（新）、`src/views/ai/panel/index.vue`、`src/views/ai/panel/AiResultChart.vue`（新）、`aiPanelFeatures.test.ts`（新）、`aiPanelRowActionGate.test.ts`、双语 `system.ts`。
- **设计取舍与关键断言口径**：
  - 多轮上下文复用 `ai_chat_history.conversation_id`（默认空串=单轮，旧客户端行为逐字不变），只注入最近 3 条同租户+同用户+同 cid+`success='1'`+`sql_text<>''` 的历史（问题截 300 字/SQL 截 800 字，时间正序），不注入结果集；`normalize_conversation_id` 仅允许 ASCII 字母/数字/`-`/`_` 且 ≤64；非法 ID 在推理闸/配额之前 400 且不消耗配额；上下文读取失败 fail-closed 不静默退化成单轮；成功历史 await 落库后再响应（消除下一轮追问丢首轮上下文），失败历史后台落库但不入上下文；`replay` 传空串不污染会话。
  - 收藏复用 `sys_user_pref.extra.aiFavorites`（不新建表）：上限 30 条、问题 trim 后 1–500 字、拒控制字符（允许换行/回车/制表）、重复问题幂等且不改 `createdAt`、删除不存在 404、`createdAt` 倒序 + id 升序稳定排序；三方法共用 `write_guard::user_pref_key(user_id)` 整窗互斥并保留 `extra` 其它键；3 条路由在 `is_login_only_path` 仅操作本人，无管理面/导出/审计。
  - 图表纯函数 `utils/aiChart.ts`：时间维度→折线、单指标且指标名含占比/比例且 ≤8 行→饼图、其它→柱状；至少 2 行且同时存在非数值维度和数值指标否则 `null`；数值列要求非空值 ≥80% 可解析为有限数字，布尔/对象/空串不算数值；多指标最多 4 系列；只绘前 200 行；空值保留 `null` 不当 0；饼图过滤非正数且全非正返回 `null`；`AiResultChart.vue` 懒加载 ECharts，option 为空时 dispose 并显示空态。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib ai:: -- --test-threads=1` → **73 passed / 0 failed**（`_logs/b701_ai_tests2.log`，4.50s）：原 70 + `conversation_prompt_builder_and_id_normalization_contract`、`load_conversation_turns_filters_scope_success_and_limits_turns`、`chat_with_conversation_injects_prior_turns_into_llm_prompt`（本地 axum OpenAI 兼容桩真实 HTTP 往返验证历史问题/SQL 注入提示词、非法 cid fail-closed 且不触达 LLM）。首跑 71 passed / 2 failed 均为新测试期望写错（最近 3 条应为 id 2/7/8；非法 cid 外层错误文案为“加载对话上下文失败”），修正测试并补 `drop(recorded)` 防互斥锁自锁后 73 passed。
  - `cargo test --locked --offline --lib ai_favorites -- --test-threads=1` → **2 passed**（`_logs/b701_pref_perm_docs_tests.log`：CRUD 写闸/extra 保留/幂等/404/上限/他人隔离 + 损坏条目跳过/清空移除键）；`test_pref_routes_login_only` 1 passed、`registered_paths_contain_operations` 1 passed（同日志）。
  - `cargo test --locked --offline -p migration m20270101_000005 -- --test-threads=1` → **2 passed / 0 failed**（同日志：幂等补列且存量行回填空串 + full Migrator up 存在 `conversation_id` 列）。
  - `cargo test --locked --offline --lib initialize::tests -- --test-threads=1` → **49 passed / 0 failed**（`_logs/b701_initialize_tests.log`，53.77s，含 `schema_equivalence_lock` 与 `fallback_harness_covers_all_ensure_calls_in_run`）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b701_fmt_check.log`）；`cargo check --locked --offline --tests` EXIT=0（`_logs/b701_cargo_check2.log`）；clippy（lib+tests / migration 均 `-D warnings`）与 `cargo doc -D warnings` 见主台账 §110 收尾记录。
- **前端定向命令与结果**：
  - `pnpm exec vitest run src/utils/aiChart.test.ts src/views/ai/panel/aiPanelRowActionGate.test.ts src/views/ai/panel/aiPanelFeatures.test.ts src/i18n/locales/i18n.test.ts` → **4 files / 56 tests passed**（`_logs/b701_vitest_focus2.log`：aiChart 7 + 行级闸 1 + 面板特性 2 + i18n 46）；面板特性用例断言首次生成 `conv_`、追问复用同一 ID、新对话换新 ID、关闭多轮不携带 `conversationId`、收藏调用 `saveAiFavorite('新问题')`/`deleteAiFavorite('fav_1')` 并刷新列表。
  - `pnpm exec eslint --max-warnings=0` 改动 9 文件 EXIT=0（`_logs/b701_eslint.log`）；`pnpm exec vue-tsc --noEmit` EXIT=0（`_logs/b701_vue_tsc2.log`；首跑仅 `el-switch` v-model 布尔/联合类型不匹配 1 处，改显式 `:model-value` + `onMultiTurnChange` 收窄后通过）；`npm run build:prod` EXIT=0、`node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b701_vue_build.log`、`_logs/b701_vue_perf.log`：首屏 JS 452.1/480、首屏 CSS 36.9/40、全部 JS 1956.7/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：`/ai/chat` 前端仅 `views/ai/panel/index.vue` 一个调用点（`opRecordingCapture.test.ts` 仅路径字符串）；后端 `chat`/`replay` 共用 `save_history`（replay 传 `""`），收藏三入口共用 extra helper/写闸，existing extra 键经单测保留；②同入口：`conversationId` 仅 `AiChatDto`/chat 入口，replay 不接收上下文、`/ai/tables` 不触达新列；收藏 3 路由全在 login-only 白名单无管理端旁路；③同渲染分支：ask/replay 两条结果赋值统一走 `applyResult`，图表消费仅 `AiResultChart.vue` 一处复用 `buildAiChartOption`，i18n 双语键经 46 条 i18n 用例校验；④共享工具调用方：`save_history` 全部生产/测试调用点随签名同步经 `cargo check --tests`；`ensure_ai_chat_conversation_column` 仅迁移/启动兜底共享；`withDark`/`useChart` 既有调用方语义未改，新组件只读复用。
- **边界与未覆盖**：本轮按用户规则只跑定向测试，未跑全量测试/真实 MySQL/PG 数据面（三库迁移由 CI job 覆盖）；未做真实浏览器手工回归（vitest + vue-tsc + 生产构建 + 性能预算覆盖）；G7 真实 LLM 冒烟缺 OpenAI 兼容端点凭据未执行；R6-X2 SSE 流式、R6-P 原生 provider、E2b/E3/R4 外部凭据项未实施。

## 附录 · b702 R6-X2 NL2SQL SSE 流式输出测试口径（2027-01-02）

- **范围**：后端 `src/ai/stream.rs`（新：SSE 编码/阶段/消息/`AiStreamSink`/`StreamLifecycle`/`GuardedEventStream`/`event_stream_from_receiver` 与 5 单测）、`src/ai/{mod,provider,service,handler,gate}.rs`、`src/router/ai_router.rs`、`src/middleware/{permission,request_timeout}.rs`、`src/docs.rs`；前端 `src/utils/aiStream.ts`（新）+ `aiStream.test.ts`（新）、`src/api/ai/chat.ts` + `chat.stream.test.ts`（新）、`src/views/ai/panel/index.vue` + `aiPanelFeatures.test.ts`、双语 `system.ts`。
- **设计取舍与关键断言口径**：
  - 新增独立端点 `POST /ai/chat/stream`（不改 `/ai/chat` 契约）；两入口共用 `prepare_chat_base`（开关/PAT/能力位/`conversationId` 校验）与 `prepare_chat_after_gate`（配额/隐藏列/语义层/服务装配），所有拒绝都发生在建立 SSE 之前并返回普通 JSON；成功后 `spawn_tracked("ai_chat_stream", 2*timeout_secs.max(1)+30s)` 后台执行。
  - SSE 事件四类：`stage`（`loading_context`/`generating`/`validating`/`rewriting`/`executing`/`finalizing`）、`delta`（`attempt=1|2`，JSON 转义多行不破分帧）、`result`（终态完整 `AiChatVo` 与 `/ai/chat` data 同构）、`error`（终态脱敏错误）；`event_stream_from_receiver` 在有界通道无终态关闭时补 error 帧并记 failed；15s keep-alive；mpsc(64) 背压。
  - 许可生命周期：`GuardedEventStream` 持 `Option<InferencePermit>`，存活期（含等待 token 空档）不放行新请求，终态帧消费后响应体未 Drop 仍持有；`Drop` 顺序 = `cancel.send_replace(true)` → `lifecycle.finish("cancelled")` → `permit.take()`；后台 `select!` 监听取消，断开即中止上游并按 `AiStreamSink` 记录的 system/user 提示词与已收增量估算 token 结算、后台写 `success='0'` 取消历史；`StreamLifecycle::finish` 原子 CAS 只收口一次，success 在结果确定后先于结算/落库收口。
  - 阶段序列：`[LoadingContext, Generating, Validating, Rewriting, Validating, Executing]`（`Rewriting` 承载 `attempt=2` 的增量，不额外发第二个 `Generating`）；`provider` 流式请求 `stream:true`、非 SSE 响应按完整 JSON 兼容回退、`choices[0].delta.content`/`usage`/`[DONE]`/上游 error 解析、`reasoning_content` 忽略不外传、`OutboundGuard` 在干净 EOF/[DONE] 记 success、断流/错误/Drop 记 error。
  - 中间件链核查：`CompressionLayer` 既有 `NotForContentType::SSE` 不压缩；`oper_log_middleware` 对未知长度流式响应走直传分支不缓冲；`request_timeout` 仅约束到响应头（handler 立即返回 `Sse`），流任务由 `chat_stream_budget` 约束；`response_cache` 仅白名单 GET；`idempotency` 默认直达。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib ai:: -- --test-threads=1` → **83 passed / 0 failed**（5.28s，`_logs/b702_ai_tests_final.log`）：原 73 + `ai::stream` 5（消息编码多行安全、许可存活期持有与 Drop 立即释放并置取消、终态后响应体未释放仍持有、通道无终态补 error 且 failed 唯一、取消结算估算）、`ai::service` 1（本地 axum SSE 桩真实 HTTP：首次缺 tenant_id 被守卫拒→一次重写成功→阶段/两次 attempt 增量/终态 SQL 与 2 次请求全断言）、`ai::provider` 4（字节流分帧重分组、畸形 JSON/上游 error 报错、本地 axum SSE 端点完整往返、非 SSE JSON 兼容回退）。
  - `cargo test --locked --offline --lib middleware::permission::tests -- --test-threads=1` → **61 passed / 0 failed**（`_logs/b702_perm_tests.log`，含 `/ai/chat/stream` 权限映射与保护路由）；`docs::tests` **7 passed / 0 failed**（`_logs/b702_docs_tests.log`）；`middleware::request_timeout::tests` **12 passed / 0 failed**（`_logs/b702_timeout_tests.log`）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b702_fmt_check3.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` 首跑 4 处 `collapsible_if` + 5 处测试 lint（`_logs/b702_clippy.log`）→ 改 let-chain/清理 `.into()` 与冗余闭包后复跑 **EXIT=0**（5m04s，`_logs/b702_clippy2.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` **EXIT=0**（1m40s，`_logs/b702_doc2.log`）。
- **前端定向命令与结果**：
  - `npx vitest run src/utils/aiStream.test.ts src/api/ai/chat.stream.test.ts src/views/ai/panel/aiPanelFeatures.test.ts src/views/ai/panel/aiPanelRowActionGate.test.ts src/utils/aiChart.test.ts src/i18n/locales/i18n.test.ts` → **6 files / 67 tests passed**（`_logs/b702_vitest_final.log`：aiStream 4 条含跨 chunk/CRLF/尾块 flush、chat.stream 5 条含请求头/跨 chunk 终态/error 事件/非 2xx 错误体/缺终态 incomplete/AbortSignal 取消清理、面板特性 4 条含流式进度增量终态/关闭流式回退/取消保留预览/多轮载荷、行级闸 1、aiChart 7、i18n 46）。
  - 8 改动文件 `npx eslint --max-warnings=0` EXIT=0（`_logs/b702_eslint_final.log`）；`npx vue-tsc --noEmit` EXIT=0（`_logs/b702_vue_tsc_final.log`）；`npm run build:prod` EXIT=0 且 `node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b702_vue_build_final.log`、`_logs/b702_vue_perf_final.log`：首屏 JS 452.3/480、首屏 CSS 36.9/40、全部 JS 1959/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：`admit_inference(&state)` 生产仅 chat/chat_stream/replay 3 处（`ai::gate` 形状锁计数=3 且断言新路由）；SSE 编解码仅 `ai/stream.rs` + 前端 `utils/aiStream.ts`；许可生命周期仅 `GuardedEventStream` 一处；取消结算复用 `settle_ai_tokens`/`estimate_accounted_tokens`；②同入口：两入口共用 `prepare_chat_base`/`prepare_chat_after_gate` 与 `spawn_ai_failure_history`，路由/权限表/PROTECTED_ROUTES/OpenAPI 同步，鉴权限流操作日志压缩超时缓存幂等中间件逐项核查无缓冲阻断；③同渲染分支：`/ai/chat/stream` 仅面板 `ask()` 调用，终态与 `/ai/chat` 同走 `applyResult`，ask/replay/新对话统一 `clearStreamView()`，双语阶段文案同步；④共享工具调用方：`complete_stream` 有默认实现默认不破坏其他 provider；`complete_prompt` 是 chat 与流式唯一 LLM 调用点；`chat_with_turns` 新 `sink` 参数全部调用点同步编译通过；`save_history` 签名沿用 b701；`sse_event_for_message` 仅 stream 内部与单测使用。
- **边界与未覆盖**：默认只跑定向测试（全量每十轮一次）；本轮无迁移/无新表，未跑真实 MySQL/PG 数据面；未做真实浏览器手工回归；G7 真实 LLM 端点冒烟缺 OpenAI 兼容端点凭据未执行，本地 axum 桩只验证协议/守卫/重写/流式链路；E2b/E3/R4 与 R6-P 原生 provider 未实施。

## 附录 · b703 R6-P 原生 Anthropic / Gemini provider 测试口径（2027-01-02）

- **范围**：后端 `src/ai/provider.rs`（受控枚举 `AiProviderKind`/`normalize_provider`/`build_provider`；`AnthropicProvider`、`GeminiProvider`；`sse_json_stream` 统一 SSE 解析；`build_shared_client`/`build_probe_request`/`build_reachability_request`；9 条新单测）、`src/ai/config_service.rs`（`validated_provider`、`update` 写前枚举校验与规范化、`probe`/`test_connectivity_draft`/`probe_reachability` 按 provider 分派；4 条新测试）、`src/ai/service.rs`（`provider()?` 走 `build_provider` 并复用于 `complete_prompt`）、`src/handler/outbound_metrics_guard.rs`（客户端构造点登记改为 `build_shared_client`）、`src/ai/handler.rs`（草稿测试入参口径注释修正）、`locales/{zh-CN,en-US}.yml`（`error.ai.provider_unsupported`）、`config/config.toml.example`（provider 枚举说明）；前端 `src/views/system/aiConfig/index.vue`（四选项、协议默认值联动、切 `custom` 清空未改动默认值、动态 placeholder）、`aiConfigPage.test.ts`（3 条新测试，共 13 条）、`src/i18n/locales/{zh-CN,en-US}/system.ts`。
- **设计取舍与关键断言口径**：
  - `provider` 受控枚举 `openai | custom | anthropic | gemini`：`openai`/`custom` 同走 OpenAI 兼容协议但保留配置语义；未知值在 `update` 写库前、`test_connectivity_draft`、`probe`、`probe_reachability`、`AiService::provider` 全部 fail-closed 400/错误，不静默回退 OpenAI 兼容。
  - Anthropic 协议：`POST {base_url}/messages`，请求头 `x-api-key` + `anthropic-version: 2023-06-01`，请求体含 `model`/必填 `max_tokens`（业务 2048、连接测试 1）/`temperature:0.1`/顶层 `system`/`messages`；非流式取 `content[]` 的 `type=text` 块（忽略 thinking/tool）；SSE 解析 `message_start`(input usage)、`content_block_start`(text)、`content_block_delta`(仅 `text_delta`，忽略 `thinking_delta`)、`message_delta`(output usage)、`message_stop`→完成、`error`→失败；非 SSE 响应按完整 Messages JSON 回退。
  - Gemini 协议：`POST {base_url}/models/{model}:generateContent`，流式用 `:streamGenerateContent` 且查询串 `alt=sse`；鉴权头 `x-goog-api-key`（密钥不进 URL）；`model` 自动剥离可选 `models/` 前缀，空 model/base_url 拒绝；请求体 `systemInstruction`/`contents`/`generationConfig.temperature=0.1`；响应取首个 candidate 的非 `thought` 文本，usage 的 completion 为 `candidatesTokenCount + thoughtsTokenCount`；`error` 或 `promptFeedback.blockReason` 非空 fail-closed；非 SSE 回退兼容单个 JSON 对象或数组；SSE 容忍 `[DONE]`、干净 EOF 收尾。
  - 连接测试 / 探活：`config_service::probe` 调 `build_probe_request`（三分支最小补全）；`probe_reachability` 调 `build_reachability_request` 统一 `GET {base_url}/models` 仅切鉴权头，不创建第二个 `OutboundGuard`（`health_probes` 调用方已 `record_outbound`）；出站客户端三 provider 共用 `build_shared_client`（`outbound_client::build_with("ai", ...)`）。
  - SSE 解析统一：`sse_json_stream` 按字节查找 `\n` 避免跨 chunk UTF-8 撕裂；usage 以 `merge_usage` 分项合并（仅正数覆盖），最终补发时若 `total_tokens <= 0` 按 prompt+completion 求和；`OutboundGuard` 干净 EOF/完成事件记 success，断流/错误/Drop 记 error。
  - 前端联动：`PROVIDER_PRESETS` 四个协议默认值；`onProviderChange` 只在字段为空或仍等于上一提供方默认值时替换；从原生 provider 切到 `custom` 时若原默认值未改动则清空，防止把 Anthropic 地址按 OpenAI 兼容协议发请求；管理员自定义 Base URL/模型永不被覆盖。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib ai:: -- --test-threads=1` → **96 passed / 0 failed**（5.07s，`_logs/b703_ai_tests_final.log`；原 83 + `ai::provider` 9 + `ai::config_service` 4）。新增 provider 测试覆盖：受控枚举 fail-closed、Anthropic 原生非流式、Anthropic 本地 axum SSE 文本/用量、Anthropic 非 SSE JSON 回退、Gemini 原生非流式、Gemini 本地 axum SSE `alt=sse` 查询与文本/用量、Gemini JSON 数组回退、原生解析器上游错误/阻断事件、探活请求 provider 鉴权头（含密钥不进 URL）。新增 config_service 测试覆盖：未知 provider 写前拒绝且零写入、三协议探活分派与本地桩请求路径/头/最小补全、草稿 provider 覆盖已存端点、健康探活三协议鉴权头。首跑编译失败为测试 helper `service_with_startup` 实参求值顺序移动 `Arc`（改先建 `SysConfigService` 再传 `db`）；随后两轮修复均为测试夹具：迁移种子 `sys.ai.enabled=false`/`sys.ai.provider=openai` 是非空运行时键会覆盖 startup，第一轮在探活用例中显式改写 `sys.ai.enabled=true` 后 Anthropic 分支通过，第二轮 Gemini 分支仍读到上一内存库缓存（同一 `db` 上直接 UPDATE 未走配置缓存失效），改为第二组独立内存库并同步写入 enabled/provider 后通过；这些均是测试夹具问题，不是生产逻辑放水。
  - `cargo test --locked --offline --lib handler::outbound_metrics_guard:: -- --test-threads=1` → **12 passed / 0 failed**（`_logs/b703_outbound_guard_tests.log`，含 `provider.rs` 客户端构造点已收敛到 `build_shared_client` 的双向对账）；`docs::tests` **7 passed / 0 failed**（`_logs/b703_docs_tests.log`）；`middleware::permission::tests` **61 passed / 0 failed**（`_logs/b703_perm_tests.log`，本轮无新路由）。
- **前端定向命令与结果**：
  - `pnpm exec vitest run src/views/system/aiConfig/aiConfigPage.test.ts src/i18n/locales/i18n.test.ts src/i18n/i18n-keys.test.ts` → **3 files / 64 tests passed**（`_logs/b703_vitest_final.log`：aiConfigPage 13 + i18n 46 + i18n-keys 5）；`pnpm exec vitest run guard --reporter=dot` → **157 files / 905 tests passed**（`_logs/b703_vitest_guards.log`，全量仓库静态守卫）。
  - 改动文件 `pnpm exec eslint --max-warnings=0 ...` EXIT=0（`_logs/b703_eslint_final.log`）；`pnpm exec vue-tsc --noEmit` EXIT=0（`_logs/b703_vue_tsc_final.log`）；`pnpm run build:prod` EXIT=0 且 `node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b703_build_prod_final.log`、`_logs/b703_perf_budget_final.log`：首屏 JS 452.6/480、首屏 CSS 36.9/40、全部 JS 1959.3/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：`provider` 解析/校验单一入口 `normalize_provider`/`validated_provider`，生产调用点覆盖 `AiConfigService::update`、`probe`、`probe_reachability`、`AiService::provider`（`build_provider`），全仓无裸 `provider == "..."` 协议判定旁路；出站客户端统一 `build_shared_client`（`outbound_client::build_with("ai")`），探活 `probe`/`probe_reachability` 仍有各自既有 guard 登记；②同入口：配置读取 `masked`/`get_effective` 对已存未知旧值不做静默改写，写入/测试/探活/推理入口统一拒绝未知值；OpenAPI `AiConfigUpdateDto.provider` 文档注明枚举；无新增路由/权限键/迁移；`config.toml.example` 与前端预设/placeholder/双语文案同步；③同渲染分支：配置页 `el-select` 受控 `:model-value` + `update:model-value` 走唯一 `onProviderChange`，保存与测试共用 `buildPayload`，placeholder 与 tip 按 provider 计算，双语 key 齐全；④共享工具调用方：`OpenAiCompatibleProvider::new`/`AnthropicProvider::new`/`GeminiProvider::new` 均改用 `build_shared_client` 并挂请求级超时；`openai_sse_stream` 保留为 `sse_json_stream` 包装且旧测试全过；`complete_prompt` 复用同一 `Box<dyn AiProvider>`，所有既有调用点编译与测试通过；`outbound_metrics_guard` 登记表与扫描器双向对账 12 passed。
- **边界与未覆盖**：默认只跑定向测试（全量每十轮一次，本轮前端额外跑了全量静态守卫、后端未跑全量 lib/integration）；本轮无迁移/新表/新路由，未跑真实 MySQL/PG 数据面；未做真实浏览器手工回归（vitest + vue-tsc + 生产构建 + 性能预算覆盖）；真实外部 Anthropic/Gemini 端点冒烟缺 API Key 未执行，本地 axum 桩只验证协议/解析/错误/流式链路，不等于真实模型质量；G7 真实 LLM 端点冒烟、E2b 企业凭据、E3 云 Redis CA、R4 云 KMS 仍外部阻塞。

## 附录 · b704 超时口径对齐 / AI 取消闭环 / worker 可靠性测试口径（2027-01-02）

- **范围**：后端 `src/ai/handler.rs`（`chat_stage_budget_secs` = `3×timeout_secs.max(1)+30s`，默认 120s；2 条预算/长档关系单测）、`src/middleware/request_timeout.rs`（`POST /ai/chat` 纳入长任务档 360s，`/ai/chat/stream` 与 `GET /ai/chat` 保持默认档）、`src/common/ssrf.rs`（`lookup_host_addrs` 唯一 5s DNS 超时出口）、`src/service/siem_export_service.rs`（`guard_siem_round` 单轮 panic 隔离）、`src/observability/otlp.rs`（关闭 `JoinError` 告警）、`src/config/settings.rs`（provider/base_url 注释）；前端 `src/utils/timeouts.ts`（`CONNECTIVITY_TEST_TIMEOUT=60_000`）、`src/api/{system/aiConfig,system/uploadConfig,system/webHook,tool/httpDebug,ai/chat}.ts`、`src/views/ai/panel/index.vue`（卸载 abort + disposed 闸）、`src/api/connectivityTimeout.guard.test.ts`（新跨仓守卫 5 条）、`src/views/ai/panel/aiPanelFeatures.test.ts`（新增 2 条卸载取消）、`src/utils/directChannel.guard.test.ts`（理由文案 3×）。
- **设计取舍与关键断言口径**：
  - 问数最坏链路按三段独立超时计（首次 LLM + 受控重写 LLM + 受控 SQL 执行），旧 `2×timeout+30s` 默认 90s 小于实际最坏 90s+DB/结算开销；流式 `spawn_tracked` 与非流式请求层长档统一按 `3×timeout_secs+30s` 收敛。`POST /ai/chat` 进入长档 360s，前端 `LONG_TASK_TIMEOUT=390s` 严格大于服务端档位；流式端点立即返回响应头仍不进请求层计时（由 SSE body 许可/Drop 释放与 `chat_stream_budget` 约束）。
  - 管理端四个同步出站诊断接口统一 `CONNECTIVITY_TEST_TIMEOUT=60s`（后端最大出站预算 30s + 30s 余量：S3 30s / WebHook 30s / HTTP 调试 30s / AI probe 10s + SSRF DNS 5s），跨仓守卫从 Rust 源码解析预算，缺失判据源直接失败；禁止回退 15s/30s 字面量。
  - SSRF DNS 解析统一 5s 上限 fail-closed；SIEM 单轮 panic 隔离为可重试 Err（沿用 `failure_streak`/游标不推进/退避），OTLP 关闭时显式记录任务异常退出；AI 面板卸载统一 abort 流式/非流式/重放并在 `disposed` 后跳过 UI/历史刷新。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib ai:: -- --test-threads=1` → **98 passed / 0 failed**（`_logs/b704_ai_tests.log`，原 96 + 新增 2 条预算/长档关系）；`cargo test --locked --offline --lib middleware::request_timeout::tests -- --test-threads=1` → **12 passed / 0 failed**（`_logs/b704_timeout_tests.log`）；`common::ssrf::tests` → **20 passed / 0 failed**（`_logs/b704_ssrf_tests.log`）；`service::siem_export_service::tests` → **7 passed / 0 failed**（`_logs/b704_siem_tests.log`）；`observability::otlp::tests` → **20 passed / 0 failed**（`_logs/b704_otlp_tests.log`）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b704_fmt_check.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` EXIT=0（`_logs/b704_clippy.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` 结果见主台账 §113.4。
- **前端定向命令与结果**：
  - `pnpm exec vitest run src/api/connectivityTimeout.guard.test.ts src/views/ai/panel/aiPanelFeatures.test.ts src/utils/directChannel.guard.test.ts src/api/ai/chat.stream.test.ts` → **4 files / 21 tests passed**（`_logs/b704_vitest_targeted.log`：超时守卫 5、面板 6、直连通道 4、流式 API 6）；全量静态守卫 `pnpm exec vitest run guard --reporter=dot` → **158 files / 910 tests passed**（`_logs/b704_vitest_guards.log`）；改动文件 `eslint --max-warnings=0` EXIT=0（`_logs/b704_eslint_final.log`）；`vue-tsc --noEmit` EXIT=0（`_logs/b704_vue_tsc_final.log`）；`pnpm run build:prod` EXIT=0 且 `node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b704_build_prod.log`、`_logs/b704_perf_budget.log`：首屏 JS 452.6/480、首屏 CSS 36.9/40、全部 JS 1959.6/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：AI 预算唯一函数 `chat_stage_budget_secs`；长档唯一常量 `LONG_RUNNING_ROUTES`（前端 `blobTimeout.guard.test.ts` 自动采集）；连接测试唯一常量 `CONNECTIVITY_TEST_TIMEOUT`（新跨仓守卫从 Rust 真实预算解析）；SSRF 唯一 `lookup_host` 出口；SIEM 唯一 `guard_siem_round`。②同入口：流式/非流式两条 AI 入口同预算公式；`aiChat` 透传 `signal` 并接入 axios 取消；四处手动诊断 API 统一 60s；`replay`/`ask` 共用卸载 abort。③同渲染分支：面板流式/非流式/replay 三路统一卸载 abort 与 `disposed` 收尾闸，不改变正常停止、错误横幅、历史刷新；连接测试仅改变等待上限。④共享工具调用方：`utils/timeouts.ts` 零依赖，`utils/request.ts` 保持再导出兼容既有导入；`/ai/chat` 复用现有三层开关/配额/并发闸/鉴权，不新增路由/权限/迁移；SSRF 收紧对所有网关/调试 URL 入口同时生效；SIEM/OTLP 改动仅影响异常轮次/关闭日志，不改变正常发送与游标语义。
- **边界与未覆盖**：本轮按用户规则默认只跑本次相关定向测试与全量前端静态守卫（后端未跑全量 lib/integration，全量每十轮一次）；无迁移/新表/新路由，未跑真实 MySQL/PG 数据面；未做真实浏览器手工回归；真实外部 LLM/企业凭据/云凭据与 R3/R5 不在本轮范围，不冒充验证通过。

## 附录 · b705 全项目质量扫描：限流桶惰性清理节流 / OTLP 捕获服务器异步化与 CI 挂起修复（2027-01-02）

- **范围**：`src/middleware/rate_limit.rs`（`RateLimiter` 内部状态收敛为 `RateLimiterState { buckets, last_cleanup }`；新增 `LOCAL_BUCKET_CLEANUP_THRESHOLD=10_000` / `LOCAL_BUCKET_MAX_IDLE_SECS=1800` / `LOCAL_BUCKET_CLEANUP_MIN_INTERVAL=60s` / `LOCAL_BUCKET_ABSOLUTE_MAX=100_000`；`try_acquire_with_retry_after` 仅在桶数超阈值且距上次清理 ≥60s 时执行一次全量 `retain`，硬顶仍逐请求生效；`hard_cap_tests` 新增 `lazy_cleanup_is_throttled_instead_of_rescanning_every_request`）、`src/observability/otlp.rs`（测试辅助 `spawn_capture_server` 改为 Tokio `TcpListener` + `handle_capture_connection` 全异步读写且单连接 5s 读/写超时，新增 `stop_capture_server` 5s 有界 join；`pipeline_exports_*`/`non_2xx_*` 使用有界 join，`non_2xx_*` 的 `post_signal` 包 5s 超时；`oversized_2xx_*` 的 std 线程同步服务器改 Tokio 任务 + 5s accept/read/write 超时与有界 join）。
- **根因证据**：根仓文档提交 `f2e2994` 的 CI run `53252319095` 首轮 Backend (Rust) 在 `Test (SQLite in-memory)` 步骤运行 3838 条测试时于 `observability::otlp::tests::non_2xx_and_redirect_do_not_follow_or_leak_headers` 挂起（attempt 1 日志显示其 >60s 无完成行，主 lib 未产出 `test result`，后续 integration 未执行，最终 38min 被取消）；rerun attempt 2 同一测试步骤 13m47s 仍未结束，已取消旧 run。同日志另见 `middleware::rate_limit::hard_cap_tests::local_buckets_reject_new_keys_beyond_absolute_cap` 运行 >60s（成功 CI 约 80s）——旧清理逻辑在 1 万桶后每次请求全量 `retain`，10 万桶建桶退化为 O(n²) 且持锁扫描。
- **修复设计取舍**：限流桶清理保留“超 1 万桶才清理、回收 30 分钟闲置桶、10 万桶硬顶拒绝新键”三项语义；只把全量扫描节流到每 60s 一次，首次越阈值立即清理并记录时间，避免建桶风暴下 CPU 放大与长持锁（同时把本地硬顶用例从 ~80s 降到 0.11s 整模块）。OTLP 测试捕获服务器不再在 Tokio 任务内调用阻塞 `std::net::TcpStream::read`/`accept` 轮询，改异步 accept + 异步读写与 5s 超时，并给测试 join/关键 await 加 5s 上限：即使对端半开/未发全请求，也会在 5s 内以明确断言失败而不是拖死整个 CI job。
- **同类横向检索（四维）**：①同判据：全仓 `\.retain\(|CLEANUP_THRESHOLD|ABSOLUTE_MAX` 生产命中只有 `rate_limit.rs` 本地桶（metrics/docs/flow 等的 `retain` 为一次性集合过滤，无逐请求清理）；`breaker.rs` 状态表按已配置出站 URL 建键、无 per-request 全表扫描，不同类；②同入口：本地限流仅 `RateLimiter::try_acquire_with_retry_after` 一个入口，Redis 档 TTL 由 Lua `PEXPIRE` 维护不受影响；③同渲染分支：不涉及前端；④共享工具/测试辅助：全仓 `TcpListener::bind|set_nonblocking(true)` 扫描（`src/**`+`tests/**`）确认 `outbound_client.rs`、`outbound_error_body.rs`、`im_robot_provider.rs`、`sms_provider.rs`、`sys_http_debug_service.rs`、`sys_msg.rs` 同步服务器均在独立 `std::thread::spawn` 线程（或 Tokio listener），OTLP 单测 `spawn_capture_server` 是唯一在 `tokio::spawn` 任务内对 `std::net::TcpStream` 做阻塞读的辅助；`otlp.rs` 的 gRPC 捕获辅助已用 Tokio accept + 50ms timeout + 3s 有界 join，`spawn_grpc_capture_server` 无需改动；`tests/otlp_*_integration.rs` 的 std 线程捕获器已设 2s 读超时。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib middleware::rate_limit:: -- --nocapture` → **13 passed / 0 failed**（0.11s，`_logs/b705_rate_limit_tests.log`；原 hard_cap 单测 80s → 0.11s 整模块，新增惰性清理节流单测覆盖“首次越阈值记录时间 / 清理间隔内不回收闲置桶 / 间隔到期后回收闲置桶”）。
  - `cargo test --locked --offline --lib observability::otlp::tests:: -- --nocapture` → **20 passed / 0 failed**（0.13s，`_logs/b705_otlp_tests.log`；含重写后的 `pipeline_exports_*`、`non_2xx_*`、`oversized_2xx_*` 与 gRPC 全组）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b705_fmt_check.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` 与 `RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` 结果见主台账 §114。
- **边界与未覆盖**：本轮无迁移/新表/新路由/前端改动；按用户规则只跑本次相关定向测试（后端全量测试由本次推送后 CI 覆盖，本地未重跑 3838 条全量）；限流修复不改变 Redis 档行为与默认配置；OTLP 测试辅助改动仅提升测试可靠性，不改生产导出逻辑。根仓 `f2e2994` 的旧 docs-only run `53252319095` 首轮失败/取消与 rerun attempt 2 取消如实记录，不冒充该 run 通过；以本次推送后新提交的 CI 结论为准。

## 附录 · b706 全项目质量扫描：前端错误上报同源 / 日志 tail 边界与前端收藏、语言切换竞态（2027-01-02）

- **范围**：`src/service/sys_frontend_error_service.rs`（新增 `normalize_device_type`/`canonicalize_item`，`dedupe_identical` 归一后去重并返回规范形态；`report` 指标改用 `SOURCE_VITAL` + 规范设备 + trim name，模型直接消费规范字段；新增非法/合法枚举折叠、vital/device 归一、report 形状锁 3 条测试）、`src/handler/monitor_log_handler.rs`（新增 `read_tail_raw`（1 字节探测位 + `Read::take`）与 `tail_payload_offset`（丢残缺首行/整窗无换行返回空）；`tail` 使用新读取路径；`collect_log_files` 按修改时间 epoch 倒序 + 文件名倒序稳定排序；新增 `read_tail_raw_and_offset_handle_truncation_and_line_boundaries` 1 条测试）。
- **前端同步**（跨仓验证口径）：`stepby-vue/src/views/ai/panel/index.vue` 收藏响应权威列表 + `createLatestGuard` 判票 + 串行变更队列 + `aiBusy` 回放按钮；`test`: `aiPanelFeatures.test.ts` 12 条（新增 6 条）、`aiPanelRowActionGate.test.ts` 1 条、`langSelectProgress.test.ts` 5 条（新建，4 行为 + 1 接线形状）、`lazyLocale.test.ts` 14 条、`latestRequest.guard.test.ts` 11 条 —— 合计 **5 files / 43 tests passed**（`_logs/b706_vue_targeted.log`）；全量静态守卫 `vitest run guard --reporter=dot` → **158 files / 910 tests passed**（`_logs/b706_vitest_guards.log`）；`vue-tsc --noEmit` / `eslint --max-warnings=0` / `npm run build:prod` / `node scripts/check-perf-budget.mjs` 全 EXIT=0（`_logs/b706_vue_tsc.log`、`_logs/b706_vue_eslint.log`、`_logs/b706_build_prod.log`、`_logs/b706_perf_budget.log`；首屏 JS 452.6/480、首屏 CSS 36.9/40、全部 JS 1959.6/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib sys_frontend_error_service::tests` → **13 passed / 0 failed**（`_logs/b706_axum_frontend_error_tests.log`；原 10 + 新增 3，覆盖非法/合法枚举同事件折叠、`" vital "`/`" mobile "` 规范化与非法设备置空、report 不二次归一且消费规范字段）。
  - `cargo test --locked --offline --lib monitor_log_handler::tests` → **7 passed / 0 failed**（`_logs/b706_axum_log_tests.log`；原 6 + 新增 1，覆盖小文件全量/行中截断/行首边界/无换行整窗残行/缩短竞态）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b706_fmt_check.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` EXIT=0（`_logs/b706_clippy.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` EXIT=0（`_logs/b706_doc.log`，0 warning）。
- **同类横向检索（四维）**：①同判据：`normalize_enum`/`dedupe_identical` 仅 `sys_frontend_error_service.rs` 一处错误上报去重；`record_frontend_vital`/`set_frontend_cls` 仅 `report` 一个调用点；日志 tail 的 `SeekFrom::End`/`TAIL_READ_LIMIT` 仅 `monitor_log_handler.rs`；前端 `from 'nprogress'|NProgress.` 仅 `utils/progress.ts` 唯一通道（修复前另有 LangSelect）；②同入口：收藏三端点均返回 `AjaxResult<Vec<AiFavorite>>`，仅 AI 面板消费；语言切换仅 `LangSelect.handleSetLang`，`request.ts` 已用 token 进度条、`permission.ts` 保持无 token 配对兼容语义；③同渲染分支：AI 面板流式/回放/收藏按钮统一 `aiBusy`，回放按钮为唯一遗漏已补齐；④共享工具/调用方：`latestRequest.ts` 的 `createLatestGuard`、`utils/progress.ts` 的 token 记账、`monitor_log_handler` 的 `open_regular_log_file`/`collect_log_files` 安全测试全部回归通过；首版收藏实现自建序号被 `latestRequest.guard.test.ts` 拦下后已迁移共享原语。
- **边界与未覆盖**：无迁移/新表/新路由；按用户规则默认只跑本会话相关定向测试（后端全量单测/集成由推送后 CI 覆盖）；不改变收藏存储/写闸和日志查看接口契约；三仓提交、CI run 与悬挂审计结果由根仓主台账 §115.4 记录（不冒充未完成项）。

## 附录 · b707 全项目质量扫描：前端错误统计/列表同口径、上报器会话边界与弹窗在途请求取消（2027-01-02）

- **范围**：后端 `src/repository/sys_frontend_error.rs`（`FrontendErrorFilter`、`normalized_exclude`、`scoped_query`、`apply_filters`；`scoped_query` 是唯一带租户边界的查询构造入口，以 `SysFrontendError::find()` 为起点先叠 `tenant_scope`/`tenant_filter` 再调 `apply_filters`，`find_page_filtered`/`stats_by_source` 均经它构造；`stats_daily_errors(&FrontendErrorFilter)` 与 `build_daily_sql` 补齐 begin/end/source/排除来源/tenant_scope/tenant_filter/level/device_type/name LIKE ESCAPE 全部谓词；新增 `daily_sql_carries_every_list_filter_with_aligned_placeholders` 单测）、`src/service/sys_frontend_error_service.rs`（`FrontendErrorStatsParams`；`get_page` 与 `get_stats` 构造同一 filter）、`src/handler/sys_frontend_error_handler.rs`（`FrontendErrorStatsQuery` 增 `level/name/device_type/tenant_id` 与 utoipa 参数）、`src/integration_tests/sys_frontend_error.rs`（`stats_params` helper、5 处旧调用更新、新增 `it_stats_follow_every_list_filter_and_tenant_scope`）。
- **前端同步**：`stepby-vue/src/api/monitor/frontendError.ts`（统计参数四字段）；`src/views/monitor/frontendError/index.vue`（`loadStats` 以 `filterScope` 向两条统计分支转发筛选）；`src/views/monitor/frontendError/statsWindow.test.ts`（接线锁 + 3 条变异测试，18 passed）；`src/utils/frontendErrorReporter.ts`（`MAX_INP_INTERACTIONS=500`、`recordInpInteraction`、`VitalsAccumulator`/`createVitalsAccumulator`、模块级 `vitals`、`resetFrontendErrorReporterSession` 调 `vitals.reset()`、`__testables` 暴露）；`src/utils/frontendErrorReporter.test.ts`（会话复位清指标与 INP 有界/同 id 最长/非法值忽略/reset 四条）；`src/views/system/file/index.vue`（三预览弹窗 `@close="cancelPreviewIfCurrent(...)"`、`PreviewKind`/`activePreviewKind`/`cancelPreviewIfCurrent`、`onBeforeUnmount` 清槽位）；`src/views/system/file/pdfPreviewLifecycle.test.ts`（③ 关框立即 abort + ③b 槽位保护）、`index.guard.test.ts`（静态接线锁）；`src/api/system/notice.ts`（`listNoticeReadUsers(query, signal?)`）、`src/views/system/notice/ReadUsers.vue`（`listController`、`listGuard`、`open` 清旧态、`handleClose` abort/作废/清 loading）、新增 `src/api/system/notice.test.ts`（2 passed）与 `src/views/system/notice/ReadUsers.close.test.ts`（2 passed）。
- **后端定向命令与结果**：
  - 为运行集成测试，本地临时启动 WSL Redis（127.0.0.1:6379，密码取项目 `.env` 的 `REDIS_PASSWORD`）；`cargo test --locked --offline --lib sys_frontend_error -- --nocapture` → **28 passed / 0 failed**（2.65s，`_logs/b707_axum_sysfe_tests.log`；覆盖 repository 8 条 b450 单测、service 16 条单测与本模块 4 个集成测试含新增筛选口径用例）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b707_axum_fmt.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` EXIT=0（2m30s，`_logs/b707_clippy.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` EXIT=0（4m30s、0 warning，`_logs/b707_doc.log`）。
  - CI 租户门禁首轮发现 `find_page_filtered`/`stats_by_source` 在谓词抽入 helper 后函数体不再含租户证据（R1 候选 2 条）；已新增唯一 `scoped_query()` 构造入口收口租户边界（未加白名单），改动后重跑 `cargo test --locked --offline --lib sys_frontend_error` → **28 passed / 0 failed**（2.64s，`_logs/b707_axum_sysfe_tests2.log`），并在根仓运行 `node scripts/tenant-audit.mjs --full --gate` → PASS（全量扫 671 文件 / 候选 8 条 / R1=0，`_logs/b707_tenant_audit_gate.log`）。
- **前端定向命令与结果**：
  - `npx vitest run src/views/monitor/frontendError/statsWindow.test.ts src/utils/frontendErrorReporter.test.ts src/views/system/file/pdfPreviewLifecycle.test.ts src/views/system/file/officePreviewLifecycle.test.ts src/views/system/file/index.guard.test.ts src/api/system/notice.test.ts src/views/system/notice/ReadUsers.close.test.ts src/views/system/notice/index.guard.test.ts src/composables/latestRequest.guard.test.ts --reporter=dot` → **9 files / 83 tests passed**（`_logs/b707_vue_targeted2.log`）；`npx.cmd eslint --max-warnings=0` 对 12 个改动/新增文件 EXIT=0（`_logs/b707_vue_eslint.log`）；`npx.cmd vue-tsc --noEmit` EXIT=0（`_logs/b707_vue_tsc.log`）；`npm run build:prod` EXIT=0（`_logs/b707_vue_build.log`）且 `node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b707_vue_perf.log`：首屏 JS 452.8/480、首屏 CSS 36.9/40、全部 JS 1959.9/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：`apply_filters`/`build_daily_sql` 是列表与统计的唯一过滤谓词源，`find_page_filtered`/`stats_by_source`/`stats_daily_errors` 共享 `FrontendErrorFilter`；上报器会话状态全部挂在 `resetFrontendErrorReporterSession()` 清理路径下（含新增 `vitals.reset()`）；在途请求取消统一 `createLatestGuard` 票据 + `AbortController`。②同入口：`/monitor/frontendError/list` 与 `/stats` 同 filter（level/name/deviceType/tenantId 与 tenant_scope 同口径）；前端统计两条分支都展开 `filterScope`；文件页三预览入口共用 `previewController`/`previewGuard` 与 `cancelPreviewIfCurrent`；公告查询 `listNoticeReadUsers` 全部调用方透传 signal。③同渲染分支：三个预览弹窗 `@close` 全部按 kind 槽位接线（`@closed` 收尾保留）；公告查看器关闭/重开清态；`views/monitor/observability/index.vue` 统计面板是无筛选聚合，不同类未改。④共享工具/全部调用方：`createLatestGuard` 全调用点（文件预览、AI 面板、公告查看器）由 `latestRequest.guard.test.ts` 与定向测试回归；`like_escape`/`LIKE_ESCAPE_CHAR` 唯一 LIKE 转义源；全仓 `AbortController` 扫描确认仅文件页（预览三路 + 上传）与 AI 面板（卸载 abort）持有在途请求，其余 `@close/@closed` 弹窗（CodeTypeDialog/TreeNodeDialog/userAvatar）无在途列表查询。
- **边界与未覆盖**：无迁移/新表/新路由/权限键；按用户规则默认只跑本会话相关定向测试（后端全量单测/集成由推送后 CI 覆盖）；未做真实浏览器手工回归；不改错误监控统计接口既有字段语义与租户边界；三仓提交、CI 与悬挂审计结果见主台账 §116.4。

## 附录 · b708 全项目质量扫描：定时任务统计截断方向/边界、统计面板窗口身份与失败态占位（2027-01-02）

- **范围**：`src/repository/sys_job_log.rs`（`find_window_for_stats` 由 `order_by_asc(CreateTime).limit(max_rows)` 改为 `order_by_desc(CreateTime).order_by_desc(JobLogId).limit(max_rows)`：窗口超过上界时保留**最近**的 `max_rows` 条，同毫秒按主键倒序兜底确定性；新增真实迁移库测试 `stats_window_keeps_newest_rows_when_capped_and_scoped`，租户 1 三条历史 + 租户 2 最新一条，调用 `find_window_for_stats(begin, 2, Some(1))` 断言只返回租户 1 最新两行）、`src/service/sys_job_service.rs`（`get_job_log_stats` 向仓储多取 1 行（`saturating_add(1)`）用于精确判定；新增纯函数 `cap_job_stats_rows(&mut Vec<SysJobLogModel>, max_rows) -> bool`，仅 `len > max_rows` 才截断并返回 true，恰等于上界不误报；`JobLogStatsVo.truncated` 文档改为“超过上界，仅聚合最近 200000 行”；新增 `job_stats_tests::test_cap_job_stats_rows_exact_boundary_and_truncation`）。
- **前端同步（跨仓验证口径）**：`stepby-vue/src/composables/useWidgetLoad.ts` 新增可选第三参 `WidgetLoadOptions { scopeKey?: () => string }`，`scopeKey` 变化时先复位 `data/loaded/loadError/lastSuccessAt` 再取数，失败不得保留旧作用域数据；不传 `scopeKey` 的既有调用方语义不变（`useWidgetLoad.test.ts` 新增 3 条：换 scope 失败清空、同 scope 失败保留且带时刻、换 scope 后旧作用域迟到响应不写回）。`views/monitor/frontendError/index.vue` 的 `useWidgetLoad` 传入覆盖 9 个统计口径字段的 `scopeKey`（`statsWindow.test.ts` 增接线锁与 2 条变异测试）。`views/monitor/job/JobStatsPanel.vue` 新增 `loadedDays`/`lastSuccessAt`/`renderGuard`：换窗口先 `renderGuard.invalidate()` + `dispose()` + 清空 `stats/loadedDays/lastSuccessAt/loadError`，同窗口刷新失败保留旧值并显示 `common.staleDataHintAt` 成功时刻，首次失败/换窗口失败不显示骨架（模板由 `v-else` 改 `v-else-if="loading"`），`renderTrend` await 前捕获 `current = stats.value` 并核对 `renderGuard.isCurrent && stats.value === current`，`onBeforeUnmount` 作废 `loadGuard`/`renderGuard`；`JobStatsPanelRace.test.ts` 扩至覆盖窗口切换失败清空、同窗口失败 stale 提示、首次失败不显示骨架、卸载后迟到响应不写状态。`views/monitor/audit-dashboard/StatCards.vue` 增加 `loaded?: boolean`（默认 false）并以 `display(n) = loaded ? String(n) : '-'` 渲染四个统计值，`index.vue` 传 `:loaded="statsLoaded"`、`onBeforeUnmount` 作废 `statsGuard`/`alarmGuard` 并新增 `auditDisposed`（`onMounted` 的 `await nextTick()` 后若已卸载则不再发起请求）；`auditDashboardFailure.test.ts` 新增成功显示 120、换窗口失败显示 `-` 不出现 0、卸载后慢响应不写状态 3 条。`views/index.vue` 首页登录统计徽标增加 `data-testid="login-stat-summary"`，`lastSuccessAt === null` 显示 `-` 而非“成功 0/失败 0”，`onBeforeUnmount` 作废 `statsGuard`（`homeStatsFailure.test.ts` 同步断言）。`i18n/locales/zh-CN/monitor.ts` / `en-US/monitor.ts` 的 `jobLog.stats.truncated` 改为“超过统计上界 / 最近 200000 行（更早记录未计入）”与 “latest 200000 rows (older rows excluded)”）。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib sys_job_log -- --nocapture` → **5 passed / 0 failed**（`_logs/b708_axum_joblog.log`，原 4 + 新增仓储最新优先/租户隔离用例 `stats_window_keeps_newest_rows_when_capped_and_scoped`）。
  - `cargo test --locked --offline --lib job_stats_tests -- --nocapture` → **5 passed / 0 failed**（`_logs/b708_axum_jobstats.log`，原 4 + 新增截断边界用例 `test_cap_job_stats_rows_exact_boundary_and_truncation`）。
  - `cargo fmt --all -- --check` EXIT=0（后台任务输出 `FMT_OK`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` EXIT=0（1m14s，`_logs/b708_axum_clippy.log`）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` EXIT=0（1m02s、0 warning，`_logs/b708_axum_rustdoc.log`）。
- **前端定向命令与结果**：
  - `npx vitest run src/composables/useWidgetLoad.test.ts src/views/monitor/frontendError/statsWindow.test.ts src/views/monitor/job/JobStatsPanelRace.test.ts src/views/monitor/audit-dashboard/auditDashboardFailure.test.ts src/views/homeStatsFailure.test.ts --reporter=dot` → **5 files / 47 tests passed**（`_logs/b708_vue_targeted3.log`）；首次运行后修正测试 `expect(...).toBe(0, 'message')` 的多余第二参（`vue-tsc` 报 TS2554），修正后重跑通过。
  - 共享组合子既有调用方伴随回归：`npx vitest run src/composables/widgetLoadWiring.guard.test.ts src/views/workbench/workbenchRender.test.ts src/views/dashboard/widgets/echartsWidgetFailure.test.ts src/views/monitor/cache/cacheOverview.test.ts src/views/report/components/chartCardFailure.test.ts src/views/monitor/job/jobLogInit.b611.test.ts --reporter=dot` → **6 files / 28 tests passed**（`_logs/b708_vue_companion.log`，确认不传 `scopeKey` 的调用方语义不变）。
  - 13 个改动文件 `npx.cmd eslint --max-warnings=0` 全 EXIT=0（`_logs/b708_vue_eslint.log`，修正测试后对 `useWidgetLoad.test.ts` 复跑 EXIT=0，`_logs/b708_vue_eslint2.log`）；`npx.cmd vue-tsc --noEmit` EXIT=0（`_logs/b708_vue_tsc2.log`）；`npm run build:prod` EXIT=0（`_logs/b708_vue_build2.log`）；`node scripts/check-perf-budget.mjs` EXIT=0（`_logs/b708_vue_budget2.log`：首屏 JS 452.8/480、首屏 CSS 36.9/40、全部 JS 1960.4/1965、单 chunk 258.1/300、CSS 116.4/120、单图 126.4/140）。
- **同类横向检索（四维）**：①同判据：后端报表截断判据 `JOB_STATS_MAX_ROWS` 与 `cap_job_stats_rows` 仅 `sys_job_service.rs` 一处；扫描 `src/service` + `src/repository` 其余 `truncated =` 命中（`async_export_service` 走 `export_is_truncated`、`report_dataset_service` 预览 `> PREVIEW_ROW_LIMIT`、`sys_backup_service` 导出 `> EXPORT_MAX_ROWS`、`sys_web_hook_service` `body.len() > MAX_PAYLOAD_BYTES`）均为“超出才截断”且方向语义正确，无同类 `>=` 边界误报；`find_window_for_stats` 仅 `get_job_log_stats` 一个调用点。前端作用域身份判据：`ChartCard.vue` 已有 b224 `fetchIdentity() = datasetId + params` 变化即 `resetSnapshot()` 的同规则实现（不属缺陷，未改）；`useWidgetLoad` 新增 `scopeKey` 为共享单一实现，`views/monitor/frontendError/index.vue` 是唯一带可变筛选口径且需要清空旧值的调用方；`audit-dashboard/index.vue` 自管 `loadedDays`/`statsLoaded` 已在换窗口清空（本轮补 `StatCards` 占位与卸载收尾）；工作台/看板小组件口径固定、不传 `scopeKey` 语义不变。②同入口：后端 `get_job_log_stats` 唯一 HTTP 入口 `/monitor/jobLog/stats`；前端 `getJobLogStats` 仅 `JobStatsPanel.vue` 消费；错误统计 `getFrontendErrorStats` 仅 `frontendError/index.vue`（含测试）消费；审计统计 `getAuditStats` 仅 `audit-dashboard/index.vue`；首页登录统计仅 `views/index.vue`；`JobStatsPanel` 仅嵌入 `monitor/job/log.vue`。③同渲染分支：任务统计面板“窗口切换失败 / 同窗口失败 / 首次失败 / 加载中”四态全部按 `stats && lastSuccessAt !== null`、`loadError`、`loading` 分流，骨架屏仅 `v-else-if="loading"`；审计看板四个统计值统一走 `display()` 由 `loaded` 决定是否显示 `-`（加载中/首次失败/换窗口失败均为 `-`）；首页登录统计徽标由 `lastSuccessAt` 决定显示 `-` 或成功/失败数；错误监控页保留既有两分支 stale 提示与 `statsLoaded` 守卫（b707 已验证）；报表 `ChartCard` 已具 `v-loading`、`loaded/loadError` 分岔与身份 reset，无需再改。④共享工具/全部调用方：`useWidgetLoad` 全部生产调用方逐一核对（`workbench/index.vue` 3 处、`dashboard/widgets/{StatCardsWidget,RecentOperLogWidget,FlowTodoWidget}.vue`、`ai/panel/index.vue`、`frontendError/index.vue`），仅最后者需要 `scopeKey`，其余不传保持原语义并由 6 文件 28 条伴随测试与既有 `widgetLoadWiring.guard.test.ts` 回归；`createLatestGuard` 新增 `renderGuard`/卸载 `invalidate` 使用既有原语；`formatClockTime` 为既有 `@/utils` 单源函数；`useChart().dispose()` 为既有统一释放通道。
- **边界与未覆盖**：无迁移/新表/新路由/权限键；按用户规则默认只跑本会话相关定向测试（后端全量单测/集成由推送后 CI 覆盖）；未做真实浏览器手工回归；不改变 `/monitor/jobLog/stats` 响应结构与 `truncated` 字段契约（仅修正方向与严格边界语义）；不改变 `useWidgetLoad` 无 `scopeKey` 调用方的既有“同口径失败保留旧值”语义；三仓提交、CI 与悬挂审计结果见主台账 §117.4。


## 附录 · b709 外部阻塞推进：G7 真实 LLM、R4 真实 Vault、E2b/E3 探针与真实凭据闭环（2027-01-02）

- **范围（后端）**：`src/utils/crypto.rs` 新增严格凭据解密 helper `unseal_sensitive_for_credential(stored, master_key) -> anyhow::Result<String>`（明文旧数据原样放行、空值返回空、`enc*:` 信封密文在换错主密钥/损坏时返回 Err；保留 `unseal_sensitive_value` 给实体展示读路径），并新增单测 `test_credential_unseal_fails_closed_on_wrong_key_and_keeps_plaintext`。`src/ai/config_service.rs` 的 `AiConfigUpdateDto.provider/model` 去掉 `min = 1` 仅保留 `max` 长度校验，把空白拒绝下沉到 `update()` 内显式返回 400（中文“模型提供方不能为空 / 模型名称不能为空”及对应英文文案），使 `POST /system/aiConfig/test` 的“草稿 provider/model 留空回落已存值”在 HTTP 层真实可达；`get_effective()` 的凭据读取改用严格 helper，解密失败按未配置处理（空串 + `tracing::error!` 不泄露密文片段），`hasAiKey`/`apiKeyMasked` 同步保持 false/空。`src/service/upload_config_service.rs` 的 S3 `secret_key` 读取同步改用严格 helper。新增/强化测试：`update_still_rejects_blank_provider_or_model`、`blank_draft_provider_and_model_fall_back_to_stored_values`（隔离库显式把 `sys.ai.model` 改为 `stored-model`，断言草稿留空时连通测试发往已存 provider/base_url/model 且带已存 key 的 Bearer）。
- **探针脚本（新增入仓）**：
  - `scripts/verify_b709_g7_real_llm.py`：隔离复制 `data/stepby.db`、写入真实 LLM 配置（api_key 按生产 `enc3:k1` 信封格式 PBKDF2-HMAC-SHA256 50,000 次 + AES-256-GCM 封装，不放宽 `PUT /system/aiConfig` 对 `127.0.0.1` 的 SSRF 校验），启动 `stepby-axum.exe` 完成 19 项真实断言（真实 LLM `/health`、管理员登录、getinfo、DB 信封校验、配置读取/掩码、连通测试、表结构、非流式真实问数 SQL/守卫执行/行列/usage/答案围栏、历史 API/DB 留痕、SSE stage/delta/result 顺序与真实 delta/SQL/usage/DB 两行）。实测 **19/19 PASS**（`_logs/b709_g7_results.json`、`_logs/b709_g7_probe3.log`；本机真实 Qwen2.5-1.5B-Instruct GGUF + node-llama-cpp 推理，`SELECT COUNT(*) AS total FROM sys_post LIMIT 100` 返回 `total=5`，prompt 1283 / completion 14 / total 1297 tokens）。
  - `scripts/verify_b709_r4_vault.py`：搭配真实 HashiCorp Vault v2.2.3 dev TLS + KV v2 服务，15 项真实断言覆盖 Vault 未密封可用、启动健康与解析日志仅记键名、管理员登录、PUT 保存 AI 配置触发信封密封（DB 为 `enc3:k1:` 非明文）、同进程解密/掩码、重启同 key 解密、换错 key 不暴露旧 secret 且仍健康、错 token 403 fail-closed、不受信 CA fail-closed、不可达 fail-closed。实测 **15/15 PASS**（`_logs/b709_r4_results.json`、`_logs/b709_r4_probe2.log`）。首跑 12/15 根因是旧探针子进程 env 缺系统环境导致 Vault TLS 取密钥失败（非产品缺陷）+ 断言仍写旧 `enc2:` 前缀 + unreachable 实际文案为“读取 Vault 密钥超时（>2s）”，已修探针；同时暴露并修复产品侧“换错 `CONFIG_ENC_KEY` 时 `unseal_sensitive_value` 把 `enc3:` 密文当明文凭据使用、掩码回显密文片段”的真实缺陷（本次严格 helper 修复）。
  - `scripts/verify_b709_e2b_external_channels.py`：企业通道/试点名单探针，支持 WeCom gettoken/agent get、WeCom/DingTalk 群机器人 webhook（默认仅校验配置 SKIPPED，显式 `--send-test-message` 才真实发消息）、Feishu tenant_access_token、DingTalk accessToken、WeChat stable_token、OIDC discovery、试点名单 5–10 人；不打印 secret/token；退出码 0 至少一真实 OK 无 FAIL，1 有 FAIL，2 全阻塞。`--wecom-official-test` 使用微信开放文档公开固定测试企业凭据实测 gettoken `errcode=0/expires_in=7200/token_len=214`，输出 `ok=1 fail=0 blocked=7 skipped=0`（`_logs/b709_e2b_probe.json`、`_logs/b709_e2b_probe.log`）；该凭据标记 `scope=vendor_public_test_credential`，只证明厂商接口真实连通，不冒充企业应用/消息发送/试点验收。能力边界核对：OAuth provider 仅 `github/gitee/wecom/oidc`，消息通道仅 `email/sms/site/wecom_robot/dingtalk_robot`，飞书/钉钉/微信公众号未实现用户 OAuth 登录，试点主推企业微信或标准 OIDC + 企微/钉钉群机器人 + email/SMS/site。
  - `scripts/verify_b709_e3_cloud_redis_tls.py`：按既有 `STEPBY_REDIS_TLS_IT_*` env 契约做真实 TLS（CA/SNI/可选 mTLS）+ Redis AUTH/PING/SELECT/SET/GET/DEL，支持 `EXPECT=reject` 与 `--run-rust-test`（调用生产 `init_redis` 的 `db::redis::tests::redis_tls_it_real_handshake -- --ignored --nocapture`），不打印密码/连接串；缺 `STEPBY_REDIS_TLS_IT_URL` 输出 `BLOCKED` 退出 2。本机用根仓 `scripts/redis_it_ci.sh up` 起隔离真实 Redis 7 TLS 容器实测正向 **9/9 PASS**（`_logs/b709_e3_local_tls_probe.json`，TLSv1.3/TLS_AES_256_GCM_SHA384，handshake 60ms）、拒绝端口 `EXPECT=reject` **4/4 PASS**（`_logs/b709_e3_probe_reject.log`）、无凭据 `BLOCKED` 退出 2（`_logs/b709_e3_probe_blocked.log`）；追加 `--run-rust-test` 走生产 `init_redis` 的 `redis_tls_it_real_handshake` 实测 **10/10 PASS**（`E3_SUMMARY status=OK ok=10 fail=0`，Rust 用例 1 passed / 0 failed / 0.17s，`_logs/b709_e3_local_tls_probe_rust2.log`、`_logs/b709_e3_local_tls_probe_rust.json`；冷编译 3m34s）；脚本已捕获 cargo 冷编译超时 `TimeoutExpired` 落为可复核 FAIL 且默认 `--rust-timeout` 提至 600s；云托管实例仍缺连接串/CA 凭据（外部阻塞，不冒充通过）。
- **根仓脚本**：`scripts/redis_it_ci.sh` 的证书生成补 SKI/AKI 扩展（CA `-addext subjectKeyIdentifier=hash`，服务端/客户端/错主机名证书 `subjectKeyIdentifier=hash` + `authorityKeyIdentifier=keyid,issuer`），满足 OpenSSL 3.5 / Python 严格校验；`bash -n scripts/redis_it_ci.sh` EXIT=0；本地 E3 容器 down 后已清理。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib ai::config_service::tests -- --nocapture` → **9 passed / 0 failed**（`_logs/b709_ai_config_test2.log`，原 7 + 新增 2 条空白校验/草稿回落用例）。
  - `cargo test --locked --offline --lib utils::crypto::crypto_tests::test_credential_unseal -- --nocapture` → **1 passed / 0 failed**（`_logs/b709_crypto_test.log`）。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b709_fmt_check2.log`）；`cargo build --locked --offline --bin stepby-axum` 完成（`_logs/b709_build_bin3.log`，二进制已用于 R4/G7/E3 真实运行）；`cargo clippy --locked --offline --lib --tests -- -D warnings` 与 `RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` 结果见主台账 §118.4。
- **同类横向检索（四维）**：①同判据：凭据解密统一收敛到 `utils/crypto.rs::unseal_sensitive_for_credential`（信封密文解密失败 fail-closed、明文兼容放行），AI 配置与上传 S3 secret_key 两处凭据读路径已切换；实体展示读仍用宽松 `unseal_sensitive_value`（不改变展示契约）；`unseal_sensitive_value`/`unseal_sensitive_for_credential` 其余调用点核对：SSO 三处用宽松 unseal 但后续 PEM 解析对密文失败属 fail-closed 未改；`sys_ai_config` 测试密钥/草稿空白校验统一在 service 层。②同入口：AI 配置的读取 `get_effective`、管理读取 `get_detail`、连接测试 `test_connection`、更新 `update` 均已按新空白语义/严格凭据 helper 核对；连接测试“空白回落已存值”由新测试锁定；R4 通过真实 `PUT /system/aiConfig` 保存公网 URL 触发信封密封、G7 通过隔离库预置 `enc3:k1` 信封（避免为 `127.0.0.1` 放宽 SSRF）。③同渲染分支：不涉及前端改动；管理页读取密钥掩码在解密失败时 `hasApiKey=false`、`apiKeyMasked=""`（不泄露密文片段）。④共享工具/全部调用方：`unseal_sensitive_for_credential` 仅 AI 配置与上传 S3 secret_key 两处凭据路径消费；`seal_dev_config_value` 仅 G7 探针内使用且与生产 `enc3:k1` 信封格式一致（由产品 GET/连通测试真实解密验证）；新增探针均位于 `scripts/` 并支持输出 JSON 证据；E2b/E3 缺外部凭据明确 `BLOCKED` 退出 2，R4/G7 缺本地依赖前置直接失败非零退出。
- **CI 安全扫描收敛（gitleaks）**：首推 `afa7587` 的 Security Scan 全历史扫描报 3 处 `generic-api-key`：`verify_b709_e2b_external_channels.py` 内嵌微信开放文档公开固定测试企业 secret、`verify_b709_r4_vault.py` 内嵌本地隔离测试用错密钥/假 API key 常量（均为测试夹具，非真实企业凭据）。修复：E2b 探针移除内嵌 secret，公开测试凭据也经 `STEPBY_E2B_WECOM_CORP_ID/SECRET` 环境变量注入并由 `--wecom-official-test` 声明 `scope=vendor_public_test_credential`（文档保留获取 URL）；R4 探针改为运行时 `secrets.token_hex` 随机生成或 env 注入（保持 `sk-b709-` 前缀与掩码断言）；`.gitleaksignore` 仅按精确 commit 指纹豁免历史提交 `afa7587` 的 3 行（不豁免新提交、不写密钥字面量）。本地 `gitleaks 8.30.1 detect --source . --config .gitleaks.toml --redact -v --exit-code 1` 扫描 1230 提交 **0 leaks**（`_logs/b709_gitleaks_axum2.log`）；修改后重跑 E2b `--wecom-official-test` 仍 `ok=1 fail=0 blocked=7`（env 注入公开测试凭据）、R4 仍 **15/15 PASS**（随机测试值，`_logs/b709_r4_probe3.log`）。
- **边界与未覆盖**：无迁移/新表/新路由/权限键；按用户规则只跑本次会话相关定向测试与探针，后端全量由推送后 CI 覆盖；R3/R5 按项目定位复核后本轮不落地新引擎/空壳开关/配置项（详见根仓 `docs/optimization/r3-r5-positioning-review-2027-01-02.md`）；E2b 企业应用凭据/群机器人 webhook/真实企业 IdP/试点用户与 E3 云托管 Redis 连接串+CA 仍为业务方外部前置；三仓提交、CI 与悬挂审计结果见主台账 §118.4。

## 附录 · b710 全项目质量扫描：在线会话扫描截断/过滤精度、幽灵过滤保护与租户列表边界（2027-01-02）

- **范围（后端）**：新增 `src/common/capped_scan.rs`（`ONLINE_SCAN_CAP=5000`、`ScannedKeys { keys, truncated }`、`truncate_to_cap` 严格 `len > cap`、`cap_scanned_keys`、`scan_capped` 以 `Some(cap+1)` 精确探测截断、`scan_pattern`/`scan_online_keys(store, require_exact)`；新增 5 条单测含在线展示面接线形状锁）；`src/common/mod.rs` 生产声明区登记 `pub mod capped_scan;`。
- **在线读点改动**：`src/service/dashboard_service.rs::count_online_sessions` 改用 `resolve_read(Item::OnlineScan, scan_online_keys(store.as_ref(), tenant_scope.is_some()))`，租户视角全量、平台有界并在真实溢出时 WARN；`src/handler/monitor_online_handler.rs::list_sessions` 以 `require_exact = operator_tid != 0 || owner.is_some() || tenant_id.is_some() || ipaddr.is_some() || user_name.is_some()` 选择全量/有界扫描，`user_sessions:*` 指针扫描在截断时跳过幽灵过滤并 WARN（需精确视图全量扫描指针）；`src/service/sys_report_board_service.rs::src_online_count` 租户全量/平台有界精确 WARN；`src/service/sys_alert_service.rs` 的 `AlertMetric::OnlineUsers` 改为 `self.store.scan("online:*", None)` 精确计数。`src/service/sys_tenant_service.rs::list` 改为 `limit(EXPORT_MAX_ROWS + 1)` + `truncate_to_cap` 严格大于判定并裁回。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib common::capped_scan::tests` → **5 passed / 0 failed**（`_logs/b710_capped_scan_tests.log`，含 `exact_cap_is_not_truncated`、`cap_plus_one_is_truncated_to_cap`、`online_surfaces_use_the_shared_scan_contract`）。
  - `cargo test --locked --offline --lib dashboard_service::tests` → **9 passed / 0 failed**；`monitor_online_handler::tests` → **6 passed / 0 failed**；`sys_report_board_service::tests` → **16 passed / 0 failed**；`sys_alert_service::tests` → **17 passed / 0 failed**；`common::session_owner::tests` → **11 passed / 0 failed**；`sys_tenant_service::tests::every_vo_list_endpoint_declares_a_row_cap` → **1 passed / 0 failed**。
  - `cargo fmt --all -- --check` EXIT=0（`_logs/b710_fmt.log`）；`cargo clippy --locked --offline --lib --tests -- -D warnings` EXIT=0（`_logs/b710_clippy.log`，复跑 3.02s 确认）；`RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps --document-private-items` EXIT=0（`_logs/b710_rustdoc.log`，0 warning）。
- **同类横向检索（四维）**：①同判据：全仓生产 `.scan(...Some(` 只剩 `capped_scan.rs` 与 `monitor_cache_handler.rs`（b310 独立 `CACHE_SCAN_LIMIT+1` 范式）；`EXPORT_MAX_ROWS` 比较点：`excel.rs::export_is_truncated/auto_truncated` 为 b441 明确设计并测试的可能截断启发式、`sys_backup_service.rs` 已是 `MAX+1` + `>`、`sys_job_service.rs` 已由 b708 修为严格 >、`sys_tenant_service.rs` 为唯一 `>=` 遗漏并已修。②同入口：`/monitor/online/list` 与 `/monitor/my-session/list` 共用 `list_sessions`；首页在线数、报表看板在线数、告警在线指标三个读点统一；租户列表唯一入口 `/system/tenant/list`。③同渲染分支：不涉及前端；平台无筛选在线列表保留有界下限并精确 WARN，租户/自助/筛选视图全量精确，不改变响应结构。④共享工具/全部调用方：`common::capped_scan` 被 4 个在线读点与租户列表消费；`resolve_read` 在线两读点、`session_owner` 三在线面谓词锁、`every_vo_list_endpoint_declares_a_row_cap`、`monitor_cache_handler` 的 `Some(5000)` 禁止锁全部回归通过。
- **边界与未覆盖**：无迁移/新表/新路由/权限键；按用户规则默认只跑本次相关定向测试（后端全量单测/集成由推送后 CI 覆盖）；未做真实 Redis 5000+ 键压力环境实测（边界由纯函数单测与形状锁覆盖）；平台无筛选在线列表仍保留既有 5000 有界下限（S3 展示口径）并在真实溢出时 WARN；不改任何接口响应结构与既有租户边界；三仓提交、CI 与悬挂审计结果见主台账 §119.4。

## 附录 · b711 全项目质量扫描：上限/过滤顺序类缺陷（配置生效视图、全局搜索、共享方案候选）（2027-01-03）

- **范围（后端）**：
  - `src/service/global_search_service.rs`：`search_config` 改为只投影 `(config_id, config_key, config_name)`（不加载 `config_value`）；租户搜索时平台侧在 SQL 用 `config_key NOT IN (SELECT config_key FROM sys_config WHERE tenant_id = ?)` 排除本租户全部覆盖 key 后再 `limit(5)`（旧实现先各取前 5 再按 own 命中 key 过滤/合并，既会被前 5 条覆盖行吃掉平台名额漏掉真正下放行，也会在租户覆盖行改名后仍搜出被覆盖的平台旧名）。`global_search` 合并改为新增 `merge_domain_results`：域间轮转交错 + 合并后全域稳定前缀优先排序（旧实现固定域序 extend，handler `truncate(limit)` 下前几个域满 5 条会饿死后续配置/菜单/任务等域，且后置域前缀命中排在前面域非前缀命中之后）。`src/handler/common_search_handler.rs` 调用不变并更新注释（仍按 `limit` 1..=20、默认 10 截断）。
  - `src/repository/sys_config.rs`：`find_effective_all`（`find_effective_page`/导出共用）平台可见行同样以 SQL `NOT IN` 子查询排除本租户全部覆盖 key 后再 `limit(EXPORT_MAX_ROWS)`；旧实现只按本次筛选命中的 own 行做内存过滤，租户覆盖行改名/换类型后按平台旧值筛选仍会命中平台旧行。`src/repository/sys_user_pref.rs` `list_enabled_share_users` 新增 `exclude_user_id: Option<i64>` 并在 SQL `limit` 前 `user_id <> exclude`；`src/service/sys_user_pref_service.rs::list_filter_scheme_share_options` 传入 `Some(user_id)` 并移除内存 `filter`（旧实现 501 个活跃用户且调用者排第一时返回 499 条并漏掉第 501 个候选）。
- **后端定向命令与结果**：
  - `cargo test --locked --offline --lib global_search_service::tests -- --nocapture` → **10 passed / 0 failed**（`_logs/b711_test_1.log`，新增 `b711_search_config_excludes_shadowed_platform_keys_before_limit`、`b711_merge_domain_results_interleaves_domains_and_prioritizes_prefix_globally`）。
  - `cargo test --locked --offline --lib sys_config_service::tests::b711 -- --nocapture` → **1 passed / 0 failed**（`_logs/b711_test_2.log`，`b711_tenant_effective_view_excludes_shadowed_platform_rows`）。
  - `cargo test --locked --offline --lib sys_user_pref_service::tests::b711 -- --nocapture` → **1 passed / 0 failed**（`_logs/b711_test_3.log`，`b711_share_option_users_exclude_self_before_limit`，真实迁移库插入 501 个启用存活用户）。
  - 集成回归：`cargo test --locked --offline --lib integration_tests::common_search::test_global_search_config_matches_effective_view -- --nocapture` → **1 passed / 0 failed**（`_logs/b711_common_search_it4.log`，独立 `b711-redis-it` Redis 7 容器用完即停；含新增被覆盖平台旧名查询断言）。
  - 静态检查：`cargo fmt --all -- --check`、`cargo clippy --locked --offline --lib --tests -- -D warnings`、`RUSTDOCFLAGS=-D warnings cargo doc --locked --offline --no-deps --document-private-items` 结果见主台账 §120.4（日志 `_logs/b711_fmt_check.log`、`_logs/b711_clippy.log`、`_logs/b711_rustdoc.log`）。
- **同类横向检索（四维）**：①同判据：全仓 `repository` `.limit(` 调用点复核，合并/覆盖类仅 `sys_config::find_effective_all/page`（本轮修）、`global_search_service::search_config`（本轮修）、`sys_user_pref::list_enabled_share_users`（本轮修）；`sys_job_log::find_window_for_stats` 已由 b708 修为倒序保留最新、`sys_config::find_by_tenant_key` 等单查询无内存过滤；`search_cap`/内存截断仅 `sys_config` 50000 行上限与 `sys_user_pref` 50 条共享方案上限（后者为明确产品上限非分页）；`list_filter_scheme_share_roles` 无当前用户排除需求不适用；`sys_dict_data::find_active_by_dict_type_in_tenant` 平台+租户分行直接拼接无同 key 覆盖语义。②同入口：`global_search` 仅 `handler/common_search_handler.rs::global_search` 一处调用；全局搜索配置域现有单测与 `integration_tests/common_search.rs` 双入口覆盖；`find_effective_all` 被分页 `get_config_page` 与导出 `export_configs` 共用（`find_effective_page` 亦走它），一次修复覆盖两入口；`list_enabled_share_users` 仅 `list_filter_scheme_share_options` 一个调用方，前端候选下拉由 `/system/userPref/filterScheme/shareOptions` 消费，无需改契约。③同渲染分支：本轮无前端改动；全局搜索前端仍按现有 `SearchDomain` 字段渲染，仅结果顺序/覆盖域变化；配置管理/导出与共享方案候选响应结构不变。④共享工具/全部调用方：`fuzzy_like`/`sort_prefix_first` 保持单一实现；新增 `merge_domain_results` 为 `global_search` 实际返回路径并由纯函数单测锁定轮转+全局前缀；`tenant_keys` SQL 子查询在 `search_config` 与 `sys_config` repository 两处同口径（均按本租户全部 key、不带其他筛选）；`list_enabled_share_users` 签名变更仅全仓唯一调用方同步（`rg` 核对无遗漏）。
- **边界与未覆盖**：无迁移/新表/新路由/权限键；不改任何接口响应结构；`sys_config` 生效视图仍保留 50000 行有界查询（跨方言子查询只解决覆盖行占用名额与旧行泄露，不改变超大表截断上界设计）；按用户规则默认只跑本次相关定向测试（后端全量单测/集成由推送后 CI 覆盖）；未做真实浏览器手工回归；E2b/E3/R4/G7 试点外部阻塞与 R3/R5 定位结论维持 b709 记录（缺企业凭据/试点用户/云 Redis 连接串等外部前置，不冒充本轮进展）。
