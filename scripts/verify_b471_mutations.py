#!/usr/bin/env python3
"""b471 变异验证：审计清理接线 + 配置键消费方对账。

M1 把调度器里的审计清理整段删掉 → b471_cleanup_round_includes_audit_change_branch 应红
M2 把清理读的配置键改名（模拟口径分裂）→ 同一条应红
M3 在 config_schema 里加一个没人读的保留键 → every_sys_log_retention_key 应红

三处都不破坏编译性（M1/M2 只改字符串与代码块，M3 只加一行常量）。
"""
import os
import pathlib
import re
import subprocess
import sys

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHED = ROOT / 'src/scheduler/mod.rs'
SCHEMA = ROOT / 'src/config/config_schema.rs'
SERVICE = ROOT / 'src/service/sys_audit_change_service.rs'

MUTATIONS = [
    (
        # ⚠ 两次失败都值得记：
        #   ① `repo_direct_purge` 不存在 ⇒ 编译失败
        #   ② `get_change_page(Default::default(), None)` ⇒ AuditChangeQueryDto 无 Default ⇒ 编译失败
        # `judge_fired` 两次都正确判"不算判据生效"（b460 纪律）。
        # 可行形态：绕开 service，直接调仓储的 delete_older_than —— 能编译、能跑、
        # 语义上"删对了但走错层"，判据若还绿才是真没牙。
        "M1 清理绕开 service，直接调 repository",
        SCHED,
        "match audit_change_service.clean_expired(ac_retention).await {",
        "match crate::repository::sys_audit_change::SysAuditChangeRepository::new(db.clone()).delete_older_than(crate::common::datetime::now_naive(), None).await.map(|r| r.rows_affected) {",
        "b471_cleanup_round_includes_audit_change_branch",
        "必须调 service 的 clean_expired",
    ),
    (
        # 判据钉的是 accessor **调用形态**（带括号），注释里的裸键名不能满足它。
        "M2 清理读的配置键改名（口径分裂）",
        SCHED,
        "let ac_retention = config.sys_log.audit_change_retention_days();",
        "let ac_retention = config.sys_log.retention_days();",
        "b471_cleanup_round_includes_audit_change_branch",
        "必须**调用** audit_change_retention_days() accessor",
    ),
    (
        # 去掉 `days <= 0` 的禁用分支 ⇒ 0 会被当 cutoff=now 删光整表。
        "M3 clean_expired 去掉 0 = 禁用的分流",
        SERVICE,
        """        if days <= 0 {
            return Ok(0);
        }
""",
        """        // 变异：禁用分支已删除
""",
        "b471_clean_expired_treats_zero_as_disabled_not_purge_all",
        "必须以 `days <= 0` 显式分流",
    ),
    (
        "M4 config_schema 里加一个没人读的保留键",
        SCHEMA,
        '"sys_log.audit_change_retention_days",',
        '"sys_log.audit_change_retention_days",\n    "sys_log.b471_orphan_retention_days",',
        "every_config_key_has_a_production_reader",
        "没有任何消费方",
    ),
]


def run(test_name: str) -> str:
    r = subprocess.run(
        ['cargo', 'test', '--lib', test_name, '--', '--nocapture'],
        cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    return (r.stdout or '') + (r.stderr or '')


def judge_fired(out: str, marker: str) -> bool:
    if 'error[' in out or 'error: could not compile' in out:
        return False
    if 'test result: ok.' not in out and 'FAILED' not in out:
        return False
    return 'panicked' in out and marker in out


ok = True
for name, path, old, new, test_name, marker in MUTATIONS:
    raw = path.read_bytes()
    src = raw.decode('utf-8')
    if src.count(old) != 1:
        print(f"SKIP {name}：锚点命中 {src.count(old)} 次")
        ok = False
        continue
    try:
        path.write_bytes(src.replace(old, new).encode('utf-8'))
        # ⚠ 必须 bump mtime：cargo 按 mtime+size 判是否重编，
        # 同长度替换（或同一秒内多次改写）会被当成"没变"而**复用旧产物**
        # —— 那时跑的是上一版代码，变异结论整个是假的（b456 立过同款坑）。
        os.utime(str(path), None)
        out = run(test_name)
        fired = judge_fired(out, marker)
        print(f"{'OK  ' if fired else 'FAIL'} {name}")
        if not fired:
            for line in out.splitlines()[:14]:
                if line.strip():
                    print("      ", line.strip()[:170])
            ok = False
    finally:
        path.write_bytes(raw)
        assert path.read_bytes() == raw, f"还原失败：{path}"

print(f"=== 全部 {len(MUTATIONS)} 处变异" + ("均被捕获" if ok else "有未捕获项") + " ===")
sys.exit(0 if ok else 1)
