#!/usr/bin/env python3
"""b472 采集面变异验证：判据自己也能被证伪。

M4 把测试段剥离改回"不剥离" → audit_ledger_matches_code 应红（站点名被当表名）
M5 把剥离点改回裸 `#[cfg(test)]` → 同一条应红（item 级标记切掉生产码）
M6 往台账塞一张不存在的表 → b472_ledger_must_not_register_nonexistent_tables 应红

这三条验的是**判据的采集面**，不是业务代码 ——
b472 实际就是在这里踩了两次（假红 + 谎报），所以必须能被变异证伪。
"""
import os
import pathlib
import subprocess
import sys

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLES = ROOT / 'src/common/audit_tables.rs'

M4_OLD = (
    '                    let raw = match raw_full.find("\\n#[cfg(test)]\\nmod ") {\n'
    '                        Some(i) => raw_full[..i].to_string(),\n'
    '                        None => raw_full.clone(),\n'
    '                    };'
)
M4_NEW = (
    '                    let raw = raw_full.clone();'
)

M5_OLD = (
    '                    let raw = match raw_full.find("\\n#[cfg(test)]\\nmod ") {\n'
    '                        Some(i) => raw_full[..i].to_string(),\n'
    '                        None => raw_full.clone(),\n'
    '                    };'
)
M5_NEW = (
    '                    let raw = raw_full\n'
    '                        .split("#[cfg(test)]")\n'
    '                        .next()\n'
    '                        .unwrap_or(&raw_full)\n'
    '                        .to_string();'
)

M6_OLD = (
    '    AuditTable {\n'
    '        table: "sys_tenant_migration_map",'
)
M6_NEW = (
    '    AuditTable {\n'
    '        table: "sys_b472_ghost_table",\n'
    '        class: Infra,\n'
    '        why: "变异：一张不存在的表",\n'
    '        acts: &[],\n'
    '    },\n'
    '    AuditTable {\n'
    '        table: "sys_tenant_migration_map",'
)

MUTATIONS = [
    (
        "M4 不剥离测试段（站点名被当表名 → 假红）",
        TABLES, M4_OLD, M4_NEW,
        "audit_ledger_matches_code",
        "没在 AUDIT_TABLES 登记",
    ),
    (
        "M5 剥离点用裸 #[cfg(test)]（切掉生产码 → 谎报没审计）",
        TABLES, M5_OLD, M5_NEW,
        "audit_ledger_matches_code",
        "代码里没有 audit_* 调用",
    ),
    (
        "M6 台账塞一张不存在的表",
        TABLES, M6_OLD, M6_NEW,
        "b472_ledger_must_not_register_nonexistent_tables",
        "schema 里不存在这张表",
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
        os.utime(str(path), None)
        out = run(test_name)
        fired = judge_fired(out, marker)
        print(f"{'OK  ' if fired else 'FAIL'} {name}")
        if not fired:
            for line in out.splitlines()[:16]:
                if line.strip():
                    print("      ", line.strip()[:170])
            ok = False
    finally:
        path.write_bytes(raw)
        os.utime(str(path), None)
        assert path.read_bytes() == raw, f"还原失败：{path}"

print(f"=== 全部 {len(MUTATIONS)} 处变异" + ("均被捕获" if ok else "有未捕获项") + " ===")
sys.exit(0 if ok else 1)
