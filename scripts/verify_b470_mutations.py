#!/usr/bin/env python3
"""b470 变异验证：审计必须能归因到人 + 台账理由不得含不可验证断言。

M1 把 sys_web_hook 的 operator 改回 (None, None) → 归因判据应红
M2 把 sys_role 的 audit_delete 改回 None 操作人 → 归因判据应红
M3 往某条 Data 的 why 里塞「主体已审计」→ 理由判据应红

三处都不破坏编译性（只改实参/字符串字面量）。
"""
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
HOOK = ROOT / 'src/service/sys_web_hook_service.rs'
ROLE = ROOT / 'src/service/sys_role_service.rs'
TABLES = ROOT / 'src/common/audit_tables.rs'

MUTATIONS = [
    (
        "M1 sys_web_hook 的 operator 改回 (None, None)",
        HOOK,
        '''resolve_operator(
                            txn,
                            operator_uid,
                            operator_name_owned.as_deref(),
                        )''',
        '''resolve_operator(txn, None, None)''',
        "audit_calls_must_carry_an_attributable_operator",
        "无法归因到人",
    ),
    (
        # ⚠ 变异必须唯一定位。`operator_uid` 现在有三处 resolve_operator 都用了，
        # 只含 "operator_uid, Some(...)" 的锚点会命中 3 次 ⇒ SKIP。
        # 这里带上 delete_role 独有的上一行注释来唯一定位。
        "M2 sys_role 的 delete 分支 resolve_operator 改成 (None, None)",
        ROLE,
        '''                    // （回查在批量路径上会失败 ⇒ 真机 295 条 DELETE 无操作人）。
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            operator_uid,
                            Some(operator_owned.as_str()),
                        )''',
        '''                    // （回查在批量路径上会失败 ⇒ 真机 295 条 DELETE 无操作人）。
                    let audit_operator =
                        crate::service::sys_audit_change_service::resolve_operator(
                            txn,
                            None,
                            None,
                        )''',
        "audit_calls_must_carry_an_attributable_operator",
        "无法归因到人",
    ),
    (
        "M3 往 sys_task 的 why 里塞不可验证断言",
        TABLES,
        '''        table: "sys_task",
        class: Data,
        why: "任务进度中心：每条记录是「某次导出/回放跑到第几步」，\\
              改它只影响进度条的显示数字，不改变任何人的访问能力",''',
        '''        table: "sys_task",
        class: Data,
        why: "任务进度中心：主体已审计，改它只影响进度条的显示数字",''',
        "audit_ledger_reasons_must_not_assert_unverifiable_coverage",
        "不可验证的覆盖断言",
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
    # 必须真的有用例跑过（退出码 0 既可能通过也可能没跑）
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

print("=== 全部 3 处变异" + ("均被捕获" if ok else "有未捕获项") + " ===")
sys.exit(0 if ok else 1)
