"""b469 变异验证：证明「第三向 schema→台账」判据真的能抓住漏登记。

三个变异都不改生产代码的编译性：
- M1：从台账删掉一条登记（不碰代码）→ `audit_ledger_covers_schema` 应红
- M2：把某个 Governance 的 acts 清空后再删代码里的审计（模拟"登记了却不做"）
      —— 改为更直接的形态：把一条 Data 改成 Governance（代码里没有审计）→ 匹配锁应红
- M3：让采集面塌陷（把扫描目录改成不存在的路径）→ 自检应红

M2/M3 都不破坏编译（只改常量/路径字面量）。
"""
import pathlib
import re
import subprocess
import sys

# GBK 控制台上第一条中文 print 会抛 UnicodeEncodeError（pcdsynth 门禁抓到的真问题）。
for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLES = ROOT / 'src' / 'common' / 'audit_tables.rs'

MUTATIONS = [
    (
        "M1 删掉 sys_alert_rule 的登记（schema 有、台账无）",
        None,  # 特殊处理：删除整条 AuditTable
        "audit_ledger_covers_schema",
        "sys_alert_rule",
    ),
    (
        "M2 把 sys_task 改判 Governance（代码里没有审计）",
        ('table: "sys_task",\n        class: Data,', 'table: "sys_task",\n        class: Governance,'),
        "audit_ledger_matches_code",
        "sys_task",
    ),
    (
        "M3 采集面塌陷（把迁移目录指向不存在的路径）",
        ('root.join("migration").join("src"),', 'root.join("migration_typo").join("src"),'),
        "audit_ledger_covers_schema",
        "采集面塌陷",
    ),
]


def run(test_name: str) -> str:
    r = subprocess.run(
        ['cargo', 'test', '--lib', test_name, '--', '--nocapture'],
        cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    return (r.stdout or '') + (r.stderr or '')


def judge_fired(out: str, marker: str) -> bool:
    """判据是否真的执行并失败（不是编译错误）。"""
    if 'error[' in out or 'error: could not compile' in out:
        return False
    return 'panicked' in out and marker in out


ok = True
for name, repl, test_name, marker in MUTATIONS:
    raw = TABLES.read_bytes()
    src = raw.decode('utf-8')
    try:
        if repl is None:
            # 删除 sys_alert_rule 整条登记
            pat = re.compile(
                r'\n    AuditTable \{\n        table: "sys_alert_rule",.*?\n    \},', re.S)
            new_src, n = pat.subn('', src, count=1)
            if n != 1:
                print(f"SKIP {name}：没找到该条目")
                ok = False
                continue
        else:
            old, new = repl
            if src.count(old) != 1:
                print(f"SKIP {name}：锚点命中 {src.count(old)} 次")
                ok = False
                continue
            new_src = src.replace(old, new)

        TABLES.write_bytes(new_src.encode('utf-8'))
        # 改完 touch 一下，避免 cargo 复用旧产物
        out = run(test_name)
        fired = judge_fired(out, marker)
        print(f"{'OK  ' if fired else 'FAIL'} {name}")
        if not fired:
            # 打印前 12 行帮助定位
            for line in out.splitlines()[:12]:
                if line.strip():
                    print("      ", line.strip()[:160])
            ok = False
    finally:
        TABLES.write_bytes(raw)
        assert TABLES.read_bytes() == raw, "还原失败！"

print("=== 全部 3 处变异" + ("均被捕获" if ok else "有未捕获项") + " ===")
sys.exit(0 if ok else 1)
