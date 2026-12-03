#!/usr/bin/env python3
"""b458 变异验证：两条新判据必须能证伪。

M1：`JobVo::from_model` 不填 `scheduler_timezone`（退回空串）
    → `job_vo_always_carries_scheduler_timezone_next_to_wallclock` 必须红

M2：`JobVo` 的 `scheduler_timezone` 加 `#[serde(skip)]`（字段在 Rust 侧对、JSON 里没有）
    → 同一条判据的 ④ 反向控制组（序列化断言）必须红

判据工程纪律（MEMORY 已记录、此处照办）：
- `read_bytes` / `write_bytes`（不是 `read_text` / `write_text`）——后者会把 LF 写成 CRLF；
- 变异前先断言行尾是 LF（否则字面量匹配失败会伪装成 SKIP）；
- 还原后 `assert read_bytes() == raw` 自证。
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
TARGET = "src/service/sys_job_service.rs"

MUTATIONS = [
    (
        "M1 from_model 不填时区名",
        '            scheduler_timezone: tz.name().to_string(),',
        '            scheduler_timezone: String::new(),',
        "job_vo_always_carries",
    ),
    (
        "M2 scheduler_timezone 被 serde 跳过",
        "    pub scheduler_timezone: String,\n}",
        "    #[serde(skip)]\n    pub scheduler_timezone: String,\n}",
        "job_vo_always_carries",
    ),
]


def run(test_filter):
    r = subprocess.run(
        ["cargo", "test", "--lib", test_filter],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    p = ROOT / TARGET
    raw = p.read_bytes()
    assert b"\r\n" not in raw, f"{TARGET} 含 CRLF（声明 eol=lf）⇒ 变异字面量会匹配失败"
    original = raw.decode("utf-8")

    failures = []
    for name, old, new, test in MUTATIONS:
        if original.count(old) != 1:
            print(f"SKIP {name}: 原文命中 {original.count(old)} 次（应为 1）")
            failures.append(name + "（变异点失配）")
            continue
        try:
            p.write_bytes(original.replace(old, new).encode("utf-8"))
            code, out = run(test)
            red = code != 0
            print(f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 {'红' if red else '绿（判据没牙）'}")
            if not red:
                failures.append(name)
                print(out[-1200:])
        finally:
            p.write_bytes(raw)
            os.utime(p, None)
            assert p.read_bytes() == raw, f"{p} 还原后字节不一致（变异脚本自身有缺陷）"

    print()
    if failures:
        print(f"=== {len(failures)} 处变异未被判据抓到 ===")
        for f in failures:
            print("  -", f)
        return 1
    print(f"=== 全部 {len(MUTATIONS)} 处变异均被对应判据抓到，且逐字节还原 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
