#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b456 变异验证：判据必须能证伪（绿也要被怀疑）。

每一处变异都要求「指定测试变红」。变异后**精确反向替换还原**（严禁 git checkout），
还原后 touch 再跑，避免 cargo 复用变异产物造成假红/假绿。
"""
import pathlib
import subprocess
import sys
import time

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parent.parent

MUTATIONS = [
    # (名称, 文件, 原文, 变异, 期望变红的测试过滤)
    (
        "M1 读侧回退 create_time",
        "src/service/recycle_service.rs",
        'pub const DELETED_AT_EXPR: &str = "update_time";',
        'pub const DELETED_AT_EXPR: &str = "COALESCE(update_time, create_time)";',
        "deleted_at_never_falls_back_to_create_time",
    ),
    (
        "M2 写入侧不写时刻",
        "src/repository/sys_post.rs",
        "            .col_expr(\n"
        "                Column::UpdateTime,\n"
        "                crate::common::soft_delete_time::deleted_at_expr(),\n"
        "            )\n"
        "            .exec(self.base.db())\n"
        "            .await\n"
        "    }\n"
        "\n"
        "    /// 软删除岗位（使用指定连接，用于事务内调用）",
        "            .exec(self.base.db())\n"
        "            .await\n"
        "    }\n"
        "\n"
        "    /// 软删除岗位（使用指定连接，用于事务内调用）",
        "every_soft_delete_write_stamps_update_time",
    ),
    (
        "M3 列表按主键排序",
        "src/service/recycle_service.rs",
        '" ORDER BY (CASE WHEN {DELETED_AT_EXPR} IS NULL THEN 1 ELSE 0 END) ASC, \\',
        '" ORDER BY 0 DESC, \\',
        "list_orders_by_deleted_at_desc_with_null_last",
    ),
    (
        "M4 回填面少一张表",
        "migration/src/migrations/m20261203_000002_soft_delete_time_backfill.rs",
        '    ("sys_post", "post_id"),\n',
        "",
        "backfill_face_covers_every_recycle_table",
    ),
    (
        "M5 恢复写入把时间绑成字符串",
        "src/service/recycle_service.rs",
        "let now_ph = upd.bind_datetime(now);",
        "let now_ph = upd.bind_str(&crate::common::datetime::now_naive()"
        ".format(\"%Y-%m-%d %H:%M:%S\").to_string());",
        "time_columns_are_bound_as_datetime_not_text",
    ),
]


def run(test_filter):
    proc = subprocess.run(
        ["cargo", "test", "--lib", test_filter],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main():
    failures = []
    for name, rel, old, new, test in MUTATIONS:
        p = ROOT / rel
        # **必须按字节读写并显式 newline=""**（b456 实测踩过）：
        # `Path.read_text()` 默认 `newline=None`，`\r\n` 会被规范成 `\n`；而
        # `Path.write_text()` 又按平台默认换行写回 ⇒ Windows 上把 LF 源码写成 CRLF。
        # 后果不是"style 不符"：`eolcheck` 门禁报 R1（工作树 CRLF / blob 仍是 LF，
        # `git status` 一字不显），且跨行 `contains` 断言与 rust-embed 嵌入的模板会
        # 随平台给出不同结论（`.gitattributes` 头部的注释正是为这个写的）。
        # 用字节 + `newline=""` 就完全绕开这套规范，还原后逐字节等于原文件。
        raw = p.read_bytes()
        original = raw.decode("utf-8")
        # 前置断言：被变异的文件必须是 LF。带 CRLF 时下面所有"原文/变异"字面量都会
        # 匹配失败（写成 SKIP，看起来像"变异点失配"而实为"行尾没归一"），
        # 而 `eolcheck` 只在提交前才报——把这条前移成显式断言（b456 实测踩过）。
        assert b"\r\n" not in raw, (
            f"{rel} 含 CRLF（声明 eol=lf）⇒ 变异字面量会匹配失败。"
            "先按声明归一字节再跑本脚本"
        )
        if original.count(old) != 1:
            print(f"SKIP {name}: 原文命中 {original.count(old)} 次（应为 1）")
            failures.append(name + "（变异点失配）")
            continue
        try:
            p.write_bytes(original.replace(old, new).encode("utf-8"))
            code, out = run(test)
            red = code != 0
            print(
                f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 "
                f"{'红' if red else '绿（判据没牙）'}"
            )
            if not red:
                failures.append(name)
                print(out[-1500:])
        finally:
            # 逐字节写回原内容（不经过任何换行规范化）
            p.write_bytes(raw)
            # 还原后 touch，避免 cargo 复用变异产物
            import os

            os.utime(p, None)
        # 还原后自证：字节必须与变异前完全相同（否则本轮结论不可信）
        assert p.read_bytes() == raw, f"{rel} 还原后字节不一致（变异脚本自身有缺陷）"
    print()
    if failures:
        print(f"=== {len(failures)} 处变异未被判据抓到（判据缺牙）===")
        for f in failures:
            print("  -", f)
        return 1
    print(f"=== 全部 {len(MUTATIONS)} 处变异均被对应判据抓到 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
