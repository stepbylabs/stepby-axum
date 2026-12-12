#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b479：租户面台账三条判据的变异验证。

判据必须**可证伪**——改坏代码时它要红，且红在**它自己的判据文案**上。
只判退出码非 0 不够（编译失败也是非 0，那时判据一行都没跑）。

每个变异都模拟一种**真实可能发生的失效**（不是任意改动）：
  M1 新增一张无 tenant_id 的表但不登记        → every_table_without_tenant_id_is_classified
  M2 把台账里某表改成"有 tenant_id"（说假话） → 同一条的第二向
  M3 PlatformOnly 的 perms 不在清单           → platform_only_entries_are_wired...
  M4 清单里塞一个拼错的前缀（命中 0）         → every_platform_only_prefix_hits_a_real_perm_literal
  M5 把 ServiceGuard 改成 PermPrefix（两法混用）→ platform_only_entries_are_wired... 的反向腿
  M6 SubjectScoped 条目偷带 perms             → 分类/permes 自相矛盾腿

还原一律**精确反向替换**（禁用 git checkout --，本仓明令禁止）。
变异必须保持可编译——否则判据根本没跑，却会被误报成"红 ✅"。
"""
from __future__ import annotations

import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

AXUM = r"D:\Projects\stepby\stepby-axum"
TENANT = r"src\common\tenant.rs"
ENTITY = r"src\entity\sys_shared_kv.rs"

# (名字, 文件, 原文片段, 变异后片段, 期望命中的判据文案片段, 测试过滤名)
MUTATIONS: list[tuple[str, str, str, str, str, str]] = [
    (
        "M1 新表未登记（第一向：实体有、台账无）",
        TENANT,
        '    TenantSurfaceEntry {\n        table: "sys_shared_kv",',
        '    TenantSurfaceEntry {\n        table: "__deliberately_unregistered__",',
        "但未在 TENANT_SURFACE_LEDGER 登记",
        "every_table_without_tenant_id_is_classified",
    ),
    (
        # 第二向：台账里登记一张**有** tenant_id 的表。
        # 必须用**追加**而不是替换：替换会把被换掉的那张表变成"未登记"，
        # 让第一向的断言先触发（b479 首版就踩了这个，命中的不是目标断言）。
        # 锚点用台账**自己的最后一条**（`sys_tenant_migration_map`）：用 `];` 会插错
        # 数组（首版就插到了别的常量末尾，编译报 `expected &str, found TenantSurfaceEntry`）。
        "M2 台账说假话（第二向：台账有、实体有 tenant_id）",
        TENANT,
        'why: "租户迁移映射（旧 tid → 新 tid）：无菜单面，仅由迁移逻辑读写",\n'
        '        gate: None,\n        perms: &[],\n        enforced_by: &[],\n    },',
        'why: "租户迁移映射（旧 tid → 新 tid）：无菜单面，仅由迁移逻辑读写",\n'
        '        gate: None,\n        perms: &[],\n        enforced_by: &[],\n    },\n'
        '    TenantSurfaceEntry {\n        table: "sys_user",\n'
        '        class: TenantSurface::Infra,\n        why: "变异夹具",\n'
        '        gate: None,\n        perms: &[],\n        enforced_by: &[],\n    },',
        "但它**有** tenant_id 列",
        "every_table_without_tenant_id_is_classified",
    ),
    (
        "M3 PlatformOnly 的 perms 不在清单",
        TENANT,
        'perms: &["system:rateLimit:"],',
        'perms: &["system:notInList:"],',
        "未进",
        "platform_only_entries_are_wired_into_the_perm_prefix_list",
    ),
    (
        "M4 清单里塞拼错前缀",
        TENANT,
        '    "system:menu:",\n];',
        '    "system:menu:",\n    "system:typoPrefix:",\n];',
        "命中 0 个 perms 字面量",
        "every_platform_only_prefix_hits_a_real_perm_literal",
    ),
    (
        # 两法混用的**反方向**：要把 perms 改成**已在清单里**的族，才能走到
        # "ServiceGuard 的 perms 不得在清单里"那条。首版只改 gate 不改 perms，
        # 于是先被"PermPrefix 的 perms 必须在清单里"拦下（也是红，但不是目标断言）。
        "M5 两法混用（ServiceGuard 的 perms 同时进了清单）",
        TENANT,
        'gate: Some(TenantGate::ServiceGuard),\n        perms: &["system:tenant:"],',
        'gate: Some(TenantGate::ServiceGuard),\n        perms: &["system:menu:"],',
        "两种落法混用",
        "platform_only_entries_are_wired_into_the_perm_prefix_list",
    ),
    (
        "M6 SubjectScoped 偷带 perms",
        TENANT,
        'why: "用户-岗位关联：只经用户保存入口写入，岗位与用户均按租户过滤",\n        gate: None,\n        perms: &[],',
        'why: "用户-岗位关联：只经用户保存入口写入，岗位与用户均按租户过滤",\n        gate: None,\n        perms: &["system:post:"],',
        "分类与 perms 自相矛盾",
        "platform_only_entries_are_wired_into_the_perm_prefix_list",
    ),
    (
        # 台账说假话：登记一个**不存在**的校验函数名。
        # 等价于"关联表的父资源校验被删除/改名"，而表本身照样可写。
        "M7 SubjectScoped 登记了不存在的校验函数",
        TENANT,
        'enforced_by: &["ensure_posts_tenant_allowed"],',
        'enforced_by: &["ensure_posts_tenant_allowed_typo"],',
        "在采集面里找不到",
        "subject_scoped_tables_name_a_live_enforcement_fn",
    ),
    (
        # SubjectScoped 不写 enforced_by（退化成"只随主体表写入"这句无法证伪的话）
        "M8 SubjectScoped 缺 enforced_by",
        TENANT,
        'enforced_by: &["ensure_posts_tenant_allowed"],',
        "enforced_by: &[],",
        "却没写 enforced_by",
        "subject_scoped_tables_name_a_live_enforcement_fn",
    ),
    (
        # b480：带 tenant_id 但既不在矩阵也不在 off-matrix 台账
        "M9 off-matrix 漏登记",
        TENANT,
        'table: "sys_user_pref",',
        'table: "__not_registered__",',
        "两条路必须走一条",
        "every_tenant_id_table_is_either_matrixed_or_registered",
    ),
    (
        # b480：两份台账打架（off-matrix 里塞一张已在矩阵的表）。
        # 必须**追加**而不是替换：替换会让被换掉的那张变成"未登记"，前一条断言先触发。
        "M10 两份台账打架",
        TENANT,
        '    TenantIdOffMatrixEntry {\n        table: "sys_user_pref",\n'
        '        why: "用户偏好：无菜单面，按 user_id 精确收窄",\n'
        '        read_path: "`find_by_user_id` / `find_by_user_ids`",\n    },\n];',
        '    TenantIdOffMatrixEntry {\n        table: "sys_user_pref",\n'
        '        why: "用户偏好：无菜单面，按 user_id 精确收窄",\n'
        '        read_path: "`find_by_user_id` / `find_by_user_ids`",\n    },\n'
        '    TenantIdOffMatrixEntry {\n        table: "sys_user",\n'
        '        why: "变异夹具：故意塞一张已在矩阵里的表",\n'
        '        read_path: "`find_by_user_id`",\n    },\n];',
        "两份台账说不一样的话",
        "every_tenant_id_table_is_either_matrixed_or_registered",
    ),
    (
        # b480：read_path 写"仅按主体键查询"这种无法核对的话
        "M11 read_path 说空话",
        TENANT,
        'read_path: "`find_by_user_id` / `find_by_user_ids`",',
        'read_path: "仅按主体键查询",',
        "没有点名具体函数/列",
        "every_tenant_id_table_is_either_matrixed_or_registered",
    ),
]


def run_test(name: str) -> tuple[int, str]:
    # **不能用 `--exact` + 短名**：Rust 的测试全名是 `common::tenant::tests::<name>`，
    # `-- --exact <短名>` 匹配不到 ⇒ **0 用例、退出码 0**，脚本会把"没跑"读成"绿"。
    # 这是本仓已记过的坑（cargo test 的 0 用例与真通过同形）。
    # 这里用不带 `--exact` 的子串过滤（名字足够独特），并**额外断言确实跑了**。
    r = subprocess.run(
        ["cargo", "test", "--lib", "--", name, "--nocapture"],
        cwd=AXUM,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main() -> int:
    print("=== 基线（未变异必须全绿）===")
    for _, _, _, _, _, t in MUTATIONS:
        rc, out = run_test(t)
        if rc != 0:
            print(f"❌ 基线红：{t}")
            print(out[-800:])
            return 1
        if "running 0 tests" in out:
            print(f"❌ 基线没跑：{t}（0 用例，判据名对不上）")
            return 1
        if "test result: ok. 1 passed" not in out:
            print(f"❌ 基线用例数不是 1：{t}")
            print(out[-600:])
            return 1
    print("基线 ✅（每个判据都真跑了 1 个用例）\n")

    failed: list[str] = []
    for i, (label, rel, old, new, expect, testname) in enumerate(MUTATIONS, 1):
        path = f"{AXUM}\\{rel}"
        with open(path, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8")
        if old not in text:
            print(f"[跳过] {label}：片段未找到（代码已变，需人工核对）")
            failed.append(label)
            continue
        mutated = text.replace(old, new, 1)
        with open(path, "wb") as fh:
            fh.write(mutated.encode("utf-8"))
        try:
            rc, out = run_test(testname)
            # 四重条件。前三条各自能独立造成"假绿"，缺一不可：
            #  ① rc != 0        —— 判据确实失败
            #  ② 编译通过       —— 否则判据一行没跑（编译失败也是非 0）
            #  ③ 确实跑了 ≥1 例 —— 否则是"0 用例 + 退出码 0"的假象（--exact 短名坑）
            #  ④ 命中它自己的失败文案 —— 否则是别的断言先失败（判据可能压根没验到目标）
            compiled = "error[E" not in out and "error: could not compile" not in out
            ran = "running 0 tests" not in out and (
                "test result: FAILED" in out or "panicked at" in out
            )
            phrase = expect in out
            fired = rc != 0 and compiled and ran and phrase
            status = "✅" if fired else "❌"
            print(
                f"{status} {label} → rc={rc} 编译={compiled} 跑到了={ran} 命中文案={phrase}"
            )
            if not fired:
                failed.append(label)
                print("   尾段：", out[-700:].replace("\n", " | "))
        finally:
            # **写回原始字节 raw，不是把 text 再编码一遍**：
            # 上一版写 `text.encode()` 看似等价，但当 old 片段本身是"上一轮的遗留变异态"时，
            # 会把变异留在盘上（b479 实测：M6 的 perms 被永久改成 system:post:，
            # 而脚本仍报"还原 ✅"——因为它的还原复核读的是内存里的 text）。
            with open(path, "wb") as fh:
                fh.write(raw)
            # 还原断言：磁盘内容必须与变异前逐字节相同
            with open(path, "rb") as fh:
                assert fh.read() == raw, f"还原失败：{rel} 未回到变异前的字节"

    print("\n=== 还原后复核（必须重新全绿）===")
    for _, _, _, _, _, t in MUTATIONS:
        rc, out = run_test(t)
        if rc != 0:
            print(f"❌ 还原后仍红：{t}")
            print(out[-800:])
            return 1
    print("还原 ✅")

    if failed:
        print(f"\n❌ {len(failed)} 条变异未触发判据：{failed}")
        return 1
    print(f"\n✅ {len(MUTATIONS)} 条变异全部当场红，且命中各自判据文案")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
