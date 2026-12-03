#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b457 变异验证：判据必须能证伪。

每处变异要求指定测试变红。变异后按**字节**精确反向替换还原（严禁 git checkout），
还原后 `os.utime` 再跑，避免 cargo 复用变异产物造成假红。

## 为什么要有"组合变异"（PAIRS）

缺陷本体是「**两个谓词相与**」：`source = ? AND source NOT IN (?)` ⇒ 恒空集。
它需要**两处同时成立**：
① 服务层不做裁决（把两个原始参数都交给仓储）；
② 仓储把两条谓词都拼进 SQL。

只改其中一处（本脚本首版）**不改变任何行为**，于是判据"绿"——那不是判据没牙，
而是**变异没还原出缺陷**。这类"单点变异测不到结构性缺陷"的情形必须显式支持，
否则会得出"判据无效"的错误结论（绿也要被怀疑，但怀疑要先排除测量错误）。
"""
import os
import pathlib
import subprocess
import sys

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 组合变异：[(文件, 原文, 变异), ...] + 期望变红的测试
PAIRS = [
    (
        "M1 两个谓词相与（缺陷本体，需两处同时变异）",
        [
            (
                "src/service/sys_frontend_error_service.rs",
                "        let scope = SourceScope::resolve(query.source.as_deref(), query.exclude_source.as_deref());",
                """        let scope = SourceScope {
            include: query.source.clone(),
            exclude: query
                .exclude_source
                .as_deref()
                .and_then(|n| normalize_exclude_sources(Some(n))),
        };""",
            ),
            (
                "src/repository/sys_frontend_error.rs",
                """        match source {
            Some(s) => {
                query = query.filter(Column::Source.eq(s));
            }
            None => {
                // 空切片视同不过滤。sea-query 把 `NOT IN (空)` 折成永真 `1 = 1`，
                // 与「不加这条谓词」同果——拦掉只为少一条恒真谓词，不是防非法 SQL。
                if let Some(ex) = exclude_source.filter(|v| !v.is_empty()) {
                    query = query.filter(Column::Source.is_not_in(ex.iter().cloned()));
                }
            }
        }""",
                """        if let Some(s) = source {
            query = query.filter(Column::Source.eq(s));
        }
        if let Some(ex) = exclude_source.filter(|v| !v.is_empty()) {
            query = query.filter(Column::Source.is_not_in(ex.iter().cloned()));
        }""",
            ),
        ],
        "it_source_include_wins_over_exclude_on_real_queries",
    ),
]

# 单点变异：[(名称, 文件, 原文, 变异, 期望测试)]
SINGLES = [
    (
        "M2 统计不认 source（b450 的那半个修）",
        "src/repository/sys_frontend_error.rs",
        """        match include_source.map(str::trim).filter(|s| !s.is_empty()) {
            Some(src) => {
                query = query.filter(Column::Source.eq(src));
            }""",
        """        match None::<&str> {
            Some(src) => {
                query = query.filter(Column::Source.eq(src));
            }""",
        "it_source_include_wins_over_exclude_on_real_queries",
    ),
    (
        "M3 趋势线不认 source（只剩分布跟随）",
        "src/repository/sys_frontend_error.rs",
        """    let include = include_source.map(str::trim).filter(|s| !s.is_empty());
    match include {""",
        """    let include = None::<&str>;
    match include {""",
        "it_source_include_wins_over_exclude_on_real_queries",
    ),
    (
        # 真实形态是"统计**完全不认**来源参数"（b450 之前就是这样：只认
        # excludeSource、不认 source）。手写 `SourceScope { include, exclude }`
        # 与 `resolve` 语义等价，改了不改变行为 ⇒ 变异假绿（首版踩过）。
        "M4 统计不按来源收窄（与列表各写一套）",
        "src/service/sys_frontend_error_service.rs",
        """        let scope = SourceScope::resolve(source, exclude_source);
        let by_source = self""",
        """        let scope = SourceScope {
            include: None,
            exclude: normalize_exclude_sources(exclude_source),
        };
        let by_source = self""",
        "it_source_include_wins_over_exclude_on_real_queries",
    ),
    (
        "M5 冲突裁决恒返回空 include（纯函数层）",
        "src/service/sys_frontend_error_service.rs",
        """        let include = normalize_source(source);
        if include.is_some() {""",
        """        let include = normalize_source(None);
        if include.is_some() {""",
        "source_include_wins_over_exclude",
    ),
]


# 插入式变异：不是替换，而是**插入**一段违规代码（形状锁必须能抓到"新增的内联"）。
INSERTS = [
    # 插入式变异：把违规代码**追加**到生产段末尾（纯增，还原只需截掉尾部长）。
    #
    # 为什么不用"在某函数体内插入"：`replace` 会命中所有出现处，而
    # `finally` 只能按快照回滚——一旦 old 片段多处命中，回滚就不可靠
    # （b457 实测：M6 跑完后 sys_oper_log.rs 与跑前不一致，靠自证才抓到）。
    # 追加法的还原是"写回快照"，边界绝对清晰。
    (
        "M6 生产段末尾追加内联租户谓词（形状锁）",
        "src/repository/sys_oper_log.rs",
        "\n#[cfg(test)]\nmod tests {",
        """
/// b457 变异探针：内联租户谓词（形状锁必须抓到）
#[allow(dead_code)]
fn _b457_probe_inline_tenant_predicate(
    q: Select<SysOperLog>,
    t: i64,
) -> Select<SysOperLog> {
    let _ = Condition::any()
        .add(Column::TenantId.eq(t))
        .add(Column::TargetTenantId.eq(t));
    q
}

#[cfg(test)]
mod tests {""",
        "tenant_predicate_has_a_single_construction_point",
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


def mutate_and_run(name, edits, test):
    """施加一组编辑，跑测试，无论成败都逐字节还原。

    ## 为什么还原用的是"第一份快照"而不是"每次写入前的 raw"

    同一文件在同一组编辑里可能出现两次（如 M1 同时改 service 与 repository 各一处，
    或是"先替换 A 再替换 B"）。若每次 `write_bytes` 都重新读 `raw`，第二次读到的
    是**已被第一次变异改写过的内容**，`finally` 里按"最后一个 raw"还原就会把
    第一次的变异**留下来**——b457 实测踩过：M4 跑完后
    `get_stats` 里的 `SourceScope::resolve(source, ...)` 变成了手写的
    `SourceScope { include: None, ... }`，于是 `source` 参数变成"未使用"，
    编译出 `unused_variables` 警告，而所有功能断言照常通过（症状极隐蔽）。

    正确做法：**进入时对每个文件拍一次原始快照**，还原只认快照。
    """
    snapshots: dict[pathlib.Path, bytes] = {}
    try:
        for rel, old, new in edits:
            p = ROOT / rel
            if p not in snapshots:
                raw = p.read_bytes()
                assert b"\r\n" not in raw, (
                    f"{rel} 含 CRLF（声明 eol=lf）⇒ 变异字面量会匹配失败"
                )
                snapshots[p] = raw
            current = p.read_text(encoding="utf-8")
            if current.count(old) != 1:
                print(f"SKIP {name}: {rel} 原文命中 {current.count(old)} 次（应为 1）")
                return None
            p.write_bytes(current.replace(old, new).encode("utf-8"))
        code, out = run(test)
        return code != 0, out
    finally:
        # 一律回滚到**进入时**的快照，不管中途改了几次
        for p, raw in snapshots.items():
            p.write_bytes(raw)
            os.utime(p, None)
            assert p.read_bytes() == raw, f"{p} 还原后字节不一致（变异脚本自身有缺陷）"


def tracked_hash_of(rels):
    """给定文件的原始字节摘要（用于"跑完之后工作树必须复原"的自证）。"""
    import hashlib

    out = {}
    for rel in rels:
        p = ROOT / rel
        out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def main():
    failures = []
    total = 0

    # 收集全部会被改动的文件，跑前拍一次摘要
    touched = {rel for _, edits, _ in PAIRS for rel, _, _ in edits}
    touched |= {rel for _, rel, _, _, _ in SINGLES}
    touched |= {rel for _, rel, _, _, _ in INSERTS}
    before = tracked_hash_of(touched)

    for name, edits, test in PAIRS:
        total += 1
        res = mutate_and_run(name, edits, test)
        if res is None:
            failures.append(name + "（变异点失配）")
            continue
        red, out = res
        print(f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 {'红' if red else '绿（判据没牙）'}")
        if not red:
            failures.append(name)
            print(out[-1200:])

    for name, rel, old, new, test in SINGLES:
        total += 1
        res = mutate_and_run(name, [(rel, old, new)], test)
        if res is None:
            failures.append(name + "（变异点失配）")
            continue
        red, out = res
        print(f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 {'红' if red else '绿（判据没牙）'}")
        if not red:
            failures.append(name)
            print(out[-1200:])

    for name, rel, old, new, test in INSERTS:
        total += 1
        res = mutate_and_run(name, [(rel, old, new)], test)
        if res is None:
            failures.append(name + "（变异点失配）")
            continue
        red, out = res
        print(f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 {'红' if red else '绿（判据没牙）'}")
        if not red:
            failures.append(name)
            print(out[-1200:])

    print()
    # **自证**：跑完之后所有被改动的文件必须与跑前**逐字节相同**。
    # 这是本轮踩过的坑：变异残留（M4 把 get_stats 的裁决改成手写结构后没还原）
    # 会让代码"功能照常、但多一个 unused 警告"，而所有断言都不会红——
    # 只有把"复原"本身做成断言才抓得到。
    after = tracked_hash_of(touched)
    drifted = [rel for rel in touched if before[rel] != after[rel]]
    if drifted:
        print(f"=== !! 变异残留：以下文件跑完后与跑前不一致 ===")
        for rel in drifted:
            print("  -", rel)
        print("  处置：`git diff` 逐处核对并按字节还原（严禁 git checkout --，那会丢掉本轮其它改动）")
        return 2

    if failures:
        print(f"=== {len(failures)} 处变异未被判据抓到 ===")
        for f in failures:
            print("  -", f)
        return 1
    print(f"=== 全部 {total} 处变异均被对应判据抓到，且工作树已完全复原 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
