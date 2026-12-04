#!/usr/bin/env python3
"""b472 变异验证：SCIM 组审计的复合快照 + 批量删除留痕。

M1 create 的审计改回裸实体（丢成员集合）
M2 put 的 before_members 挪到 diff 之后（两侧同值）
M3 批量删除改成只读不写审计

三处都必须**保持可编译**——否则 judge_fired 会（正确地）判"不算判据生效"。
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
SVC = ROOT / 'src/service/scim_group_service.rs'

M1_OLD = (
    '                    let after_with_members =\n'
    '                        crate::common::audit_snapshot::snapshot_with_members(\n'
    '                            &group,\n'
    '                            &member_ids_of(txn, group.group_id).await?,\n'
    '                            "scim_group_create",\n'
    '                        );'
)
M1_NEW = (
    '                    let after_with_members =\n'
    '                        crate::common::audit_snapshot::snapshot_or_null(&group, "scim_group_create");\n'
    '                    let _ = member_ids_of(txn, group.group_id).await?;'
)

M2_OLD = (
    '                    let before_members = member_ids_of(txn, m.group_id).await?;\n'
    '                    let mut am: GroupAM = m.clone().into();'
)
M2_NEW = (
    '                    let mut am: GroupAM = m.clone().into();'
)

M3_OLD = (
    '                        crate::service::sys_audit_change_service::record_change(\n'
    '                            txn,\n'
    '                            "sys_scim_group",\n'
    '                            &id.to_string(),\n'
    '                            crate::service::sys_audit_change_service::ACTION_DELETE,\n'
    '                            Some(before_snapshot),\n'
    '                            None,\n'
    '                            crate::service::sys_audit_change_service::resolve_operator(\n'
    '                                txn,\n'
    '                                None,\n'
    '                                Some("scim"),\n'
    '                            )\n'
    '                            .await,\n'
    '                        )\n'
    '                        .await\n'
    '                        .map_err(db_err_500)?;'
)
M3_NEW = (
    '                        // 变异：站点名保留，但不写留痕\n'
    '                        let _site_marker = "scim_group_batch_delete";\n'
    '                        let _ = crate::service::sys_audit_change_service::resolve_operator(\n'
    '                            txn,\n'
    '                            None,\n'
    '                            Some("scim"),\n'
    '                        )\n'
    '                        .await;\n'
    '                        let _ = (&before_snapshot, _site_marker);'
)

MUTATIONS = [
    (
        "M1 create 的审计改回裸实体（丢成员集合）",
        SVC, M1_OLD, M1_NEW,
        "b472_scim_group_audit_snapshots_carry_members",
        "必须用 snapshot_with_members 构造",
    ),
    (
        # ⚠ 变异必须保持可编译。首版直接删掉 `let before_members = ...`，
        # 而下面还有 `&before_members` 引用它 ⇒ 编译失败，judge_fired 正确拒绝。
        # 这里改成"挪走"仍会留悬空引用，所以取另一种等价错法：
        # 把 put 的 after 成员读成**固定空数组**（能编译，但两侧必然同值/丢成员）。
        "M2 put 的 after 成员读成固定空集（丢改后成员）",
        SVC,
        (
            '                    let after_with_members =\n'
            '                        crate::common::audit_snapshot::snapshot_with_members(\n'
            '                            &group,\n'
            '                            &member_ids_of(txn, group.group_id).await?,\n'
            '                            "scim_group_put_after",\n'
            '                        );'
        ),
        (
            '                    let after_with_members =\n'
            '                        crate::common::audit_snapshot::snapshot_with_members(\n'
            '                            &group,\n'
            '                            &[],\n'
            '                            "scim_group_put_after",\n'
            '                        );'
        ),
        "b472_group_audit_snapshots_carry_member_ids",
        "PUT 的 after 必须是改后成员集",
    ),
    (
        "M3 批量删除改成只读不写审计（站点名保留）",
        SVC, M3_OLD, M3_NEW,
        "b472_batch_and_single_delete_both_leave_audit",
        "必须**真的写进 record_change**",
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
