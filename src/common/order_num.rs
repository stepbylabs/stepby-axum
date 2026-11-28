//! 排序号（`orderNum` / `roleSort`）边界的单一事实源（b373）。
//!
//! # 立的案
//!
//! 同一个字段在仓里有**两条写入口**，边界却各写各的：
//!
//! - 单条编辑（`DeptAddDto.order_num` / `MenuAddDto.order_num` / `RoleAddDto.role_sort`）
//!   `#[garde(range(min = 0, max = 999))]` ⇒ 1000 被 400 拒绝；
//! - 批量排序（`DeptSortDto` / `MenuSortDto` 的 `orderNums` 逗号串）只有
//!   `#[garde(length(min = 1))]`，逐个 `parse::<i32>()` 后**原样写库** ⇒ 1000、-1、
//!   `i32::MAX` 全部接受。
//!
//! 后果不是"多写一个数字"，而是**界面自相矛盾**：文件/菜单页的内联排序输入
//! 没有 `:max`，用户能填 5000 并保存成功；之后再点该行「修改」，同一个 5000
//! 在对话框里被后端按 `max = 999` 拒绝——同一字段、同一条记录，一条入口说合法、
//! 另一条说非法。前端对话框又写着 `:max="9999"`，比后端宽松 10 倍。
//!
//! # 落法
//!
//! 边界收口成 [`ORDER_NUM_MAX`] 一个常量；批量入口在解析后统一走
//! [`ensure_order_nums_in_range`]。单条入口的 `garde` 字面量无法引用常量
//! （属性宏只接受字面量），因此由行为测试把两者钉在同一个数上：
//! `999 通过 / 1000 拒绝` 在**两条入口**上都必须成立。
//!
//! 上限 999 不是安全边界（写 5000 不会损坏任何东西），它是**产品口径**：
//! 排序号是给人工调整顺序的短标量，四位以上没有语义；真正的危害是两条入口
//! 各说各话导致的"保存成功但改不动"。

use crate::common::error::ServiceError;

/// 排序号上限（与各 DTO 的 `garde(range(min = 0, max = 999))` 字面量一致；改动必须同批：
/// canonical 判据以 `handler::sort_range_guard` 登记表为准（b374 起 11 处 DTO 字面量 +
/// 4 处服务层手动接线），前端 `sortOrderInput.guard.test.ts` 的 SORT_FIELDS 同步）
pub const ORDER_NUM_MAX: i32 = 999;

/// 批量排序号逐项校验：必须落在 `0..=ORDER_NUM_MAX`。
///
/// 失败给出**具体越界值**（`error.common.order_num_out_of_range`），而不是笼统的
/// "参数不合法"——批量串里哪个数越界是用户唯一能自查的信息。
pub fn ensure_order_nums_in_range(order_nums: &[i32]) -> Result<(), ServiceError> {
    if let Some(bad) = order_nums.iter().find(|n| !(0..=ORDER_NUM_MAX).contains(n)) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.order_num_out_of_range",
            max = ORDER_NUM_MAX,
            value = bad
        )));
    }
    Ok(())
}

/// 单值排序号校验（b374）：给**整个 DTO 未接 garde** 的入口用（如租户的
/// `order_num`——`TenantAddDto/TenantEditDto` 没有 `Validate` derive，服务层
/// 也不调 `i18n::validate`，那里的 garde 属性写了也是死装饰）。
///
/// 与批量版同一消息键（点名越界值），`None` = 未提供 = 合法（走缺省 0）。
pub fn ensure_order_num_in_range(order_num: Option<i32>) -> Result<(), ServiceError> {
    if let Some(bad) = order_num.filter(|n| !(0..=ORDER_NUM_MAX).contains(n)) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.order_num_out_of_range",
            max = ORDER_NUM_MAX,
            value = bad
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_values_are_accepted() {
        assert!(ensure_order_nums_in_range(&[]).is_ok());
        assert!(ensure_order_nums_in_range(&[0, 1, 500, ORDER_NUM_MAX]).is_ok());
    }

    #[test]
    fn single_value_boundaries() {
        assert!(ensure_order_num_in_range(None).is_ok(), "未提供 = 合法");
        assert!(ensure_order_num_in_range(Some(0)).is_ok());
        assert!(ensure_order_num_in_range(Some(ORDER_NUM_MAX)).is_ok());
    }

    #[test]
    fn out_of_range_is_rejected_with_the_offending_value() {
        for bad in [ORDER_NUM_MAX + 1, -1, i32::MAX, i32::MIN] {
            let err = ensure_order_nums_in_range(&[1, bad, 2]).expect_err("越界排序号必须被拒");
            assert_eq!(err.code, 400, "应 400，实际 {err:?}");
            assert!(
                err.to_string().contains(&bad.to_string()),
                "错误信息必须点名越界值 {bad}，实际: {err}"
            );
            let err = ensure_order_num_in_range(Some(bad)).expect_err("越界排序号必须被拒");
            assert_eq!(err.code, 400, "应 400，实际 {err:?}");
            assert!(
                err.to_string().contains(&bad.to_string()),
                "错误信息必须点名越界值 {bad}，实际: {err}"
            );
        }
    }
}
