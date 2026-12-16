// stepby-axum/src/utils/tree.rs

/// 通用树节点 trait（通用树工具）
///
/// R5-TYPE-15：新增关联类型 `Id`，避免将节点 ID 硬编码为 `i64`，
/// 允许实现者按需选择 `i64`/`u64`/`String` 等 ID 类型。
pub trait TreeNode {
    /// 节点 ID 类型（需支持相等比较）
    type Id: Eq;
    /// 节点 ID
    fn id(&self) -> Self::Id;
    /// 父节点 ID
    fn parent_id(&self) -> Self::Id;
    /// 可变子节点列表
    fn children_mut(&mut self) -> &mut Option<Vec<Self>>
    where
        Self: Sized;
}

/// 将扁平列表构建为树结构
/// root_parent_id 为根节点的 parent_id（通常为 0）
///
/// P1：递归加深度上限（MAX_TREE_DEPTH），防止脏数据成环（parent_id 循环）
/// 导致无限递归栈溢出（8MB 栈也扛不住深层递归）。
///
/// b542：除深度上限外，再按「根节点 ID 去重 + 路径祖先 ID 集合」阻断自引用/重复 ID
/// 造成的节点克隆膨胀。仅有深度上限时，两个同 ID 且 parent_id 指向该 ID 的重复节点会在
/// 每一层被整批复制（k 个重复 ID 最多 k^30 次克隆），深度上限根本来不及止损。
pub fn build_tree<T: TreeNode + Clone>(list: &[T], root_parent_id: T::Id) -> Vec<T> {
    let mut roots: Vec<T> = Vec::new();
    let mut root_ids: Vec<T::Id> = Vec::new();
    for node in list.iter().filter(|n| n.parent_id() == root_parent_id) {
        let id = node.id();
        if root_ids.iter().any(|seen| seen == &id) {
            tracing::warn!("树构建跳过重复的根节点 ID，避免脏数据重复挂载");
            continue;
        }
        root_ids.push(id);
        roots.push(node.clone());
    }
    for root in &mut roots {
        let mut ancestors: Vec<T::Id> = Vec::new();
        build_children(root, list, 0, &mut ancestors);
    }
    roots
}

/// 树最大深度（超过即判定存在循环引用/异常数据，停止递归）
pub const MAX_TREE_DEPTH: usize = 30;

fn build_children<T: TreeNode + Clone>(
    node: &mut T,
    list: &[T],
    depth: usize,
    ancestors: &mut Vec<T::Id>,
) {
    if depth >= MAX_TREE_DEPTH {
        tracing::warn!(
            "树构建达到最大深度 {}（可能存在 parent_id 循环引用），停止递归",
            MAX_TREE_DEPTH
        );
        return;
    }
    let node_id = node.id();
    if ancestors.iter().any(|seen| seen == &node_id) {
        tracing::warn!("树构建检测到祖先 ID 重复（自引用或 ID 重复），停止该分支");
        return;
    }
    ancestors.push(node_id);
    let parent_id = ancestors
        .last()
        .expect("刚压入当前节点 ID，ancestors 必非空");
    let mut children: Vec<T> = Vec::new();
    let mut child_ids: Vec<T::Id> = Vec::new();
    for candidate in list.iter().filter(|n| &n.parent_id() == parent_id) {
        let child_id = candidate.id();
        // 候选节点不得是自身/任一祖先（阻断 parent_id 成环与重复 ID 自复制），
        // 同一父节点下重复 ID 只保留第一个，避免兄弟层扇出。
        if ancestors.iter().any(|seen| seen == &child_id)
            || child_ids.iter().any(|seen| seen == &child_id)
        {
            tracing::warn!("树构建跳过循环引用或重复 ID 的子节点");
            continue;
        }
        child_ids.push(child_id);
        children.push(candidate.clone());
    }
    if children.is_empty() {
        ancestors.pop();
        return;
    }
    // 直接将 Option 设为 Some(children)。
    // 注意：之前用 `if let Some(kids) = node.children_mut()` 是错误的，
    // 因为 freshly loaded 模型的 children 字段为 None，Some 模式不匹配，
    // 导致 children 永远不会被赋值（getRouters 返回 children:null 的根因）。
    *node.children_mut() = Some(children);
    // 递归处理每个 child
    if let Some(kids) = node.children_mut() {
        for kid in kids.iter_mut() {
            build_children(kid, list, depth + 1, ancestors);
        }
    }
    ancestors.pop();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    struct Node {
        id: i64,
        parent_id: i64,
        children: Option<Vec<Node>>,
    }

    impl Node {
        fn new(id: i64, parent_id: i64) -> Self {
            Self {
                id,
                parent_id,
                children: None,
            }
        }
    }

    impl TreeNode for Node {
        type Id = i64;

        fn id(&self) -> Self::Id {
            self.id
        }

        fn parent_id(&self) -> Self::Id {
            self.parent_id
        }

        fn children_mut(&mut self) -> &mut Option<Vec<Self>> {
            &mut self.children
        }
    }

    #[test]
    fn build_tree_keeps_normal_parent_child_relation() {
        let list = vec![
            Node::new(1, 0),
            Node::new(2, 0),
            Node::new(3, 1),
            Node::new(4, 3),
        ];
        let tree = build_tree(&list, 0);
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].id, 1);
        let level1 = tree[0].children.as_ref().expect("根节点应有子节点");
        assert_eq!(level1.len(), 1);
        assert_eq!(level1[0].id, 3);
        let level2 = level1[0].children.as_ref().expect("子节点应有孙节点");
        assert_eq!(level2.len(), 1);
        assert_eq!(level2[0].id, 4);
        assert!(tree[1].children.is_none());
    }

    #[test]
    fn build_tree_rejects_self_reference_and_duplicate_ids_without_blowup() {
        // 修复前：根 id=1 下有两个 id=1 且 parent_id=1 的重复节点时，每层整批复制，
        // 深度 30 会克隆出 2^30 级节点（内存与 CPU 爆涨）。
        let list = vec![
            Node::new(1, 0),
            Node::new(1, 1),
            Node::new(1, 1),
            Node::new(2, 1),
        ];
        let tree = build_tree(&list, 0);
        assert_eq!(tree.len(), 1);
        let children = tree[0].children.as_ref().expect("正常子节点应保留");
        assert_eq!(children.len(), 1, "重复/自引用的 id=1 节点必须被跳过");
        assert_eq!(children[0].id, 2);
        assert!(children[0].children.is_none());
    }

    #[test]
    fn build_tree_dedupes_duplicate_root_ids() {
        let list = vec![Node::new(1, 0), Node::new(1, 0), Node::new(2, 1)];
        let tree = build_tree(&list, 0);
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].id, 1);
        assert_eq!(tree[0].children.as_ref().map(Vec::len), Some(1));
    }
}
