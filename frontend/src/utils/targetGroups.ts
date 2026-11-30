// Nested application groups on the Targets tab. A "/" in a target group starts a
// new level, so a tool can send "cluster/namespace" and the tab shows a tree:
// cluster > namespace > targets. A group without "/" is one level, as before.

export const GROUP_SEPARATOR = "/";

export interface GroupNode<T> {
  /** Full path of the node, e.g. "prod/shop"; the key of its expanded state. */
  path: string;
  /** Last level of the path, e.g. "shop". */
  label: string;
  /** 0 for a top-level group. */
  depth: number;
  /** Child groups, sorted by label. */
  children: GroupNode<T>[];
  /** Targets whose group is exactly this path. */
  items: T[];
  /** Number of targets in this node and all child groups. */
  total: number;
}

/** "a / b//c " -> ["a", "b", "c"]: blank levels are dropped. */
export const groupLevels = (group: string | null | undefined): string[] =>
  (group || "")
    .split(GROUP_SEPARATOR)
    .map(level => level.trim())
    .filter(Boolean);

/**
 * Builds the group tree. Targets without a group are returned apart, so the
 * caller can list them last as before.
 */
export const buildGroupTree = <T>(
  targets: T[],
  groupOf: (target: T) => string | null | undefined,
): { roots: GroupNode<T>[]; ungrouped: T[] } => {
  const roots: GroupNode<T>[] = [];
  const ungrouped: T[] = [];
  const byPath = new Map<string, GroupNode<T>>();

  const nodeFor = (levels: string[]): GroupNode<T> => {
    const path = levels.join(GROUP_SEPARATOR);
    const existing = byPath.get(path);
    if (existing) return existing;
    const node: GroupNode<T> = { path, label: levels[levels.length - 1], depth: levels.length - 1, children: [], items: [], total: 0 };
    byPath.set(path, node);
    if (levels.length === 1) roots.push(node);
    else nodeFor(levels.slice(0, -1)).children.push(node);
    return node;
  };

  for (const target of targets) {
    const levels = groupLevels(groupOf(target));
    if (levels.length === 0) {
      ungrouped.push(target);
      continue;
    }
    nodeFor(levels).items.push(target);
    for (let i = 1; i <= levels.length; i++) byPath.get(levels.slice(0, i).join(GROUP_SEPARATOR))!.total++;
  }

  const sort = (nodes: GroupNode<T>[]) => {
    nodes.sort((a, b) => a.label.localeCompare(b.label));
    for (const n of nodes) sort(n.children);
  };
  sort(roots);
  return { roots, ungrouped };
};

/** All targets of a node and its child groups. */
export const groupTargets = <T>(node: GroupNode<T>): T[] => [
  ...node.items,
  ...node.children.flatMap(child => groupTargets(child)),
];

/** Paths of all nodes, parents first. */
export const groupPaths = <T>(nodes: GroupNode<T>[]): string[] =>
  nodes.flatMap(node => [node.path, ...groupPaths(node.children)]);
