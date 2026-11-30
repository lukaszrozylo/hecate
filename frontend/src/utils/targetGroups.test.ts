import { describe, expect, it } from "vitest";
import { buildGroupTree, groupLevels, groupPaths, groupTargets } from "./targetGroups";

type T = { id: string; group?: string | null };
const tree = (targets: T[]) => buildGroupTree(targets, t => t.group);

describe("groupLevels", () => {
  it("splits at / and drops blank levels", () => {
    expect(groupLevels("prod/shop")).toEqual(["prod", "shop"]);
    expect(groupLevels(" prod / /shop/ ")).toEqual(["prod", "shop"]);
    expect(groupLevels("flat")).toEqual(["flat"]);
    expect(groupLevels("")).toEqual([]);
    expect(groupLevels(null)).toEqual([]);
    expect(groupLevels(" / ")).toEqual([]);
  });
});

describe("buildGroupTree", () => {
  it("nests cluster > namespace and counts all targets of a node", () => {
    const { roots, ungrouped } = tree([
      { id: "a", group: "prod/shop" },
      { id: "b", group: "prod/shop" },
      { id: "c", group: "prod/billing" },
      { id: "d", group: "dev/shop" },
      { id: "e", group: "prod" },
      { id: "f" },
    ]);
    expect(roots.map(r => r.path)).toEqual(["dev", "prod"]);
    const prod = roots[1];
    expect(prod.total).toBe(4);
    expect(prod.depth).toBe(0);
    expect(prod.items.map(t => t.id)).toEqual(["e"]);
    expect(prod.children.map(c => [c.path, c.label, c.depth, c.total])).toEqual([
      ["prod/billing", "billing", 1, 1],
      ["prod/shop", "shop", 1, 2],
    ]);
    expect(groupTargets(prod).map(t => t.id).sort()).toEqual(["a", "b", "c", "e"]);
    expect(ungrouped.map(t => t.id)).toEqual(["f"]);
  });

  it("treats blank levels like missing ones", () => {
    const { roots, ungrouped } = tree([
      { id: "a", group: "prod//shop" },
      { id: "b", group: "prod/shop/" },
      { id: "c", group: "  " },
    ]);
    expect(groupPaths(roots)).toEqual(["prod", "prod/shop"]);
    expect(roots[0].children[0].items.map(t => t.id)).toEqual(["a", "b"]);
    expect(ungrouped.map(t => t.id)).toEqual(["c"]);
  });

  it("keeps flat groups as one level", () => {
    const { roots } = tree([{ id: "a", group: "Web" }, { id: "b", group: "API" }]);
    expect(roots.map(r => [r.path, r.children.length, r.total])).toEqual([["API", 0, 1], ["Web", 0, 1]]);
  });

  it("lists paths parents first", () => {
    const { roots } = tree([{ id: "a", group: "a/b/c" }, { id: "b", group: "a/d" }]);
    expect(groupPaths(roots)).toEqual(["a", "a/b", "a/b/c", "a/d"]);
  });
});
