import { describe, expect, it } from "vitest";

import {
  groupActions,
  groupSummary,
  MAX_TEMPLATE_BYTES,
  readTemplateFile,
  sortCreated,
  splitGroups,
} from "./onboarding";
import type { OnboardingAction } from "./types";

const action = (kind: string, target: string, status: "create" | "exists"): OnboardingAction => ({
  kind,
  target,
  status,
  detail: "",
});

describe("groupActions", () => {
  it("groups by kind in execution order and counts creates", () => {
    const groups = groupActions([
      action("tenant", "acme", "exists"),
      action("relationship", "a", "create"),
      action("brand_new_kind", "x", "create"),
      action("relationship", "b", "exists"),
    ]);
    expect(groups.map((g) => [g.label, g.creates, g.actions.length])).toEqual([
      ["Tenant", 0, 1],
      ["OpenFGA relationships", 1, 2],
      ["brand_new_kind", 1, 1],
    ]);
  });
});

describe("splitGroups and groupSummary", () => {
  it("separates what changes from what is already in place", () => {
    const { changing, unchanged } = splitGroups(
      groupActions([
        action("tenant", "acme", "exists"),
        action("keycloak_user", "a", "create"),
        action("keycloak_user", "b", "exists"),
        action("relationship", "r", "create"),
        action("check", "c", "create"),
      ]),
    );
    expect(changing.map(groupSummary)).toEqual(["1 new, 1 already there", "1 new", "1 to verify"]);
    expect(unchanged.map((g) => g.kind)).toEqual(["tenant"]);
  });
});

describe("sortCreated", () => {
  it("restores execution order", () => {
    const created = { operator_role: 1, tenant: 1, keycloak_user: 2 };
    expect(sortCreated(created).map(([kind]) => kind)).toEqual(["tenant", "keycloak_user", "operator_role"]);
  });
});

describe("readTemplateFile", () => {
  it("reads UTF-8 text", async () => {
    expect(await readTemplateFile(new Blob(["tenant: Zoë"]))).toEqual({ ok: true, text: "tenant: Zoë" });
  });

  it("refuses binary and oversized files", async () => {
    expect((await readTemplateFile(new Blob([new Uint8Array([0xff, 0xfe, 0x00])]))).ok).toBe(false);
    expect((await readTemplateFile(new Blob(["a".repeat(MAX_TEMPLATE_BYTES + 1)]))).ok).toBe(false);
  });
});
