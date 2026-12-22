import type { OnboardingAction } from "./types";

/** The API's own limit on a template (`MAX_TEMPLATE_CHARS`). */
export const MAX_TEMPLATE_BYTES = 512 * 1024;

const LABELS: Record<string, string> = {
  tenant: "Tenant",
  keycloak_role: "Keycloak roles",
  keycloak_group: "Keycloak groups",
  keycloak_group_role: "Roles given to groups",
  keycloak_user: "Users",
  keycloak_membership: "Group memberships",
  keycloak_user_role: "Roles given to users",
  relationship: "OpenFGA relationships",
  check: "Access checks",
  operator_role: "Control-plane roles",
};

export const actionLabel = (kind: string) => LABELS[kind] ?? kind;

/** Counts by kind, in execution order (JSON storage doesn't keep it). */
export function sortCreated(created: Record<string, number>): [string, number][] {
  const order = Object.keys(LABELS);
  return Object.entries(created).sort(([a], [b]) => order.indexOf(a) - order.indexOf(b));
}

export interface ActionGroup {
  kind: string;
  label: string;
  creates: number;
  actions: OnboardingAction[];
}

/** Actions by kind, in the order they'll run. */
export function groupActions(actions: OnboardingAction[]): ActionGroup[] {
  const groups = new Map<string, ActionGroup>();
  for (const action of actions) {
    const group = groups.get(action.kind) ?? {
      kind: action.kind,
      label: actionLabel(action.kind),
      creates: 0,
      actions: [],
    };
    group.actions.push(action);
    if (action.status === "create") group.creates += 1;
    groups.set(action.kind, group);
  }
  return [...groups.values()];
}

/** Kinds that will change something (or be verified), and the rest. */
export function splitGroups(groups: ActionGroup[]) {
  const changes = (g: ActionGroup) => g.creates > 0 || g.kind === "check";
  return { changing: groups.filter(changes), unchanged: groups.filter((g) => !changes(g)) };
}

export function groupSummary({ kind, creates, actions }: ActionGroup): string {
  if (kind === "check") return `${actions.length} to verify`;
  const existing = actions.length - creates;
  return `${creates} new${existing > 0 ? `, ${existing} already there` : ""}`;
}

export type TemplateFile = { ok: true; text: string } | { ok: false; error: string };

/** Read an uploaded template, refusing what can't be one before it's sent. */
export async function readTemplateFile(file: Blob): Promise<TemplateFile> {
  if (file.size > MAX_TEMPLATE_BYTES) {
    return { ok: false, error: "That file is larger than 512 KB, the limit for a template." };
  }
  try {
    const bytes = await file.arrayBuffer();
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return { ok: false, error: "That file isn't UTF-8 text. Upload a .yaml or .json template." };
  }
}
