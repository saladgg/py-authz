"use client";

import {
  Building2,
  FileUp,
  Gauge,
  KeyRound,
  LayoutDashboard,
  Network,
  Rocket,
  ScrollText,
  Shapes,
  Users,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { roleSatisfies } from "@/lib/rbac";
import type { Role } from "@/lib/types";
import { cn } from "@/lib/utils";

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  /** Nav visibility only — every route re-checks the real permission
   * server-side regardless (see `lib/api.ts`'s `apiFetch`, which always
   * hits the control-plane API). Omitted for screens whose access
   * depends on a *tenant*-scoped role `GET /auth/me` doesn't report. */
  requiredSystemRole?: Role;
}

const NAV_GROUPS: { label?: string; items: NavItem[] }[] = [
  { items: [{ href: "/dashboard", label: "Dashboard", icon: LayoutDashboard }] },
  {
    label: "Manage",
    items: [
      { href: "/tenants", label: "Tenants", icon: Building2 },
      { href: "/onboarding", label: "Onboarding", icon: FileUp, requiredSystemRole: "operator" },
      { href: "/explorer", label: "Relationship Explorer", icon: Network },
    ],
  },
  {
    label: "Model",
    items: [
      { href: "/models", label: "Authorization Models", icon: Shapes },
      { href: "/migrations", label: "Migrations", icon: Rocket, requiredSystemRole: "auditor" },
    ],
  },
  {
    label: "Access to this panel",
    items: [
      { href: "/operators", label: "Operators & Roles", icon: Users, requiredSystemRole: "auditor" },
      { href: "/service-accounts", label: "Service Accounts", icon: KeyRound, requiredSystemRole: "auditor" },
    ],
  },
  {
    label: "Monitoring",
    items: [
      { href: "/audit", label: "Audit Log", icon: ScrollText },
      { href: "/cache", label: "Cache & Performance", icon: Gauge, requiredSystemRole: "auditor" },
    ],
  },
];

export function NavSidebar({
  systemRole,
  onNavigate,
}: {
  systemRole: Role | null;
  /** Called after a link is clicked (the mobile sheet closes itself). */
  onNavigate?: () => void;
}) {
  const pathname = usePathname();

  return (
    <nav aria-label="Main" className="flex flex-col gap-4 overflow-y-auto p-3">
      {NAV_GROUPS.map(({ label, items }) => {
        const visible = items.filter(
          (item) => !item.requiredSystemRole || roleSatisfies(systemRole, item.requiredSystemRole),
        );
        if (visible.length === 0) return null;
        return (
          <div key={label ?? "top"}>
            {label ? (
              <p aria-hidden className="px-3 pb-1 text-xs text-muted-foreground">
                {label}
              </p>
            ) : null}
            <ul aria-label={label} className="flex flex-col gap-0.5">
              {visible.map((item) => {
                const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
                const Icon = item.icon;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      aria-current={active ? "page" : undefined}
                      onClick={onNavigate}
                      className={cn(
                        "flex min-h-9 items-center gap-2.5 rounded-md px-3 text-sm font-medium transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 pointer-coarse:min-h-11",
                        active
                          ? "bg-sidebar-accent text-sidebar-accent-foreground"
                          : "text-sidebar-foreground hover:bg-sidebar-accent/50 hover:text-foreground",
                      )}
                    >
                      <Icon className="size-4 shrink-0" />
                      {item.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}
