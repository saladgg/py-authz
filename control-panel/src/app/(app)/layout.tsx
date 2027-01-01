import type { ReactNode } from "react";

import { BrandMark } from "@/components/app/brand";
import { MobileNav } from "@/components/app/mobile-nav";
import { NavSidebar } from "@/components/app/nav-sidebar";
import { UserMenu } from "@/components/app/user-menu";
import { apiFetch, requireSession } from "@/lib/api";
import { load } from "@/lib/load";
import type { Principal } from "@/lib/types";

/**
 * The real, load-bearing auth check for every screen under this route
 * group (`proxy.ts` only does an optimistic cookie-presence check —
 * see its own comment). `requireSession()` redirects to `/login` if
 * there's no valid/refreshable session; `GET /auth/me` both confirms the
 * session is actually accepted by the control-plane API (not just
 * well-formed) and gives us the operator's system role to gate nav with.
 *
 * DX3-13: a 401 from `/auth/me` (token revoked or rejected) sends the
 * browser to sign in again via `load()`. Any other failure is thrown to
 * `app/error.tsx`, which offers retry and sign-out — this layout's own
 * `(app)/error.tsx` can't catch errors from the layout itself.
 */
export default async function AppLayout({ children }: { children: ReactNode }) {
  const session = await requireSession();
  const me = await load(apiFetch<Principal>("/api/v1/auth/me", { session }));
  if (!me.ok) throw new Error(`GET /auth/me failed (${me.status})`);
  const principal = me.data;

  return (
    <div className="flex min-h-screen">
      <a
        href="#main"
        className="fixed top-2 left-2 z-50 -translate-y-16 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground focus:translate-y-0"
      >
        Skip to content
      </a>
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r bg-sidebar md:flex">
        <div className="flex h-14 shrink-0 items-center gap-2.5 px-4 text-sm font-semibold">
          <BrandMark />
          py-authz control panel
        </div>
        <NavSidebar systemRole={principal.system_role} />
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b bg-background px-4 md:px-6">
          <div className="flex min-w-0 items-center gap-1 md:hidden">
            <MobileNav systemRole={principal.system_role} />
            <span className="truncate text-sm font-semibold">py-authz control panel</span>
          </div>
          <div className="ml-auto flex min-w-0">
            <UserMenu principal={principal} />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="flex-1 overflow-x-clip p-4 outline-none md:p-8">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
