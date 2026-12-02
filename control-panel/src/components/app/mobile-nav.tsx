"use client";

import { Menu } from "lucide-react";
import { useState } from "react";

import { NavSidebar } from "@/components/app/nav-sidebar";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import type { Role } from "@/lib/types";

/** Navigation below the `md` breakpoint, where the sidebar is hidden (DX3-15). */
export function MobileNav({ systemRole }: { systemRole: Role | null }) {
  const [open, setOpen] = useState(false);
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger
        render={<Button variant="ghost" size="icon" className="md:hidden" aria-label="Open navigation" />}
      >
        <Menu className="size-5" />
      </SheetTrigger>
      <SheetContent side="left" className="w-64 p-0">
        <SheetHeader className="border-b">
          <SheetTitle className="text-sm">py-authz control panel</SheetTitle>
        </SheetHeader>
        <NavSidebar systemRole={systemRole} onNavigate={() => setOpen(false)} />
      </SheetContent>
    </Sheet>
  );
}
