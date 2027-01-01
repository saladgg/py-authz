"use client";

import { Menu } from "lucide-react";
import { useState } from "react";

import { BrandMark } from "@/components/app/brand";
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
        render={<Button variant="ghost" size="icon" className="-ml-2 md:hidden" aria-label="Open navigation" />}
      >
        <Menu className="size-5" />
      </SheetTrigger>
      <SheetContent side="left" className="w-72 gap-0 bg-sidebar p-0">
        <SheetHeader className="h-14 flex-row items-center gap-2.5 border-b px-4 py-0">
          <BrandMark />
          <SheetTitle className="text-sm font-semibold">py-authz control panel</SheetTitle>
        </SheetHeader>
        <NavSidebar systemRole={systemRole} onNavigate={() => setOpen(false)} />
      </SheetContent>
    </Sheet>
  );
}
