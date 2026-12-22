"use client";

import { LogOut } from "lucide-react";
import { useRef } from "react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { ROLE_LABELS } from "@/lib/rbac";
import type { Principal } from "@/lib/types";

export function UserMenu({ principal }: { principal: Principal }) {
  // Sign-out is a same-origin POST (SEC3-12), so it's a form submit
  // rather than a link.
  const logoutForm = useRef<HTMLFormElement>(null);

  return (
    <>
      <form ref={logoutForm} action="/api/auth/logout" method="post" hidden />
      <DropdownMenu>
        <DropdownMenuTrigger
          render={<Button variant="outline" size="sm" className="max-w-72 min-w-0 shrink" />}
        >
          <span className="truncate">{principal.email ?? principal.id}</span>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuLabel>
            <div className="font-normal text-muted-foreground">Signed in as</div>
            {principal.email ? <div className="truncate">{principal.email}</div> : null}
            <div className="font-mono text-xs font-normal break-all text-muted-foreground">
              {principal.id}
            </div>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuItem disabled>
            System role: {principal.system_role ? ROLE_LABELS[principal.system_role] : "none"}
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => logoutForm.current?.requestSubmit()}>
            <LogOut className="size-4" />
            Sign out
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </>
  );
}
