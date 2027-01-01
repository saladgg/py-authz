"use client";

import { ChevronDown, CircleUser, LogOut, Monitor, Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { useRef } from "react";

import { RoleBadge } from "@/components/app/status-badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type { Principal } from "@/lib/types";

const THEMES = [
  { value: "system", label: "Same as device", icon: Monitor },
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
];

export function UserMenu({ principal }: { principal: Principal }) {
  // Sign-out is a same-origin POST (SEC3-12), so it's a form submit
  // rather than a link.
  const logoutForm = useRef<HTMLFormElement>(null);
  const { theme, setTheme } = useTheme();
  const name = principal.email ?? principal.id;

  return (
    <>
      <form ref={logoutForm} action="/api/auth/logout" method="post" hidden />
      <DropdownMenu>
        <DropdownMenuTrigger
          render={<Button variant="ghost" size="sm" aria-label={name} className="max-w-72 min-w-0 shrink" />}
        >
          <CircleUser className="size-5 sm:size-4" />
          <span className="truncate max-sm:hidden">{name}</span>
          <ChevronDown className="size-3.5 text-muted-foreground" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-64">
          <DropdownMenuGroup>
            <DropdownMenuLabel className="space-y-1.5">
              <div className="truncate text-sm text-foreground">{name}</div>
              <div className="flex items-center gap-2 font-normal">
                System role:{" "}
                {principal.system_role ? <RoleBadge role={principal.system_role} /> : "none"}
              </div>
              <div className="font-mono text-xs font-normal break-all">{principal.id}</div>
            </DropdownMenuLabel>
          </DropdownMenuGroup>
          <DropdownMenuSeparator />
          <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
            <DropdownMenuLabel>Appearance</DropdownMenuLabel>
            {THEMES.map(({ value, label, icon: Icon }) => (
              <DropdownMenuRadioItem key={value} value={value} closeOnClick={false}>
                <Icon className="size-4" />
                {label}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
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
