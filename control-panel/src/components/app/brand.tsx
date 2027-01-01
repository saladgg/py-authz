import { ShieldCheck } from "lucide-react";

import { cn } from "@/lib/utils";

/** The product's mark: also the favicon and Keycloak's sign-in pages. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "grid size-7 shrink-0 place-items-center rounded-md bg-primary text-primary-foreground",
        className,
      )}
    >
      <ShieldCheck className="size-[62%]" />
    </span>
  );
}
