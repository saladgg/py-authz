import { ChevronLeft, ChevronRight } from "lucide-react";

import { Button, LinkButton } from "@/components/ui/button";

/**
 * Offset pagination links (DX3-14). With a server `total` it shows
 * "51–100 of 1,234" and knows where the last page is; without one it
 * falls back to "a short page means the end".
 */
export function Pagination({
  basePath,
  params = {},
  offset,
  pageSize,
  shown,
  total,
}: {
  basePath: string;
  params?: Record<string, string | undefined>;
  offset: number;
  pageSize: number;
  shown: number;
  total: number | null;
}) {
  const hasPrevious = offset > 0;
  const hasNext = total != null ? offset + shown < total : shown >= pageSize;
  if (!hasPrevious && !hasNext) return null;

  const href = (nextOffset: number) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value && key !== "offset") query.set(key, value);
    }
    if (nextOffset > 0) query.set("offset", String(nextOffset));
    const qs = query.toString();
    return qs ? `${basePath}?${qs}` : basePath;
  };
  const range = shown > 0 ? `${offset + 1}–${offset + shown}` : "0";

  return (
    <nav aria-label="Pagination" className="mt-4 flex items-center justify-between gap-2">
      <PageLink back href={href(Math.max(0, offset - pageSize))} enabled={hasPrevious}>
        Previous
      </PageLink>
      <p className="text-sm text-muted-foreground">
        {range}
        {total != null ? ` of ${total.toLocaleString()}` : ""}
      </p>
      <PageLink href={href(offset + pageSize)} enabled={hasNext}>
        Next
      </PageLink>
    </nav>
  );
}

/** Keyset paging (REL3-15): "Newest" and "Older" only — a cursor can't
 * step backwards, and the newest page is one click away anyway. */
export function CursorPagination({
  basePath,
  params,
  atStart,
  nextCursor,
}: {
  basePath: string;
  params: Record<string, string | undefined>;
  atStart: boolean;
  nextCursor: string | null;
}) {
  if (atStart && !nextCursor) return null;
  const href = (cursor: string | null) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value && key !== "cursor" && key !== "offset") query.set(key, value);
    }
    if (cursor) query.set("cursor", cursor);
    const qs = query.toString();
    return qs ? `${basePath}?${qs}` : basePath;
  };
  return (
    <nav aria-label="Pagination" className="mt-4 flex items-center justify-between gap-2">
      <PageLink back href={href(null)} enabled={!atStart}>
        Newest
      </PageLink>
      <PageLink href={href(nextCursor)} enabled={nextCursor !== null}>
        Older
      </PageLink>
    </nav>
  );
}

function PageLink({
  href,
  enabled,
  back = false,
  children,
}: {
  href: string;
  enabled: boolean;
  back?: boolean;
  children: string;
}) {
  const content = (
    <>
      {back ? <ChevronLeft /> : null}
      {children}
      {back ? null : <ChevronRight />}
    </>
  );
  return enabled ? (
    <LinkButton variant="outline" size="sm" href={href}>
      {content}
    </LinkButton>
  ) : (
    <Button variant="outline" size="sm" disabled>
      {content}
    </Button>
  );
}
