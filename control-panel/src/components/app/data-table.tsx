import { Inbox } from "lucide-react";
import type { ReactNode } from "react";

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

export interface DataTableColumn<T> {
  header: string;
  cell: (row: T) => ReactNode;
  className?: string;
  /** Holds the row's buttons: the header is only for screen readers. */
  actions?: boolean;
}

interface DataTableProps<T> {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  emptyMessage?: string;
  /** What to do about it being empty. */
  emptyAction?: ReactNode;
  emptyIcon?: React.ComponentType<{ className?: string }>;
}

/**
 * Shared read-mostly table — every list screen in this app (Tenants,
 * Service Accounts, Audit Log, ...) renders through this instead of a
 * one-off `<table>` per screen (see the architecture doc's "shared
 * <DataTable>" component, CP-11). Deliberately not built on
 * @tanstack/react-table — nothing here needs client-side sort/filter/
 * pagination beyond what each screen's own server-side query params
 * already provide, so a generic typed wrapper over shadcn's `<Table>`
 * primitives is enough.
 *
 * Below `sm` each row becomes a block of label/value lines, so nothing is
 * off-screen. That takes `display: block`, which drops the elements' table
 * semantics in some browsers, hence the explicit roles.
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  emptyMessage,
  emptyAction,
  emptyIcon: EmptyIcon = Inbox,
}: DataTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div className="flex flex-col items-center gap-3 rounded-lg border border-dashed px-4 py-10 text-center">
        <EmptyIcon className="size-6 text-muted-foreground" />
        <p className="max-w-[50ch] text-sm text-muted-foreground">{emptyMessage ?? "Nothing to show."}</p>
        {emptyAction}
      </div>
    );
  }
  return (
    <div className="overflow-hidden rounded-lg border bg-card">
      <Table role="table" className="max-sm:block">
        <TableHeader role="rowgroup" className="bg-muted/60 max-sm:sr-only">
          <TableRow role="row" className="hover:bg-transparent">
            {columns.map((column) => (
              <TableHead key={column.header} role="columnheader" className={column.className}>
                {column.actions ? <span className="sr-only">{column.header}</span> : column.header}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody role="rowgroup" className="max-sm:block">
          {rows.map((row) => (
            <TableRow key={rowKey(row)} role="row" className="max-sm:block max-sm:py-2">
              {columns.map((column) => (
                <TableCell
                  key={column.header}
                  role="cell"
                  className={cn(
                    "max-sm:flex max-sm:items-start max-sm:justify-between max-sm:gap-4 max-sm:py-1.5 max-sm:text-right max-sm:whitespace-normal",
                    column.actions && "text-right max-sm:justify-end",
                    column.className,
                  )}
                >
                  {column.actions ? null : (
                    <span aria-hidden className="shrink-0 text-muted-foreground sm:hidden">
                      {column.header}
                    </span>
                  )}
                  <div className="min-w-0 max-sm:wrap-anywhere">{column.cell(row)}</div>
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
