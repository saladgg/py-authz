import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

/**
 * Inline failure for a section of a page (DX3-14). `forbidden` replaces
 * the message on a 403 with a hint about the role that's needed.
 */
export function LoadError({
  title,
  result,
  forbidden,
  notFound,
}: {
  title: string;
  result: { status: number; error: string };
  forbidden?: string;
  notFound?: string;
}) {
  const message =
    result.status === 403 && forbidden
      ? forbidden
      : result.status === 404 && notFound
        ? notFound
        : result.error;
  return (
    <Alert variant="destructive">
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  );
}
