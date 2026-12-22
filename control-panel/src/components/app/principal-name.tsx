/** Who did something: their email when known, with the exact ID on hover. */
export function PrincipalName({
  id,
  emails,
}: {
  id: string | null;
  emails: Map<string, string>;
}) {
  if (!id) return "—";
  return <span title={id}>{emails.get(id) ?? id}</span>;
}
