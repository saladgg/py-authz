/** Who did something: their email or the account's name when known, with
 * the exact ID on hover. */
export function PrincipalName({
  id,
  emails,
}: {
  id: string | null;
  emails: ReadonlyMap<string, string>;
}) {
  if (!id) return "—";
  const name = emails.get(id);
  if (name) return <span title={id}>{name}</span>;
  return (
    <span title={id} className="inline-block max-w-56 truncate align-bottom font-mono text-xs">
      {id}
    </span>
  );
}
