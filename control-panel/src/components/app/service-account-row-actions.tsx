"use client";

import { useState } from "react";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { SecretRevealOnce } from "@/components/app/secret-reveal-once";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { revokeServiceAccount, rotateServiceAccount } from "@/lib/actions";

export function ServiceAccountRowActions({ id, name, revoked }: { id: string; name: string; revoked: boolean }) {
  const [newSecret, setNewSecret] = useState<string | null>(null);

  async function handleRotate() {
    const result = await rotateServiceAccount(id);
    if (result.success) setNewSecret(result.data.secret);
    return result;
  }

  // Both would be refused; the Status column says why there's nothing here.
  if (revoked) return null;

  return (
    <div className="flex justify-end gap-2">
      <ConfirmDialog
        triggerElement={<Button variant="outline" size="sm" />}
        triggerLabel="Rotate secret"
        title={`Rotate the secret of "${name}"?`}
        description="You get a new secret, and the current one stops working immediately. Anything still using it is locked out until you update it."
        confirmLabel="Rotate secret"
        onConfirm={handleRotate}
        successMessage="Secret rotated."
      />
      <ConfirmDialog
        triggerElement={<Button variant="destructive-outline" size="sm" />}
        triggerLabel="Revoke"
        title={`Revoke "${name}"?`}
        description="Its secret is invalidated immediately — this cannot be undone."
        confirmLabel="Revoke"
        destructive
        onConfirm={() => revokeServiceAccount(id)}
        successMessage="Service account revoked."
      />

      <Dialog open={newSecret !== null} onOpenChange={(open) => !open && setNewSecret(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Secret rotated for &quot;{name}&quot;</DialogTitle>
          </DialogHeader>
          {newSecret ? <SecretRevealOnce secret={newSecret} /> : null}
          <DialogFooter>
            <Button onClick={() => setNewSecret(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
