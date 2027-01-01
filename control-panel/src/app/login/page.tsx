import { LogIn } from "lucide-react";
import type { Metadata } from "next";

import { BrandMark } from "@/components/app/brand";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AnchorButton } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export const metadata: Metadata = { title: "Sign in" };

const ERROR_MESSAGES: Record<string, string> = {
  state_mismatch: "Login session expired or was tampered with — please try again.",
  missing_callback_params: "The identity provider didn't return the expected response — please try again.",
  session_expired: "Your session expired — sign in again to continue.",
  token_exchange_failed: "Couldn't complete sign-in with the identity provider — please try again.",
};

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const { error } = await searchParams;
  const message = error
    ? (ERROR_MESSAGES[error] ?? `Sign-in failed (${error}) — please try again.`)
    : null;

  return (
    <main className="flex flex-1 items-center justify-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="justify-items-center text-center">
          <BrandMark className="mb-2 size-11 rounded-xl" />
          <CardTitle level="h1" className="text-lg">py-authz control panel</CardTitle>
          <CardDescription>Sign in with your operator identity to continue.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {message ? (
            <Alert variant="destructive">
              <AlertTitle>{error === "session_expired" ? "Signed out" : "Couldn\u2019t sign in"}</AlertTitle>
              <AlertDescription>{message}</AlertDescription>
            </Alert>
          ) : null}
          {/* Not a <Link>: prefetching this would start a sign-in. */}
          <AnchorButton href="/api/auth/login" size="lg">
            <LogIn />
            Sign in
          </AnchorButton>
        </CardContent>
      </Card>
    </main>
  );
}
