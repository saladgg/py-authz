import { Ban, Check, CircleDashed, LoaderCircle, TriangleAlert, X } from "lucide-react";

import { Badge } from "@/components/ui/badge";

type Tone = "success" | "warning" | "danger" | "neutral" | "info";
type Icon = React.ComponentType<{ className?: string }>;

const TONE_CLASSES: Record<Tone, string> = {
  success: "border-success/25 bg-success/10 text-success",
  warning: "border-warning/30 bg-warning/10 text-warning",
  danger: "border-destructive/25 bg-destructive/8 text-destructive",
  info: "border-info/25 bg-info/10 text-info",
  neutral: "bg-muted text-muted-foreground",
};

/** Colour is never the only sign: every badge says what it means, and the
 * ones that are a state have an icon too. */
export function ToneBadge({ label, tone, icon: Icon }: { label: string; tone: Tone; icon?: Icon }) {
  return (
    <Badge variant="outline" className={TONE_CLASSES[tone]}>
      {Icon ? <Icon /> : null}
      {label}
    </Badge>
  );
}

export function AllowedBadge({ allowed }: { allowed: boolean }) {
  return allowed ? (
    <ToneBadge label="Allowed" tone="success" icon={Check} />
  ) : (
    <ToneBadge label="Denied" tone="danger" icon={X} />
  );
}

const Spinner = ({ className }: { className?: string }) => (
  <LoaderCircle className={`animate-spin ${className ?? ""}`} />
);

const JOB_STATUSES: Record<string, { label: string; tone: Tone; icon: Icon }> = {
  succeeded: { label: "Succeeded", tone: "success", icon: Check },
  partial: { label: "Partly failed", tone: "warning", icon: TriangleAlert },
  failed: { label: "Failed", tone: "danger", icon: X },
  cancelled: { label: "Cancelled", tone: "danger", icon: Ban },
  running: { label: "Running", tone: "info", icon: Spinner },
  pending: { label: "Waiting", tone: "neutral", icon: CircleDashed },
};

export function JobStatusBadge({ status }: { status: string }) {
  return <ToneBadge {...(JOB_STATUSES[status] ?? { label: status, tone: "neutral" })} />;
}

export function RevokedBadge({ revokedAt }: { revokedAt: string | null }) {
  return revokedAt ? (
    <ToneBadge label="Revoked" tone="neutral" icon={Ban} />
  ) : (
    <ToneBadge label="Active" tone="success" icon={Check} />
  );
}

export function RoleBadge({ role }: { role: string }) {
  const tone: Tone = role === "owner" || role === "admin" ? "warning" : "neutral";
  return <ToneBadge label={role} tone={tone} />;
}
