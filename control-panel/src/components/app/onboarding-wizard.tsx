"use client";

import { Download, FileCheck, Rocket, Upload } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { DataTable } from "@/components/app/data-table";
import { JobStatusBadge, ToneBadge } from "@/components/app/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AnchorButton, Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { applyOnboarding, previewOnboarding } from "@/lib/actions";
import { getOnboardingJob } from "@/lib/client-fetch";
import {
  actionLabel,
  groupActions,
  groupSummary,
  readTemplateFile,
  sortCreated,
  splitGroups,
} from "@/lib/onboarding";
import type { OnboardingAction, OnboardingIssue, OnboardingJob, OnboardingPreview } from "@/lib/types";
import { useJob } from "@/lib/use-job";

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** Template -> preview -> apply (CP-20). The API re-validates everything
 * at each step; nothing here is a security check. */
export function OnboardingWizard() {
  const [text, setText] = useState("");
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [preview, setPreview] = useState<OnboardingPreview | null>(null);
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [job, setJob] = useState<OnboardingJob | null>(null);
  // What the user is looking at, so a slow preview of older text is dropped.
  const current = useRef("");

  function edit(next: string) {
    current.current = next;
    setText(next);
    setPreview(null);
    setJob(null);
  }

  async function handleFile(input: HTMLInputElement) {
    const chosen = input.files?.[0];
    input.value = ""; // so choosing the same file again, once edited, fires
    if (!chosen) return;
    const read = await readTemplateFile(chosen);
    if (!read.ok) {
      toast.error(read.error);
      return;
    }
    setFile({ name: chosen.name, text: read.text });
    edit(read.text);
    await handlePreview(read.text);
  }

  // A file chosen before the page became interactive fired no `onChange`.
  const takeEarlyFile = useEffectEvent(() => {
    if (fileInput.current?.files?.length) void handleFile(fileInput.current);
  });
  useEffect(() => takeEarlyFile(), []);

  async function handlePreview(template: string) {
    setPending(true);
    setJob(null);
    try {
      const result = await previewOnboarding(template);
      if (current.current !== template) return;
      if (result.success) setPreview(result.data);
      else toast.error(result.error);
    } finally {
      setPending(false);
    }
  }

  async function handleApply(planHash: string) {
    const result = await applyOnboarding({ template: text, planHash, reason: reason.trim() });
    if (result.success) {
      setJob(result.data);
      setPreview(null);
      setReason("");
    }
    return result;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>1. Template</CardTitle>
          <CardDescription>
            Start from a template that already lists this deployment&apos;s types and relations, fill
            it in, then upload or paste it.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {(["yaml", "json"] as const).map((format) => (
              <AnchorButton
                key={format}
                href={`/api/onboarding/template?format=${format}`}
                download
                variant="outline"
              >
                <Download />
                {`Download ${format.toUpperCase()}`}
              </AnchorButton>
            ))}
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="template-file">Upload a template</Label>
            {/* The browser's own control would say "No file chosen" as soon
                as `handleFile` clears it, so it's hidden behind this one. */}
            <input
              ref={fileInput}
              id="template-file"
              type="file"
              hidden
              accept=".yaml,.yml,.json"
              onChange={(e) => handleFile(e.currentTarget)}
            />
            <div className="flex min-w-0 items-center gap-3">
              <Button
                variant="outline"
                aria-describedby="template-file-name"
                onClick={() => fileInput.current?.click()}
              >
                <Upload /> Choose file
              </Button>
              <span
                id="template-file-name"
                aria-live="polite"
                className="truncate text-sm text-muted-foreground"
              >
                {file ? `${file.name}${file.text === text ? "" : " (edited)"}` : "No file chosen"}
              </span>
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="template-text">Template</Label>
            <Textarea
              id="template-text"
              className="max-h-96 min-h-48 font-mono text-xs"
              spellCheck={false}
              value={text}
              onChange={(e) => edit(e.target.value)}
            />
          </div>
          <Button onClick={() => handlePreview(text)} pending={pending} disabled={!text.trim()}>
            {pending ? null : <FileCheck />}
            {pending ? "Checking…" : "Preview"}
          </Button>
        </CardContent>
      </Card>

      {preview ? (
        <PreviewCard preview={preview} reason={reason} onReason={setReason} onApply={handleApply} />
      ) : null}
      {job ? <OnboardingJobCard key={job.id} initialJob={job} /> : null}
    </div>
  );
}

function PreviewCard({
  preview,
  reason,
  onReason,
  onApply,
}: {
  preview: OnboardingPreview;
  reason: string;
  onReason: (reason: string) => void;
  onApply: (planHash: string) => Promise<{ success: boolean; error?: string }>;
}) {
  const errors = preview.issues.filter((i) => i.severity === "error").length;
  const creates = preview.actions.filter((a) => a.status === "create" && a.kind !== "check").length;
  const checks = preview.actions.filter((a) => a.kind === "check").length;
  const planHash = preview.plan_hash;

  return (
    <Card>
      <CardHeader>
        <CardTitle>2. Preview</CardTitle>
        <CardDescription>Nothing has been written yet.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {preview.valid ? (
          <Alert variant="success">
            <AlertTitle>
              {creates > 0
                ? `Ready to ${preview.tenant_exists ? "update" : "create"} ${preview.tenant_id}`
                : `${preview.tenant_id} already matches this template`}
            </AlertTitle>
            <AlertDescription>
              {creates > 0
                ? `${plural(creates, "change")} to make. Existing access is never removed or changed.`
                : "Nothing to change."}
              {creates === 0 && checks > 0 ? " You can still run its access checks." : null}
            </AlertDescription>
          </Alert>
        ) : (
          <Alert variant="destructive">
            <AlertTitle>{plural(errors, "problem")} to fix</AlertTitle>
            <AlertDescription>Correct the template, then preview it again.</AlertDescription>
          </Alert>
        )}

        {preview.issues.length > 0 ? <IssueTable issues={preview.issues} /> : null}
        <PlannedActions actions={preview.actions} />

        {planHash && creates + checks > 0 ? (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-56 flex-1 space-y-1.5">
              <Label htmlFor="onboarding-reason">Reason (kept in the audit log)</Label>
              <Input
                id="onboarding-reason"
                value={reason}
                maxLength={2000}
                placeholder="e.g. New customer, ticket OPS-123"
                onChange={(e) => onReason(e.target.value)}
              />
            </div>
            <ConfirmDialog
              triggerElement={<Button disabled={!reason.trim()} />}
              triggerLabel={
                <>
                  {creates > 0 ? <Rocket /> : <FileCheck />}
                  {creates > 0 ? "Apply" : "Run checks"}
                </>
              }
              title={
                creates > 0
                  ? `${preview.tenant_exists ? "Update" : "Create"} ${preview.tenant_id}?`
                  : `Check ${preview.tenant_id}?`
              }
              description={
                creates > 0
                  ? `This makes ${plural(creates, "change")}. If any step or access check fails, everything it did is undone.`
                  : `This verifies ${plural(checks, "access check")} and changes nothing.`
              }
              confirmLabel={creates > 0 ? "Apply" : "Run checks"}
              successMessage={creates > 0 ? "Onboarding started." : "Checks started."}
              onConfirm={() => onApply(planHash)}
            />
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** One row per kind of change; what's already in place shares a last row. */
function PlannedActions({ actions }: { actions: OnboardingAction[] }) {
  const { changing, unchanged } = splitGroups(groupActions(actions));
  if (actions.length === 0) return null;
  return (
    <div className="divide-y rounded-lg border text-sm">
      {changing.map((group) => (
        <details key={group.kind} className="px-3 py-2">
          <summary className="cursor-pointer rounded-sm font-medium outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
            {group.label}{" "}
            <span className="font-normal text-muted-foreground">{groupSummary(group)}</span>
          </summary>
          <ActionList actions={group.actions} />
        </details>
      ))}
      {unchanged.length > 0 ? (
        <details className="px-3 py-2">
          <summary className="cursor-pointer rounded-sm font-medium outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
            Already in place{" "}
            <span className="font-normal text-muted-foreground">
              {unchanged.map((g) => `${g.label} (${g.actions.length})`).join(", ")}
            </span>
          </summary>
          <ActionList actions={unchanged.flatMap((g) => g.actions)} />
        </details>
      ) : null}
    </div>
  );
}

function ActionList({ actions }: { actions: OnboardingAction[] }) {
  return (
    <ul className="mt-2 space-y-1">
      {actions.map((action) => (
        <li key={`${action.kind} ${action.target}`} className="flex flex-wrap items-center gap-2">
          {action.kind === "check" ? null : (
            <ToneBadge
              label={action.status === "create" ? "New" : "Exists"}
              tone={action.status === "create" ? "success" : "neutral"}
            />
          )}
          <code className="text-xs break-all">{action.target}</code>
          {action.detail ? (
            <span className="text-xs text-muted-foreground">{action.detail}</span>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

function IssueTable({ issues }: { issues: OnboardingIssue[] }) {
  const rows = issues.map((issue, index) => ({ ...issue, index }));
  return (
    <DataTable
      columns={[
        {
          header: "Severity",
          cell: (i) => (
            <ToneBadge
              label={i.severity === "error" ? "Error" : "Warning"}
              tone={i.severity === "error" ? "danger" : "warning"}
            />
          ),
        },
        { header: "Line", cell: (i) => i.line ?? "—" },
        { header: "Field", cell: (i) => <code className="text-xs">{i.path || "—"}</code> },
        { header: "Problem", className: "sm:whitespace-normal", cell: (i) => i.message },
      ]}
      rows={rows}
      rowKey={(i) => String(i.index)}
    />
  );
}

/** The parts of an onboarding job's `result` this screen shows. */
interface OnboardingResult {
  tenant_id?: string;
  created?: Record<string, number>;
  checks_passed?: number;
  warnings?: string[];
  failed?: Record<string, string>;
  error?: string;
  rolled_back?: number;
  rollback_failed?: string[];
}

function OnboardingJobCard({ initialJob }: { initialJob: OnboardingJob }) {
  const router = useRouter();
  const { job, gaveUp, finished } = useJob(initialJob, getOnboardingJob);
  const result = (job.result ?? {}) as OnboardingResult;

  useEffect(() => {
    if (finished) router.refresh(); // the "Recent onboardings" table below
  }, [finished, router]);

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-center justify-between">
        <CardTitle>3. Result</CardTitle>
        <JobStatusBadge status={job.status} />
      </CardHeader>
      <CardContent className="space-y-3 text-sm" aria-live="polite">
        {!finished ? (
          <p className="text-muted-foreground">
            {gaveUp
              ? "Still running after 10 minutes, so this page stopped checking. Refresh to look again."
              : "Working…"}
          </p>
        ) : null}

        {job.status === "succeeded" && result.tenant_id ? (
          <>
            <p>
              <Link
                className="font-medium underline underline-offset-3"
                href={`/tenants/${encodeURIComponent(result.tenant_id)}`}
              >
                {result.tenant_id}
              </Link>{" "}
              is ready. {plural(result.checks_passed ?? 0, "access check")} passed.
            </p>
            <ul className="text-muted-foreground">
              {sortCreated(result.created ?? {}).map(([kind, count]) => (
                <li key={kind}>
                  {actionLabel(kind)}: {count}
                </li>
              ))}
            </ul>
          </>
        ) : null}

        {result.error ? (
          <Alert variant="destructive">
            <AlertTitle>Nothing was kept</AlertTitle>
            <AlertDescription>
              {Object.entries(result.failed ?? {}).map(([step, message]) => (
                <p key={step}>
                  {step}: {message}
                </p>
              ))}
              <p>{plural(result.rolled_back ?? 0, "completed step")} undone.</p>
            </AlertDescription>
          </Alert>
        ) : null}
        <Notes title="Needs cleaning up by hand" items={result.rollback_failed} />
        <Notes title="Worth knowing" items={result.warnings} />
      </CardContent>
    </Card>
  );
}

function Notes({ title, items }: { title: string; items?: string[] }) {
  if (!items?.length) return null;
  return (
    <div>
      <p className="font-medium">{title}</p>
      <ul className="list-disc pl-5 text-muted-foreground">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}
