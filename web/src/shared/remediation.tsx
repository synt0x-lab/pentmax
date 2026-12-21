// Remediation status of findings, shared by both
// applications: labels, the change form and the messages for refused
// changes. Only generic code, no API-surface types.
import { useId, useState, type SyntheticEvent } from "react";
import type { Problem } from "./problem";
import { inputClass, labelClass, primaryButton, secondaryButton } from "./ui";

/** The maximum length of a remediation note (characters). */
const maxRemediationNote = 10000;

const statusLabels: Record<string, string> = {
  open: "Open",
  fix_reported: "Fix reported",
  retest_pending: "Retest pending",
  resolved: "Resolved",
  not_resolved: "Not resolved",
  risk_accepted: "Risk accepted",
};

export function remediationLabel(status: string): string {
  return statusLabels[status] ?? status;
}

const statusClasses: Record<string, string> = {
  open: "bg-slate-100 text-slate-800",
  fix_reported: "bg-blue-100 text-blue-900",
  retest_pending: "bg-amber-100 text-amber-900",
  resolved: "bg-green-100 text-green-900",
  not_resolved: "bg-red-100 text-red-900",
  risk_accepted: "bg-purple-100 text-purple-900",
};

export function RemediationBadge({ status }: { readonly status: string }) {
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${statusClasses[status] ?? statusClasses["open"] ?? ""}`}>
      {remediationLabel(status)}
    </span>
  );
}

export function severityLabel(severity: string): string {
  return severity === "" ? "" : severity.charAt(0).toUpperCase() + severity.slice(1);
}

/** Whether a change to status needs a note (from the current status). */
function noteRequired(status: string, current: string): boolean {
  return status === "risk_accepted" || status === current;
}

interface RemediationInput {
  readonly status: string;
  readonly note: string;
}

/**
 * The change form: one of the statuses the surface may set and a plain-text
 * note. onSubmit resolves true when the change was stored.
 */
export function RemediationForm({
  current,
  statuses,
  hint,
  onSubmit,
}: {
  readonly current: string;
  readonly statuses: readonly string[];
  readonly hint: string;
  readonly onSubmit: (input: RemediationInput) => Promise<boolean>;
}) {
  const id = useId();
  const first = statuses.find((s) => s !== current) ?? statuses[0] ?? "";
  const [status, setStatus] = useState(first);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const required = noteRequired(status, current);

  async function submit(e: SyntheticEvent) {
    e.preventDefault();
    setBusy(true);
    const ok = await onSubmit({ status, note });
    setBusy(false);
    if (ok) {
      setNote("");
    }
  }

  return (
    <form className="space-y-3" onSubmit={(e) => void submit(e)} aria-label="Change the remediation status">
      <fieldset>
        <legend className={labelClass}>New status</legend>
        <div className="mt-1 flex flex-wrap gap-4 text-sm">
          {statuses.map((s) => (
            <label key={s} className="flex items-center gap-2">
              <input
                type="radio"
                name={`${id}-status`}
                value={s}
                checked={status === s}
                onChange={() => {
                  setStatus(s);
                }}
              />
              {remediationLabel(s)}
            </label>
          ))}
        </div>
      </fieldset>
      <label className={labelClass}>
        Note{required ? "" : " (optional)"}
        <textarea
          className={`${inputClass} min-h-24`}
          value={note}
          maxLength={maxRemediationNote}
          required={required}
          onChange={(e) => {
            setNote(e.target.value);
          }}
        />
      </label>
      <p className="text-xs text-ink-muted">{hint}</p>
      <div className="flex gap-2">
        <button type="submit" className={primaryButton} disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        {note !== "" && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setNote("");
            }}
          >
            Clear the note
          </button>
        )}
      </div>
    </form>
  );
}

const reasonTexts: Record<string, string> = {
  required: "is required",
  invalid: "is not valid",
  too_long: `is longer than ${String(maxRemediationNote)} characters`,
  not_allowed: "cannot be set here",
};

/** Message for a refused remediation change. */
export function remediationErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field": {
      const field = p.field ?? p.fields?.[0]?.field ?? "";
      const reason = p.reason ?? p.fields?.[0]?.reason ?? "";
      const name = field === "note" ? "The note" : field === "status" ? "The status" : "A field";
      return `${name} ${reasonTexts[reason] ?? "is not valid"}.`;
    }
    case "version_mismatch":
      return "The status was changed in the meantime. It was reloaded; please check it and try again.";
    case "engagement_state":
      return "The engagement is closed; the remediation status no longer changes.";
    case "finding_not_published":
      return "No published report contains this finding yet, so the status cannot be changed.";
    case "too_many_records":
      return "The history of this finding has the maximum number of entries.";
    case "retest_pending":
      return "The finding is being retested. Its status changes when the retest is completed.";
    case "rate_limited":
      return "Too many changes in a short time. Wait a moment and try again.";
    case undefined:
    default:
      if (p.status === 404) {
        return "The finding is no longer available.";
      }
      return "The change could not be saved. Please try again later.";
  }
}
