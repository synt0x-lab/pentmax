// Retest rounds of an engagement. The client requests a
// round in the portal (or the team creates one) for published findings; the
// team starts it, which moves the engagement into Retest and the findings
// into retest_pending, records a result per finding (resolved, not resolved,
// not tested) with a Markdown note and evidence, and completes the round,
// which sets the findings' statuses and moves the engagement back into
// Remediation. The client sees the results once the round is completed;
// result notes and evidence stay internal.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { RemediationBadge, severityLabel } from "../shared/remediation";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { AcknowledgeForm } from "./acknowledge";
import { api, responseDoc, type Evidence } from "./api/client";
import type { components } from "./api/schema.gen";
import { formatSize, problemOf, uploadTo } from "./files";
import { warningText } from "./lifecycle";
import { MarkdownField, MarkdownView } from "./markdown";
import { formatTime } from "./roe";

type RetestSummary = components["schemas"]["RetestSummary"];
type RetestFinding = components["schemas"]["RetestFinding"];
type RetestResult = components["schemas"]["RetestResult"];
type RetestState = components["schemas"]["RetestState"];

/** Field limits of the API (api/internal.openapi.yaml). */
const retestLimits = { findings: 200, note: 2000, resultNote: 10000, evidence: 20 } as const;

/** The engagement states in which a round can be requested or created. */
const requestableStates: ReadonlySet<string> = new Set(["delivered", "remediation", "retest"]);

const listKey = (eid: string) => ["engagements", eid, "retests"] as const;
const retestKey = (eid: string, rid: string) => ["engagements", eid, "retests", rid] as const;
const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

const retestStateLabels: Record<RetestState, string> = {
  requested: "Requested",
  in_progress: "In progress",
  completed: "Completed",
  declined: "Declined",
  cancelled: "Cancelled",
};

const retestResultLabels: Record<RetestResult, string> = {
  resolved: "Resolved",
  not_resolved: "Not resolved",
  not_tested: "Not tested",
};

const stateTone: Record<RetestState, string> = {
  requested: "bg-sky-100 text-sky-900",
  in_progress: "bg-amber-100 text-amber-900",
  completed: "bg-green-100 text-green-900",
  declined: "bg-slate-200 text-slate-800",
  cancelled: "bg-slate-200 text-slate-800",
};

function RetestStateBadge({ state }: { readonly state: RetestState }) {
  return <span className={`rounded px-2 py-0.5 text-xs font-medium ${stateTone[state]}`}>{retestStateLabels[state]}</span>;
}

/** User-facing message for a refused retest operation. */
export function retestErrorMessage(p: Problem): string {
  switch (p.code) {
    case "retest_open":
      return "A retest round is already requested or in progress. Finish it first.";
    case "too_many_records":
      return "The engagement has the maximum number of retest rounds.";
    case "retest_state":
      return "The round's state no longer allows this. The current data was loaded.";
    case "engagement_state":
      return "The engagement's state does not allow this. Retests run after delivery, from Remediation.";
    case "finding_not_published":
      return "A finding of the round is not in a published report (any more).";
    case "results_missing":
      return "Every finding of the round needs a result before the round is completed.";
    case "version_mismatch":
      return "Someone else changed this round in the meantime. The current data was loaded; check it and try again.";
    case "invalid_field":
      switch (p.reason) {
        case "required":
          return p.field === "finding_ids" ? "Choose at least one finding." : "Give a reason.";
        case "too_many":
          return `A round covers at most ${String(retestLimits.findings)} findings.`;
        case "too_long":
          return "The text is too long.";
        case "not_published":
          return "Only findings of a published report can be retested.";
        case "unknown_evidence":
          return "The note references evidence that does not exist. Upload it first or fix the number.";
        case undefined:
        default:
          return "Some of the entered values are not valid.";
      }
    case undefined:
    default:
  }
  if (p.status === 404) {
    return "The round no longer exists, or you are no longer on the engagement's team.";
  }
  return "The change could not be saved. Please try again later.";
}

type Message = { ok: boolean; text: string } | null;

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

function MessageLine({ message }: { readonly message: Message }) {
  if (message === null) {
    return null;
  }
  return message.ok ? (
    <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
      {message.text}
    </p>
  ) : (
    <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
      {message.text}
    </p>
  );
}

/** The retest rounds of an engagement; admins and its team. */
export function RetestsSection({ engagementId, engagementState }: { readonly engagementId: string; readonly engagementState: string }) {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: listKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/retests", { params: { path: { id: engagementId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return { items: responseArray(data.items), published: responseArray(data.published_findings) };
    },
  });
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [message, setMessage] = useState<Message>(null);

  if (list.isPending) {
    return <p className="text-ink-muted">Loading the retest rounds…</p>;
  }
  if (list.isError) {
    return <p role="alert">The retest rounds could not be loaded. Please try again later.</p>;
  }
  const { items, published } = list.data;
  const hasOpen = items.some((r) => r.state === "requested" || r.state === "in_progress");
  const canCreate = requestableStates.has(engagementState) && !hasOpen && published.length > 0;

  async function create(findingIds: readonly string[], note: string): Promise<boolean> {
    setMessage(null);
    let result: CallResult;
    try {
      result = await api.POST("/engagements/{id}/retests", {
        params: { path: { id: engagementId } },
        body: { finding_ids: [...findingIds], ...(note.trim() === "" ? {} : { note }) },
      });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    await queryClient.invalidateQueries({ queryKey: listKey(engagementId) });
    if (result.response.ok) {
      setMessage({ ok: true, text: "The retest round was created. Start it when the testing begins." });
      setCreating(false);
      return true;
    }
    setMessage({ ok: false, text: retestErrorMessage(toProblem(result.response, result.error)) });
    return false;
  }

  return (
    <section className="space-y-3" aria-labelledby="retests-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="retests-heading" className="font-semibold">
          Retests
        </h3>
        {canCreate && !creating && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setCreating(true);
              setMessage(null);
            }}
          >
            New retest round
          </button>
        )}
      </div>
      <p className="text-sm text-ink-muted">
        The client requests retests of published findings in the portal; you start, decline or complete them here. The client sees
        each finding's result once the round is completed; result notes and evidence stay internal.
      </p>
      <MessageLine message={message} />
      {creating && (
        <RetestForm
          published={published}
          onSubmit={create}
          onCancel={() => {
            setCreating(false);
          }}
        />
      )}
      {items.length === 0 ? (
        <p className="text-sm text-ink-muted">No retest rounds yet.</p>
      ) : (
        <ul className="divide-y divide-line rounded-md border border-line">
          {items.map((r) => (
            <li key={r.id} className="space-y-2 px-4 py-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">Round {r.number}</span>
                  <RetestStateBadge state={r.state} />
                  <span className="text-ink-muted">
                    {r.finding_count} finding{r.finding_count === 1 ? "" : "s"}
                    {r.state === "in_progress" && ` · ${String(r.result_count)} tested`}
                  </span>
                </span>
                <button
                  type="button"
                  className={secondaryButton}
                  aria-expanded={open === r.id}
                  aria-label={`${open === r.id ? "Hide" : "Show"} round ${String(r.number)}`}
                  onClick={() => {
                    setOpen(open === r.id ? null : r.id);
                  }}
                >
                  {open === r.id ? "Hide" : "Show"}
                </button>
              </div>
              <RoundMeta r={r} />
              {open === r.id && <RetestDetail engagementId={engagementId} summary={r} />}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function RoundMeta({ r }: { readonly r: RetestSummary }) {
  return (
    <div className="space-y-1 text-ink-muted">
      <p>
        Requested by {r.requested_by.display_name} ({r.requested_via === "portal" ? "client, portal" : "team"}),{" "}
        {formatTime(r.requested_at)}
        {r.started !== undefined && ` · started by ${r.started.by.display_name}, ${formatTime(r.started.at)}`}
        {r.closed !== undefined && ` · ${retestStateLabels[r.state].toLowerCase()} by ${r.closed.by.display_name}, ${formatTime(r.closed.at)}`}
      </p>
      {r.note !== "" && <p className="whitespace-pre-wrap break-words text-slate-800">{r.note}</p>}
      {r.close_reason !== "" && <p className="whitespace-pre-wrap break-words text-slate-800">Reason: {r.close_reason}</p>}
      {r.state === "cancelled" && r.close_reason === "" && <p>Withdrawn by the client.</p>}
      {r.state === "declined" && r.close_reason === "" && <p>Declined by the closure of the engagement.</p>}
    </div>
  );
}

/** Chooses published findings for a new round. */
function RetestForm({
  published,
  onSubmit,
  onCancel,
}: {
  readonly published: readonly components["schemas"]["PublishedFinding"][];
  readonly onSubmit: (findingIds: readonly string[], note: string) => Promise<boolean>;
  readonly onCancel: () => void;
}) {
  // Findings the client reported as fixed are preselected.
  const [chosen, setChosen] = useState<ReadonlySet<string>>(
    () => new Set(published.filter((f) => f.remediation_status === "fix_reported").map((f) => f.id)),
  );
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    void onSubmit([...chosen], note).finally(() => {
      setBusy(false);
    });
  }

  return (
    <form className={`${cardClass} space-y-3`} aria-label="New retest round" onSubmit={submit}>
      <fieldset className="space-y-1">
        <legend className={labelClass}>Findings to retest</legend>
        {published.map((f) => (
          <label key={f.id} className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={chosen.has(f.id)}
              disabled={f.remediation_status === "retest_pending"}
              onChange={(e) => {
                const next = new Set(chosen);
                if (e.target.checked) {
                  next.add(f.id);
                } else {
                  next.delete(f.id);
                }
                setChosen(next);
              }}
            />
            <span>
              #{f.ref} {f.title} <span className="text-ink-muted">· {severityLabel(f.severity)}</span>{" "}
              <RemediationBadge status={f.remediation_status} />
            </span>
          </label>
        ))}
      </fieldset>
      <label className={labelClass}>
        Note (optional)
        <textarea
          className={inputClass}
          rows={2}
          maxLength={retestLimits.note}
          value={note}
          onChange={(e) => {
            setNote(e.target.value);
          }}
        />
      </label>
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy || chosen.size === 0 || chosen.size > retestLimits.findings}>
          Create round
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** A reason form for declining or cancelling a round. */
function ReasonForm({
  label,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly label: string;
  readonly submitLabel: string;
  readonly onSubmit: (reason: string) => Promise<boolean>;
  readonly onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="space-y-2"
      aria-label={label}
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        void onSubmit(reason).finally(() => {
          setBusy(false);
        });
      }}
    >
      <label className={labelClass}>
        Reason (the client sees it)
        <textarea
          className={inputClass}
          rows={2}
          required
          maxLength={retestLimits.note}
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
        />
      </label>
      <div className="flex gap-2">
        <button type="submit" className={dangerButton} disabled={busy || reason.trim() === ""}>
          {submitLabel}
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Keep the round
        </button>
      </div>
    </form>
  );
}

function RetestDetail({ engagementId, summary }: { readonly engagementId: string; readonly summary: RetestSummary }) {
  const queryClient = useQueryClient();
  const rid = summary.id;
  const detail = useQuery({
    queryKey: retestKey(engagementId, rid),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/retests/{retestId}", {
        params: { path: { id: engagementId, retestId: rid } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return {
        ...data,
        findings: responseArray(data.findings).map(({ doc, ...f }): RetestFinding => (doc === undefined ? f : { ...f, doc: responseDoc(doc) })),
      };
    },
  });
  const [message, setMessage] = useState<Message>(null);
  const [closing, setClosing] = useState<"decline" | "cancel" | null>(null);
  const [warnings, setWarnings] = useState<readonly string[] | null>(null);
  const frozen = useFrozen();
  const [busy, setBusy] = useState(false);

  async function refresh() {
    // The engagement's state, the findings' statuses and the timeline change too.
    await queryClient.invalidateQueries({ queryKey: ["engagements"] });
  }

  async function perform(success: string, call: () => Promise<CallResult>, onWarnings?: (w: readonly string[]) => void): Promise<boolean> {
    setMessage(null);
    setBusy(true);
    try {
      const result = await call();
      if (result.response.ok) {
        setMessage({ ok: true, text: success });
        await refresh();
        return true;
      }
      const p = toProblem(result.response, result.error);
      if (p.code === "preconditions_unmet" && onWarnings !== undefined) {
        onWarnings(p.warnings ?? []);
        return false;
      }
      setMessage({ ok: false, text: retestErrorMessage(p) });
      await refresh();
      return false;
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (detail.isPending) {
    return <p className="text-ink-muted">Loading the round…</p>;
  }
  if (detail.isError) {
    return <p role="alert">The round could not be loaded. Please try again later.</p>;
  }
  const r = detail.data;
  const path = { id: engagementId, retestId: rid };

  function start(acknowledge?: readonly string[], reason?: string) {
    void perform(
      "The round was started: the engagement is in Retest and its findings are being retested.",
      () =>
        api.POST("/engagements/{id}/retests/{retestId}/start", {
          params: { path, ...ifMatch(r.version) },
          body: { ...(acknowledge === undefined ? {} : { acknowledge: [...acknowledge] }), ...(reason === undefined ? {} : { reason }) },
        }),
      setWarnings,
    ).then((ok) => {
      if (ok) {
        setWarnings(null);
      }
    });
  }

  return (
    <div className="space-y-3 rounded-md bg-surface-alt p-3">
      <MessageLine message={message} />
      {r.state === "requested" && !frozen && warnings === null && closing === null && (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={primaryButton}
            disabled={busy}
            onClick={() => {
              start();
            }}
          >
            Start the retest
          </button>
          <button
            type="button"
            className={dangerButton}
            onClick={() => {
              setClosing("decline");
            }}
          >
            Decline
          </button>
        </div>
      )}
      {warnings !== null && (
        <AcknowledgeForm
          key={warnings.join(",")}
          label="Warnings for starting the retest"
          intro="Starting the round moves the engagement into Retest, which raises warnings."
          warnings={warnings}
          describe={warningText}
          busy={busy}
          onSubmit={(reason) => {
            start(warnings, reason);
          }}
          onCancel={() => {
            setWarnings(null);
          }}
        />
      )}
      {r.state === "in_progress" && !frozen && closing === null && (
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={primaryButton}
            disabled={busy || r.result_count < r.finding_count}
            onClick={() =>
              void perform("The round was completed: the results are visible to the client and the engagement is back in Remediation.", () =>
                api.POST("/engagements/{id}/retests/{retestId}/complete", { params: { path, ...ifMatch(r.version) } }),
              )
            }
          >
            Complete the round
          </button>
          <button
            type="button"
            className={dangerButton}
            onClick={() => {
              setClosing("cancel");
            }}
          >
            Cancel the round
          </button>
          {r.result_count < r.finding_count && (
            <span className="self-center text-xs text-ink-muted">Every finding needs a result before the round is completed.</span>
          )}
        </div>
      )}
      {closing !== null && (
        <ReasonForm
          label={closing === "decline" ? "Decline the round" : "Cancel the round"}
          submitLabel={closing === "decline" ? "Decline" : "Cancel the round"}
          onCancel={() => {
            setClosing(null);
          }}
          onSubmit={async (reason) => {
            const ok = await perform(closing === "decline" ? "The round was declined." : "The round was cancelled; the findings' statuses were restored.", () =>
              api.POST(closing === "decline" ? "/engagements/{id}/retests/{retestId}/decline" : "/engagements/{id}/retests/{retestId}/cancel", {
                params: { path, ...ifMatch(r.version) },
                body: { reason },
              }),
            );
            if (ok) {
              setClosing(null);
            }
            return ok;
          }}
        />
      )}
      <ol className="space-y-3" aria-label={`Findings of round ${String(r.number)}`}>
        {r.findings.map((f) => (
          <RetestFindingItem
            key={f.id}
            engagementId={engagementId}
            retestId={rid}
            finding={f}
            editable={r.state === "in_progress" && !frozen}
            onSaved={refresh}
          />
        ))}
      </ol>
    </div>
  );
}

function RetestFindingItem({
  engagementId,
  retestId,
  finding: f,
  editable,
  onSaved,
}: {
  readonly engagementId: string;
  readonly retestId: string;
  readonly finding: RetestFinding;
  readonly editable: boolean;
  readonly onSaved: () => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [result, setResult] = useState<RetestResult>(f.result ?? "resolved");
  const [note, setNote] = useState(f.note);
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);

  async function save(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage(null);
    setBusy(true);
    try {
      const { response, error } = await api.PUT("/engagements/{id}/retests/{retestId}/findings/{findingId}", {
        params: { path: { id: engagementId, retestId, findingId: f.id }, ...ifMatch(f.version) },
        body: { result, ...(note.trim() === "" ? {} : { note }) },
      });
      if (response.ok) {
        setEditing(false);
        setMessage({ ok: true, text: "The result was saved." });
      } else {
        setMessage({ ok: false, text: retestErrorMessage(toProblem(response, error)) });
      }
      await onSaved();
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="space-y-2 rounded-md border border-line bg-surface p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex flex-wrap items-center gap-2">
          <span className="font-medium">
            #{f.ref} {f.title}
          </span>
          <span className="text-ink-muted">{severityLabel(f.severity)}</span>
          <RemediationBadge status={f.remediation_status} />
        </span>
        {f.result !== undefined && (
          <span className="rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-800">{retestResultLabels[f.result]}</span>
        )}
      </div>
      {f.tested !== undefined && (
        <p className="text-xs text-ink-muted">
          Tested by {f.tested.by.display_name}, {formatTime(f.tested.at)}
        </p>
      )}
      {f.doc !== undefined && !editing && <MarkdownView doc={f.doc} label={`Result note of #${String(f.ref)}`} />}
      <MessageLine message={message} />
      {editable && !editing && (
        <button
          type="button"
          className={secondaryButton}
          aria-label={`Record the result of #${String(f.ref)}`}
          onClick={() => {
            setResult(f.result ?? "resolved");
            setNote(f.note);
            setEditing(true);
          }}
        >
          {f.result === undefined ? "Record result" : "Change result"}
        </button>
      )}
      {editing && (
        <form className="space-y-2" aria-label={`Result of #${String(f.ref)}`} onSubmit={(e) => void save(e)}>
          <fieldset className="flex flex-wrap gap-4">
            <legend className="sr-only">Result</legend>
            {(Object.keys(retestResultLabels) as RetestResult[]).map((v) => (
              <label key={v} className="flex items-center gap-1">
                <input
                  type="radio"
                  name={`result-${f.id}`}
                  checked={result === v}
                  onChange={() => {
                    setResult(v);
                  }}
                />
                {retestResultLabels[v]}
              </label>
            ))}
          </fieldset>
          <p className="text-xs text-ink-muted">
            Resolved and not resolved become the finding's status on completion; not tested restores the status it had before the round.
          </p>
          <MarkdownField label="Internal note (Markdown; reference evidence as ![alt](evidence:N))" value={note} onChange={setNote} maxLength={retestLimits.resultNote} />
          <div className="flex gap-2">
            <button type="submit" className={primaryButton} disabled={busy}>
              Save result
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setEditing(false);
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
      {(editable || f.evidence_count > 0) && (
        <RetestEvidence engagementId={engagementId} retestId={retestId} findingId={f.id} editable={editable} onChanged={onSaved} />
      )}
    </li>
  );
}

const evidenceBase = (eid: string, rid: string, fid: string) =>
  `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(eid)}/retests/${encodeURIComponent(rid)}/findings/${encodeURIComponent(fid)}/evidence`;

/** The evidence of one result: kept while the round is in progress, then read-only. */
function RetestEvidence({
  engagementId,
  retestId,
  findingId,
  editable,
  onChanged,
}: {
  readonly engagementId: string;
  readonly retestId: string;
  readonly findingId: string;
  readonly editable: boolean;
  readonly onChanged: () => Promise<void>;
}) {
  const queryClient = useQueryClient();
  const key = ["engagements", engagementId, "retests", retestId, "evidence", findingId] as const;
  const evidence = useQuery({
    queryKey: key,
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence", {
        params: { path: { id: engagementId, retestId, findingId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return { items: responseArray(data.items), maxBytes: data.max_bytes };
    },
  });
  const [message, setMessage] = useState<Message>(null);
  const [uploading, setUploading] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const base = evidenceBase(engagementId, retestId, findingId);

  async function done() {
    await queryClient.invalidateQueries({ queryKey: key });
    await onChanged();
  }

  async function upload(file: File) {
    setMessage(null);
    setUploading(true);
    try {
      const response = await uploadTo(base, file);
      if (response.ok) {
        const ev = (await response.json()) as Evidence;
        setMessage({ ok: true, text: `${file.name} was added as evidence ${String(ev.number)}. Reference it as ![](evidence:${String(ev.number)}).` });
      } else {
        setMessage({ ok: false, text: retestErrorMessage(await problemOf(response)) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setUploading(false);
      await done();
    }
  }

  async function remove(ev: Evidence) {
    setMessage(null);
    try {
      const { response, error } = await api.DELETE("/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}", {
        params: { path: { id: engagementId, retestId, findingId, evidenceId: ev.id }, ...ifMatch(ev.version) },
      });
      setMessage(response.ok ? { ok: true, text: `Evidence ${String(ev.number)} was deleted.` } : { ok: false, text: retestErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await done();
  }

  const items = evidence.data?.items ?? [];
  return (
    <div className="space-y-2" aria-label="Retest evidence" role="group">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-semibold text-ink-muted">Evidence</span>
        {editable && items.length < retestLimits.evidence && (
          <label className={`${secondaryButton} cursor-pointer`}>
            {uploading ? "Uploading…" : "Add evidence"}
            <input
              ref={inputRef}
              type="file"
              className="sr-only"
              disabled={uploading || evidence.data === undefined}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (inputRef.current !== null) {
                  inputRef.current.value = "";
                }
                if (file !== undefined) {
                  void upload(file);
                }
              }}
            />
          </label>
        )}
      </div>
      <MessageLine message={message} />
      {evidence.isError && <p role="alert">The evidence could not be loaded.</p>}
      {items.length > 0 && (
        <ul className="space-y-1 text-xs">
          {items.map((ev) => (
            <li key={ev.id} className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-slate-100 px-1">evidence:{ev.number}</code>
              <a className="text-blue-700 underline" href={`${base}/${encodeURIComponent(ev.id)}/content`} download={ev.filename}>
                {ev.filename}
              </a>
              <span className="text-ink-muted">{formatSize(ev.size)}</span>
              {editable && (
                <button type="button" className={dangerButton} aria-label={`Delete evidence ${String(ev.number)}`} onClick={() => void remove(ev)}>
                  Delete
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
