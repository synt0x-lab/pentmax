// The lifecycle of an engagement: its state, the
// transitions it can make, the acknowledgement of warnings with a reason,
// the timeline, and the purge. Admins and the team move engagements; only
// admins purge, after confirming their password and typing the name. The
// server checks every precondition again; the UI only offers what exists.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { dangerButton, inputClass, labelClass, secondaryButton } from "../shared/ui";
import { AcknowledgeForm } from "./acknowledge";
import { api, type Engagement, type EngagementState, type TimelineEvent } from "./api/client";
import { useReauth } from "./reauth";
import { formatTime } from "./roe";

const stateLabels: Record<EngagementState, string> = {
  draft: "Draft",
  scoping: "Scoping",
  ready: "Ready",
  testing: "Testing",
  reporting: "Reporting",
  delivered: "Delivered",
  remediation: "Remediation",
  retest: "Retest",
  closed: "Closed",
  cancelled: "Cancelled",
  purged: "Purged",
};

// Work in progress in the accent; states that wait on someone (the report,
// the client's fixes, a retest) in amber; delivered in green; the rest
// neutral.
const stateTone: Record<EngagementState, string> = {
  draft: "bg-slate-100 text-ink-soft",
  scoping: "bg-accent-soft text-accent-soft-ink",
  ready: "bg-accent-soft text-accent-soft-ink",
  testing: "bg-accent-soft text-accent-soft-ink",
  reporting: "bg-amber-100 text-amber-900",
  delivered: "bg-green-100 text-green-900",
  remediation: "bg-amber-100 text-amber-900",
  retest: "bg-amber-100 text-amber-900",
  closed: "bg-slate-200 text-slate-800",
  cancelled: "bg-slate-200 text-slate-800",
  purged: "bg-red-100 text-red-900",
};

export function StateBadge({ state }: { readonly state: EngagementState }) {
  return (
    <span className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${stateTone[state]}`}>
      {stateLabels[state]}
    </span>
  );
}

/** The states of an engagement's usual path, in order. */
const path: readonly EngagementState[] = [
  "draft",
  "scoping",
  "ready",
  "testing",
  "reporting",
  "delivered",
  "remediation",
  "retest",
  "closed",
];

/**
 * The usual path with the engagement's place on it. A cancelled or purged
 * engagement is off the path: nothing is marked current.
 */
export function LifecycleBar({ state }: { readonly state: EngagementState }) {
  const at = path.indexOf(state);
  return (
    <ol aria-label="Lifecycle progress" className="flex flex-wrap gap-1.5">
      {path.map((s, i) => {
        const current = i === at;
        const done = at >= 0 && i < at;
        return (
          <li key={s} className="flex min-w-20 flex-1 flex-col gap-1.5" aria-current={current ? "step" : undefined}>
            <span className={`h-1 rounded-full ${done || current ? "bg-accent" : "bg-line-strong"}`} aria-hidden="true" />
            <span className={`text-xs ${current ? "font-semibold text-ink" : done ? "text-ink-soft" : "text-ink-muted"}`}>
              {stateLabels[s]}
              {done && <span className="sr-only"> (done)</span>}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

/** The label of the button that moves an engagement into a state. */
export function transitionLabel(to: EngagementState): string {
  switch (to) {
    case "cancelled":
      return "Cancel engagement";
    case "closed":
      return "Close engagement";
    case "scoping":
    case "draft":
    case "ready":
    case "testing":
    case "reporting":
    case "delivered":
    case "remediation":
    case "retest":
    case "purged":
      return `Move to ${stateLabels[to]}`;
  }
}

const warningTexts: Partial<Record<string, string>> = {
  "scope.empty": "The scope has no in-scope item.",
  "testing_window.missing": "No testing window is recorded.",
  "testing_window.outside": "Now is outside every testing window.",
  "authorization.missing": "No authorization to test is recorded.",
  "authorization.expired": "No recorded authorization is valid now.",
  "emergency_contact.missing": "No emergency contact is recorded.",
  "report.final_missing": "There is no final report version.",
  "report.not_published": "No final report version is published to the client's portal.",
  "findings.not_final": "Some findings are not final yet (draft or in review).",
  "retest.requested": "A retest round is requested and not started. Closing declines it; the client sees that the engagement was closed.",
  "remediation.fix_reported": "The client reported fixes that no retest has checked.",
  "finding.translation_needed": "The finding's text still needs translating into the report language.",
  "asset.out_of_scope": "An affected asset is explicitly out of scope.",
  "asset.not_in_scope": "An affected asset is not covered by the scope.",
};

/** What a warning code means, in words; unknown codes are shown as they are. */
export function warningText(code: string): string {
  return warningTexts[code] ?? code;
}

/** User-facing message for a refused transition or purge. */
export function lifecycleErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_transition":
      return "The engagement cannot move into this state any more. The current data was loaded.";
    case "not_purgeable":
      return "Only closed or cancelled engagements can be purged.";
    case "engagement_purged":
      return "The engagement is purged.";
    case "version_mismatch":
      return "Someone else changed this engagement in the meantime. The current data was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "reauthentication_required":
      return "Your password confirmation has expired. Please try again.";
    case "invalid_field":
      if (p.field === "confirm_name") {
        return "The typed name does not match the engagement's name.";
      }
      if (p.field === "reason") {
        return p.reason === "required" ? "Give a reason for continuing despite the warnings." : "The reason is too long or contains characters that are not allowed.";
      }
      return "Some of the entered values are not valid.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement no longer exists, or you are no longer on its team.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

const timelineKey = (id: string) => ["engagements", id, "timeline"] as const;

async function fetchTimeline(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/timeline", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return responseArray(data.items).map((e): TimelineEvent => ({ ...e, warnings: responseArray(e.warnings) }));
}

/** Refreshes the timeline of an engagement (after a finding acknowledged warnings). */
export const timelineQueryKey = timelineKey;

type Message = { ok: boolean; text: string } | null;

/** A transition that raised warnings, waiting for their acknowledgement. */
interface Pending {
  readonly to: EngagementState;
  readonly warnings: readonly string[];
}

export function LifecycleSection({ engagement: g, canPurge }: { readonly engagement: Engagement; readonly canPurge: boolean }) {
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<Message>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  const transitions = responseArray(g.transitions);

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: ["engagements"] });
  }

  async function move(to: EngagementState, acknowledge?: readonly string[], reason?: string) {
    setMessage(null);
    setBusy(true);
    try {
      const { error, response } = await api.POST("/engagements/{id}/transitions", {
        params: { path: { id: g.id }, ...ifMatch(g.version) },
        body: { to, ...(acknowledge === undefined ? {} : { acknowledge: [...acknowledge] }), ...(reason === undefined ? {} : { reason }) },
      });
      if (response.ok) {
        setPending(null);
        setMessage({ ok: true, text: `The engagement is now in ${stateLabels[to]}.` });
        await refresh();
        return;
      }
      const p = toProblem(response, error);
      if (p.code === "preconditions_unmet") {
        // Show (again) exactly the warnings raised now.
        setPending({ to, warnings: p.warnings ?? [] });
        return;
      }
      setPending(null);
      setMessage({ ok: false, text: lifecycleErrorMessage(p) });
      await refresh();
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-3" aria-labelledby="lifecycle-heading">
      <div className="flex flex-wrap items-center gap-3">
        <h3 id="lifecycle-heading" className="font-semibold">
          Lifecycle
        </h3>
        <StateBadge state={g.state} />
        {g.state_changed_at !== undefined && <span className="text-xs text-ink-muted">since {formatTime(g.state_changed_at)}</span>}
      </div>
      {message !== null &&
        (message.ok ? (
          <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
            {message.text}
          </p>
        ) : (
          <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
            {message.text}
          </p>
        ))}
      {pending === null ? (
        transitions.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {transitions.map((to) => (
              <button
                key={to}
                type="button"
                disabled={busy}
                className={to === "cancelled" ? dangerButton : secondaryButton}
                onClick={() => {
                  void move(to);
                }}
              >
                {transitionLabel(to)}
              </button>
            ))}
          </div>
        )
      ) : (
        <AcknowledgeForm
          key={`${pending.to}:${pending.warnings.join(",")}`}
          label={`Warnings for ${stateLabels[pending.to]}`}
          intro={
            <>
              Moving to {stateLabels[pending.to]} raises warnings. You can continue, but every warning must be acknowledged and
              the reason is recorded in the timeline and the audit log.
            </>
          }
          warnings={pending.warnings}
          describe={warningText}
          busy={busy}
          onSubmit={(reason) => {
            void move(pending.to, pending.warnings, reason);
          }}
          onCancel={() => {
            setPending(null);
          }}
        />
      )}
      <Timeline engagementId={g.id} />
      {canPurge && (g.state === "closed" || g.state === "cancelled") && <PurgePanel engagement={g} />}
    </section>
  );
}

/** The headline of a timeline event. */
function eventTitle(e: TimelineEvent): string {
  switch (e.kind) {
    case "transition":
      return e.from === undefined || e.to === undefined ? "State change" : `${stateLabels[e.from]} → ${stateLabels[e.to]}`;
    case "finding_scope":
      return e.finding?.title === undefined
        ? "Scope warnings of a deleted finding acknowledged"
        : `Scope warnings of the finding “${e.finding.title}” acknowledged`;
    case "finding_final":
      return e.finding?.title === undefined
        ? "A deleted finding was finalized despite warnings"
        : `The finding “${e.finding.title}” was finalized despite warnings`;
    case "finding_reopen":
      return e.finding?.title === undefined ? "A deleted finding was reopened" : `The finding “${e.finding.title}” was reopened`;
    case "report_final":
      return e.report === undefined ? "A report version was finalized" : `Report version ${String(e.report.number)} was finalized`;
    case "report_published":
      return e.report === undefined
        ? "A report version was published to the client's portal"
        : `Report version ${String(e.report.number)} was published to the client's portal`;
    case "report_withdrawn":
      return e.report === undefined
        ? "A report version was withdrawn from the client's portal"
        : `Report version ${String(e.report.number)} was withdrawn from the client's portal`;
    case "retest_requested":
      return `${retestName(e)} was requested`;
    case "retest_started":
      return `${retestName(e)} was started`;
    case "retest_declined":
      return `${retestName(e)} was declined`;
    case "retest_cancelled":
      return `${retestName(e)} was cancelled`;
    case "retest_completed":
      return `${retestName(e)} was completed`;
  }
}

function retestName(e: TimelineEvent): string {
  return e.retest === undefined ? "A retest round" : `Retest round ${String(e.retest.number)}`;
}

function Timeline({ engagementId }: { readonly engagementId: string }) {
  const timeline = useQuery({ queryKey: timelineKey(engagementId), queryFn: () => fetchTimeline(engagementId) });
  if (timeline.isPending) {
    return <p className="text-sm text-ink-muted">Loading the timeline…</p>;
  }
  if (timeline.isError) {
    return <p role="alert">The timeline could not be loaded. Please try again later.</p>;
  }
  if (timeline.data.length === 0) {
    return <p className="text-sm text-ink-muted">No events yet.</p>;
  }
  return (
    <ol aria-label="Timeline" className="space-y-2 border-l-2 border-line pl-4 text-sm">
      {timeline.data.map((e) => (
        <li key={e.id}>
          <p>
            <span className="font-medium">{eventTitle(e)}</span>{" "}
            <span className="text-ink-muted">
              by {e.actor.display_name}, {formatTime(e.at)}
            </span>
          </p>
          {e.warnings.length > 0 && (
            <p className="text-amber-900">Acknowledged: {e.warnings.map(warningText).join(" ")}</p>
          )}
          {e.reason !== "" && <p className="whitespace-pre-line text-ink-soft">{e.reason}</p>}
        </li>
      ))}
    </ol>
  );
}

function PurgePanel({ engagement: g }: { readonly engagement: Engagement }) {
  const queryClient = useQueryClient();
  const { guard, dialog } = useReauth();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function purge(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await guard(() =>
        api.POST("/engagements/{id}/purge", {
          params: { path: { id: g.id }, ...ifMatch(g.version) },
          body: { confirm_name: typed },
        }),
      );
      if (result === null) {
        return; // the password confirmation was cancelled
      }
      if (!result.response.ok) {
        setError(lifecycleErrorMessage(toProblem(result.response, result.error)));
      }
      await queryClient.invalidateQueries({ queryKey: ["engagements"] });
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  // The dialog has a form of its own: it stays outside this one, or its
  // submit would bubble into the purge.
  return (
    <>
      <form
        className="space-y-3 rounded-md border border-red-200 bg-red-50 p-4"
        aria-label="Purge engagement"
        onSubmit={(e) => {
          void purge(e);
        }}
      >
        <p className="text-sm text-red-900">
          Purging deletes the findings, reports, scope, files, rules of engagement, timeline and team of this engagement for good. Only its name,
          client, owner and who purged it when remain. This cannot be undone.
        </p>
        <label className={labelClass}>
          Type the engagement name to confirm
          <input
            className={inputClass}
            autoComplete="off"
            maxLength={200}
            value={typed}
            onChange={(e) => {
              setTyped(e.target.value);
            }}
          />
        </label>
        {error !== null && (
          <p role="alert" className="text-sm text-red-800">
            {error}
          </p>
        )}
        <button type="submit" className={dangerButton} disabled={busy || typed.trim() !== g.name}>
          Purge permanently
        </button>
      </form>
      {dialog}
    </>
  );
}
