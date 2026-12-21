// Retest rounds in the portal: the client asks the testing
// team to retest published findings, sees its requests and the team's
// rounds, withdraws a request the team has not started, and sees each
// finding's result once a round is completed. The team's internal notes and
// evidence are not shown here.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { severityLabel } from "../shared/remediation";
import { cardClass, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, type PortalFindingSummary } from "./api/client";
import type { components } from "./api/schema.gen";
import { portalFindingsKey } from "./findings";

type PortalRetest = components["schemas"]["PortalRetest"];

/** Field limits of the API (api/portal.openapi.yaml). */
const portalRetestLimits = { findings: 200, note: 2000 } as const;

/** The engagement states in which the client can request a retest. */
const requestableStates: ReadonlySet<string> = new Set(["delivered", "remediation", "retest"]);

const portalRetestsKey = (engagementId: string) => ["portal-engagements", engagementId, "retests"] as const;

const stateLabels: Record<PortalRetest["state"], string> = {
  requested: "Requested, waiting for the testing team",
  in_progress: "Being retested",
  completed: "Completed",
  declined: "Declined by the testing team",
  cancelled: "Cancelled",
};

const resultLabels: Record<NonNullable<PortalRetest["findings"][number]["result"]>, string> = {
  resolved: "Resolved",
  not_resolved: "Not resolved",
  not_tested: "Not tested",
};

/** Message for a refused retest request or withdrawal. */
export function portalRetestErrorMessage(p: Problem): string {
  switch (p.code) {
    case "retest_open":
      return "A retest is already requested or in progress. Wait until it is finished, or withdraw your request first.";
    case "retest_state":
      return "The testing team has already handled this request.";
    case "engagement_state":
      return "Retests can be requested once the report is delivered, until the engagement is closed.";
    case "too_many_records":
      return "The engagement has the maximum number of retest rounds. Please contact the testing team.";
    case "version_mismatch":
      return "The request was changed in the meantime. It was reloaded; please check it.";
    case "rate_limited":
      return "Too many changes in a short time. Wait a moment and try again.";
    case "invalid_field": {
      const reason = p.fields?.[0]?.reason ?? p.reason ?? "";
      if (reason === "required") {
        return "Choose at least one finding.";
      }
      if (reason === "too_long") {
        return `The note is longer than ${String(portalRetestLimits.note)} characters.`;
      }
      if (reason === "too_many") {
        return `A retest covers at most ${String(portalRetestLimits.findings)} findings.`;
      }
      if (reason === "not_published") {
        return "A chosen finding is not in a published report.";
      }
      return "Some of the entered values are not valid.";
    }
    case undefined:
    default:
      if (p.status === 404) {
        return "The retest is no longer available.";
      }
      return "The request could not be saved. Please try again later.";
  }
}

export function PortalRetests({ engagementId, engagementState }: { readonly engagementId: string; readonly engagementState: string }) {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: portalRetestsKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/retests", { params: { path: { engagementId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.items).map((r) => ({ ...r, findings: responseArray(r.findings) }));
    },
  });
  const findings = useQuery({
    queryKey: portalFindingsKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/findings", { params: { path: { engagementId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.findings);
    },
  });
  const [requesting, setRequesting] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: portalRetestsKey(engagementId) });
    await queryClient.invalidateQueries({ queryKey: portalFindingsKey(engagementId) });
  }

  async function request(findingIds: readonly string[], note: string): Promise<boolean> {
    setMessage(null);
    let result: { error?: unknown; response: Response };
    try {
      result = await api.POST("/engagements/{engagementId}/retests", {
        params: { path: { engagementId } },
        body: { finding_ids: [...findingIds], ...(note.trim() === "" ? {} : { note }) },
      });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    await refresh();
    if (result.response.ok) {
      setMessage({ ok: true, text: "The retest was requested. The testing team will start or answer it." });
      setRequesting(false);
      return true;
    }
    setMessage({ ok: false, text: portalRetestErrorMessage(toProblem(result.response, result.error)) });
    return false;
  }

  async function withdraw(r: PortalRetest) {
    setMessage(null);
    try {
      const { response, error } = await api.POST("/engagements/{engagementId}/retests/{retestId}/withdraw", {
        params: { path: { engagementId, retestId: r.id }, header: { "If-Match": `"${String(r.version)}"` } },
      });
      setMessage(response.ok ? { ok: true, text: "The request was withdrawn." } : { ok: false, text: portalRetestErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await refresh();
  }

  const rounds = list.data ?? [];
  const hasOpen = rounds.some((r) => r.state === "requested" || r.state === "in_progress");
  const candidates = (findings.data ?? []).filter((f) => f.remediation_status !== "retest_pending");
  const canRequest = requestableStates.has(engagementState) && !hasOpen && candidates.length > 0;

  return (
    <section className="space-y-3" aria-labelledby="portal-retests-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="portal-retests-heading" className="text-lg font-semibold">
          Retests
        </h2>
        {canRequest && !requesting && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setRequesting(true);
              setMessage(null);
            }}
          >
            Request a retest
          </button>
        )}
      </div>
      <p className="text-sm text-ink-muted">
        When you have fixed findings, ask the testing team to retest them. While a retest runs, the findings' statuses are fixed;
        the results appear here when it is completed.
      </p>
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={`rounded-md px-4 py-2 text-sm ${message.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}>
          {message.text}
        </p>
      )}
      {requesting && (
        <RequestForm
          findings={candidates}
          onSubmit={request}
          onCancel={() => {
            setRequesting(false);
          }}
        />
      )}
      {list.isPending && <p className="text-sm text-ink-muted">Loading…</p>}
      {list.isError && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          The retests could not be loaded. Please try again later.
        </p>
      )}
      {list.data?.length === 0 && <p className="text-sm text-ink-muted">No retest has been requested yet.</p>}
      {rounds.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line">
          {rounds.map((r) => (
            <li key={r.id} className="space-y-2 px-4 py-2 text-sm" aria-label={`Retest ${String(r.number)}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <span className="font-medium">Retest {r.number}</span> <span className="text-ink-muted">· {stateLabels[r.state]}</span>
                </span>
                {r.withdrawable && (
                  <button type="button" className={secondaryButton} onClick={() => void withdraw(r)}>
                    Withdraw the request
                  </button>
                )}
              </div>
              <p className="text-xs text-ink-muted">
                Requested {new Date(r.requested_at).toLocaleString()} by {r.by_team ? "the testing team" : (r.by ?? "your organization")}
                {r.closed_at !== undefined && ` · ended ${new Date(r.closed_at).toLocaleString()}`}
              </p>
              {r.note !== "" && <p className="whitespace-pre-wrap break-words text-slate-800">{r.note}</p>}
              {r.close_reason !== "" && (
                <p className="whitespace-pre-wrap break-words text-slate-800">Reason from the testing team: {r.close_reason}</p>
              )}
              {r.state === "declined" && r.close_reason === "" && <p className="text-slate-800">Declined: the engagement was closed.</p>}
              <ul className="space-y-1" aria-label={`Findings of retest ${String(r.number)}`}>
                {r.findings.map((f) => (
                  <li key={f.id} className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-ink-muted">#{f.ref}</span> {f.title}{" "}
                    <span className="text-ink-muted">· {severityLabel(f.severity)}</span>
                    {f.result !== undefined && (
                      <span className="rounded bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-800">{resultLabels[f.result]}</span>
                    )}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function RequestForm({
  findings,
  onSubmit,
  onCancel,
}: {
  readonly findings: readonly PortalFindingSummary[];
  readonly onSubmit: (findingIds: readonly string[], note: string) => Promise<boolean>;
  readonly onCancel: () => void;
}) {
  // Findings reported as fixed are preselected.
  const [chosen, setChosen] = useState<ReadonlySet<string>>(
    () => new Set(findings.filter((f) => f.remediation_status === "fix_reported").map((f) => f.id)),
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
    <form className={`${cardClass} space-y-3`} aria-label="Request a retest" onSubmit={submit}>
      <fieldset className="space-y-1">
        <legend className={labelClass}>Findings to retest</legend>
        {findings.map((f) => (
          <label key={f.id} className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={chosen.has(f.id)}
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
              <span className="font-mono text-ink-muted">#{f.ref}</span> {f.title} <span className="text-ink-muted">· {severityLabel(f.severity)}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label className={labelClass}>
        Note for the testing team (optional)
        <textarea
          className={inputClass}
          rows={3}
          maxLength={portalRetestLimits.note}
          value={note}
          onChange={(e) => {
            setNote(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">E.g. which release contains the fixes and where to test them.</span>
      </label>
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy || chosen.size === 0 || chosen.size > portalRetestLimits.findings}>
          Request the retest
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
