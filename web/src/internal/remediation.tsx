// The remediation status of a finding: its history, by
// the team and the client, and the team's changes. The client sees the
// status and every note in the portal once a published report contains the
// finding; before that the status cannot change. Retest results (resolved,
// not resolved) come from retest rounds.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem } from "../shared/problem";
import { RemediationBadge, RemediationForm, remediationErrorMessage, remediationLabel } from "../shared/remediation";
import { api } from "./api/client";
import { formatTime } from "./roe";

const teamStatuses = ["open", "fix_reported", "risk_accepted"] as const;

const remediationKey = (engagementId: string, findingId: string) =>
  ["engagements", engagementId, "findings", findingId, "remediation"] as const;

export function RemediationSection({ engagementId, findingId }: { readonly engagementId: string; readonly findingId: string }) {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: remediationKey(engagementId, findingId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/findings/{findingId}/remediation", {
        params: { path: { id: engagementId, findingId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return { ...data, events: responseArray(data.events) };
    },
  });
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  if (query.isPending) {
    return <p className="text-sm text-ink-muted">Loading the remediation…</p>;
  }
  if (query.isError) {
    return <p role="alert">The remediation could not be loaded.</p>;
  }
  const m = query.data;

  async function change(input: { status: string; note: string }): Promise<boolean> {
    setMessage(null);
    let result: { error?: unknown; response: Response };
    try {
      result = await api.POST("/engagements/{id}/findings/{findingId}/remediation", {
        params: { path: { id: engagementId, findingId }, header: { "If-Match": `"${String(m.version)}"` } },
        body: { status: input.status as (typeof teamStatuses)[number], ...(input.note === "" ? {} : { note: input.note }) },
      });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    // The list shows the status too.
    await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId, "findings"] });
    if (result.response.ok) {
      setMessage({ ok: true, text: "The remediation status was saved." });
      return true;
    }
    setMessage({ ok: false, text: remediationErrorMessage(toProblem(result.response, result.error)) });
    return false;
  }

  return (
    <section className="space-y-2" aria-labelledby="remediation-heading">
      <h5 id="remediation-heading" className="flex items-center gap-2 text-sm font-semibold text-ink-muted">
        Remediation <RemediationBadge status={m.status} />
      </h5>
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={`text-sm ${message.ok ? "text-green-900" : "text-red-800"}`}>
          {message.text}
        </p>
      )}
      {!m.published && (
        <p className="text-sm text-ink-muted">
          No published report contains this finding, so the client does not see it and its status does not change yet.
        </p>
      )}
      {m.events.length > 0 && (
        <ol className="space-y-2 text-sm" aria-label="Remediation history">
          {m.events.map((e) => (
            <li key={e.id} className="border-l-2 border-line-strong pl-3">
              <p className="text-xs text-ink-muted">
                {formatTime(e.created_at)} · {e.actor.display_name} ({e.surface === "portal" ? "client, portal" : "team"}) ·{" "}
                {remediationLabel(e.from)} → {remediationLabel(e.to)}
              </p>
              {e.note !== "" && <p className="whitespace-pre-wrap break-words text-slate-800">{e.note}</p>}
            </li>
          ))}
        </ol>
      )}
      {m.published && m.writable && (
        <RemediationForm
          current={m.status}
          statuses={teamStatuses}
          hint="The client sees the status and the note in the portal. Use “Open” to answer a fix report that does not hold; the retest records the result."
          onSubmit={change}
        />
      )}
      {m.published && !m.writable && (
        <p className="text-sm text-ink-muted">
          {m.status === "retest_pending"
            ? "The finding is being retested; its status is set when the retest round is completed or cancelled."
            : "The engagement is closed; the status no longer changes."}
        </p>
      )}
    </section>
  );
}
