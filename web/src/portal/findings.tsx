// Findings and their remediation in the portal: the
// findings of the published reports as the report lists them (reference,
// title, severity; everything else is in the report itself), their
// remediation status and history, and the client's fix report or risk
// acceptance. The server shows only findings of a published report.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem } from "../shared/problem";
import { RemediationBadge, RemediationForm, remediationErrorMessage, remediationLabel, severityLabel } from "../shared/remediation";
import { secondaryButton } from "../shared/ui";
import { api, type PortalFinding, type PortalFindingSummary } from "./api/client";

export const portalFindingsKey = (engagementId: string) => ["portal-engagements", engagementId, "findings"] as const;
const findingKey = (engagementId: string, findingId: string) => [...portalFindingsKey(engagementId), findingId] as const;

/** The statuses the client may set; "resolved" and "not resolved" come from a retest. */
const clientStatuses = ["fix_reported", "risk_accepted"] as const;

type Finding = Omit<PortalFinding, "events"> & { readonly events: readonly PortalFinding["events"][number][] };

export function PortalFindings({ engagementId }: { readonly engagementId: string }) {
  const list = useQuery({
    queryKey: portalFindingsKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/findings", { params: { path: { engagementId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.findings);
    },
  });
  const [open, setOpen] = useState<string | null>(null);

  return (
    <section className="space-y-3" aria-labelledby="portal-findings-heading">
      <h2 id="portal-findings-heading" className="text-lg font-semibold">
        Findings and remediation
      </h2>
      <p className="rounded-md bg-surface-alt px-4 py-2 text-sm text-ink-soft">
        This list shows only the reference, title and severity of each finding, to track the remediation. The full
        description, the impact, the evidence and the recommended fix are in the report; download it below.
      </p>
      {list.isPending && <p className="text-sm text-ink-muted">Loading…</p>}
      {list.isError && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          The findings could not be loaded. Please try again later.
        </p>
      )}
      {list.data?.length === 0 && <p className="text-sm text-ink-muted">No report with findings has been published yet.</p>}
      {list.data !== undefined && list.data.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line">
          {list.data.map((f) => (
            <FindingItem
              key={f.id}
              engagementId={engagementId}
              finding={f}
              open={open === f.id}
              onToggle={() => {
                setOpen(open === f.id ? null : f.id);
              }}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

function FindingItem({
  engagementId,
  finding: f,
  open,
  onToggle,
}: {
  readonly engagementId: string;
  readonly finding: PortalFindingSummary;
  readonly open: boolean;
  readonly onToggle: () => void;
}) {
  return (
    <li className="space-y-2 px-4 py-2 text-sm" aria-label={`Finding ${String(f.ref)}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>
          <span className="font-mono text-ink-muted">#{f.ref}</span> <span className="font-medium">{f.title}</span>{" "}
          <span className="text-ink-muted">· {severityLabel(f.severity)}</span>
        </span>
        <span className="flex items-center gap-2">
          <RemediationBadge status={f.remediation_status} />
          <button type="button" className={secondaryButton} aria-expanded={open} aria-label={`Remediation of finding ${String(f.ref)}`} onClick={onToggle}>
            {open ? "Close" : "Remediation"}
          </button>
        </span>
      </div>
      <p className="text-xs text-ink-muted">In report version {f.report_number}</p>
      {open && <FindingRemediation engagementId={engagementId} findingId={f.id} />}
    </li>
  );
}

function FindingRemediation({ engagementId, findingId }: { readonly engagementId: string; readonly findingId: string }) {
  const queryClient = useQueryClient();
  const detail = useQuery({
    queryKey: findingKey(engagementId, findingId),
    queryFn: async (): Promise<Finding> => {
      const { data, response } = await api.GET("/engagements/{engagementId}/findings/{findingId}", {
        params: { path: { engagementId, findingId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return { ...data, events: responseArray(data.events) };
    },
  });
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  if (detail.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (detail.isError) {
    return <p role="alert">The remediation could not be loaded. Please try again later.</p>;
  }
  const f = detail.data;

  async function change(input: { status: string; note: string }): Promise<boolean> {
    setMessage(null);
    let result: { error?: unknown; response: Response };
    try {
      result = await api.POST("/engagements/{engagementId}/findings/{findingId}/remediation", {
        params: { path: { engagementId, findingId }, header: { "If-Match": `"${String(f.version)}"` } },
        body: { status: input.status as (typeof clientStatuses)[number], ...(input.note === "" ? {} : { note: input.note }) },
      });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    await queryClient.invalidateQueries({ queryKey: portalFindingsKey(engagementId) });
    await queryClient.invalidateQueries({ queryKey: ["portal-engagements", engagementId, "retests"] });
    if (result.response.ok) {
      setMessage({ ok: true, text: "The remediation status was saved. The testing team can see it." });
      return true;
    }
    setMessage({ ok: false, text: remediationErrorMessage(toProblem(result.response, result.error)) });
    return false;
  }

  return (
    <div className="space-y-3 rounded-md bg-surface-alt p-3">
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={message.ok ? "text-green-900" : "text-red-800"}>
          {message.text}
        </p>
      )}
      {f.events.length === 0 ? (
        <p className="text-ink-muted">No remediation has been recorded yet.</p>
      ) : (
        <ol className="space-y-2" aria-label="Remediation history">
          {f.events.map((e) => (
            <li key={e.id} className="border-l-2 border-line-strong pl-3">
              <p className="text-xs text-ink-muted">
                {new Date(e.created_at).toLocaleString()} · {e.by_team ? "Testing team" : (e.by ?? "Your organization")} ·{" "}
                {remediationLabel(e.from)} → {remediationLabel(e.to)}
              </p>
              {e.note !== "" && <p className="whitespace-pre-wrap break-words text-slate-800">{e.note}</p>}
            </li>
          ))}
        </ol>
      )}
      {f.writable ? (
        <RemediationForm
          current={f.remediation_status}
          statuses={clientStatuses}
          hint="Report a fix when you have deployed it; the testing team confirms it in a retest. Accepting a risk needs a note on the reason. The testing team sees your notes."
          onSubmit={change}
        />
      ) : f.remediation_status === "retest_pending" ? (
        <p className="text-ink-muted">The finding is being retested. Its status changes when the testing team completes the retest.</p>
      ) : (
        <p className="text-ink-muted">The engagement is closed; the remediation status no longer changes.</p>
      )}
    </div>
  );
}
