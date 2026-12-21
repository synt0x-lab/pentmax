// Retention for admins: closed and cancelled engagements
// are purged automatically at the end of the retention period. The page
// shows the setting, what is due now or within 30 days, and the recent
// purges with their reports. It changes nothing.
import { useQuery } from "@tanstack/react-query";
import { ApiError, responseArray } from "../shared/api";
import { cardClass } from "../shared/ui";
import { api, type PurgeReport, type RetentionStatus, type Tombstone } from "./api/client";
import { formatTime } from "./roe";

const retentionKey = ["system", "retention"] as const;

async function fetchRetention(): Promise<RetentionStatus> {
  const { data, response } = await api.GET("/system/retention");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return { ...data, candidates: responseArray(data.candidates), purged: responseArray(data.purged) };
}

/** Labels of the counted kinds; unknown kinds keep their key. */
const kindLabel: Record<string, string> = {
  findings: "findings",
  files: "files",
  scope_items: "scope items",
  report_versions: "report versions",
  questionnaires: "questionnaires",
  vault_entries: "vault entries",
  retests: "retests",
  checklists: "checklists",
  imports: "imports",
  timeline_events: "timeline events",
};

/** One line of what a purge deleted: the non-zero counts. */
export function deletedText(r: PurgeReport): string {
  const parts = Object.entries(r.deleted)
    .filter(([k, n]) => n > 0 && k in kindLabel)
    .map(([k, n]) => `${String(n)} ${kindLabel[k] ?? k}`);
  return parts.length === 0 ? "Nothing but the engagement record was left to delete." : `Deleted ${parts.join(", ")}.`;
}

/** Whether the stored files of a purge are confirmed gone. */
export function blobText(r: PurgeReport): string {
  if (r.files === 0) {
    return "No stored files.";
  }
  if (r.blobs === undefined) {
    return "File removal was not confirmed; the hourly cleanup removes the files.";
  }
  if (r.blobs.failed > 0) {
    return `${String(r.blobs.removed)} of ${String(r.files)} stored files removed; the hourly cleanup retries the other ${String(r.blobs.failed)}.`;
  }
  return `All ${String(r.files)} stored files removed.`;
}

/** Who purged an engagement, for the tombstone and the purge list. */
export function purgedByText(p: Pick<Tombstone, "mode" | "by">): string {
  if (p.mode === "retention") {
    return "automatically at the end of the retention period";
  }
  return p.by === undefined ? "an admin" : p.by.display_name;
}

/** Retention block on the admin settings page. */
export function RetentionSection() {
  const status = useQuery({ queryKey: retentionKey, queryFn: fetchRetention });

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="retention-heading">
      <h2 id="retention-heading" className="text-lg font-semibold">
        Retention
      </h2>
      {status.isPending ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : status.isError ? (
        <p role="alert">The retention status could not be loaded. Please try again later.</p>
      ) : (
        <>
          <p className="text-sm text-ink-soft">
            {status.data.evidence_days === 0
              ? "The automatic purge is off (retention.evidence_days: 0). Admins can still purge closed and cancelled engagements by hand."
              : `Closed and cancelled engagements are purged automatically ${String(status.data.evidence_days)} days after they were closed or cancelled. The server checks every hour. A purge cannot be undone.`}
          </p>
          {status.data.dry_run && (
            <p className="rounded-md bg-amber-50 px-4 py-2 text-sm text-amber-900">
              Dry run: the server only logs the engagements that are due and deletes nothing (retention.dry_run).
            </p>
          )}
          {status.data.evidence_days > 0 && (
            <div>
              <h3 className="font-medium">Due within 30 days</h3>
              {status.data.candidates.length === 0 ? (
                <p className="text-sm text-ink-muted">Nothing is due.</p>
              ) : (
                <ul className="divide-y divide-line text-sm" aria-label="Engagements due for purge">
                  {status.data.candidates.map((c) => (
                    <li key={c.id} className="py-1">
                      <span className="font-medium">{c.name}</span> · {c.client_name} ·{" "}
                      {c.state === "closed" ? "closed" : "cancelled"} {formatTime(c.changed_at)} ·{" "}
                      {c.due ? (
                        <span className="font-medium text-red-800">due now</span>
                      ) : (
                        <>purged {formatTime(c.due_at)}</>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
          <div>
            <h3 className="font-medium">Recent purges</h3>
            {status.data.purged.length === 0 ? (
              <p className="text-sm text-ink-muted">No engagement has been purged.</p>
            ) : (
              <ul className="divide-y divide-line text-sm" aria-label="Recent purges">
                {status.data.purged.map((p) => (
                  <li key={p.id} className="space-y-0.5 py-1">
                    <p>
                      <span className="font-medium">{p.name}</span> · {p.client_name} · purged {formatTime(p.purged_at)} by{" "}
                      {purgedByText(p)}
                    </p>
                    <p className="text-xs text-ink-muted">
                      {deletedText(p.report)} {blobText(p.report)}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
