// Backup status for admins: the newest backup that
// `pentmax backup create` recorded, and whether backups are overdue. The
// archives never reach the server; the server logs "backup overdue" hourly
// past backup.max_age, and this page shows the same.
import { useQuery } from "@tanstack/react-query";
import { ApiError } from "../shared/api";
import { cardClass } from "../shared/ui";
import { api, type BackupStatus } from "./api/client";
import { formatSize } from "./files";
import { formatTime } from "./roe";

const backupKey = ["system", "backup"] as const;

async function fetchBackup(): Promise<BackupStatus> {
  const { data, response } = await api.GET("/system/backup");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return data;
}

/** "26 hours", "2 days", "90 minutes" */
export function durationText(seconds: number): string {
  if (seconds % 86400 === 0 && seconds >= 2 * 86400) {
    return `${String(seconds / 86400)} days`;
  }
  if (seconds % 3600 === 0) {
    const h = seconds / 3600;
    return h === 1 ? "1 hour" : `${String(h)} hours`;
  }
  return `${String(Math.round(seconds / 60))} minutes`;
}

/** Backup block on the admin settings page. */
export function BackupSection() {
  const status = useQuery({ queryKey: backupKey, queryFn: fetchBackup });

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="backup-heading">
      <h2 id="backup-heading" className="text-lg font-semibold">
        Backups
      </h2>
      {status.isPending ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : status.isError ? (
        <p role="alert">The backup status could not be loaded. Please try again later.</p>
      ) : (
        <BackupDetails status={status.data} />
      )}
    </section>
  );
}

function BackupDetails({ status }: { status: BackupStatus }) {
  const last = status.last;
  const limit = status.max_age_seconds === 0 ? undefined : durationText(status.max_age_seconds);
  return (
    <>
      {status.overdue && (
        <p role="status" className="rounded border border-red-300 bg-red-50 p-2 text-sm font-medium text-red-800">
          {last === undefined
            ? `No backup has been recorded, and this installation is older than ${limit ?? "the limit"}.`
            : `The last backup is older than ${limit ?? "the limit"}.`}{" "}
          Run <code>pentmax backup create</code> and check its schedule.
        </p>
      )}
      {last === undefined ? (
        !status.overdue && <p className="text-sm text-ink-soft">No backup has been recorded yet.</p>
      ) : (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm" aria-label="Last backup">
          <dt className="font-medium">Snapshot</dt>
          <dd>
            {formatTime(last.snapshot_at)} (schema version {String(last.schema_version)})
          </dd>
          <dt className="font-medium">Contents</dt>
          <dd>
            {String(last.tables)} tables, {String(last.rows)} rows; {String(last.files)} stored files and template
            versions ({formatSize(last.file_bytes)})
          </dd>
          <dt className="font-medium">Archive</dt>
          <dd>
            {formatSize(last.archive_bytes)}, SHA-256{" "}
            <code className="break-all text-xs text-ink-muted">{last.archive_sha256}</code>
          </dd>
          {last.missing_files > 0 && (
            <>
              <dt className="font-medium text-red-800">Missing</dt>
              <dd className="text-red-800">
                {String(last.missing_files)} stored files had no content when the backup copied them. See{" "}
                <code>pentmax backup verify</code>.
              </dd>
            </>
          )}
        </dl>
      )}
      <p className="text-xs text-ink-muted">
        {limit === undefined
          ? "The overdue warning is off (backup.max_age: 0)."
          : `The server logs a warning every hour once the last backup is older than ${limit}.`}{" "}
        Checked {formatTime(status.checked_at)}. Only a restore drill proves that a backup works; keep the key files
        and the backup identity off this server.
      </p>
    </>
  );
}
