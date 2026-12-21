// Disk space for admins: the file systems of the local
// directories pentmax writes to, the database and audit log sizes, and the
// stored files. The server logs "disk space low" hourly below the
// threshold; this page only shows the numbers.
import { useQuery } from "@tanstack/react-query";
import { ApiError, responseArray } from "../shared/api";
import { cardClass } from "../shared/ui";
import { api, type DiskFilesystem, type DiskStatus } from "./api/client";
import { formatSize } from "./files";
import { formatTime } from "./roe";

const diskKey = ["system", "disk"] as const;

async function fetchDisk(): Promise<DiskStatus> {
  const { data, response } = await api.GET("/system/disk");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return { ...data, filesystems: responseArray(data.filesystems) };
}

const locationLabel: Record<DiskFilesystem["name"], string> = {
  files: "Stored files (volume)",
  report_templates: "Report templates",
};

/** "12.0 GiB free of 100 GiB (12%)" */
export function spaceText(f: DiskFilesystem): string {
  if (f.error !== undefined) {
    return `The space could not be read: ${f.error}`;
  }
  const pct = f.total_bytes === 0 ? 0 : Math.floor((f.free_bytes * 100) / f.total_bytes);
  return `${formatSize(f.free_bytes)} free of ${formatSize(f.total_bytes)} (${String(pct)}%)`;
}

/** Disk block on the admin settings page. */
export function DiskSection() {
  const status = useQuery({ queryKey: diskKey, queryFn: fetchDisk });

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="disk-heading">
      <h2 id="disk-heading" className="text-lg font-semibold">
        Disk
      </h2>
      {status.isPending ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : status.isError ? (
        <p role="alert">The disk status could not be loaded. Please try again later.</p>
      ) : (
        <>
          <p className="text-sm text-ink-soft">
            {status.data.min_free_percent === 0
              ? "The low-space warning is off (monitoring.min_free_percent: 0)."
              : `The server logs a warning every hour while a file system has less than ${String(status.data.min_free_percent)}% free.`}{" "}
            Checked {formatTime(status.data.checked_at)}.
          </p>
          {status.data.filesystems.length > 0 && (
            <ul className="divide-y divide-line text-sm" aria-label="File systems">
              {status.data.filesystems.map((f) => (
                <li key={f.name} className="py-1">
                  <span className="font-medium">{locationLabel[f.name]}</span>{" "}
                  <code className="text-xs text-ink-muted">{f.path}</code>
                  <br />
                  {f.low ? (
                    <span className="font-medium text-red-800">Low: {spaceText(f)}</span>
                  ) : (
                    <span className={f.error === undefined ? "" : "text-red-800"}>{spaceText(f)}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="font-medium">Database</dt>
            <dd>
              {formatSize(status.data.database_bytes)}, of which the audit log {formatSize(status.data.audit_bytes)}
            </dd>
            <dt className="font-medium">Stored files</dt>
            <dd>
              {String(status.data.stored_files)} files, {formatSize(status.data.stored_bytes)} before encryption
            </dd>
          </dl>
          <p className="text-xs text-ink-muted">
            MySQL updates its size figures about once a day. The free space of the database server and of an S3 bucket
            is not visible to pentmax; watch them where they run.
          </p>
        </>
      )}
    </section>
  );
}
