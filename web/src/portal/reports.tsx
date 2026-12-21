// Published reports in the portal: the final report
// versions the testing team published, newest first, each with the SHA-256
// of its PDF and who of the client's organization downloaded it when. Every
// download is recorded by the server before the PDF is sent. A retest
// report names its round and the report version it refers
// to, with that version's SHA-256. A version made with a DOCX offers it too, as an editable copy; the PDF stays the document
// of record.
import { useQuery } from "@tanstack/react-query";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { secondaryButton } from "../shared/ui";
import { api, type PortalReport } from "./api/client";

/** A published report with a plain downloads array (see responseArray). */
type Report = Omit<PortalReport, "downloads"> & {
  readonly downloads: readonly { readonly name: string; readonly format: "pdf" | "docx"; readonly at: string }[];
};

const portalReportsKey = (engagementId: string) => ["portal-engagements", engagementId, "reports"] as const;

/** The URL of a published report's PDF or DOCX; the server sends it as an attachment. */
export function portalReportUrl(engagementId: string, reportId: string, format: "pdf" | "docx" = "pdf"): string {
  const base = `${apiBaseUrl("portal")}/engagements/${encodeURIComponent(engagementId)}/reports/${encodeURIComponent(reportId)}`;
  return `${base}/${format === "docx" ? "docx" : "content"}`;
}

/** A byte count in words (KiB/MiB). */
export function sizeText(bytes: number): string {
  if (bytes < 1024) {
    return `${String(bytes)} bytes`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function PortalReports({ engagementId }: { readonly engagementId: string }) {
  const list = useQuery({
    queryKey: portalReportsKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/reports", { params: { path: { engagementId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.reports).map((r): Report => ({ ...r, downloads: responseArray(r.downloads) }));
    },
  });

  return (
    <section className="space-y-3" aria-labelledby="portal-reports-heading">
      <h2 id="portal-reports-heading" className="text-lg font-semibold">
        Reports
      </h2>
      {list.isPending && <p className="text-sm text-ink-muted">Loading…</p>}
      {list.isError && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          The reports could not be loaded. Please try again later.
        </p>
      )}
      {list.data?.length === 0 && <p className="text-sm text-ink-muted">No report has been published yet.</p>}
      {list.data !== undefined && list.data.length > 0 && (
        <ul className="space-y-3">
          {list.data.map((r) => (
            <ReportItem key={r.id} engagementId={engagementId} report={r} />
          ))}
        </ul>
      )}
      <p className="text-xs text-ink-muted">
        Every download is recorded with your name and the SHA-256 of the file, and the testing team can see it. The SHA-256 lets you check
        that your copy is the one we published.
      </p>
    </section>
  );
}

function ReportItem({ engagementId, report: r }: { readonly engagementId: string; readonly report: Report }) {
  const downloads = r.downloads;
  const retest = r.kind === "retest";
  return (
    <li
      className="space-y-1 rounded-md border border-line p-3 text-sm"
      aria-label={`${retest ? "Retest report" : "Report"} version ${String(r.number)}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">
          {retest ? `Retest report version ${String(r.number)}` : `Report version ${String(r.number)}`}
          {r.retest_number !== undefined && ` · retest round ${String(r.retest_number)}`}
          {r.latest && <span className="ml-2 rounded bg-green-100 px-2 py-0.5 text-xs font-medium text-green-900">Latest</span>}
        </span>
        <span className="flex flex-wrap gap-2">
          {/* The server sends an attachment; download keeps the browser from navigating. */}
          <a className={secondaryButton} href={portalReportUrl(engagementId, r.id)} download>
            Download PDF
          </a>
          {r.docx_sha256 !== undefined && (
            <a className={secondaryButton} href={portalReportUrl(engagementId, r.id, "docx")} download>
              Download DOCX
            </a>
          )}
        </span>
      </div>
      <p className="text-xs text-ink-muted">
        Published {new Date(r.published_at).toLocaleString()} · {sizeText(r.pdf_size)}
      </p>
      <p className="break-all font-mono text-xs text-ink-muted">SHA-256 {r.pdf_sha256}</p>
      {r.docx_sha256 !== undefined && (
        <p className="break-all font-mono text-xs text-ink-muted">
          DOCX {r.docx_size === undefined ? "" : `${sizeText(r.docx_size)}, `}SHA-256 {r.docx_sha256}{" "}
          <span className="font-sans text-ink-muted">(an editable copy; the PDF is the report of record)</span>
        </p>
      )}
      {r.original !== undefined && (
        <p className="break-all text-xs text-ink-muted">
          The results refer to report version {r.original.number}, SHA-256 <span className="font-mono">{r.original.pdf_sha256}</span>
        </p>
      )}
      {downloads.length > 0 && (
        <details className="text-xs text-ink-muted">
          <summary>Downloaded {downloads.length === 1 ? "once" : `${String(downloads.length)} times`}</summary>
          <ul className="mt-1 list-disc pl-5">
            {downloads.map((d) => (
              <li key={`${d.name}-${d.format}-${d.at}`}>
                {d.name}, {d.format === "docx" ? "DOCX" : "PDF"}, {new Date(d.at).toLocaleString()}
              </li>
            ))}
          </ul>
        </details>
      )}
    </li>
  );
}
