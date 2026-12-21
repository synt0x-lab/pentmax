// Delivery of a final report version: the team publishes
// it to the client's portal and can withdraw it with a reason; every
// download of the PDF or the DOCX, from either surface, is listed
// with the user, the document and the SHA-256 that was served. The server enforces the rules; the page only
// offers what can succeed.
import { useQuery } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, type ReportVersion } from "./api/client";

/** Engagement states in which a final version can be published. */
const publishableStates = ["reporting", "delivered", "remediation", "retest"];

/** Maximum length of a withdrawal reason (api/internal.openapi.yaml). */
const maxWithdrawReason = 2000;

type Message = { ok: boolean; text: string } | null;

/** User-facing message for a refused publication or withdrawal. */
export function deliveryErrorMessage(p: Problem): string {
  switch (p.code) {
    case "report_not_final":
      return "Only a final report version can be published.";
    case "report_published":
      return "The report version is published already.";
    case "report_not_published":
      return "The report version is not published.";
    case "engagement_state":
      return "Reports can be published from reporting until the engagement is closed.";
    case "original_not_published":
      return "The report version this retest report refers to is not published. Publish it first.";
    case "retest_reports_published":
      return "Published retest reports refer to this version. Withdraw them first.";
    case "invalid_field":
      return p.reason === "required"
        ? "Give a reason for the withdrawal."
        : "The reason is too long or contains characters that are not allowed.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or report version no longer exists, or you are no longer on its team.";
    default:
      return "The operation failed. Please try again later.";
  }
}

const unreachable: Message = { ok: false, text: "The server could not be reached. Please try again later." };

export function DeliveryControls({
  engagementId,
  engagementState,
  version: v,
  publishBlocked,
  withdrawBlocked,
  onMessage,
  onChanged,
}: {
  readonly engagementId: string;
  readonly engagementState: string;
  readonly version: Pick<ReportVersion, "id" | "number" | "published" | "withdrawn">;
  /** Why the version cannot be published now; the button is not offered. */
  readonly publishBlocked?: string | undefined;
  /** Why the version cannot be withdrawn now; the button is not offered. */
  readonly withdrawBlocked?: string | undefined;
  readonly onMessage: (m: Message) => void;
  readonly onChanged: () => Promise<void>;
}) {
  const [asking, setAsking] = useState<"publish" | "withdraw" | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [showDownloads, setShowDownloads] = useState(false);
  const published = v.published !== undefined;
  const label = `version ${String(v.number)}`;

  async function call(success: string, send: () => Promise<{ error?: unknown; response: Response }>) {
    onMessage(null);
    setBusy(true);
    try {
      const { error, response } = await send();
      if (response.ok) {
        setAsking(null);
        setReason("");
        onMessage({ ok: true, text: success });
      } else {
        onMessage({ ok: false, text: deliveryErrorMessage(toProblem(response, error)) });
      }
    } catch {
      onMessage(unreachable);
    } finally {
      setBusy(false);
      await onChanged();
    }
  }

  function publish() {
    void call(`Version ${String(v.number)} is published to the client's portal.`, () =>
      api.POST("/engagements/{id}/reports/{reportId}/publish", { params: { path: { id: engagementId, reportId: v.id } } }),
    );
  }

  function withdraw(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    void call(`Version ${String(v.number)} was withdrawn from the client's portal.`, () =>
      api.POST("/engagements/{id}/reports/{reportId}/withdraw", {
        params: { path: { id: engagementId, reportId: v.id } },
        body: { reason },
      }),
    );
  }

  return (
    <div className="space-y-2">
      <p className="text-xs text-ink-muted">
        {v.published !== undefined &&
          `Published to the client's portal by ${v.published.by.display_name}, ${new Date(v.published.at).toLocaleString()}.`}
        {v.withdrawn !== undefined &&
          `Withdrawn from the client's portal by ${v.withdrawn.by.display_name}, ${new Date(v.withdrawn.at).toLocaleString()}.`}
        {!published && v.withdrawn === undefined && "Not published to the client's portal."}
      </p>
      {!published && publishBlocked !== undefined && <p className="text-xs text-amber-900">{publishBlocked}</p>}
      {published && withdrawBlocked !== undefined && <p className="text-xs text-ink-muted">{withdrawBlocked}</p>}
      <div className="flex flex-wrap gap-2">
        {!published && publishBlocked === undefined && publishableStates.includes(engagementState) && asking === null && (
          <button
            type="button"
            className={primaryButton}
            onClick={() => {
              setAsking("publish");
            }}
          >
            Publish to the client
          </button>
        )}
        {asking === "publish" && (
          <span role="group" aria-label={`Publish ${label}?`} className="inline-flex flex-wrap items-center gap-2">
            <span className="text-ink-soft">The client&apos;s portal users can then download it.</span>
            <button type="button" className={primaryButton} disabled={busy} onClick={publish}>
              Yes, publish
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setAsking(null);
              }}
            >
              Cancel
            </button>
          </span>
        )}
        {published && withdrawBlocked === undefined && asking === null && (
          <button
            type="button"
            className={dangerButton}
            onClick={() => {
              setAsking("withdraw");
            }}
          >
            Withdraw from the client
          </button>
        )}
        <button
          type="button"
          className={secondaryButton}
          aria-expanded={showDownloads}
          onClick={() => {
            setShowDownloads(!showDownloads);
          }}
        >
          {showDownloads ? "Hide downloads" : "Show downloads"}
        </button>
      </div>
      {asking === "withdraw" && (
        <form className="space-y-2" aria-label={`Withdraw ${label}`} onSubmit={withdraw}>
          <label className={labelClass}>
            Reason (recorded in the timeline)
            <textarea
              className={inputClass}
              required
              maxLength={maxWithdrawReason}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
            />
          </label>
          <p className="text-xs text-ink-muted">Downloads already made stay recorded; the client keeps the copies it has.</p>
          <div className="flex gap-2">
            <button type="submit" className={dangerButton} disabled={busy}>
              Withdraw
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setAsking(null);
                setReason("");
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
      {showDownloads && <Downloads engagementId={engagementId} reportId={v.id} label={label} />}
    </div>
  );
}

export const downloadsKey = (engagementId: string, reportId: string) =>
  ["engagements", engagementId, "reports", reportId, "downloads"] as const;

function Downloads({ engagementId, reportId, label }: { readonly engagementId: string; readonly reportId: string; readonly label: string }) {
  const list = useQuery({
    queryKey: downloadsKey(engagementId, reportId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/reports/{reportId}/downloads", {
        params: { path: { id: engagementId, reportId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.downloads);
    },
  });
  if (list.isPending) {
    return <p className="text-xs text-ink-muted">Loading…</p>;
  }
  if (list.isError) {
    return (
      <p role="alert" className="text-xs text-red-800">
        The downloads could not be loaded.
      </p>
    );
  }
  if (list.data.length === 0) {
    return <p className="text-xs text-ink-muted">Nobody has downloaded {label} yet.</p>;
  }
  return (
    <ul className="space-y-1 text-xs text-ink-soft" aria-label={`Downloads of ${label}`}>
      {list.data.map((d) => (
        <li key={d.id}>
          {d.user.display_name} · {d.surface === "portal" ? "client portal" : "team"} · {d.format === "docx" ? "DOCX" : "PDF"} ·{" "}
          {new Date(d.at).toLocaleString()} · <span className="break-all font-mono text-ink-muted">{d.sha256}</span>
        </li>
      ))}
    </ul>
  );
}
