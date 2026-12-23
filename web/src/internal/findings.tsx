// Findings: a title, a severity, Markdown content
// and the affected assets. Assets are typed like scope items and
// checked against the scope; an asset outside it needs an acknowledgement
// with a reason, recorded on the engagement timeline. Everyone who sees the
// engagement (admins, its team) records findings; the server enforces that.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray, sameOriginFetch } from "../shared/api";
import { attachmentName, saveBlob } from "../shared/download";
import { toProblem, type Problem } from "../shared/problem";
import { RemediationBadge } from "../shared/remediation";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { AcknowledgeForm } from "./acknowledge";
import {
  api,
  plainCWE,
  responseFinding,
  type CWE,
  type Finding,
  type FindingAsset,
  type FindingInput,
  type FindingSummary,
  type CVSSScore,
  type CVSSVersion,
  type ScopeItemType,
  type Severity,
} from "./api/client";
import { CVSSBadge, CVSSCalculator, baseComplete, cvssReasonText, parseVector, ratingInfo, useCVSSScore, vectorVersion } from "./cvss";
import { CWECell, CWEField, CWEView, cweRequest } from "./cwe";
import { InternalNote, warningRationale } from "./vulnatrixNote";
import { problemOf } from "./files";
import { EvidenceProvider, EvidenceSection } from "./evidence";
import { libraryErrorMessage, TemplatePicker } from "./library";
import { localeLabel } from "./locales";
import { MarkdownField, MarkdownView, isEmptyDoc } from "./markdown";
import { RemediationSection } from "./remediation";
import { CommentsSection, FindingReview, StatusBadge } from "./review";
import { formatTime } from "./roe";
import { reasonText as scopeReasonText, scopeTypeInfo, scopeTypes } from "./scope";

/** Field limits of the API (api/internal.openapi.yaml). */
export const findingLimits = { title: 300, markdown: 30000, assets: 100, value: 2048, ports: 600 } as const;

export const severities: readonly { value: Severity; label: string; tone: string }[] = [
  // Lighter as the severity falls, so the order shows without colour too.
  { value: "critical", label: "Critical", tone: "bg-red-800 text-white" },
  { value: "high", label: "High", tone: "bg-orange-100 text-orange-900" },
  { value: "medium", label: "Medium", tone: "bg-amber-100 text-amber-900" },
  { value: "low", label: "Low", tone: "bg-blue-100 text-blue-800" },
  { value: "info", label: "Info", tone: "bg-slate-100 text-ink-soft" },
];

const severityInfo = (s: Severity) => severities.find((x) => x.value === s) ?? severities[severities.length - 1];

export function SeverityBadge({ severity }: { readonly severity: Severity }) {
  const info = severityInfo(severity);
  return <span className={`inline-block rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${info?.tone ?? ""}`}>{info?.label ?? severity}</span>;
}

export const coverageInfo: Record<FindingAsset["coverage"], { label: string; tone: string }> = {
  in_scope: { label: "In scope", tone: "bg-green-100 text-green-900" },
  out_of_scope: { label: "Out of scope", tone: "bg-red-100 text-red-900" },
  not_in_scope: { label: "Not in scope", tone: "bg-amber-100 text-amber-900" },
};

const keys = {
  list: (eid: string) => ["engagements", eid, "findings"] as const,
  one: (eid: string, fid: string) => ["engagements", eid, "findings", fid] as const,
};

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

interface FindingList {
  readonly items: readonly FindingSummary[];
  /** The CVSS version a new finding starts with (findings.cvss_default). */
  readonly cvssDefault: CVSSVersion;
}

/** The findings list query, shared with the checklists' finding links. */
export const findingsQuery = (eid: string) => ({ queryKey: keys.list(eid), queryFn: () => fetchFindings(eid) });

async function fetchFindings(eid: string): Promise<FindingList> {
  const { data, response } = await api.GET("/engagements/{id}/findings", { params: { path: { id: eid } } });
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return { items: responseArray(data.items).map(plainCWE), cvssDefault: data.cvss_default_version };
}

async function fetchFinding(eid: string, fid: string): Promise<Finding> {
  const { data, response } = await api.GET("/engagements/{id}/findings/{findingId}", {
    params: { path: { id: eid, findingId: fid } },
  });
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return responseFinding(data);
}

// Errors and warnings.

const fieldNames: Partial<Record<string, string>> = {
  title: "title",
  severity: "severity",
  description: "description",
  impact: "impact",
  recommendation: "recommendation",
  references: "references",
  assets: "list of affected assets",
  severity_reason: "reason for the severity override",
  cwe: "CWE",
};

/** The severity a CVSS rating stands for: a score of 0.0 is informational. */
const severityOfRating = (r: keyof typeof ratingInfo): Severity => (r === "none" ? "info" : r);

/** The position of an asset in a field name or warning ("assets[2].value", "asset.out_of_scope@2"). */
function assetIndex(s: string): number | undefined {
  const m = /^assets\[(\d+)\]\.|@(\d+)$/.exec(s);
  const n = m?.[1] ?? m?.[2];
  return n === undefined ? undefined : Number(n);
}

/** Why a field was refused, in words. */
export function findingReasonText(field: string, reason: string): string {
  const i = assetIndex(field);
  if (i !== undefined) {
    const sub = field.slice(field.indexOf("].") + 2);
    if (reason === "duplicate") {
      return `Affected asset ${String(i + 1)} is listed twice.`;
    }
    return `Affected asset ${String(i + 1)}: ${scopeReasonText(sub, reason)}`;
  }
  if (field === "cvss") {
    return cvssReasonText(reason);
  }
  if (field === "severity_reason" && reason === "required") {
    return "Give a reason for a severity that differs from the CVSS score.";
  }
  if (field === "severity_reason" && reason === "not_applicable") {
    return "The severity matches the CVSS score, so it needs no override reason.";
  }
  const name = fieldNames[field] ?? field;
  switch (reason) {
    case "required":
      return `The ${name} is missing.`;
    case "too_long":
      return `The ${name} is too long.`;
    case "too_many":
      return `A finding can have at most ${String(findingLimits.assets)} affected assets.`;
    case "unknown_severity":
      return "Choose a severity.";
    case "unknown_cwe":
      return "The CWE List of this Pentmax version does not have that CWE number. Choose an entry from the list.";
    case "unknown_evidence":
      return `The ${name} references evidence the finding does not have. Add the evidence first (a new finding gets evidence once it is saved), or check the number in ![alt](evidence:N).`;
    default:
      return `The ${name} is not valid.`;
  }
}

/** User-facing message for a refused change. */
export function findingErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field":
      if (p.field === "reason") {
        return p.reason === "required"
          ? "Give a reason for continuing despite the warnings."
          : "The reason is too long or contains characters that are not allowed.";
      }
      return findingReasonText(p.field ?? "", p.reason ?? "invalid");
    case "too_many_records":
      return "The engagement has the maximum number of findings (2,000).";
    case "evidence_referenced":
      return "The evidence is still shown in the finding's text. Remove the reference first.";
    case "version_mismatch":
      return "Someone else changed this finding in the meantime. The current version was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "finding_locked":
      return "The finding is in review or final. Return or reopen it to change it.";
    case "finding_published":
      return "A published report contains this finding. Withdraw the report first.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or finding no longer exists, or you are no longer on its team.";
    case 413:
      return "The finding is too large to save.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

/** What an asset warning means, naming the asset. */
function assetWarningText(warning: string, assets: readonly AssetRow[]): string {
  const i = assetIndex(warning);
  const a = i === undefined ? undefined : assets[i];
  const what = a === undefined ? "An affected asset" : `Affected asset ${String((i ?? 0) + 1)} (${a.value.trim()})`;
  return warning.startsWith("asset.out_of_scope")
    ? `${what} is explicitly out of scope.`
    : `${what} is not covered by the scope.`;
}

type Message = { ok: boolean; text: string } | null;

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

// The section.

type View = { kind: "list" } | { kind: "export" } | { kind: "create" } | { kind: "library" } | { kind: "show"; id: string } | { kind: "edit"; id: string };

/** Marks a finding whose text was copied in another language than the report's. */
function TranslationBadge() {
  return (
    <span className="rounded bg-violet-100 px-2 py-0.5 text-xs font-medium text-violet-900" title="Copied from the library in another language">
      Needs translation
    </span>
  );
}

/** The URL of the SARIF export. */
function sarifUrl(engagementId: string, includeDrafts: boolean): string {
  return `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(engagementId)}/sarif?include_drafts=${String(includeDrafts)}`;
}

/** Why there is no SARIF file. */
export function sarifErrorMessage(p: Problem): string {
  if (p.code === "export_too_large") {
    return "The findings hold too much text for one SARIF file, so nothing was exported.";
  }
  return p.status === 404
    ? "The engagement no longer exists, or you may not see it any more."
    : "The findings could not be exported. Please try again later.";
}

/** Says what the SARIF file holds before it is downloaded. */
function SarifExport({
  engagementId,
  items,
  onClose,
}: {
  readonly engagementId: string;
  readonly items: readonly FindingSummary[];
  readonly onClose: () => void;
}) {
  const [drafts, setDrafts] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Not a plain link: the browser would show a refusal only as a failed download.
  async function download() {
    setBusy(true);
    setError(null);
    try {
      const response = await sameOriginFetch(new Request(sarifUrl(engagementId, drafts)));
      if (response.ok) {
        saveBlob(await response.blob(), attachmentName(response, `findings-${engagementId}.sarif`));
      } else {
        setError(sarifErrorMessage(await problemOf(response)));
      }
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  const final = items.filter((f) => f.status === "final").length;
  const count = drafts ? items.length : final;
  return (
    <section className={`${cardClass} space-y-3`} aria-label="Export as SARIF">
      <h4 className="font-semibold">Export as SARIF</h4>
      <p className="text-sm">SARIF 2.1.0 is a file format to exchange findings with other tools.</p>
      <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
        The file holds client data: the full text of the findings and the affected assets, unencrypted. Give it only to people and tools that may see
        it. Evidence, comments and internal notes are not in it. The export is recorded in the audit log.
      </p>
      <p className="text-sm">Findings of every remediation status are exported, resolved ones and accepted risks too; the file names the status.</p>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={drafts}
          onChange={(e) => {
            setDrafts(e.target.checked);
          }}
        />
        Include findings that are not final ({items.length - final})
      </label>
      <div className="flex items-center gap-3">
        <button type="button" className={primaryButton} disabled={busy} onClick={() => void download()}>
          Download SARIF
        </button>
        <button type="button" className={secondaryButton} onClick={onClose}>
          Close
        </button>
        <span className="text-sm text-ink-muted">{count === 1 ? "1 finding" : `${String(count)} findings`}</span>
      </div>
      {error !== null && (
        <p role="alert" className="text-sm text-red-700">
          {error}
        </p>
      )}
    </section>
  );
}

export function FindingsSection({ engagementId, reportLocale = "en" }: { readonly engagementId: string; readonly reportLocale?: string }) {
  const queryClient = useQueryClient();
  const [view, setView] = useState<View>({ kind: "list" });
  const [message, setMessage] = useState<Message>(null);
  const [copying, setCopying] = useState(false);
  const frozen = useFrozen();
  const list = useQuery({ queryKey: keys.list(engagementId), queryFn: () => fetchFindings(engagementId) });

  async function copyTemplate(templateId: string, title: string) {
    setCopying(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/engagements/{id}/findings/from-template", {
        params: { path: { id: engagementId } },
        body: { template_id: templateId },
      });
      await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
      if (data !== undefined) {
        setMessage({
          ok: true,
          text: data.translation_needed
            ? `The finding “${data.title}” was added from the library in ${localeLabel(data.template?.locale ?? "")}: translate it, then clear the translation mark.`
            : `The finding “${data.title}” was added from the library.`,
        });
        setView({ kind: "show", id: data.id });
        return;
      }
      const p = toProblem(response, error);
      setMessage({
        ok: false,
        text: p.field === "template_id" ? `The template “${title}” no longer exists.` : findingErrorMessage(p),
      });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setCopying(false);
    }
  }

  return (
    <section className="space-y-3" aria-labelledby="findings-heading">
      <div className="flex items-center justify-between">
        <h3 id="findings-heading" className="font-semibold">
          Findings
        </h3>
        {view.kind === "list" && (
          <div className="flex gap-2">
            {list.data !== undefined && list.data.items.length > 0 && (
              <button
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMessage(null);
                  setView({ kind: "export" });
                }}
              >
                Export SARIF
              </button>
            )}
            {!frozen && (
              <>
                <button
                  type="button"
                  className={secondaryButton}
                  onClick={() => {
                    setMessage(null);
                    setView({ kind: "library" });
                  }}
                >
                  Add from library
                </button>
                <button
                  type="button"
                  className={secondaryButton}
                  onClick={() => {
                    setMessage(null);
                    setView({ kind: "create" });
                  }}
                >
                  Add finding
                </button>
              </>
            )}
          </div>
        )}
      </div>
      <MessageLine message={message} />
      {view.kind === "export" && (
        <SarifExport
          engagementId={engagementId}
          items={list.data?.items ?? []}
          onClose={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {view.kind === "library" && (
        <TemplatePicker
          reportLocale={reportLocale}
          busy={copying}
          onPick={(tid, title) => {
            void copyTemplate(tid, title);
          }}
          onCancel={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {view.kind === "create" && (
        <FindingEditor
          engagementId={engagementId}
          cvssDefault={list.data?.cvssDefault ?? "3.1"}
          onDone={(f, text) => {
            setMessage({ ok: true, text });
            setView(f === null ? { kind: "list" } : { kind: "show", id: f.id });
          }}
          onCancel={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {(view.kind === "show" || view.kind === "edit") && (
        <FindingPanel
          engagementId={engagementId}
          findingId={view.id}
          editing={view.kind === "edit"}
          reportLocale={reportLocale}
          setView={setView}
          setMessage={setMessage}
        />
      )}
      {view.kind === "list" &&
        (list.isPending ? (
          <p className="text-sm text-ink-muted">Loading the findings…</p>
        ) : list.isError ? (
          <p role="alert">The findings could not be loaded. Please try again later.</p>
        ) : list.data.items.length === 0 ? (
          <p className="text-sm text-ink-muted">No findings yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Findings</caption>
            <thead className="text-ink-muted">
              <tr>
                <th className="py-1 pr-3 font-medium">Severity</th>
                <th className="py-1 pr-3 font-medium">CVSS</th>
                <th className="py-1 pr-3 font-medium">CWE</th>
                <th className="py-1 pr-3 font-medium">Title</th>
                <th className="py-1 pr-3 font-medium">Status</th>
                <th className="py-1 pr-3 font-medium">Remediation</th>
                <th className="py-1 pr-3 font-medium">Assets</th>
                <th className="py-1 font-medium">Updated</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((f) => (
                <tr key={f.id} className="border-t border-line">
                  <td className="py-2 pr-3">
                    <SeverityBadge severity={f.severity} />
                    {f.cvss !== undefined && f.severity_source === "manual" && (
                      <span className="ml-1 text-xs text-ink-muted" title="The severity overrides the CVSS rating">
                        (overridden)
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-3">{f.cvss === undefined ? <span className="text-ink-muted">–</span> : <CVSSBadge score={f.cvss} />}</td>
                  <td className="py-2 pr-3">
                    <CWECell cwe={f.cwe} />
                  </td>
                  <td className="py-2 pr-3">
                    <button
                      type="button"
                      className="text-left text-accent underline"
                      onClick={() => {
                        setMessage(null);
                        setView({ kind: "show", id: f.id });
                      }}
                    >
                      {f.title}
                    </button>
                    {f.translation_needed && (
                      <span className="ml-2">
                        <TranslationBadge />
                      </span>
                    )}
                    {f.comment_count > 0 && (
                      <span className="ml-2 text-xs text-ink-muted">
                        {f.comment_count === 1 ? "1 comment" : `${String(f.comment_count)} comments`}
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-3">
                    <StatusBadge status={f.status} approved={f.approved} />
                  </td>
                  <td className="py-2 pr-3">
                    <RemediationBadge status={f.remediation_status} />
                  </td>
                  <td className="py-2 pr-3">{f.asset_count}</td>
                  <td className="py-2 text-ink-muted">{formatTime(f.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
    </section>
  );
}

function FindingPanel({
  engagementId,
  findingId,
  editing,
  reportLocale,
  setView,
  setMessage,
}: {
  readonly engagementId: string;
  readonly findingId: string;
  readonly editing: boolean;
  readonly reportLocale: string;
  readonly setView: (v: View) => void;
  readonly setMessage: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  const finding = useQuery({ queryKey: keys.one(engagementId, findingId), queryFn: () => fetchFinding(engagementId, findingId) });
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmSave, setConfirmSave] = useState(false);
  const frozen = useFrozen();
  const back = (
    <button
      type="button"
      className={secondaryButton}
      onClick={() => {
        setView({ kind: "list" });
      }}
    >
      Back to the findings
    </button>
  );

  if (finding.isPending) {
    return <p className="text-sm text-ink-muted">Loading the finding…</p>;
  }
  if (finding.isError) {
    return (
      <div className="space-y-2">
        <p role="alert">The finding could not be loaded. It may have been deleted.</p>
        {back}
      </div>
    );
  }
  const f = finding.data;
  // In review or final, nothing but the status and comments changes.
  // In review or final, or in a closed or cancelled engagement.
  const locked = f.status !== "draft" || frozen;

  if (editing && !locked) {
    // The previews of the editor show the finding's evidence.
    return (
      <EvidenceProvider engagementId={engagementId} findingId={f.id}>
        <FindingEditor
          engagementId={engagementId}
          initial={f}
          onDone={(_, text) => {
            setMessage({ ok: true, text });
            setView({ kind: "show", id: f.id });
          }}
          onCancel={() => {
            setView({ kind: "show", id: f.id });
          }}
        />
      </EvidenceProvider>
    );
  }

  async function remove() {
    setBusy(true);
    setMessage(null);
    try {
      const { error, response } = await api.DELETE("/engagements/{id}/findings/{findingId}", {
        params: { path: { id: engagementId, findingId: f.id }, ...ifMatch(f.version) },
      });
      await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
      if (response.ok) {
        setMessage({ ok: true, text: `The finding “${f.title}” was deleted.` });
        setView({ kind: "list" });
      } else {
        setMessage({ ok: false, text: findingErrorMessage(toProblem(response, error)) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
      setConfirmDelete(false);
    }
  }

  async function saveAsTemplate() {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/engagements/{id}/findings/{findingId}/template", {
        params: { path: { id: engagementId, findingId: f.id } },
      });
      if (data !== undefined) {
        await queryClient.invalidateQueries({ queryKey: ["library"] });
        setMessage({ ok: true, text: `The finding was saved to the library as “${data.title}”.` });
      } else {
        setMessage({ ok: false, text: libraryErrorMessage(toProblem(response, error)) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
      setConfirmSave(false);
    }
  }

  const sections = [
    { label: "Description", doc: f.docs.description },
    { label: "Impact", doc: f.docs.impact },
    { label: "Recommendation", doc: f.docs.recommendation },
    { label: "References", doc: f.docs.references },
  ];

  return (
    <article className={`${cardClass} space-y-4`} aria-labelledby="finding-title">
      <div className="flex flex-wrap items-center gap-3">
        <SeverityBadge severity={f.severity} />
        <h4 id="finding-title" className="text-lg font-semibold">
          {f.title}
        </h4>
      </div>
      <FindingReview engagementId={engagementId} finding={f} setMessage={setMessage} />
      {f.cvss !== undefined && (
        <section className="space-y-1" aria-label="CVSS">
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <CVSSBadge score={f.cvss} />
            <span className="text-ink-muted">
              {ratingInfo[f.cvss.rating].label} · {f.cvss.kind}
            </span>
          </p>
          <p className="font-mono text-xs break-all text-ink-soft">{f.cvss.vector}</p>
          {f.severity_source === "manual" && (
            <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
              The severity is overridden: the CVSS score rates it {ratingInfo[f.cvss.rating].label}. Reason:{" "}
              <span className="whitespace-pre-wrap">{f.severity_reason}</span>
            </p>
          )}
        </section>
      )}
      {f.cwe !== undefined && (
        <section aria-label="CWE">
          <CWEView cwe={f.cwe} rationale={warningRationale(f.cwe, f.vulnatrix?.note)} />
        </section>
      )}
      {f.translation_needed && (
        <p className="flex flex-wrap items-center gap-2 rounded-md bg-violet-50 px-3 py-2 text-sm text-violet-900">
          <TranslationBadge />
          The text was copied from the library in {localeLabel(f.template?.locale ?? "")}, not in the report language. Translate
          it, then clear the mark in the editor.
        </p>
      )}
      <p className="text-xs text-ink-muted">
        Created by {f.created_by.display_name}, {formatTime(f.created_at)} · updated by {f.updated_by.display_name},{" "}
        {formatTime(f.updated_at)}
        {f.template !== undefined &&
          ` · from library template version ${String(f.template.version)} (${f.template.locale})${f.template.id === undefined ? ", since deleted" : ""}`}
      </p>
      {f.vulnatrix !== undefined && (
        <InternalNote id={f.vulnatrix.id} version={f.vulnatrix.version} note={f.vulnatrix.note} cwe={f.cwe} />
      )}
      <EvidenceProvider engagementId={engagementId} findingId={f.id}>
        {sections.map(
          (s) =>
            !isEmptyDoc(s.doc) && (
              <section key={s.label} className="space-y-1">
                <h5 className="text-sm font-semibold text-ink-muted">{s.label}</h5>
                <MarkdownView doc={s.doc} label={s.label} />
              </section>
            ),
        )}
      </EvidenceProvider>
      <section className="space-y-1">
        <h5 className="text-sm font-semibold text-ink-muted">Affected assets</h5>
        {f.assets.length === 0 ? (
          <p className="text-sm text-ink-muted">None recorded.</p>
        ) : (
          <ul aria-label="Affected assets" className="space-y-1 text-sm">
            {f.assets.map((a) => (
              <li key={`${a.type} ${a.value} ${a.ports}`} className="flex flex-wrap items-center gap-2">
                <span className="text-ink-muted">{scopeTypeInfo(a.type)?.label ?? a.type}</span>
                <span className="font-mono break-all">{a.value}</span>
                {a.ports !== "" && <span className="text-ink-muted">ports {a.ports}</span>}
                <span className={`rounded px-2 py-0.5 text-xs font-medium ${coverageInfo[a.coverage].tone}`}>
                  {coverageInfo[a.coverage].label}
                  {a.coverage !== "in_scope" && a.acknowledged && " (acknowledged)"}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
      <EvidenceSection engagementId={engagementId} findingId={f.id} locked={locked} />
      <RemediationSection engagementId={engagementId} findingId={f.id} />
      <CommentsSection engagementId={engagementId} findingId={f.id} />
      {confirmSave && (
        <div role="alertdialog" aria-label="Save as template" className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950">
          <p className="font-semibold">Every internal user can read and change the library.</p>
          <p>
            The title, severity and text are copied into a new template in {localeLabel(reportLocale)}; assets and evidence are
            not. If the text names the client, its hosts, addresses, people or credentials, edit the template right after
            saving and make it generic.
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              className={primaryButton}
              disabled={busy}
              onClick={() => {
                void saveAsTemplate();
              }}
            >
              Save to the library
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setConfirmSave(false);
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {back}
        {!locked && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setMessage(null);
              setView({ kind: "edit", id: f.id });
            }}
          >
            Edit
          </button>
        )}
        {!confirmSave && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setConfirmSave(true);
            }}
          >
            Save as template
          </button>
        )}
        {locked ? null : confirmDelete ? (
          <>
            <button
              type="button"
              className={dangerButton}
              disabled={busy}
              onClick={() => {
                void remove();
              }}
            >
              Delete for good
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setConfirmDelete(false);
              }}
            >
              Keep it
            </button>
          </>
        ) : (
          <button
            type="button"
            className={dangerButton}
            onClick={() => {
              setConfirmDelete(true);
            }}
          >
            Delete
          </button>
        )}
      </div>
    </article>
  );
}

// The editor.

interface AssetRow {
  /** Identifies the row while it is edited. */
  readonly rowId: number;
  readonly type: ScopeItemType;
  readonly value: string;
  readonly ports: string;
}

/** How a finding is scored in the editor: not at all, or with a vector of a version. */
type Scoring = "none" | CVSSVersion;

/**
 * The severity part of the request. Without a vector the
 * severity is sent as chosen ("" sends none, and the server asks for one).
 * With a vector, "" (derived) sends no severity; a chosen severity is sent
 * and, unless the preview shows it equals the score's rating, the override
 * reason with it.
 */
export function severityInput(
  scoring: Scoring,
  vector: string,
  choice: Severity | "",
  derived: Severity | undefined,
  reason: string,
): Pick<FindingInput, "cvss" | "severity" | "severity_reason"> {
  if (scoring === "none" || vector.trim() === "") {
    return choice === "" ? {} : { severity: choice };
  }
  if (choice === "") {
    return { cvss: vector };
  }
  return choice === derived ? { cvss: vector, severity: choice } : { cvss: vector, severity: choice, severity_reason: reason };
}

/** What the severity editor starts with: a finding or a library template. */
interface SeverityStart {
  readonly severity: Severity;
  readonly severity_source: FindingSummary["severity_source"];
  readonly severity_reason: string;
  readonly cvss?: CVSSScore;
}

/** State of the severity editor (SeverityFields), shared by findings and library templates. */
interface SeverityState {
  readonly scoring: Scoring;
  readonly setScoring: (s: Scoring) => void;
  readonly vector: string;
  readonly setVector: (v: string) => void;
  /** "" means derived from the score. */
  readonly severity: Severity | "";
  readonly setSeverity: (s: Severity | "") => void;
  readonly reason: string;
  readonly setReason: (r: string) => void;
  readonly derived: Severity | undefined;
  readonly metricsComplete: boolean;
  readonly preview: ReturnType<typeof useCVSSScore>;
}

/** A new item starts with the configured CVSS version; an existing one with what it has. */
export function useSeverityState(initial: SeverityStart | undefined, cvssDefault: CVSSVersion): SeverityState {
  const [scoring, setScoring] = useState<Scoring>(initial === undefined ? cvssDefault : (initial.cvss?.version ?? "none"));
  const [vector, setVector] = useState(initial?.cvss?.vector ?? "");
  const [severity, setSeverity] = useState<Severity | "">(
    initial === undefined ? "" : initial.cvss !== undefined && initial.severity_source === "cvss" ? "" : initial.severity,
  );
  const [reason, setReason] = useState(initial?.severity_reason ?? "");
  const metricsComplete = scoring !== "none" && (vectorVersion(vector) !== scoring || baseComplete(scoring, parseVector(vector)));
  const preview = useCVSSScore(vector, metricsComplete);
  const derived = preview?.ok === true ? severityOfRating(preview.score.rating) : undefined;
  return { scoring, setScoring, vector, setVector, severity, setSeverity, reason, setReason, derived, metricsComplete, preview };
}

/** The severity part of a request from the editor state. */
export const severityRequest = (s: SeverityState) => severityInput(s.scoring, s.vector, s.severity, s.derived, s.reason);

/** Severity, scoring with the CVSS calculator, and the override reason. */
export function SeverityFields({ state }: { readonly state: SeverityState }) {
  const { scoring, setScoring, vector, setVector, severity, setSeverity, reason, setReason, derived, metricsComplete, preview } = state;
  const scored = scoring !== "none";
  const overridden = scored && vector.trim() !== "" && severity !== "" && severity !== derived;
  return (
    <>
      <label className={`${labelClass} sm:max-w-xs`}>
        Severity
        <select
          className={inputClass}
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value as Severity | "");
          }}
        >
          {scored && <option value="">From CVSS{derived === undefined ? "" : ` (${severityInfo(derived)?.label ?? derived})`}</option>}
          {severities.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </select>
      </label>
      <fieldset className="space-y-3">
        <legend className={labelClass}>Scoring</legend>
        <div role="radiogroup" aria-label="Scoring" className="flex flex-wrap gap-4 text-sm">
          {(
            [
              { value: "none", label: "No CVSS score" },
              { value: "3.1", label: "CVSS 3.1" },
              { value: "4.0", label: "CVSS 4.0" },
            ] as const
          ).map((o) => (
            <label key={o.value} className="flex items-center gap-1">
              <input
                type="radio"
                name="scoring"
                checked={scoring === o.value}
                onChange={() => {
                  setScoring(o.value);
                  if (o.value !== vectorVersion(vector)) {
                    setVector("");
                  }
                  if (o.value === "none" && severity === "") {
                    setSeverity(derived ?? "medium");
                  }
                }}
              />
              {o.label}
            </label>
          ))}
        </div>
        {scored && (
          <CVSSCalculator
            key={scoring}
            version={scoring}
            vector={vector}
            preview={metricsComplete ? preview : undefined}
            onChange={(next) => {
              const v = vectorVersion(next);
              if (v !== undefined && v !== scoring) {
                setScoring(v);
              }
              setVector(next);
            }}
          />
        )}
        {overridden && (
          <label className={labelClass}>
            Reason for overriding the CVSS rating
            <textarea
              className={inputClass}
              required
              rows={2}
              maxLength={2000}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
            />
            <span className="text-xs font-normal text-ink-muted">
              {derived === undefined
                ? "Needed if the severity differs from the CVSS rating."
                : `The CVSS score rates this ${severityInfo(derived)?.label ?? derived}. The reason is shown with it.`}
            </span>
          </label>
        )}
      </fieldset>
    </>
  );
}

function toInput(
  title: string,
  severity: Pick<FindingInput, "cvss" | "severity" | "severity_reason">,
  text: { description: string; impact: string; recommendation: string; references: string },
  assets: readonly AssetRow[],
): FindingInput {
  return {
    title,
    ...severity,
    ...text,
    assets: assets.map((a) => ({
      type: a.type,
      value: a.value,
      ...(scopeTypeInfo(a.type)?.ports === true && a.ports.trim() !== "" ? { ports: a.ports } : {}),
    })),
  };
}

function FindingEditor({
  engagementId,
  initial,
  cvssDefault = "3.1",
  onDone,
  onCancel,
}: {
  readonly engagementId: string;
  readonly initial?: Finding;
  readonly cvssDefault?: CVSSVersion;
  readonly onDone: (f: Finding | null, message: string) => void;
  readonly onCancel: () => void;
}) {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState(initial?.title ?? "");
  const severity = useSeverityState(initial, cvssDefault);
  const [cwe, setCWE] = useState<CWE | undefined>(initial?.cwe);
  const [text, setText] = useState({
    description: initial?.description ?? "",
    impact: initial?.impact ?? "",
    recommendation: initial?.recommendation ?? "",
    references: initial?.references ?? "",
  });
  const [assets, setAssets] = useState<readonly AssetRow[]>(
    initial?.assets.map((a, i) => ({ rowId: i, type: a.type, value: a.value, ports: a.ports })) ?? [],
  );
  const [nextRow, setNextRow] = useState(initial?.assets.length ?? 0);
  const [translationNeeded, setTranslationNeeded] = useState(initial?.translation_needed ?? false);
  const [warnings, setWarnings] = useState<readonly string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save(acknowledge?: readonly string[], reason?: string) {
    setError(null);
    setBusy(true);
    const body: FindingInput = {
      ...toInput(title, severityRequest(severity), text, assets),
      ...cweRequest(initial?.cwe, cwe),
      // Only a copy of a library template carries the mark.
      ...(initial?.template === undefined ? {} : { translation_needed: translationNeeded }),
      ...(acknowledge === undefined ? {} : { acknowledge: [...acknowledge] }),
      ...(reason === undefined ? {} : { reason }),
    };
    try {
      const { data, error: problem, response } =
        initial === undefined
          ? await api.POST("/engagements/{id}/findings", { params: { path: { id: engagementId } }, body })
          : await api.PUT("/engagements/{id}/findings/{findingId}", {
              params: { path: { id: engagementId, findingId: initial.id }, ...ifMatch(initial.version) },
              body,
            });
      if (data !== undefined) {
        await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
        onDone(responseFinding(data), initial === undefined ? `The finding “${data.title}” was added.` : `The finding “${data.title}” was saved.`);
        return;
      }
      const p = toProblem(response, problem);
      if (p.code === "preconditions_unmet") {
        setWarnings(p.warnings ?? []);
        return;
      }
      setWarnings(null);
      setError(findingErrorMessage(p));
      if (p.code === "version_mismatch" && initial !== undefined) {
        await queryClient.invalidateQueries({ queryKey: keys.one(engagementId, initial.id) });
      }
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    void save();
  }

  function setAsset(i: number, change: Partial<AssetRow>) {
    setWarnings(null);
    setAssets(assets.map((a, j) => (j === i ? { ...a, ...change } : a)));
  }

  const markdownFields = [
    { key: "description", label: "Description" },
    { key: "impact", label: "Impact" },
    { key: "recommendation", label: "Recommendation" },
    { key: "references", label: "References" },
  ] as const;

  // The acknowledgement has a form of its own: it stays outside the editor's
  // form, or its submit would bubble into it.
  return (
    <div className="space-y-3">
      <form
        className={`${cardClass} space-y-4`}
        aria-label={initial === undefined ? "New finding" : "Edit finding"}
        onSubmit={submit}
      >
        <label className={labelClass}>
          Title
          <input
            className={inputClass}
            required
            maxLength={findingLimits.title}
            value={title}
            onChange={(e) => {
              setTitle(e.target.value);
            }}
          />
        </label>
        <SeverityFields state={severity} />
        <CWEField value={cwe} onChange={setCWE} />
        {markdownFields.map((m) => (
          <MarkdownField
            key={m.key}
            label={m.label}
            value={text[m.key]}
            maxLength={findingLimits.markdown}
            rows={m.key === "description" ? 8 : 4}
            onChange={(v) => {
              setText({ ...text, [m.key]: v });
            }}
          />
        ))}
        <fieldset className="space-y-2">
          <legend className={labelClass}>Affected assets</legend>
          <p className="text-xs text-ink-muted">
            Written like scope items. Assets outside the scope can be recorded, but need an acknowledgement with a reason.
          </p>
          {assets.map((a, i) => {
            const info = scopeTypeInfo(a.type);
            const n = String(i + 1);
            return (
              <div key={a.rowId} className="grid gap-2 sm:grid-cols-[10rem_1fr_8rem_auto]">
                <select
                  aria-label={`Asset ${n} type`}
                  className={inputClass}
                  value={a.type}
                  onChange={(e) => {
                    setAsset(i, { type: e.target.value as ScopeItemType });
                  }}
                >
                  {scopeTypes.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
                <input
                  aria-label={`Asset ${n} value`}
                  className={inputClass}
                  required
                  maxLength={findingLimits.value}
                  placeholder={info?.example}
                  value={a.value}
                  onChange={(e) => {
                    setAsset(i, { value: e.target.value });
                  }}
                />
                <input
                  aria-label={`Asset ${n} ports`}
                  className={inputClass}
                  maxLength={findingLimits.ports}
                  placeholder="ports"
                  disabled={info?.ports !== true}
                  value={info?.ports === true ? a.ports : ""}
                  onChange={(e) => {
                    setAsset(i, { ports: e.target.value });
                  }}
                />
                <button
                  type="button"
                  className={dangerButton}
                  aria-label={`Remove asset ${n}`}
                  onClick={() => {
                    setWarnings(null);
                    setAssets(assets.filter((_, j) => j !== i));
                  }}
                >
                  Remove
                </button>
              </div>
            );
          })}
          {assets.length < findingLimits.assets && (
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setWarnings(null);
                setAssets([...assets, { rowId: nextRow, type: "domain", value: "", ports: "" }]);
                setNextRow(nextRow + 1);
              }}
            >
              Add asset
            </button>
          )}
        </fieldset>
        {initial?.template !== undefined && (
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={translationNeeded}
              onChange={(e) => {
                setTranslationNeeded(e.target.checked);
              }}
            />
            The text still needs translating into the report language
          </label>
        )}
        {error !== null && (
          <p role="alert" className="text-sm text-red-800">
            {error}
          </p>
        )}
        <div className="flex gap-3">
          <button type="submit" className={primaryButton} disabled={busy || warnings !== null}>
            {initial === undefined ? "Add finding" : "Save finding"}
          </button>
          <button type="button" className={secondaryButton} onClick={onCancel}>
            Cancel
          </button>
        </div>
      </form>
      {warnings !== null && (
        <AcknowledgeForm
          key={warnings.join(",")}
          label="Scope warnings of the finding"
          intro="Affected assets lie outside the scope. You can record them, but every warning must be acknowledged and the reason is recorded in the engagement timeline and the audit log."
          warnings={warnings}
          describe={(w) => assetWarningText(w, assets)}
          busy={busy}
          onSubmit={(reason) => {
            void save(warnings, reason);
          }}
          onCancel={() => {
            setWarnings(null);
          }}
        />
      )}
    </div>
  );
}