// The reports of an engagement: the written management
// summary, report versions asked for with a template version and rendered
// in the background, their PDFs, and their finalization. A version never
// changes; one that is not final can be deleted. With review required,
// another user than the requester finalizes. The server enforces all of it;
// the page only offers what can succeed. A retest report
// is a version made of one completed retest round with a retest template; it
// refers to a final report version by number and PDF SHA-256.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, labelClass, inputClass, primaryButton, secondaryButton } from "../shared/ui";
import { AcknowledgeForm } from "./acknowledge";
import { DeliveryControls, downloadsKey } from "./delivery";
import { api, responseDoc, type MarkdownNode, type ReportVersion } from "./api/client";
import { formatSize, storageQueryKey } from "./files";
import { timelineQueryKey } from "./lifecycle";
import { isEmptyDoc, MarkdownField, MarkdownView } from "./markdown";
import { localeLabel } from "./locales";
import { useSession } from "./session";

/** Maximum length of the summary (api/internal.openapi.yaml). */
const maxSummary = 20000;

const summaryKey = (id: string) => ["engagements", id, "report-summary"] as const;
const versionsKey = (id: string) => ["engagements", id, "reports"] as const;

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

function requestId(response: Response): string | undefined {
  return response.headers.get("X-Request-ID") ?? undefined;
}

interface Summary {
  readonly summary: string;
  readonly doc: MarkdownNode;
  readonly version: number;
  readonly updatedBy?: string;
  readonly updatedAt?: string;
}

async function fetchSummary(engagementId: string): Promise<Summary> {
  const { data, response } = await api.GET("/engagements/{id}/report-summary", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return {
    summary: data.summary,
    doc: responseDoc(data.doc),
    version: data.version,
    ...(data.updated_by === undefined ? {} : { updatedBy: data.updated_by.display_name }),
    ...(data.updated_at === undefined ? {} : { updatedAt: data.updated_at }),
  };
}

/** A version with a plain warnings array (see responseArray). */
export type Version = Omit<ReportVersion, "warnings"> & { readonly warnings: readonly string[] };

interface VersionList {
  readonly items: readonly Version[];
  readonly rendererAvailable: boolean;
  readonly reviewRequired: boolean;
}

async function fetchVersions(engagementId: string): Promise<VersionList> {
  const { data, response } = await api.GET("/engagements/{id}/reports", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return {
    items: responseArray(data.items).map((v) => ({ ...v, warnings: responseArray(v.warnings) })),
    rendererAvailable: data.renderer_available,
    reviewRequired: data.review_required,
  };
}

/** What a report version is made from: the engagement (report) or one completed retest round (retest). */
type ReportKind = "report" | "retest";

interface TemplateChoice {
  readonly id: string;
  readonly label: string;
  readonly locales: readonly string[];
  readonly kind: ReportKind;
}

/** Every template version the report data fits (data schema 1), newest first per template. */
async function fetchTemplateChoices(): Promise<readonly TemplateChoice[]> {
  const { data, response } = await api.GET("/report-templates");
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return responseArray(data.items).flatMap((t) =>
    responseArray(t.versions)
      .filter((v) => v.data_schema === 1)
      .map((v) => ({
        id: v.id,
        label: `${t.name} – version ${String(v.number)}${v.builtin ? " (built-in)" : ""}`,
        locales: responseArray(v.locales),
        kind: v.kind,
      })),
  );
}

interface RoundChoice {
  readonly id: string;
  readonly number: number;
}

/** The completed retest rounds of an engagement, newest first: what a retest report can be made of. */
async function fetchCompletedRounds(engagementId: string): Promise<readonly RoundChoice[]> {
  const { data, response } = await api.GET("/engagements/{id}/retests", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return responseArray(data.items)
    .filter((r) => r.state === "completed")
    .map((r) => ({ id: r.id, number: r.number }))
    .sort((a, b) => b.number - a.number);
}

/**
 * The final report versions a retest report can refer to, newest first. The
 * default is the newest one published to the client, else the newest final.
 */
export function originalChoices(items: readonly Version[]): {
  readonly choices: readonly Version[];
  readonly preferred: Version | undefined;
} {
  const choices = items.filter((v) => v.kind === "report" && v.finalized !== undefined).sort((a, b) => b.number - a.number);
  return { choices, preferred: choices.find((v) => v.published !== undefined) ?? choices[0] };
}

/** The URL of a version's PDF or DOCX; the server sends it as an attachment. */
export function reportDownloadUrl(engagementId: string, reportId: string, format: "pdf" | "docx" = "pdf"): string {
  const base = `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(engagementId)}/reports/${encodeURIComponent(reportId)}`;
  return `${base}/${format === "docx" ? "docx" : "content"}`;
}

const reportWarningTexts: Partial<Record<string, string>> = {
  "report.findings_not_final": "The version includes findings that were not final when it was rendered.",
  "report.translation_needed": "The version includes findings whose text still needed translating into the report language.",
  "report.catalog_fallback": "The template lacks texts in the report language; English ones are shown instead.",
  "report.assets_out_of_scope":
    "The version includes findings with an affected asset that the scope did not cover when it was rendered (the scope may have changed).",
  "report.cvss_stale":
    "The version includes findings whose stored CVSS score differs from what the current scoring gives their vector; the report shows the stored score. Saving the finding again updates it.",
  "report.original_superseded":
    "The retest report refers to a report version that a newer final report version has replaced since; the client may expect the newer one.",
};

/**
 * Why a version cannot be published or withdrawn now: a retest report needs its original published, and a version
 * that published retest reports refer to stays published until they are
 * withdrawn. The server enforces both.
 */
export function deliveryBlocks(
  v: Version,
  all: readonly Version[],
): { readonly publishBlocked: string | undefined; readonly withdrawBlocked: string | undefined } {
  const original = v.original === undefined ? undefined : all.find((x) => x.id === v.original?.id);
  const publishBlocked =
    v.original !== undefined && original?.published === undefined
      ? `Publish report version ${String(v.original.number)} first: this retest report names it by its SHA-256, so the client must have it.`
      : undefined;
  const referring = all.filter((x) => x.kind === "retest" && x.original?.id === v.id && x.published !== undefined).map((x) => x.number);
  const withdrawBlocked =
    referring.length > 0
      ? `Published retest reports refer to this version (version ${referring.join(", ")}); withdraw them before withdrawing it.`
      : undefined;
  return { publishBlocked, withdrawBlocked };
}

/** What a warning of a report version means, in words. */
export function reportWarningText(code: string): string {
  return reportWarningTexts[code] ?? code;
}

const errorCodeTexts: Partial<Record<string, string>> = {
  compile_error: "The template does not compile with this engagement's data. The renderer's messages are below.",
  timeout: "Rendering took too long.",
  killed: "Rendering used too much memory.",
  output_too_large: "The PDF, or the PDF and the DOCX together, are larger than the renderer allows.",
  unsupported: "The renderer cannot make DOCX files (it has no Pandoc). Ask for a version without DOCX, or ask the administrator.",
  docx_invalid: "The DOCX failed pentmax's safety check and was not stored. The problems are below; please report them.",
  bundle_too_large: "The report data with its images is larger than the renderer allows.",
  template_unavailable: "The stored template is missing or damaged. Contact the administrator.",
  template_invalid: "The template is not valid.",
  quota_exceeded: "The engagement's storage quota is full. Delete files or evidence, then ask for a new version.",
  file_too_large: "The PDF is larger than the file limit.",
  renderer_not_configured: "No renderer is configured.",
  abandoned: "Rendering stopped without a result (the server restarted or the renderer hung).",
};

/** Why a version failed, in words. */
export function failureText(code: string | undefined): string {
  if (code === undefined) {
    return "Rendering failed.";
  }
  if (code.startsWith("render.")) {
    return "The renderer stayed busy or could not be reached. Ask for a new version later.";
  }
  return errorCodeTexts[code] ?? `Rendering failed (${code}).`;
}

/** User-facing message for a refused report operation. */
export function reportErrorMessage(p: Problem): string {
  switch (p.code) {
    case "version_mismatch":
      return "Someone else changed this in the meantime. The current data was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "report_final":
      return "The report version is final. It cannot be finalized again or deleted.";
    case "report_not_ready":
      return "The report version has no PDF (it is still rendering or it failed).";
    case "approver_is_requester":
      return "You asked for this version, so you cannot approve it. Another member of the team must finalize it.";
    case "too_many_records":
      return "The engagement has the maximum number of report versions (200). Delete versions that are not final.";
    case "reports_busy":
      return "Three versions of this engagement are rendering. Wait for them to finish.";
    case "renderer_not_configured":
      return "No renderer is configured, so reports cannot be made. Contact the administrator.";
    case "invalid_field":
      if (p.field === "reason") {
        return p.reason === "required"
          ? "Give a reason for finalizing despite the warnings."
          : "The reason is too long or contains characters that are not allowed.";
      }
      if (p.field === "template_version_id") {
        switch (p.reason) {
          case "unsupported_data_schema":
            return "This template version is made for another report data format.";
          case "template_kind_mismatch":
            return "This template version is made for the other kind of report (report or retest report).";
          case undefined:
          default:
            return "The template version no longer exists. The list was reloaded.";
        }
      }
      if (p.field === "options") {
        return "A retest report has no options; it always shows every finding of the round.";
      }
      if (p.field === "retest_id") {
        return p.reason === "retest_not_completed"
          ? "A retest report is made of a completed round. Complete the round first."
          : "The retest round no longer exists. The list was reloaded.";
      }
      if (p.field === "original_report_version_id") {
        return p.reason === "findings_not_in_original"
          ? "The chosen report version does not contain every finding of the round. Choose a newer final report version."
          : "Choose a final report version (not a draft and not a retest report).";
      }
      if (p.field === "summary") {
        return "The summary is too long or contains characters that are not allowed.";
      }
      return "Some of the entered values are not valid.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or report version no longer exists, or you are no longer on its team.";
    case 503:
      return "The server is busy. Please try again in a moment.";
    default:
      return "The operation failed. Please try again later.";
  }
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

const unreachable: Message = { ok: false, text: "The server could not be reached. Please try again later." };

export function ReportsSection({
  engagementId,
  reportLocale,
  engagementState,
}: {
  readonly engagementId: string;
  readonly reportLocale: string;
  readonly engagementState: string;
}) {
  return (
    <section className="space-y-4" aria-labelledby="reports-heading">
      <h3 id="reports-heading" className="font-semibold">
        Report
      </h3>
      <SummaryEditor engagementId={engagementId} />
      <Versions engagementId={engagementId} reportLocale={reportLocale} engagementState={engagementState} />
    </section>
  );
}

function SummaryEditor({ engagementId }: { readonly engagementId: string }) {
  const summary = useQuery({ queryKey: summaryKey(engagementId), queryFn: () => fetchSummary(engagementId) });
  const [editing, setEditing] = useState(false);
  const [message, setMessage] = useState<Message>(null);
  const frozen = useFrozen();

  if (summary.isPending) {
    return <p className="text-sm text-ink-muted">Loading the summary…</p>;
  }
  if (summary.isError) {
    return <p role="alert">The summary could not be loaded. Please try again later.</p>;
  }
  const s = summary.data;
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h4 className="text-sm font-semibold">Management summary</h4>
        {!editing && !frozen && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setMessage(null);
              setEditing(true);
            }}
          >
            {s.version === 0 ? "Write summary" : "Edit summary"}
          </button>
        )}
      </div>
      <p className="text-xs text-ink-muted">
        Shown at the start of every report version rendered after it is saved; versions already made keep theirs.
      </p>
      <MessageLine message={message} />
      {editing ? (
        // Keyed by version: a reload after a conflict starts from the stored text.
        <SummaryForm
          key={s.version}
          engagementId={engagementId}
          summary={s}
          onDone={(m) => {
            setMessage(m);
            if (m?.ok === true) {
              setEditing(false);
            }
          }}
          onCancel={() => {
            setEditing(false);
          }}
        />
      ) : isEmptyDoc(s.doc) ? (
        <p className="text-sm text-ink-muted">No summary written yet.</p>
      ) : (
        <div className="rounded-md border border-line p-3">
          <MarkdownView doc={s.doc} label="Management summary" />
          {s.updatedBy !== undefined && s.updatedAt !== undefined && (
            <p className="mt-2 text-xs text-ink-muted">
              Last changed by {s.updatedBy}, {new Date(s.updatedAt).toLocaleString()}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function SummaryForm({
  engagementId,
  summary,
  onDone,
  onCancel,
}: {
  readonly engagementId: string;
  readonly summary: Summary;
  readonly onDone: (m: Message) => void;
  readonly onCancel: () => void;
}) {
  const queryClient = useQueryClient();
  const [text, setText] = useState(summary.summary);
  const [busy, setBusy] = useState(false);

  async function save(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    try {
      const { error, response } = await api.PUT("/engagements/{id}/report-summary", {
        params: { path: { id: engagementId }, ...ifMatch(summary.version) },
        body: { summary: text },
      });
      onDone(response.ok ? { ok: true, text: "The summary was saved." } : { ok: false, text: reportErrorMessage(toProblem(response, error)) });
    } catch {
      onDone(unreachable);
    } finally {
      setBusy(false);
      await queryClient.invalidateQueries({ queryKey: summaryKey(engagementId) });
    }
  }

  return (
    <form
      className="space-y-3"
      aria-label="Management summary"
      onSubmit={(e) => {
        void save(e);
      }}
    >
      <MarkdownField label="Summary" value={text} onChange={setText} maxLength={maxSummary} rows={8} />
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy}>
          Save summary
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function Versions({
  engagementId,
  reportLocale,
  engagementState,
}: {
  readonly engagementId: string;
  readonly reportLocale: string;
  readonly engagementState: string;
}) {
  const versions = useQuery({
    queryKey: versionsKey(engagementId),
    queryFn: () => fetchVersions(engagementId),
    // Poll while a version renders.
    refetchInterval: (q) => (q.state.data?.items.some((v) => v.status === "pending") === true ? 2000 : false),
  });
  const [message, setMessage] = useState<Message>(null);
  const frozen = useFrozen();

  if (versions.isPending) {
    return <p className="text-sm text-ink-muted">Loading the report versions…</p>;
  }
  if (versions.isError) {
    return <p role="alert">The report versions could not be loaded. Please try again later.</p>;
  }
  const { items, rendererAvailable, reviewRequired } = versions.data;
  return (
    <div className="space-y-3">
      <h4 className="text-sm font-semibold">Versions</h4>
      <p className="text-xs text-ink-muted">
        Each version is rendered from the engagement as it is when rendering starts, in {localeLabel(reportLocale)}, and never changes
        afterwards. The report language is fixed once a version exists.{" "}
        {reviewRequired
          ? "Review is required: another member of the team finalizes a version than the one who asked for it."
          : "Anyone on the team can finalize a version."}{" "}
        A final version cannot be deleted; it reaches the client only when it is published to the client&apos;s portal.
      </p>
      <MessageLine message={message} />
      {frozen ? null : rendererAvailable ? (
        <GenerateForm engagementId={engagementId} reportLocale={reportLocale} versions={items} onDone={setMessage} />
      ) : (
        <p className="rounded-md bg-amber-50 px-4 py-2 text-sm text-amber-900">
          No renderer is configured, so new report versions cannot be made. Contact the administrator.
        </p>
      )}
      {items.length === 0 ? (
        <p className="text-sm text-ink-muted">No report versions yet.</p>
      ) : (
        <ul className="space-y-3" aria-label="Report versions">
          {items.map((v) => (
            <VersionItem
              key={v.id}
              engagementId={engagementId}
              engagementState={engagementState}
              version={v}
              all={items}
              reviewRequired={reviewRequired}
              onMessage={setMessage}
            />
          ))}
        </ul>
      )}
    </div>
  );
}

function GenerateForm({
  engagementId,
  reportLocale,
  versions,
  onDone,
}: {
  readonly engagementId: string;
  readonly reportLocale: string;
  readonly versions: readonly Version[];
  readonly onDone: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  const templates = useQuery({ queryKey: ["report-templates", "choices"], queryFn: fetchTemplateChoices });
  const [kind, setKind] = useState<ReportKind>("report");
  const rounds = useQuery({
    queryKey: [...versionsKey(engagementId), "completed-rounds"],
    queryFn: () => fetchCompletedRounds(engagementId),
    enabled: kind === "retest",
  });
  const [templateVersion, setTemplateVersion] = useState("");
  const [round, setRound] = useState("");
  const [original, setOriginal] = useState("");
  const [authorizations, setAuthorizations] = useState(false);
  // A version for the client holds no drafts unless asked to.
  const [finalOnly, setFinalOnly] = useState(true);
  const [cwe, setCWE] = useState(false);
  const [docx, setDocx] = useState(false);
  const [busy, setBusy] = useState(false);

  if (templates.isPending) {
    return <p className="text-sm text-ink-muted">Loading the report templates…</p>;
  }
  if (templates.isError) {
    return <p role="alert">The report templates could not be loaded. Please try again later.</p>;
  }
  const choices = templates.data.filter((c) => c.kind === kind);
  const chosen = choices.find((c) => c.id === templateVersion) ?? choices[0];
  const roundChoices = rounds.data ?? [];
  const chosenRound = roundChoices.find((r) => r.id === round) ?? roundChoices[0];
  const originals = originalChoices(versions);
  const chosenOriginal = originals.choices.find((v) => v.id === original) ?? originals.preferred;
  const retestReady = chosenRound !== undefined && chosenOriginal !== undefined;

  async function generate(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (chosen === undefined || (kind === "retest" && !retestReady)) {
      return;
    }
    onDone(null);
    setBusy(true);
    try {
      const body =
        kind === "retest" && chosenRound !== undefined && chosenOriginal !== undefined
          ? {
              template_version_id: chosen.id,
              include_authorizations: false,
              final_findings_only: false,
              include_cwe: false,
              docx,
              retest: { retest_id: chosenRound.id, original_report_version_id: chosenOriginal.id },
            }
          : { template_version_id: chosen.id, include_authorizations: authorizations, final_findings_only: finalOnly, include_cwe: cwe, docx };
      const { data, error, response } = await api.POST("/engagements/{id}/reports", {
        params: { path: { id: engagementId } },
        body,
      });
      onDone(
        data === undefined
          ? { ok: false, text: reportErrorMessage(toProblem(response, error)) }
          : { ok: true, text: `Version ${String(data.number)} is being rendered.` },
      );
    } catch {
      onDone(unreachable);
    } finally {
      setBusy(false);
      await queryClient.invalidateQueries({ queryKey: versionsKey(engagementId) });
      await queryClient.invalidateQueries({ queryKey: ["report-templates"] });
    }
  }

  return (
    <form
      className={`${cardClass} space-y-3`}
      aria-label="New report version"
      onSubmit={(e) => {
        void generate(e);
      }}
    >
      <fieldset className="flex flex-wrap gap-4 text-sm">
        <legend className="sr-only">Kind of report</legend>
        <label className="flex items-center gap-2">
          <input
            type="radio"
            name="report-kind"
            checked={kind === "report"}
            onChange={() => {
              setKind("report");
            }}
          />
          Report
        </label>
        <label className="flex items-center gap-2">
          <input
            type="radio"
            name="report-kind"
            checked={kind === "retest"}
            onChange={() => {
              setKind("retest");
            }}
          />
          Retest report
        </label>
      </fieldset>
      {kind === "retest" && (
        <p className="text-xs text-ink-muted">
          A retest report shows the results of one completed retest round. It refers to a final report version by its number and the
          SHA-256 of its PDF; that version must contain every finding of the round.
        </p>
      )}
      {choices.length === 0 ? (
        <p className="text-sm text-ink-muted">
          No {kind === "retest" ? "retest report" : "report"} template fits the report data. Ask an administrator to upload one.
        </p>
      ) : (
        <GenerateFields
          kind={kind}
          choices={choices}
          chosen={chosen}
          reportLocale={reportLocale}
          onTemplate={setTemplateVersion}
          rounds={rounds}
          roundChoices={roundChoices}
          chosenRound={chosenRound}
          onRound={setRound}
          originals={originals.choices}
          chosenOriginal={chosenOriginal}
          onOriginal={setOriginal}
          authorizations={authorizations}
          onAuthorizations={setAuthorizations}
          finalOnly={finalOnly}
          onFinalOnly={setFinalOnly}
          cwe={cwe}
          onCWE={setCWE}
        />
      )}
      {choices.length > 0 && (
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={docx}
            onChange={(e) => {
              setDocx(e.target.checked);
            }}
          />
          <span>
            Also make a DOCX (Word) file from the same data. The PDF stays the document of record; the DOCX is an editable copy with the
            template&apos;s texts and Word styles, without the PDF&apos;s page layout.
          </span>
        </label>
      )}
      <button type="submit" className={primaryButton} disabled={busy || chosen === undefined || (kind === "retest" && !retestReady)}>
        {kind === "retest" ? "Make retest report version" : "Make report version"}
      </button>
    </form>
  );
}

function GenerateFields({
  kind,
  choices,
  chosen,
  reportLocale,
  onTemplate,
  rounds,
  roundChoices,
  chosenRound,
  onRound,
  originals,
  chosenOriginal,
  onOriginal,
  authorizations,
  onAuthorizations,
  finalOnly,
  onFinalOnly,
  cwe,
  onCWE,
}: {
  readonly kind: ReportKind;
  readonly choices: readonly TemplateChoice[];
  readonly chosen: TemplateChoice | undefined;
  readonly reportLocale: string;
  readonly onTemplate: (id: string) => void;
  readonly rounds: { readonly isPending: boolean; readonly isError: boolean };
  readonly roundChoices: readonly RoundChoice[];
  readonly chosenRound: RoundChoice | undefined;
  readonly onRound: (id: string) => void;
  readonly originals: readonly Version[];
  readonly chosenOriginal: Version | undefined;
  readonly onOriginal: (id: string) => void;
  readonly authorizations: boolean;
  readonly onAuthorizations: (on: boolean) => void;
  readonly finalOnly: boolean;
  readonly onFinalOnly: (on: boolean) => void;
  readonly cwe: boolean;
  readonly onCWE: (on: boolean) => void;
}) {
  return (
    <>
      <label className={labelClass}>
        Template
        <select
          className={inputClass}
          value={chosen?.id ?? ""}
          onChange={(e) => {
            onTemplate(e.target.value);
          }}
        >
          {choices.map((c) => (
            <option key={c.id} value={c.id}>
              {c.label}
            </option>
          ))}
        </select>
      </label>
      {chosen !== undefined && !chosen.locales.includes(reportLocale) && (
        <p className="text-xs text-amber-900">
          This template has no texts in {localeLabel(reportLocale)}; its English texts are used and finalizing warns about it.
        </p>
      )}
      {kind === "retest" ? (
        <>
          {rounds.isPending ? (
            <p className="text-sm text-ink-muted">Loading the retest rounds…</p>
          ) : rounds.isError ? (
            <p role="alert">The retest rounds could not be loaded. Please try again later.</p>
          ) : roundChoices.length === 0 ? (
            <p className="text-sm text-ink-muted">No retest round is completed yet. A retest report is made of a completed round.</p>
          ) : (
            <label className={labelClass}>
              Retest round
              <select
                className={inputClass}
                value={chosenRound?.id ?? ""}
                onChange={(e) => {
                  onRound(e.target.value);
                }}
              >
                {roundChoices.map((r) => (
                  <option key={r.id} value={r.id}>
                    Round {r.number}
                  </option>
                ))}
              </select>
            </label>
          )}
          {originals.length === 0 ? (
            <p className="text-sm text-ink-muted">No report version is final yet. A retest report refers to a final report version.</p>
          ) : (
            <label className={labelClass}>
              Original report version
              <select
                className={inputClass}
                value={chosenOriginal?.id ?? ""}
                onChange={(e) => {
                  onOriginal(e.target.value);
                }}
              >
                {originals.map((v) => (
                  <option key={v.id} value={v.id}>
                    Version {v.number}
                    {v.published === undefined ? "" : " (published)"}
                  </option>
                ))}
              </select>
            </label>
          )}
        </>
      ) : (
        <>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={authorizations}
              onChange={(e) => {
                onAuthorizations(e.target.checked);
              }}
            />
            <span>Add the authorization appendix (who authorized the test, when, for how long)</span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={finalOnly}
              onChange={(e) => {
                onFinalOnly(e.target.checked);
              }}
            />
            <span>Only final findings (leave out drafts and findings in review)</span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={cwe}
              onChange={(e) => {
                onCWE(e.target.checked);
              }}
            />
            <span>Show the CWE of the findings (in the PDF, a template of your own must support it)</span>
          </label>
        </>
      )}
    </>
  );
}

const statusTone = {
  pending: "bg-sky-100 text-sky-900",
  ready: "bg-slate-100 text-slate-800",
  failed: "bg-red-100 text-red-900",
} as const;

function statusLabel(v: Version): string {
  if (v.finalized !== undefined) {
    return v.approved ? "Final (approved)" : "Final";
  }
  switch (v.status) {
    case "pending":
      return v.job_state === "running" ? "Rendering…" : "Waiting to render…";
    case "ready":
      return "Ready";
    case "failed":
      return "Failed";
  }
}

function VersionItem({
  engagementId,
  engagementState,
  version: v,
  all,
  reviewRequired,
  onMessage,
}: {
  readonly engagementId: string;
  readonly engagementState: string;
  readonly version: Version;
  readonly all: readonly Version[];
  readonly reviewRequired: boolean;
  readonly onMessage: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  const session = useSession();
  const [pendingWarnings, setPendingWarnings] = useState<readonly string[] | null>(null);
  const [askingDelete, setAskingDelete] = useState(false);
  const [busy, setBusy] = useState(false);
  const frozen = useFrozen();
  const final = v.finalized !== undefined;
  const ownRequest = session.data?.user.id === v.requested_by.id;
  const tone = final ? "bg-green-100 text-green-900" : statusTone[v.status];

  async function refresh() {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: versionsKey(engagementId) }),
      queryClient.invalidateQueries({ queryKey: timelineQueryKey(engagementId) }),
      queryClient.invalidateQueries({ queryKey: storageQueryKey(engagementId) }),
      queryClient.invalidateQueries({ queryKey: downloadsKey(engagementId, v.id) }),
    ]);
  }

  async function finalize(acknowledge?: readonly string[], reason?: string) {
    onMessage(null);
    setBusy(true);
    try {
      const { error, response } = await api.POST("/engagements/{id}/reports/{reportId}/finalize", {
        params: { path: { id: engagementId, reportId: v.id }, ...ifMatch(v.version) },
        body: { ...(acknowledge === undefined ? {} : { acknowledge: [...acknowledge] }), ...(reason === undefined ? {} : { reason }) },
      });
      if (response.ok) {
        setPendingWarnings(null);
        onMessage({ ok: true, text: `Version ${String(v.number)} is final.` });
      } else {
        const p = toProblem(response, error);
        if (p.code === "preconditions_unmet") {
          setPendingWarnings(p.warnings ?? []);
          return;
        }
        setPendingWarnings(null);
        onMessage({ ok: false, text: reportErrorMessage(p) });
      }
    } catch {
      onMessage(unreachable);
    } finally {
      setBusy(false);
      await refresh();
    }
  }

  async function remove() {
    onMessage(null);
    setBusy(true);
    try {
      const { error, response } = await api.DELETE("/engagements/{id}/reports/{reportId}", {
        params: { path: { id: engagementId, reportId: v.id } },
      });
      onMessage(
        response.ok
          ? { ok: true, text: `Version ${String(v.number)} was deleted.` }
          : { ok: false, text: reportErrorMessage(toProblem(response, error)) },
      );
    } catch {
      onMessage(unreachable);
    } finally {
      setBusy(false);
      await refresh();
    }
  }

  return (
    <li className="space-y-2 rounded-md border border-line p-3 text-sm" aria-label={`Report version ${String(v.number)}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">Version {v.number}</span>
          {v.kind === "retest" && <span className="rounded bg-violet-100 px-2 py-0.5 text-xs font-medium text-violet-900">Retest report</span>}
          <span className={`rounded px-2 py-0.5 text-xs font-medium ${tone}`}>{statusLabel(v)}</span>
          <span className="text-ink-muted">
            {v.template.name} v{v.template.number} · {localeLabel(v.locale)}
            {v.retest !== undefined && ` · round ${String(v.retest.number)}`}
            {/* The render job counts the findings: a version has the count once it is ready. */}
            {v.findings !== undefined && ` · ${String(v.findings)} ${v.findings === 1 ? "finding" : "findings"}`}
            {v.final_findings_only && (v.findings === undefined ? " · final findings only" : " (final only)")}
            {v.include_authorizations && " · with authorizations"}
            {v.include_cwe && " · with CWE"}
            {v.docx && " · with DOCX"}
          </span>
        </div>
        <div className="flex flex-wrap gap-2">
          {v.status === "ready" && (
            // The server sends an attachment; download keeps the browser from navigating.
            <a className={secondaryButton} href={reportDownloadUrl(engagementId, v.id)} download>
              Download PDF
            </a>
          )}
          {v.status === "ready" && v.docx_sha256 !== undefined && (
            <a className={secondaryButton} href={reportDownloadUrl(engagementId, v.id, "docx")} download>
              Download DOCX
            </a>
          )}
          {v.status === "ready" && !final && !frozen && pendingWarnings === null && !(reviewRequired && ownRequest) && (
            <button
              type="button"
              className={primaryButton}
              disabled={busy}
              onClick={() => {
                void finalize();
              }}
            >
              {reviewRequired ? "Approve and finalize" : "Finalize"}
            </button>
          )}
          {!final &&
            !frozen &&
            (askingDelete ? (
              <span role="group" aria-label={`Delete version ${String(v.number)}?`} className="inline-flex flex-wrap gap-2">
                <button
                  type="button"
                  className={dangerButton}
                  disabled={busy}
                  onClick={() => {
                    setAskingDelete(false);
                    void remove();
                  }}
                >
                  Yes, delete
                </button>
                <button
                  type="button"
                  className={secondaryButton}
                  onClick={() => {
                    setAskingDelete(false);
                  }}
                >
                  Keep
                </button>
              </span>
            ) : (
              <button
                type="button"
                className={dangerButton}
                aria-label={`Delete version ${String(v.number)}`}
                onClick={() => {
                  setAskingDelete(true);
                }}
              >
                Delete
              </button>
            ))}
        </div>
      </div>
      <p className="text-xs text-ink-muted">
        Made for {new Date(v.generated_at).toLocaleString()} at the request of {v.requested_by.display_name}
        {v.finalized !== undefined &&
          ` · ${v.approved ? "approved" : "finalized"} by ${v.finalized.by.display_name}, ${new Date(v.finalized.at).toLocaleString()}`}
      </p>
      {v.original !== undefined && (
        <p className="break-all text-xs text-ink-muted">
          Refers to report version {v.original.number}, PDF SHA-256 <span className="font-mono">{v.original.pdf_sha256}</span>
        </p>
      )}
      {v.status === "ready" && !final && reviewRequired && ownRequest && (
        <p className="text-xs text-ink-muted">You asked for this version; another member of the team approves it.</p>
      )}
      {v.status === "ready" && v.warnings.length > 0 && !final && pendingWarnings === null && (
        <ul className="list-disc pl-5 text-xs text-amber-900">
          {v.warnings.map((w) => (
            <li key={w}>{reportWarningText(w)}</li>
          ))}
        </ul>
      )}
      {final && (
        <DeliveryControls
          engagementId={engagementId}
          engagementState={engagementState}
          version={v}
          {...deliveryBlocks(v, all)}
          onMessage={onMessage}
          onChanged={refresh}
        />
      )}
      {v.status === "failed" && (
        <div className="space-y-1">
          <p className="text-red-800">{failureText(v.error_code)}</p>
          {v.diagnostics !== undefined && (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded bg-surface-alt p-2 font-mono text-xs text-ink-soft">
              {v.diagnostics}
            </pre>
          )}
        </div>
      )}
      {v.status === "ready" && v.pdf_sha256 !== undefined && v.data_sha256 !== undefined && (
        <p className="break-all font-mono text-xs text-ink-muted">
          PDF {v.pdf_size === undefined ? "" : `${formatSize(v.pdf_size)}, `}SHA-256 {v.pdf_sha256}
          {v.docx_sha256 !== undefined &&
            ` · DOCX ${v.docx_size === undefined ? "" : `${formatSize(v.docx_size)}, `}SHA-256 ${v.docx_sha256}`}{" "}
          · data SHA-256 {v.data_sha256}
        </p>
      )}
      {pendingWarnings !== null && (
        <AcknowledgeForm
          key={pendingWarnings.join(",")}
          label={`Warnings for version ${String(v.number)}`}
          intro={
            <>
              Finalizing version {v.number} raises warnings. You can continue, but every warning must be acknowledged and the reason is
              recorded in the timeline and the audit log.
            </>
          }
          warnings={pendingWarnings}
          describe={reportWarningText}
          busy={busy}
          onSubmit={(reason) => {
            void finalize(pendingWarnings, reason);
          }}
          onCancel={() => {
            setPendingWarnings(null);
          }}
        />
      )}
    </li>
  );
}
