// Report templates for admins: upload a template package
// (ZIP) as a new template or a new version, download a version, preview it
// with sample data as a PDF or a DOCX, delete an unused
// version. Versions never change; a
// version that rendered a report or ships with pentmax cannot be deleted,
// and the page says why.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { ApiError, apiBaseUrl, responseArray, sameOriginFetch } from "../shared/api";
import { saveBlob } from "../shared/download";
import { type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, secondaryButton } from "../shared/ui";
import { api, type ReportTemplate, type ReportTemplateVersion } from "./api/client";
import { formatSize, problemOf, uploadTo } from "./files";
import { localeOptions, useReportLocales } from "./locales";

const queryKey = ["report-templates"] as const;

/** The document a preview renders. */
type PreviewFormat = "pdf" | "docx";

/** A version with plain arrays (see responseArray). */
type TemplateVersion = Omit<ReportTemplateVersion, "locales" | "warnings"> & {
  readonly locales: readonly string[];
  readonly warnings: readonly { readonly file?: string; readonly line?: number; readonly message: string }[];
};

/** A template with plain arrays (see responseArray). */
type ResponseTemplate = Omit<ReportTemplate, "versions"> & { readonly versions: readonly TemplateVersion[] };

interface TemplateList {
  readonly items: readonly ResponseTemplate[];
  readonly maxBytes: number;
  readonly previewAvailable: boolean;
}

async function fetchTemplates(): Promise<TemplateList> {
  const { data, response } = await api.GET("/report-templates");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  const items = responseArray(data.items).map((t) => ({
    ...t,
    versions: responseArray(t.versions).map((v) => ({ ...v, locales: responseArray(v.locales), warnings: responseArray(v.warnings) })),
  }));
  return { items, maxBytes: data.max_bytes, previewAvailable: data.preview_available };
}

const templatesUrl = `${apiBaseUrl("internal")}/report-templates`;

const versionUrl = (v: Pick<ReportTemplateVersion, "id" | "template_id">) =>
  `${templatesUrl}/${encodeURIComponent(v.template_id)}/versions/${encodeURIComponent(v.id)}`;

/** URL of a version's package; the server sends it as an attachment. */
export function templateDownloadUrl(v: Pick<ReportTemplateVersion, "id" | "template_id">): string {
  return `${versionUrl(v)}/content`;
}

/** Why a version cannot be deleted, or null if it can. */
export function deleteBlockedText(v: Pick<ReportTemplateVersion, "delete_blocked">): string | null {
  switch (v.delete_blocked) {
    case "builtin":
      return "Built-in: it ships with pentmax and cannot be deleted. Download it to start your own template.";
    case "in_use":
      return "In use: a report was rendered with this version. Deleting it would make that report impossible to reproduce.";
    case undefined:
    default:
      return null;
  }
}

/** User-facing message for a refused template operation. */
export function templateErrorMessage(p: Problem, maxBytes?: number): string {
  switch (p.code) {
    case "template_invalid":
      return "The template is not valid. Fix the problems below and upload it again.";
    case "template_name_taken":
      return "A template with this name exists. Upload the package as a new version of that template, or change the name in template.json.";
    case "template_name_mismatch":
      return "The name in template.json is not the name of this template. A new version must keep the template's name.";
    case "template_duplicate":
      return p.number === undefined
        ? "The package is identical to an existing version."
        : `The package is identical to version ${String(p.number)}.`;
    case "template_builtin":
      return "Built-in templates cannot be changed or deleted. Download one, rename it in template.json and upload it as a new template.";
    case "template_version_in_use":
      return "A report was rendered with this version, so it cannot be deleted: the report must stay reproducible.";
    case "template_unavailable":
      return "The stored template is missing or damaged. Contact the administrator of the server.";
    case "render_failed":
      switch (p.reason) {
        case "timeout":
        case "killed":
          return "The template took too long or used too much memory to render the sample data.";
        case "unsupported":
          return "The renderer has no Pandoc, so DOCX previews are not available.";
        case "docx_invalid":
          return "The DOCX failed the safety check of its contents. See the problems below.";
        case undefined:
        default:
          return "The template does not render with the sample data. See the renderer's messages below.";
      }
    case "renderer_unavailable":
      return "The renderer is busy or cannot be reached. Try again in a moment.";
    case "renderer_not_configured":
      return "No renderer is configured, so templates cannot be previewed.";
    case "incomplete_upload":
      return "The upload was interrupted. Please try again.";
    case "invalid_field":
      return "The language is not a configured report language.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The template or version no longer exists.";
    case 411:
    case 415:
      return "The browser sent the file in a way the server does not accept. Please try another browser.";
    case 413:
      return maxBytes === undefined
        ? "The package is larger than the upload limit."
        : `The package is larger than the upload limit of ${formatSize(maxBytes)}.`;
    default:
      return "The operation failed. Please try again later.";
  }
}

interface Message {
  readonly ok: boolean;
  readonly text: string;
  readonly problem?: Problem;
}

function errorMessage(p: Problem, maxBytes?: number): Message {
  return { ok: false, text: templateErrorMessage(p, maxBytes), problem: p };
}

const unreachable: Message = { ok: false, text: "The server could not be reached. Please try again later." };

/** "acme-v3-preview-de.pdf" from the response, or a fallback. */
function attachmentName(response: Response, fallback: string): string {
  const m = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "");
  return m?.[1] ?? fallback;
}

export function ReportTemplatesPage() {
  const queryClient = useQueryClient();
  const list = useQuery({ queryKey, queryFn: fetchTemplates });
  const [message, setMessage] = useState<Message | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  if (list.isPending) {
    return <p className="text-ink-muted">Loading the report templates…</p>;
  }
  if (list.isError) {
    return <p role="alert">The report templates could not be loaded. Please try again later.</p>;
  }
  const { items, maxBytes, previewAvailable } = list.data;

  async function upload(file: File, template?: ResponseTemplate) {
    setMessage(null);
    if (file.size > maxBytes) {
      setMessage(errorMessage({ status: 413, code: undefined, violations: [] }, maxBytes));
      return;
    }
    setBusy(file.name);
    try {
      const url = template === undefined ? templatesUrl : `${templatesUrl}/${encodeURIComponent(template.id)}/versions`;
      const response = await uploadTo(url, file);
      if (response.ok) {
        const v = (await response.json()) as ReportTemplateVersion;
        const warnings = responseArray(v.warnings).length;
        setMessage({
          ok: true,
          text:
            `${v.name} version ${String(v.number)} was uploaded.` +
            (warnings > 0 ? ` It has ${String(warnings)} warning${warnings === 1 ? "" : "s"}; see the version below.` : ""),
        });
      } else {
        setMessage(errorMessage(await problemOf(response), maxBytes));
      }
    } catch {
      setMessage(unreachable);
    } finally {
      setBusy(null);
      await queryClient.invalidateQueries({ queryKey });
    }
  }

  async function remove(v: TemplateVersion) {
    setMessage(null);
    try {
      const { response } = await api.DELETE("/report-templates/{templateId}/versions/{versionId}", {
        params: { path: { templateId: v.template_id, versionId: v.id } },
      });
      setMessage(
        response.ok
          ? { ok: true, text: `${v.name} version ${String(v.number)} was deleted.` }
          : errorMessage(await problemOf(response)),
      );
    } catch {
      setMessage(unreachable);
    }
    await queryClient.invalidateQueries({ queryKey });
  }

  async function preview(v: TemplateVersion, locale: string, format: PreviewFormat) {
    setMessage(null);
    setBusy(`${v.name} version ${String(v.number)}`);
    try {
      const response = await sameOriginFetch(
        new Request(`${versionUrl(v)}/preview`, {
          method: "POST",
          body: JSON.stringify({ locale, format }),
          headers: { "Content-Type": "application/json" },
        }),
      );
      if (response.ok) {
        saveBlob(await response.blob(), attachmentName(response, `${v.name}-preview.${format}`));
        setMessage({
          ok: true,
          text: `The ${format.toUpperCase()} preview of ${v.name} version ${String(v.number)} was downloaded.`,
        });
      } else {
        setMessage(errorMessage(await problemOf(response)));
      }
    } catch {
      setMessage(unreachable);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-6">
      <section className={`${cardClass} space-y-3`} aria-labelledby="report-templates-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="report-templates-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Report templates
          </h2>
          <UploadButton
            label="Upload new template"
            busy={busy}
            onFile={(f) => {
              void upload(f);
            }}
          />
        </div>
        <p className="text-sm text-ink-soft">
          A template is a ZIP package with template.json, main.typ and i18n/en.json (see docs/reporting/templates.md).
          Packages are checked on upload: code that could read data outside the template is refused. Up to{" "}
          {formatSize(maxBytes)} per package. Every upload is a new version; versions never change.
        </p>
        {busy !== null && (
          <p role="status" className="text-sm text-ink-muted">
            Working on {busy}…
          </p>
        )}
        {message !== null && <MessageBox message={message} />}
      </section>

      {items.length === 0 ? (
        <p className="text-sm text-ink-muted">No report templates yet.</p>
      ) : (
        items.map((t) => (
          <TemplateCard
            key={t.id}
            template={t}
            busy={busy}
            previewAvailable={previewAvailable}
            onUpload={(f) => {
              void upload(f, t);
            }}
            onDelete={(v) => {
              void remove(v);
            }}
            onPreview={(v, locale, format) => {
              void preview(v, locale, format);
            }}
          />
        ))
      )}
    </div>
  );
}

function MessageBox({ message }: { readonly message: Message }) {
  if (message.ok) {
    return (
      <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
        {message.text}
      </p>
    );
  }
  const problems = message.problem?.problems ?? [];
  const diagnostics = message.problem?.diagnostics;
  return (
    <div role="alert" className="space-y-2 rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
      <p>{message.text}</p>
      {problems.length > 0 && (
        <ul className="list-disc pl-5" aria-label="Problems">
          {problems.map((p, i) => (
            // Problems have no identity; the list never reorders.
            // eslint-disable-next-line @eslint-react/no-array-index-key
            <li key={i}>
              <ProblemText file={p.file} line={p.line} message={p.message} />
            </li>
          ))}
        </ul>
      )}
      {diagnostics !== undefined && diagnostics !== "" && (
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-surface p-2 font-mono text-xs text-slate-800">
          {diagnostics}
        </pre>
      )}
    </div>
  );
}

function ProblemText({
  file,
  line,
  message,
}: {
  readonly file?: string | undefined;
  readonly line?: number | undefined;
  readonly message: string;
}) {
  const where = file === undefined || file === "" ? "" : line !== undefined && line > 0 ? `${file}:${String(line)}` : file;
  return (
    <>
      {where !== "" && <span className="font-mono">{where}: </span>}
      {message}
    </>
  );
}

function UploadButton({
  label,
  busy,
  onFile,
}: {
  readonly label: string;
  readonly busy: string | null;
  readonly onFile: (f: File) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <label className={`${secondaryButton} cursor-pointer`}>
      {label}
      <input
        ref={inputRef}
        type="file"
        accept=".zip,application/zip"
        className="sr-only"
        disabled={busy !== null}
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (inputRef.current !== null) {
            inputRef.current.value = "";
          }
          if (file !== undefined) {
            onFile(file);
          }
        }}
      />
    </label>
  );
}

function TemplateCard({
  template,
  busy,
  previewAvailable,
  onUpload,
  onDelete,
  onPreview,
}: {
  readonly template: ResponseTemplate;
  readonly busy: string | null;
  readonly previewAvailable: boolean;
  readonly onUpload: (f: File) => void;
  readonly onDelete: (v: TemplateVersion) => void;
  readonly onPreview: (v: TemplateVersion, locale: string, format: PreviewFormat) => void;
}) {
  const versions = template.versions;
  const latest = versions[0];
  return (
    <section className={`${cardClass} space-y-3`} aria-label={`Template ${template.name}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold">
          {latest?.title ?? template.name} <span className="font-mono text-sm font-normal text-ink-muted">{template.name}</span>
          {template.builtin && <span className="ml-2 rounded bg-slate-100 px-2 py-0.5 text-xs font-normal text-ink-soft">built-in</span>}
        </h3>
        {!template.builtin && (
          <UploadButton
            label={`Upload new version of ${template.name}`}
            busy={busy}
            onFile={onUpload}
          />
        )}
      </div>
      {latest !== undefined && latest.description !== "" && <p className="text-sm text-ink-soft">{latest.description}</p>}
      <ul className="divide-y divide-line rounded-md border border-line">
        {versions.map((v) => (
          <VersionRow
            key={v.id}
            version={v}
            busy={busy}
            previewAvailable={previewAvailable}
            onDelete={() => {
              onDelete(v);
            }}
            onPreview={(locale, format) => {
              onPreview(v, locale, format);
            }}
          />
        ))}
      </ul>
    </section>
  );
}

function VersionRow({
  version: v,
  busy,
  previewAvailable,
  onDelete,
  onPreview,
}: {
  readonly version: TemplateVersion;
  readonly busy: string | null;
  readonly previewAvailable: boolean;
  readonly onDelete: () => void;
  readonly onPreview: (locale: string, format: PreviewFormat) => void;
}) {
  const { locales } = useReportLocales();
  const [asking, setAsking] = useState(false);
  const [locale, setLocale] = useState("");
  const blocked = deleteBlockedText(v);
  const warnings = v.warnings;
  const label = `${v.name} version ${String(v.number)}`;
  const options = localeOptions(locales);
  const chosen = locale !== "" && locales.includes(locale) ? locale : (options[0]?.value ?? "en");
  return (
    <li className="space-y-2 px-3 py-3 text-sm" aria-label={label}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p>
          <span className="font-medium">Version {v.number}</span>{" "}
          <span className="text-ink-muted">
            {new Date(v.created_at).toLocaleString()}
            {v.uploader_name !== "" && ` by ${v.uploader_name}`} · {formatSize(v.size)}, {v.files} files · languages:{" "}
            {v.locales.join(", ")}
          </span>
        </p>
        <span className="font-mono text-xs text-ink-muted" title={v.sha256}>
          {v.sha256.slice(0, 16)}…
        </span>
      </div>
      {warnings.length > 0 && (
        <details className="rounded-md bg-amber-50 px-3 py-2 text-amber-900">
          <summary>
            {warnings.length} warning{warnings.length === 1 ? "" : "s"}
          </summary>
          <ul className="mt-1 list-disc pl-5">
            {warnings.map((w, i) => (
              // Warnings have no identity; the list never reorders.
              // eslint-disable-next-line @eslint-react/no-array-index-key
              <li key={i}>
                <ProblemText file={w.file} line={w.line} message={w.message} />
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="flex flex-wrap items-end gap-2">
        {/* The server sends an attachment; download keeps the browser from navigating. */}
        <a className={secondaryButton} href={templateDownloadUrl(v)} download={`${v.name}-v${String(v.number)}.zip`}>
          Download
        </a>
        {previewAvailable && (
          <>
            <label className={labelClass}>
              <span className="sr-only">Preview language for {label}</span>
              <select
                className={`${inputClass} mt-0 py-1 text-sm`}
                value={chosen}
                onChange={(e) => {
                  setLocale(e.target.value);
                }}
              >
                {options.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className={secondaryButton}
              disabled={busy !== null}
              aria-label={`Preview ${label}`}
              onClick={() => {
                onPreview(chosen, "pdf");
              }}
            >
              Preview PDF with sample data
            </button>
            <button
              type="button"
              className={secondaryButton}
              disabled={busy !== null}
              aria-label={`Preview DOCX of ${label}`}
              onClick={() => {
                onPreview(chosen, "docx");
              }}
            >
              Preview DOCX with sample data
            </button>
          </>
        )}
        {blocked !== null ? (
          <span className="flex items-center gap-2">
            <button type="button" className={dangerButton} disabled aria-describedby={`blocked-${v.id}`}>
              Delete
            </button>
            <span id={`blocked-${v.id}`} className="text-xs text-ink-muted">
              {blocked}
            </span>
          </span>
        ) : asking ? (
          <span role="group" aria-label={`Delete ${label}?`} className="inline-flex flex-wrap gap-2">
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setAsking(false);
                onDelete();
              }}
            >
              Yes, delete
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setAsking(false);
              }}
            >
              Keep
            </button>
          </span>
        ) : (
          <button
            type="button"
            className={dangerButton}
            aria-label={`Delete ${label}`}
            onClick={() => {
              setAsking(true);
            }}
          >
            Delete
          </button>
        )}
      </div>
    </li>
  );
}
