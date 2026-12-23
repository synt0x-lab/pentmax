// Finding library: templates with a severity, a CWE and their
// text per report locale. Every internal user reads and edits the library;
// only admins delete templates. Findings copy a template (server side), so
// editing a template never changes a finding.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, plainCWE, responseTemplate, type CWE, type Severity, type Template, type TemplateSummary } from "./api/client";
import { CVSSBadge, ratingInfo } from "./cvss";
import { CWECell, CWEField, CWEView, cweLabel, cweRequest } from "./cwe";
import { VulnatrixImport } from "./vulnatrix";
import { InternalNote, RetiredBadge, warningRationale } from "./vulnatrixNote";
import { findingLimits, findingReasonText, SeverityBadge, SeverityFields, severityRequest, useSeverityState } from "./findings";
import { localeLabel, localeOptions, useReportLocales } from "./locales";
import { MarkdownField, MarkdownView, isEmptyDoc } from "./markdown";
import { formatTime } from "./roe";


const keys = {
  list: ["library"] as const,
  one: (tid: string) => ["library", tid] as const,
};

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

const requestId = (r: Response) => r.headers.get("X-Request-ID") ?? undefined;

async function fetchTemplates(): Promise<readonly TemplateSummary[]> {
  const { data, response } = await api.GET("/library/templates");
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return responseArray(data.items).map((t) => ({ ...plainCWE(t), locales: responseArray(t.locales) }));
}

async function fetchTemplate(tid: string): Promise<Template> {
  const { data, response } = await api.GET("/library/templates/{templateId}", { params: { path: { templateId: tid } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return responseTemplate(data);
}

type DocKey = "description" | "impact" | "recommendation" | "references";

const markdownFields: readonly { key: DocKey; label: string }[] = [
  { key: "description", label: "Description" },
  { key: "impact", label: "Impact" },
  { key: "recommendation", label: "Recommendation" },
  { key: "references", label: "References" },
];

/** User-facing message for a refused library change. */
export function libraryErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field":
      if (p.field === "locale") {
        return "That language is not enabled for reports. An administrator configures the report languages.";
      }
      if (p.reason === "unknown_evidence") {
        return "Library text cannot show evidence. Remove the ![alt](evidence:N) references.";
      }
      return findingReasonText(p.field ?? "", p.reason ?? "invalid");
    case "too_many_records":
      return "The library or this template has reached its size limit.";
    case "source_translation":
      return "The template was written in this language; that text cannot be deleted. Delete the whole template instead.";
    case "evidence_referenced":
      return "The finding's text shows evidence, which cannot go into the library. Remove the evidence references from a copy first.";
    case "locale_not_enabled":
      return "The engagement's report language is no longer enabled, so the finding cannot become a template.";
    case "version_mismatch":
      return "Someone else changed this template in the meantime. The current version was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The template no longer exists.";
    case 413:
      return "The template is too large to save.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

type Message = { ok: boolean; text: string } | null;

function MessageLine({ message }: { readonly message: Message }) {
  if (message === null) {
    return null;
  }
  return (
    <p
      role={message.ok ? "status" : "alert"}
      className={`rounded-md px-4 py-2 text-sm ${message.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}
    >
      {message.text}
    </p>
  );
}

function Locales({ locales, source }: { readonly locales: readonly string[]; readonly source: string }) {
  return (
    <span className="flex flex-wrap gap-1">
      {locales.map((l) => (
        <span
          key={l}
          title={l === source ? `${localeLabel(l)}, the language the template was written in` : localeLabel(l)}
          className={`rounded px-1.5 py-0.5 font-mono text-xs ${l === source ? "bg-slate-700 text-white" : "bg-slate-100 text-slate-800"}`}
        >
          {l}
        </span>
      ))}
    </span>
  );
}

const matches = (t: TemplateSummary, filter: string) => {
  const f = filter.trim().toLowerCase();
  return f === "" || t.title.toLowerCase().includes(f) || t.severity === f || t.locales.includes(f) || t.vulnatrix_id?.toLowerCase() === f || (t.cwe !== undefined && cweLabel(t.cwe.id).toLowerCase() === f);
};

/** A filterable table of templates; onOpen names the button of each title. */
function TemplateTable({
  items,
  filter,
  action,
  onOpen,
}: {
  readonly items: readonly TemplateSummary[];
  readonly filter: string;
  readonly action?: string;
  readonly onOpen: (t: TemplateSummary) => void;
}) {
  const shown = items.filter((t) => matches(t, filter));
  if (shown.length === 0) {
    return <p className="text-sm text-ink-muted">{items.length === 0 ? "The library is empty." : "No template matches the filter."}</p>;
  }
  return (
    <table className="w-full text-left text-sm">
      <caption className="sr-only">Finding templates</caption>
      <thead className="text-ink-muted">
        <tr>
          <th className="py-1 pr-3 font-medium">Severity</th>
          <th className="py-1 pr-3 font-medium">CVSS</th>
          <th className="py-1 pr-3 font-medium">CWE</th>
          <th className="py-1 pr-3 font-medium">Title</th>
          <th className="py-1 pr-3 font-medium">Languages</th>
          <th className="py-1 font-medium">Updated</th>
        </tr>
      </thead>
      <tbody>
        {shown.map((t) => (
          <tr key={t.id} className="border-t border-line">
            <td className="py-2 pr-3">
              <SeverityBadge severity={t.severity} />
            </td>
            <td className="py-2 pr-3">{t.cvss === undefined ? <span className="text-ink-muted">–</span> : <CVSSBadge score={t.cvss} />}</td>
            <td className="py-2 pr-3">
              <CWECell cwe={t.cwe} />
            </td>
            <td className="py-2 pr-3">
              <button
                type="button"
                className="text-left text-accent underline"
                aria-label={action === undefined ? undefined : `${action} “${t.title}”`}
                onClick={() => {
                  onOpen(t);
                }}
              >
                {t.title}
              </button>
              {t.vulnatrix_id !== undefined && (
                <span className="block text-xs text-ink-muted">
                  {t.vulnatrix_id}
                  {t.retired === true && <RetiredBadge />}
                </span>
              )}
            </td>
            <td className="py-2 pr-3">
              <Locales locales={t.locales} source={t.source_locale} />
            </td>
            <td className="py-2 text-ink-muted">{formatTime(t.updated_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function FilterInput({ value, onChange }: { readonly value: string; readonly onChange: (v: string) => void }) {
  return (
    <label className={`${labelClass} sm:max-w-sm`}>
      Filter
      <input
        type="search"
        className={inputClass}
        placeholder="Title, severity, CWE-79, VX-XSS-01 or language"
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      />
    </label>
  );
}

/** The translation the server copies: the report language, else English, else the template's own. */
export function copiedTranslation(t: Template, reportLocale: string): Template["translations"][number] | undefined {
  return [reportLocale, "en", t.source_locale].map((l) => t.translations.find((tr) => tr.locale === l)).find((tr) => tr !== undefined);
}

/** Whether something about the template should be known before it is copied. */
const needsCopyWarning = (t: Template, reportLocale: string) =>
  t.vulnatrix?.retired !== undefined || copiedTranslation(t, reportLocale)?.source_changed === true;

/** What to know before copying a template; the user decides, nothing is refused. */
function CopyWarning({
  template: t,
  library,
  reportLocale,
  busy,
  onConfirm,
  onBack,
}: {
  readonly template: Template;
  readonly library: readonly TemplateSummary[];
  readonly reportLocale: string;
  readonly busy: boolean;
  readonly onConfirm: () => void;
  readonly onBack: () => void;
}) {
  const copied = copiedTranslation(t, reportLocale);
  const retired = t.vulnatrix?.retired;
  const successor = retired?.replaced_by;
  const known = successor === undefined ? undefined : library.find((o) => o.vulnatrix_id === successor);
  return (
    <div role="alertdialog" aria-labelledby="copy-warning-title" aria-describedby="copy-warning-text" className="space-y-3">
      <h4 id="copy-warning-title" className="font-semibold">
        Check before you use “{t.title}”
      </h4>
      <div id="copy-warning-text" className="space-y-2">
        {retired !== undefined && (
          <div className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
            <p>
              Vulnatrix withdrew this finding in version {retired.since}: {retired.reason}
            </p>
            <p>
              {successor === undefined
                ? "It names no successor."
                : known === undefined
                  ? `Its successor is ${successor}, which is not in the library.`
                  : `Its successor is ${successor}, in the library as “${known.title}”.`}
            </p>
          </div>
        )}
        {copied?.source_changed === true && (
          <p className="rounded-md bg-violet-50 px-3 py-2 text-sm text-violet-900">
            The {localeLabel(copied.locale)} text would be copied, but the original changed after it was translated. It may be out of date: compare it
            with the original in the library, or check the text in the new finding.
          </p>
        )}
      </div>
      <div className="flex gap-3">
        <button type="button" className={primaryButton} disabled={busy} onClick={onConfirm}>
          Use it anyway
        </button>
        <button type="button" className={secondaryButton} disabled={busy} onClick={onBack}>
          Choose another template
        </button>
      </div>
    </div>
  );
}

/**
 * Picks a template for a new finding. The copy takes the engagement's report
 * language; without that translation the server copies English (or the
 * template's own language) and flags the finding for translation. A template
 * that Vulnatrix withdrew, or whose text to copy is older than its original,
 * is copied only after a warning.
 */
export function TemplatePicker({
  reportLocale,
  busy,
  onPick,
  onCancel,
}: {
  readonly reportLocale: string;
  readonly busy: boolean;
  readonly onPick: (templateId: string, title: string) => void;
  readonly onCancel: () => void;
}) {
  const list = useQuery({ queryKey: keys.list, queryFn: fetchTemplates });
  const [filter, setFilter] = useState("");
  const [checking, setChecking] = useState(false);
  const [doubtful, setDoubtful] = useState<Template | null>(null);
  const [error, setError] = useState<string | null>(null);

  /** Reads the template as it is now; the list does not say what is marked. */
  async function pick(tid: string) {
    setChecking(true);
    setError(null);
    try {
      const t = await fetchTemplate(tid);
      if (needsCopyWarning(t, reportLocale)) {
        setDoubtful(t);
      } else {
        onPick(t.id, t.title);
      }
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 404 ? "The template no longer exists." : "The template could not be checked, so nothing was added. Please try again.",
      );
    } finally {
      setChecking(false);
    }
  }

  if (doubtful !== null) {
    return (
      <section className={cardClass} aria-label="Add from the library">
        <CopyWarning
          template={doubtful}
          library={list.data ?? []}
          reportLocale={reportLocale}
          busy={busy}
          onConfirm={() => {
            onPick(doubtful.id, doubtful.title);
          }}
          onBack={() => {
            setDoubtful(null);
          }}
        />
      </section>
    );
  }
  return (
    <section className={`${cardClass} space-y-3`} aria-label="Add from the library">
      <p className="text-sm text-ink-muted">
        The finding gets the template's severity and its text in {localeLabel(reportLocale)}. Templates without that
        language are copied in English or their own language, and the finding is marked for translation. Assets and
        evidence are added afterwards.
      </p>
      <FilterInput value={filter} onChange={setFilter} />
      {error !== null && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      {list.isPending ? (
        <p className="text-sm text-ink-muted">Loading the library…</p>
      ) : list.isError ? (
        <p role="alert">The library could not be loaded. Please try again later.</p>
      ) : (
        <fieldset disabled={busy || checking}>
          <TemplateTable
            items={list.data}
            filter={filter}
            action="Use template"
            onOpen={(t) => {
              void pick(t.id);
            }}
          />
        </fieldset>
      )}
      <button type="button" className={secondaryButton} onClick={onCancel}>
        Cancel
      </button>
    </section>
  );
}

// The page.

type View = { kind: "list" } | { kind: "vulnatrix" } | { kind: "create" } | { kind: "show"; id: string };

export function LibraryPage({ isAdmin, openId }: { readonly isAdmin: boolean; readonly openId?: string | undefined }) {
  const [view, setView] = useState<View>(openId === undefined ? { kind: "list" } : { kind: "show", id: openId });
  const [message, setMessage] = useState<Message>(null);
  const [filter, setFilter] = useState("");
  const list = useQuery({ queryKey: keys.list, queryFn: fetchTemplates });

  return (
    <section className="space-y-4" aria-labelledby="library-heading">
      <div className="flex items-center justify-between">
        <h2 id="library-heading" className="text-2xl font-semibold tracking-tight text-ink">
          Finding library
        </h2>
        {view.kind === "list" && (
          <div className="flex gap-2">
            {isAdmin && (
              <button
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMessage(null);
                  setView({ kind: "vulnatrix" });
                }}
              >
                Import from Vulnatrix
              </button>
            )}
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setMessage(null);
                setView({ kind: "create" });
              }}
            >
              New template
            </button>
          </div>
        )}
      </div>
      <MessageLine message={message} />
      {view.kind === "create" && (
        <TemplateCreate
          onDone={(t) => {
            setMessage({ ok: true, text: `The template “${t.title}” was added.` });
            setView({ kind: "show", id: t.id });
          }}
          onCancel={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {view.kind === "vulnatrix" && (
        <VulnatrixImport
          onDone={(text) => {
            setMessage({ ok: true, text });
            setView({ kind: "list" });
          }}
          onCancel={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {view.kind === "show" && (
        <TemplatePanel templateId={view.id} isAdmin={isAdmin} setView={setView} setMessage={setMessage} />
      )}
      {view.kind === "list" && (
        <>
          <p className="text-sm text-ink-muted">
            Reusable findings with their text per report language. Everyone on the team can see and change them, so
            they must not contain client data.
          </p>
          <FilterInput value={filter} onChange={setFilter} />
          {list.isPending ? (
            <p className="text-sm text-ink-muted">Loading the library…</p>
          ) : list.isError ? (
            <p role="alert">The library could not be loaded. Please try again later.</p>
          ) : (
            <TemplateTable
              items={list.data}
              filter={filter}
              onOpen={(t) => {
                setMessage(null);
                setView({ kind: "show", id: t.id });
              }}
            />
          )}
        </>
      )}
    </section>
  );
}

type Text = Record<DocKey | "title", string>;

const emptyText: Text = { title: "", description: "", impact: "", recommendation: "", references: "" };

/** Title and the four Markdown fields of one translation. */
function TextFields({ value, onChange }: { readonly value: Text; readonly onChange: (t: Text) => void }) {
  return (
    <>
      <label className={labelClass}>
        Title
        <input
          className={inputClass}
          required
          maxLength={findingLimits.title}
          value={value.title}
          onChange={(e) => {
            onChange({ ...value, title: e.target.value });
          }}
        />
      </label>
      {markdownFields.map((m) => (
        <MarkdownField
          key={m.key}
          label={m.label}
          value={value[m.key]}
          maxLength={findingLimits.markdown}
          rows={m.key === "description" ? 8 : 4}
          onChange={(v) => {
            onChange({ ...value, [m.key]: v });
          }}
        />
      ))}
    </>
  );
}

function TemplateCreate({ onDone, onCancel }: { readonly onDone: (t: Template) => void; readonly onCancel: () => void }) {
  const queryClient = useQueryClient();
  const { locales, fallback } = useReportLocales();
  const [locale, setLocale] = useState(fallback);
  const severity = useSeverityState(undefined, "3.1");
  const [cwe, setCWE] = useState<CWE | undefined>(undefined);
  const [text, setText] = useState<Text>(emptyText);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const { data, error: problem, response } = await api.POST("/library/templates", {
        body: { locale, ...severityRequest(severity), ...cweRequest(undefined, cwe), ...text },
      });
      if (data !== undefined) {
        await queryClient.invalidateQueries({ queryKey: keys.list });
        onDone(responseTemplate(data));
        return;
      }
      setError(libraryErrorMessage(toProblem(response, problem)));
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className={`${cardClass} space-y-4`}
      aria-label="New template"
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
        Write the template generically: no client names, hostnames, addresses or credentials.
      </p>
      <label className={`${labelClass} sm:max-w-xs`}>
        Language
        <select
          className={inputClass}
          value={locale}
          onChange={(e) => {
            setLocale(e.target.value);
          }}
        >
          {localeOptions(locales).map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </label>
      <SeverityFields state={severity} />
      <CWEField value={cwe} onChange={setCWE} />
      <TextFields value={text} onChange={setText} />
      {error !== null && (
        <p role="alert" className="text-sm text-red-800">
          {error}
        </p>
      )}
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy}>
          Add template
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

type Mode = { kind: "view" } | { kind: "severity" } | { kind: "translation"; locale: string } | { kind: "delete" };

function TemplatePanel({
  templateId,
  isAdmin,
  setView,
  setMessage,
}: {
  readonly templateId: string;
  readonly isAdmin: boolean;
  readonly setView: (v: View) => void;
  readonly setMessage: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  const { locales } = useReportLocales();
  const template = useQuery({ queryKey: keys.one(templateId), queryFn: () => fetchTemplate(templateId) });
  const [mode, setMode] = useState<Mode>({ kind: "view" });
  const [shown, setShown] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const back = (
    <button
      type="button"
      className={secondaryButton}
      onClick={() => {
        setView({ kind: "list" });
      }}
    >
      Back to the library
    </button>
  );

  if (template.isPending) {
    return <p className="text-sm text-ink-muted">Loading the template…</p>;
  }
  if (template.isError) {
    return (
      <div className="space-y-2">
        <p role="alert">The template could not be loaded. It may have been deleted.</p>
        {back}
      </div>
    );
  }
  const t = template.data;
  const current = t.translations.find((tr) => tr.locale === shown) ?? t.translations.find((tr) => tr.locale === t.source_locale) ?? t.translations[0];
  const missing = locales.filter((l) => !t.locales.includes(l));

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: keys.list });
  }

  /** Applies a change; the response is the template as it is now. */
  async function change(
    run: () => Promise<{ data?: Parameters<typeof responseTemplate>[0]; error?: unknown; response: Response }>,
    done: string,
  ): Promise<boolean> {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await run();
      await refresh();
      if (data !== undefined) {
        queryClient.setQueryData(keys.one(templateId), responseTemplate(data));
        setMessage({ ok: true, text: done });
        return true;
      }
      const p = toProblem(response, error);
      setMessage({ ok: false, text: libraryErrorMessage(p) });
      if (p.code === "version_mismatch") {
        await queryClient.invalidateQueries({ queryKey: keys.one(templateId) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
    return false;
  }

  async function remove() {
    setBusy(true);
    setMessage(null);
    try {
      const { error, response } = await api.DELETE("/library/templates/{templateId}", {
        params: { path: { templateId: t.id }, ...ifMatch(t.version) },
      });
      await refresh();
      if (response.ok) {
        setMessage({ ok: true, text: `The template “${t.title}” was deleted. Findings copied from it are not affected.` });
        setView({ kind: "list" });
        return;
      }
      setMessage({ ok: false, text: libraryErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
      setMode({ kind: "view" });
    }
  }

  return (
    <article className={`${cardClass} space-y-4`} aria-labelledby="template-title">
      <div className="flex flex-wrap items-center gap-3">
        <SeverityBadge severity={t.severity} />
        <h3 id="template-title" className="text-lg font-semibold">
          {t.title}
        </h3>
      </div>
      {mode.kind === "severity" ? (
        <SeverityEditor
          template={t}
          busy={busy}
          onSave={async (body) => {
            const ok = await change(
              () =>
                api.PUT("/library/templates/{templateId}", {
                  params: { path: { templateId: t.id }, ...ifMatch(t.version) },
                  body,
                }),
              "The severity and the CWE were saved.",
            );
            if (ok) {
              setMode({ kind: "view" });
            }
          }}
          onCancel={() => {
            setMode({ kind: "view" });
          }}
        />
      ) : (
        <section className="space-y-1" aria-label="Severity and CWE">
          {t.cvss !== undefined && (
            <>
              <p className="flex flex-wrap items-center gap-2 text-sm">
                <CVSSBadge score={t.cvss} />
                <span className="text-ink-muted">
                  {ratingInfo[t.cvss.rating].label} · {t.cvss.kind}
                </span>
              </p>
              <p className="font-mono text-xs break-all text-ink-soft">{t.cvss.vector}</p>
              {t.severity_source === "manual" && (
                <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
                  The severity is overridden. Reason: <span className="whitespace-pre-wrap">{t.severity_reason}</span>
                </p>
              )}
            </>
          )}
          {t.cwe !== undefined && <CWEView cwe={t.cwe} rationale={warningRationale(t.cwe, t.vulnatrix?.note)} />}
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setMessage(null);
              setMode({ kind: "severity" });
            }}
          >
            Edit severity and CWE
          </button>
        </section>
      )}
      <p className="text-xs text-ink-muted">
        Created by {t.created_by.display_name}, {formatTime(t.created_at)} · updated by {t.updated_by.display_name}, {formatTime(t.updated_at)} ·
        version {t.version}
      </p>
      {t.vulnatrix !== undefined && (
        <InternalNote id={t.vulnatrix.id} version={t.vulnatrix.version} note={t.vulnatrix.note} cwe={t.cwe}>
          {t.vulnatrix.retired !== undefined && (
            <p className="rounded-md bg-amber-50 px-3 py-2 text-amber-900">
              Vulnatrix withdrew this finding in version {t.vulnatrix.retired.since}: {t.vulnatrix.retired.reason}
              {t.vulnatrix.retired.replaced_by !== undefined && ` Use ${t.vulnatrix.retired.replaced_by} instead.`} The template stays.
            </p>
          )}
          {t.vulnatrix.local_edit && (
            <p>The English text or the CWE was changed here. A later import leaves this template alone unless an administrator chooses to overwrite it.</p>
          )}
        </InternalNote>
      )}
      <section className="space-y-3" aria-label="Translations">
        <div role="tablist" aria-label="Languages" className="flex flex-wrap gap-2">
          {t.translations.map((tr) => (
            <button
              key={tr.locale}
              type="button"
              role="tab"
              aria-selected={tr.locale === current?.locale}
              className={`rounded-md border px-3 py-1 text-sm ${tr.locale === current?.locale ? "border-slate-800 bg-slate-800 text-white" : "border-line-strong"}`}
              onClick={() => {
                setShown(tr.locale);
                setMode({ kind: "view" });
              }}
            >
              {localeLabel(tr.locale)}
              {tr.locale === t.source_locale && " · original"}
              {tr.source_changed && " · original changed"}
            </button>
          ))}
        </div>
        {mode.kind === "translation" ? (
          <TranslationEditor
            locale={mode.locale}
            initial={t.translations.find((tr) => tr.locale === mode.locale)}
            busy={busy}
            onSave={async (body) => {
              const ok = await change(
                () =>
                  api.PUT("/library/templates/{templateId}/translations/{locale}", {
                    params: { path: { templateId: t.id, locale: mode.locale }, ...ifMatch(t.version) },
                    body,
                  }),
                `The ${localeLabel(mode.locale)} text was saved.`,
              );
              if (ok) {
                setShown(mode.locale);
                setMode({ kind: "view" });
              }
            }}
            onCancel={() => {
              setMode({ kind: "view" });
            }}
          />
        ) : (
          current !== undefined && (
            <div className="space-y-3" role="tabpanel" aria-label={localeLabel(current.locale)}>
              {current.source_changed && (
                <div className="flex flex-wrap items-center gap-3 rounded-md bg-violet-50 px-3 py-2 text-sm text-violet-900">
                  <p>An import changed the English text after this translation was written. Compare the two and correct it if needed.</p>
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={busy}
                    onClick={() => {
                      void change(
                        () =>
                          api.DELETE("/library/templates/{templateId}/translations/{locale}/source-changed", {
                            params: { path: { templateId: t.id, locale: current.locale }, ...ifMatch(t.version) },
                          }),
                        `The ${localeLabel(current.locale)} text is marked as up to date.`,
                      );
                    }}
                  >
                    It matches the original
                  </button>
                </div>
              )}
              <h4 className="font-semibold">{current.title}</h4>
              {markdownFields.map(
                (m) =>
                  !isEmptyDoc(current.docs[m.key]) && (
                    <section key={m.key} className="space-y-1">
                      <h5 className="text-sm font-semibold text-ink-muted">{m.label}</h5>
                      <MarkdownView doc={current.docs[m.key]} label={m.label} />
                    </section>
                  ),
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className={secondaryButton}
                  onClick={() => {
                    setMessage(null);
                    setMode({ kind: "translation", locale: current.locale });
                  }}
                >
                  Edit {localeLabel(current.locale)} text
                </button>
                {current.locale !== t.source_locale && (
                  <button
                    type="button"
                    className={dangerButton}
                    disabled={busy}
                    onClick={() => {
                      void change(
                        () =>
                          api.DELETE("/library/templates/{templateId}/translations/{locale}", {
                            params: { path: { templateId: t.id, locale: current.locale }, ...ifMatch(t.version) },
                          }),
                        `The ${localeLabel(current.locale)} text was deleted.`,
                      ).then((ok) => {
                        if (ok) {
                          setShown(null);
                        }
                      });
                    }}
                  >
                    Delete {localeLabel(current.locale)} text
                  </button>
                )}
              </div>
            </div>
          )
        )}
        {mode.kind !== "translation" && missing.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-ink-muted">Add a translation:</span>
            {missing.map((l) => (
              <button
                key={l}
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMessage(null);
                  setMode({ kind: "translation", locale: l });
                }}
              >
                {localeLabel(l)}
              </button>
            ))}
          </div>
        )}
      </section>
      <div className="flex flex-wrap gap-2">
        {back}
        {isAdmin &&
          (mode.kind === "delete" ? (
            <>
              <button
                type="button"
                className={dangerButton}
                disabled={busy}
                onClick={() => {
                  void remove();
                }}
              >
                Delete template for good
              </button>
              <button
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMode({ kind: "view" });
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
                setMode({ kind: "delete" });
              }}
            >
              Delete template
            </button>
          ))}
      </div>
    </article>
  );
}

function SeverityEditor({
  template,
  busy,
  onSave,
  onCancel,
}: {
  readonly template: Template;
  readonly busy: boolean;
  readonly onSave: (body: { severity?: Severity; cvss?: string; severity_reason?: string; cwe?: number }) => Promise<void>;
  readonly onCancel: () => void;
}) {
  const severity = useSeverityState(template, template.cvss?.version ?? "3.1");
  const [cwe, setCWE] = useState(template.cwe);
  return (
    <form
      className="space-y-3"
      aria-label="Template severity and CWE"
      onSubmit={(e) => {
        e.preventDefault();
        void onSave({ ...severityRequest(severity), ...cweRequest(template.cwe, cwe) });
      }}
    >
      <SeverityFields state={severity} />
      <CWEField value={cwe} onChange={setCWE} />
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy}>
          Save severity and CWE
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function TranslationEditor({
  locale,
  initial,
  busy,
  onSave,
  onCancel,
}: {
  readonly locale: string;
  readonly initial: Text | undefined;
  readonly busy: boolean;
  readonly onSave: (body: Text) => Promise<void>;
  readonly onCancel: () => void;
}) {
  const [text, setText] = useState<Text>(
    initial === undefined
      ? emptyText
      : {
          title: initial.title,
          description: initial.description,
          impact: initial.impact,
          recommendation: initial.recommendation,
          references: initial.references,
        },
  );
  return (
    <form
      className="space-y-4"
      aria-label={`${localeLabel(locale)} text`}
      onSubmit={(e) => {
        e.preventDefault();
        void onSave(text);
      }}
    >
      <TextFields value={text} onChange={setText} />
      <div className="flex gap-3">
        <button type="submit" className={primaryButton} disabled={busy}>
          Save {localeLabel(locale)} text
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
