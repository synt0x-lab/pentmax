// Methodology checklists: organization-wide templates of
// sections and items, and checklists that copy a template's items into an
// engagement for the team to work through. Every item has a status, a short
// note and, for status "finding", the findings it led to. Checklists stay
// internal: they are not in the portal or in reports. Built-in templates
// are read-only, carry their source and license, and can
// be copied into an editable template.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import {
  api,
  type Checklist,
  type ChecklistCounts,
  type ChecklistItem,
  type ChecklistItemStatus,
  type ChecklistSummary,
  type ChecklistTemplate,
  type ChecklistTemplateInput,
  type ChecklistTemplateSource,
  type ChecklistTemplateSummary,
} from "./api/client";
import { findingsQuery, SeverityBadge } from "./findings";
import { MarkdownView } from "./markdown";

/** Limits of the API (internal.openapi.yaml, package checklist). */
const checklistLimits = {
  templates: 500,
  name: 200,
  description: 2000,
  sections: 50,
  items: 500,
  sectionTitle: 200,
  itemTitle: 300,
  ref: 64,
  guidance: 4000,
  runs: 20,
  note: 2000,
  findings: 20,
} as const;

const keys = {
  templates: ["checklist-templates"] as const,
  template: (tid: string) => ["checklist-templates", tid] as const,
  runs: (eid: string) => ["engagements", eid, "checklists"] as const,
  run: (eid: string, cid: string) => ["engagements", eid, "checklists", cid] as const,
};

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

const requestId = (r: Response) => r.headers.get("X-Request-ID") ?? undefined;

// Responses with nested arrays and trees are cast ("as unknown as") below:
// openapi-fetch's Readable<T> turns the readonly arrays of our schemas into
// plain objects at every level (see responseArray). The runtime value is
// what the schema describes, and the Markdown renderer checks every node.

interface TemplateList {
  readonly items: readonly ChecklistTemplateSummary[];
  readonly example: ChecklistTemplateInput;
}

async function fetchTemplates(): Promise<TemplateList> {
  const { data, response } = await api.GET("/checklist-templates");
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return { items: responseArray(data.items), example: data.example as unknown as ChecklistTemplateInput };
}

async function fetchTemplate(tid: string): Promise<ChecklistTemplate> {
  const { data, response } = await api.GET("/checklist-templates/{templateId}", { params: { path: { templateId: tid } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return data as unknown as ChecklistTemplate;
}

async function fetchRuns(eid: string): Promise<readonly ChecklistSummary[]> {
  const { data, response } = await api.GET("/engagements/{id}/checklists", { params: { path: { id: eid } } });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return responseArray(data.items);
}

async function fetchRun(eid: string, cid: string): Promise<Checklist> {
  const { data, response } = await api.GET("/engagements/{id}/checklists/{checklistId}", {
    params: { path: { id: eid, checklistId: cid } },
  });
  if (data === undefined) {
    throw new ApiError(response.status, requestId(response));
  }
  return data as unknown as Checklist;
}

// Errors.

const fieldNames: Partial<Record<string, string>> = {
  name: "name",
  description: "description",
  title: "title",
  ref: "reference code",
  guidance: "guidance",
  items: "list of items",
  note: "note",
  status: "status",
  finding_ids: "linked findings",
  template_id: "template",
};

function reasonText(reason: string, limit?: number): string {
  switch (reason) {
    case "required":
      return "is required";
    case "too_long":
      return limit === undefined ? "is too long" : `is longer than ${limit.toLocaleString("en")} characters`;
    case "too_many":
      return "has too many entries";
    case "duplicate":
      return "names the same entry twice";
    case "not_allowed":
      return "is only allowed for the status “Finding”";
    case "unknown_finding":
      return "names a finding that is not one of this engagement's (it may have been deleted)";
    case "unknown_evidence":
      return "references evidence, which a checklist cannot have";
    case "unknown_template":
      return "no longer exists";
    default:
      return "is not valid (it may contain control characters)";
  }
}

const fieldLimits: Partial<Record<string, number>> = {
  name: checklistLimits.name,
  description: checklistLimits.description,
  ref: checklistLimits.ref,
  guidance: checklistLimits.guidance,
  note: checklistLimits.note,
};

/** Describes a field of a template or an item, e.g. "sections[1].items[2].title". */
export function checklistFieldMessage(field: string, reason: string): string {
  if (field === "sections") {
    return reason === "required"
      ? "A template needs at least one section."
      : `A template has at most ${String(checklistLimits.sections)} sections and ${String(checklistLimits.items)} items.`;
  }
  const m = /^sections\[(\d+)\](?:\.items\[(\d+)\])?\.(\w+)$/.exec(field);
  if (m !== null) {
    const section = Number(m[1]) + 1;
    const where = m[2] === undefined ? `Section ${String(section)}` : `Section ${String(section)}, item ${String(Number(m[2]) + 1)}`;
    const name = m[3] ?? "";
    const limits: Partial<Record<string, number>> = {
      title: m[2] === undefined ? checklistLimits.sectionTitle : checklistLimits.itemTitle,
      ref: checklistLimits.ref,
      guidance: checklistLimits.guidance,
    };
    if (name === "items" && reason === "required") {
      return `${where} has no items.`;
    }
    return `${where}: the ${fieldNames[name] ?? name} ${reasonText(reason, limits[name])}.`;
  }
  return `The ${fieldNames[field] ?? field} ${reasonText(reason, fieldLimits[field])}.`;
}

/** User-facing message for a refused checklist operation. */
export function checklistErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field":
      return checklistFieldMessage(p.field ?? "", p.reason ?? "");
    case "version_mismatch":
      return "Someone else changed this in the meantime. It was reloaded: check it and apply your change again.";
    case "too_many_records":
      return `The limit is reached: at most ${String(checklistLimits.templates)} templates, and ${String(checklistLimits.runs)} checklists per engagement.`;
    case "conflict":
      return "The template changed while the checklist was being created. Please try again.";
    case "template_builtin":
      return "Built-in templates cannot be changed or deleted. Copy the template to get an editable one.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "It no longer exists, or you are no longer on the engagement's team.";
    case 413:
      return "The template is too large for one request (1 MiB). Shorten the guidance texts or split the template.";
    case 503:
      return "The server is busy. Please try again in a few seconds.";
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

// Template editor.

interface EditItem {
  readonly key: number;
  readonly title: string;
  readonly ref: string;
  readonly guidance: string;
}

interface EditSection {
  readonly key: number;
  readonly title: string;
  readonly items: readonly EditItem[];
}

interface EditState {
  readonly name: string;
  readonly description: string;
  readonly sections: readonly EditSection[];
}

let nextKey = 1;
const newKey = () => nextKey++;

const emptyItem = (): EditItem => ({ key: newKey(), title: "", ref: "", guidance: "" });
const emptySection = (): EditSection => ({ key: newKey(), title: "", items: [emptyItem()] });

function toEdit(t: ChecklistTemplateInput): EditState {
  return {
    name: t.name,
    description: t.description ?? "",
    sections: t.sections.map((s) => ({
      key: newKey(),
      title: s.title,
      items: s.items.map((it) => ({ key: newKey(), title: it.title, ref: it.ref ?? "", guidance: it.guidance ?? "" })),
    })),
  };
}

/** The request body; empty optional fields are left out. */
function toInput(e: EditState): ChecklistTemplateInput {
  return {
    name: e.name,
    ...(e.description === "" ? {} : { description: e.description }),
    sections: e.sections.map((s) => ({
      title: s.title,
      items: s.items.map((it) => ({
        title: it.title,
        ...(it.ref === "" ? {} : { ref: it.ref }),
        ...(it.guidance === "" ? {} : { guidance: it.guidance }),
      })),
    })),
  };
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const optionalString = (v: unknown) => v === undefined || typeof v === "string";

/**
 * Reads a template from exported JSON. Only the shape is checked here; the
 * server checks the content when the template is saved.
 */
export function parseTemplateJSON(text: string): ChecklistTemplateInput | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(v) || typeof v["name"] !== "string" || !optionalString(v["description"]) || !Array.isArray(v["sections"])) {
    return null;
  }
  const sections: ChecklistTemplateInput["sections"][number][] = [];
  for (const s of v["sections"] as unknown[]) {
    if (!isRecord(s) || typeof s["title"] !== "string" || !Array.isArray(s["items"])) {
      return null;
    }
    const items: ChecklistTemplateInput["sections"][number]["items"][number][] = [];
    for (const it of s["items"] as unknown[]) {
      if (!isRecord(it) || typeof it["title"] !== "string" || !optionalString(it["ref"]) || !optionalString(it["guidance"])) {
        return null;
      }
      items.push({
        title: it["title"],
        ...(typeof it["ref"] === "string" ? { ref: it["ref"] } : {}),
        ...(typeof it["guidance"] === "string" ? { guidance: it["guidance"] } : {}),
      });
    }
    sections.push({ title: s["title"], items });
  }
  return {
    name: v["name"],
    ...(typeof v["description"] === "string" ? { description: v["description"] } : {}),
    sections,
  };
}

function move<T>(list: readonly T[], from: number, to: number): T[] {
  const out = [...list];
  const [x] = out.splice(from, 1);
  if (x !== undefined) {
    out.splice(to, 0, x);
  }
  return out;
}

function TemplateEditor({
  initial,
  busy,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial: EditState;
  readonly busy: boolean;
  readonly submitLabel: string;
  readonly onSubmit: (input: ChecklistTemplateInput) => void;
  readonly onCancel: () => void;
}) {
  const [state, setState] = useState<EditState>(initial);
  const [json, setJson] = useState<string | null>(null);
  const [jsonError, setJsonError] = useState<string | null>(null);

  const setSection = (i: number, f: (s: EditSection) => EditSection) => {
    setState((st) => ({ ...st, sections: st.sections.map((s, j) => (j === i ? f(s) : s)) }));
  };
  const setItem = (i: number, k: number, f: (it: EditItem) => EditItem) => {
    setSection(i, (s) => ({ ...s, items: s.items.map((it, j) => (j === k ? f(it) : it)) }));
  };
  const itemCount = state.sections.reduce((n, s) => n + s.items.length, 0);

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    onSubmit(toInput(state));
  }

  return (
    <form className="space-y-4" onSubmit={submit} aria-label="Checklist template">
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            setJsonError(null);
            setJson(json === null ? JSON.stringify(toInput(state), null, 2) : null);
          }}
        >
          {json === null ? "Edit as JSON" : "Close JSON"}
        </button>
      </div>
      {json !== null && (
        <div className="space-y-2">
          <label className={labelClass}>
            JSON (copy it to export the template, or paste an exported template)
            <textarea
              className={`${inputClass} h-64 font-mono text-xs`}
              value={json}
              onChange={(e) => {
                setJson(e.target.value);
              }}
            />
          </label>
          {jsonError !== null && (
            <p role="alert" className="text-sm text-red-800">
              {jsonError}
            </p>
          )}
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              const parsed = parseTemplateJSON(json);
              if (parsed === null) {
                setJsonError("This is not a checklist template: it needs a name and sections of items with titles.");
                return;
              }
              setState(toEdit(parsed));
              setJson(null);
            }}
          >
            Apply JSON
          </button>
        </div>
      )}
      <label className={labelClass}>
        Name
        <input
          className={inputClass}
          value={state.name}
          maxLength={checklistLimits.name}
          required
          onChange={(e) => {
            setState((st) => ({ ...st, name: e.target.value }));
          }}
        />
      </label>
      <label className={labelClass}>
        Description (optional)
        <textarea
          className={inputClass}
          value={state.description}
          maxLength={checklistLimits.description}
          onChange={(e) => {
            setState((st) => ({ ...st, description: e.target.value }));
          }}
        />
      </label>
      <p className="text-sm text-ink-muted">
        {state.sections.length} sections, {itemCount} items (at most {checklistLimits.sections} sections and {checklistLimits.items}{" "}
        items). Guidance is Markdown; it is copied into each checklist made from the template.
      </p>
      {state.sections.map((s, i) => (
        <fieldset key={s.key} className="space-y-3 rounded-md border border-line p-4">
          <legend className="px-1 text-sm font-semibold">Section {i + 1}</legend>
          <div className="flex flex-wrap items-end gap-2">
            <label className={`${labelClass} flex-1`}>
              Section title
              <input
                className={inputClass}
                value={s.title}
                maxLength={checklistLimits.sectionTitle}
                required
                onChange={(e) => {
                  setSection(i, (x) => ({ ...x, title: e.target.value }));
                }}
              />
            </label>
            <button
              type="button"
              className={secondaryButton}
              disabled={i === 0}
              aria-label={`Move section ${String(i + 1)} up`}
              onClick={() => {
                setState((st) => ({ ...st, sections: move(st.sections, i, i - 1) }));
              }}
            >
              ↑
            </button>
            <button
              type="button"
              className={secondaryButton}
              disabled={i === state.sections.length - 1}
              aria-label={`Move section ${String(i + 1)} down`}
              onClick={() => {
                setState((st) => ({ ...st, sections: move(st.sections, i, i + 1) }));
              }}
            >
              ↓
            </button>
            <button
              type="button"
              className={dangerButton}
              disabled={state.sections.length === 1}
              onClick={() => {
                setState((st) => ({ ...st, sections: st.sections.filter((_, j) => j !== i) }));
              }}
            >
              Remove section
            </button>
          </div>
          <ol className="space-y-3">
            {s.items.map((it, k) => (
              <li key={it.key} className="space-y-2 rounded-md bg-surface-alt p-3">
                <div className="flex flex-wrap items-end gap-2">
                  <label className={`${labelClass} flex-1`}>
                    Item {k + 1}
                    <input
                      className={inputClass}
                      value={it.title}
                      maxLength={checklistLimits.itemTitle}
                      required
                      onChange={(e) => {
                        setItem(i, k, (x) => ({ ...x, title: e.target.value }));
                      }}
                    />
                  </label>
                  <label className={`${labelClass} w-32`}>
                    Reference
                    <input
                      className={inputClass}
                      value={it.ref}
                      maxLength={checklistLimits.ref}
                      onChange={(e) => {
                        setItem(i, k, (x) => ({ ...x, ref: e.target.value }));
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={k === 0}
                    aria-label={`Move item ${String(k + 1)} of section ${String(i + 1)} up`}
                    onClick={() => {
                      setSection(i, (x) => ({ ...x, items: move(x.items, k, k - 1) }));
                    }}
                  >
                    ↑
                  </button>
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={k === s.items.length - 1}
                    aria-label={`Move item ${String(k + 1)} of section ${String(i + 1)} down`}
                    onClick={() => {
                      setSection(i, (x) => ({ ...x, items: move(x.items, k, k + 1) }));
                    }}
                  >
                    ↓
                  </button>
                  <button
                    type="button"
                    className={dangerButton}
                    disabled={s.items.length === 1}
                    aria-label={`Remove item ${String(k + 1)} of section ${String(i + 1)}`}
                    onClick={() => {
                      setSection(i, (x) => ({ ...x, items: x.items.filter((_, j) => j !== k) }));
                    }}
                  >
                    Remove
                  </button>
                </div>
                <label className={labelClass}>
                  Guidance (optional, Markdown)
                  <textarea
                    className={`${inputClass} text-sm`}
                    rows={2}
                    value={it.guidance}
                    maxLength={checklistLimits.guidance}
                    onChange={(e) => {
                      setItem(i, k, (x) => ({ ...x, guidance: e.target.value }));
                    }}
                  />
                </label>
              </li>
            ))}
          </ol>
          <button
            type="button"
            className={secondaryButton}
            disabled={itemCount >= checklistLimits.items}
            onClick={() => {
              setSection(i, (x) => ({ ...x, items: [...x.items, emptyItem()] }));
            }}
          >
            Add item
          </button>
        </fieldset>
      ))}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className={secondaryButton}
          disabled={state.sections.length >= checklistLimits.sections || itemCount >= checklistLimits.items}
          onClick={() => {
            setState((st) => ({ ...st, sections: [...st.sections, emptySection()] }));
          }}
        >
          Add section
        </button>
      </div>
      <div className="flex gap-2 border-t border-line pt-4">
        <button type="submit" className={primaryButton} disabled={busy}>
          {submitLabel}
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

// Templates page.

type View = { kind: "list" } | { kind: "create"; initial: EditState } | { kind: "show"; id: string };

/** Every internal user edits templates; only admins delete them. */
export function ChecklistTemplatesPage({ canDelete }: { readonly canDelete: boolean }) {
  const queryClient = useQueryClient();
  const list = useQuery({ queryKey: keys.templates, queryFn: fetchTemplates });
  const [view, setView] = useState<View>({ kind: "list" });
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);

  async function create(input: ChecklistTemplateInput) {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/checklist-templates", { body: input });
      if (data !== undefined) {
        await queryClient.invalidateQueries({ queryKey: keys.templates });
        setMessage({ ok: true, text: `The template “${data.name}” was created.` });
        setView({ kind: "show", id: data.id });
        return;
      }
      setMessage({ ok: false, text: checklistErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={`${cardClass} space-y-4`}>
      <h1 className="text-2xl font-semibold tracking-tight text-ink">Checklist templates</h1>
      <MessageLine message={message} />
      {view.kind === "create" && (
        <TemplateEditor
          initial={view.initial}
          busy={busy}
          submitLabel="Create template"
          onSubmit={(input) => {
            void create(input);
          }}
          onCancel={() => {
            setView({ kind: "list" });
          }}
        />
      )}
      {view.kind === "show" && (
        <TemplatePanel
          key={view.id}
          templateId={view.id}
          canDelete={canDelete}
          setMessage={setMessage}
          onClose={() => {
            setView({ kind: "list" });
          }}
          onOpen={(id) => {
            setView({ kind: "show", id });
          }}
        />
      )}
      {view.kind === "list" && (
        <>
          <p className="text-sm text-ink-muted">
            Templates are shared by the whole team. A checklist copies a template's items into an engagement; later changes
            to the template do not change existing checklists. The built-in templates come from OWASP methodologies under
            CC BY-SA 4.0; they cannot be changed, but you can copy one and adapt the copy, build your own, or start from the
            example.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className={primaryButton}
              onClick={() => {
                setMessage(null);
                setView({ kind: "create", initial: { name: "", description: "", sections: [emptySection()] } });
              }}
            >
              New template
            </button>
            {list.data !== undefined && (
              <button
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMessage(null);
                  setView({ kind: "create", initial: toEdit(list.data.example) });
                }}
              >
                Start from the example
              </button>
            )}
          </div>
          {list.isPending && <p className="text-ink-muted">Loading the templates…</p>}
          {list.isError && <p role="alert">The templates could not be loaded. Please try again later.</p>}
          {list.data !== undefined &&
            (list.data.items.length === 0 ? (
              <p className="text-ink-muted">There are no checklist templates yet.</p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-ink-muted">
                    <th className="py-2 font-medium">Name</th>
                    <th className="py-2 font-medium">Items</th>
                    <th className="py-2 font-medium">Changed</th>
                  </tr>
                </thead>
                <tbody>
                  {list.data.items.map((t) => (
                    <tr key={t.id} className="border-b border-line">
                      <td className="py-2">
                        <button
                          type="button"
                          className="text-left font-medium text-ink underline"
                          onClick={() => {
                            setMessage(null);
                            setView({ kind: "show", id: t.id });
                          }}
                        >
                          {t.name}
                        </button>
                        {t.builtin !== undefined && <BuiltinBadge />}
                        {t.builtin !== undefined ? (
                          <p className="text-ink-muted">
                            {t.builtin.source_name}, {t.builtin.source_version} · {t.builtin.license}
                          </p>
                        ) : (
                          t.description !== "" && <p className="text-ink-muted">{t.description}</p>
                        )}
                      </td>
                      <td className="py-2">{t.item_count}</td>
                      <td className="py-2">{new Date(t.updated_at).toLocaleDateString("en")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ))}
        </>
      )}
    </section>
  );
}

function BuiltinBadge() {
  return <span className="ml-2 rounded bg-sky-100 px-1.5 py-0.5 text-xs font-medium text-sky-900">Built-in</span>;
}

/** The source and license of a built-in template (CC BY-SA 4.0 attribution). */
function BuiltinAttribution({ source }: { readonly source: ChecklistTemplateSource }) {
  return (
    <div className="rounded border border-sky-200 bg-sky-50 p-3 text-sm text-slate-800" aria-label="Source and license">
      <p>
        Built-in template from{" "}
        <a className="underline" href={source.source_url} target="_blank" rel="noopener noreferrer">
          {source.source_name}, {source.source_version}
        </a>
        , © OWASP Foundation and contributors, licensed under{" "}
        <a className="underline" href={source.license_url} target="_blank" rel="noopener noreferrer">
          {source.license}
        </a>{" "}
        and provided as-is, without warranties. Pentmax adapted it into sections and items.
      </p>
      <p className="mt-1 text-ink-muted">
        It cannot be changed or deleted. A copy can be changed; it keeps the attribution and the license.
      </p>
    </div>
  );
}

function TemplatePanel({
  templateId,
  canDelete,
  setMessage,
  onClose,
  onOpen,
}: {
  readonly templateId: string;
  readonly canDelete: boolean;
  readonly setMessage: (m: Message) => void;
  readonly onClose: () => void;
  readonly onOpen: (id: string) => void;
}) {
  const queryClient = useQueryClient();
  const tpl = useQuery({ queryKey: keys.template(templateId), queryFn: () => fetchTemplate(templateId) });
  const [editing, setEditing] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);

  if (tpl.isPending) {
    return <p className="text-ink-muted">Loading the template…</p>;
  }
  if (tpl.isError) {
    return (
      <div className="space-y-2">
        <p role="alert">The template could not be loaded. It may have been deleted.</p>
        <button type="button" className={secondaryButton} onClick={onClose}>
          Back to the list
        </button>
      </div>
    );
  }
  const t = tpl.data;
  const builtin = t.builtin !== undefined;

  async function after(response: Response, error: unknown, done: string): Promise<boolean> {
    await queryClient.invalidateQueries({ queryKey: keys.templates });
    if (response.ok) {
      setMessage({ ok: true, text: done });
      return true;
    }
    setMessage({ ok: false, text: checklistErrorMessage(toProblem(response, error)) });
    return false;
  }

  async function save(input: ChecklistTemplateInput) {
    setBusy(true);
    setMessage(null);
    try {
      const { error, response } = await api.PUT("/checklist-templates/{templateId}", {
        params: { path: { templateId: t.id }, ...ifMatch(t.version) },
        body: input,
      });
      if (await after(response, error, "The template was saved.")) {
        setEditing(false);
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/checklist-templates/{templateId}/copy", {
        params: { path: { templateId: t.id } },
        body: {},
      });
      await queryClient.invalidateQueries({ queryKey: keys.templates });
      if (data !== undefined) {
        setMessage({ ok: true, text: `The copy “${data.name}” was created. You can change it now.` });
        onOpen(data.id);
        return;
      }
      setMessage({ ok: false, text: checklistErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    setMessage(null);
    try {
      const { error, response } = await api.DELETE("/checklist-templates/{templateId}", {
        params: { path: { templateId: t.id }, ...ifMatch(t.version) },
      });
      if (await after(response, error, `The template “${t.name}” was deleted. Existing checklists are kept.`)) {
        onClose();
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  if (editing) {
    return (
      <TemplateEditor
        initial={toEdit(t)}
        busy={busy}
        submitLabel="Save template"
        onSubmit={(input) => {
          void save(input);
        }}
        onCancel={() => {
          setEditing(false);
        }}
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="flex-1 text-lg font-semibold">
          {t.name}
          {builtin && <BuiltinBadge />}
        </h2>
        <button type="button" className={secondaryButton} onClick={onClose}>
          Back to the list
        </button>
        {!builtin && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setMessage(null);
              setEditing(true);
            }}
          >
            Edit
          </button>
        )}
        <button
          type="button"
          className={secondaryButton}
          disabled={busy}
          onClick={() => {
            void copy();
          }}
        >
          Copy
        </button>
        {canDelete &&
          !builtin &&
          (confirming ? (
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
                  setConfirming(false);
                }}
              >
                Keep
              </button>
            </>
          ) : (
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setConfirming(true);
              }}
            >
              Delete
            </button>
          ))}
      </div>
      {t.builtin !== undefined && <BuiltinAttribution source={t.builtin} />}
      {t.description !== "" && <p className="whitespace-pre-wrap text-ink-soft">{t.description}</p>}
      <p className="text-sm text-ink-muted">
        {t.item_count} items, version {t.version},{" "}
        {t.updated_by === undefined
          ? `installed with Pentmax on ${new Date(t.updated_at).toLocaleString("en")}`
          : `last changed by ${t.updated_by.display_name} on ${new Date(t.updated_at).toLocaleString("en")}`}
        .
      </p>
      {t.sections.map((s, i) => (
        // Sections and items have no IDs; the list is read-only.
        // eslint-disable-next-line @eslint-react/no-array-index-key
        <div key={i}>
          <h3 className="font-semibold">{s.title}</h3>
          <ul className="ml-5 list-disc text-sm text-slate-800">
            {s.items.map((it, k) => (
              // eslint-disable-next-line @eslint-react/no-array-index-key
              <li key={k}>
                {it.ref !== undefined && <span className="mr-2 font-mono text-xs text-ink-muted">{it.ref}</span>}
                {it.title}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

// Checklists of an engagement.

const statusLabels: Record<ChecklistItemStatus, string> = {
  open: "Open",
  passed: "Passed",
  finding: "Finding",
  not_applicable: "Not applicable",
};

const statusTone: Record<ChecklistItemStatus, string> = {
  open: "bg-slate-100 text-slate-800",
  passed: "bg-green-100 text-green-900",
  finding: "bg-red-100 text-red-900",
  not_applicable: "bg-slate-200 text-ink-muted",
};

/** "7 of 13 done" — every status but open counts as done. */
export function progressText(c: ChecklistCounts): string {
  return `${String(c.total - c.open)} of ${String(c.total)} done`;
}

function Progress({ counts }: { readonly counts: ChecklistCounts }) {
  const done = counts.total - counts.open;
  const pct = counts.total === 0 ? 0 : Math.round((done * 100) / counts.total);
  return (
    <div className="space-y-1">
      <div
        className="h-2 w-40 overflow-hidden rounded bg-slate-200"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={counts.total}
        aria-valuenow={done}
        aria-label="Progress"
      >
        <div className="h-full bg-slate-700" style={{ width: `${String(pct)}%` }} />
      </div>
      <p className="text-xs text-ink-muted">
        {progressText(counts)} · {counts.passed} passed · {counts.finding} with findings · {counts.not_applicable} not applicable
      </p>
    </div>
  );
}

export function ChecklistsSection({ engagementId }: { readonly engagementId: string }) {
  const queryClient = useQueryClient();
  const runs = useQuery({ queryKey: keys.runs(engagementId), queryFn: () => fetchRuns(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const frozen = useFrozen();

  async function remove(run: ChecklistSummary) {
    setBusy(true);
    setMessage(null);
    try {
      const { error, response } = await api.DELETE("/engagements/{id}/checklists/{checklistId}", {
        params: { path: { id: engagementId, checklistId: run.id } },
      });
      await queryClient.invalidateQueries({ queryKey: keys.runs(engagementId) });
      setMessage(
        response.ok
          ? { ok: true, text: `The checklist “${run.name}” was deleted.` }
          : { ok: false, text: checklistErrorMessage(toProblem(response, error)) },
      );
      if (response.ok && open === run.id) {
        setOpen(null);
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
      setConfirming(null);
    }
  }

  return (
    <section className="space-y-3 border-t border-line pt-4" aria-label="Checklists">
      <h3 className="text-lg font-semibold">Checklists</h3>
      <MessageLine message={message} />
      {runs.isPending && <p className="text-ink-muted">Loading the checklists…</p>}
      {runs.isError && <p role="alert">The checklists could not be loaded. Please try again later.</p>}
      {runs.data !== undefined && (
        <>
          {runs.data.length === 0 && <p className="text-sm text-ink-muted">No checklist yet.</p>}
          <ul className="space-y-3">
            {runs.data.map((run) => (
              <li key={run.id} className="space-y-2 rounded-md border border-line p-3">
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex-1">
                    <p className="font-medium">{run.name}</p>
                    <Progress counts={run.counts} />
                  </div>
                  <button
                    type="button"
                    className={secondaryButton}
                    aria-expanded={open === run.id}
                    onClick={() => {
                      setOpen(open === run.id ? null : run.id);
                    }}
                  >
                    {open === run.id ? "Close" : "Open"}
                  </button>
                  {frozen ? null : confirming === run.id ? (
                    <>
                      <button
                        type="button"
                        className={dangerButton}
                        disabled={busy}
                        onClick={() => {
                          void remove(run);
                        }}
                      >
                        Delete for good
                      </button>
                      <button
                        type="button"
                        className={secondaryButton}
                        onClick={() => {
                          setConfirming(null);
                        }}
                      >
                        Keep
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className={dangerButton}
                      onClick={() => {
                        setConfirming(run.id);
                      }}
                    >
                      Delete
                    </button>
                  )}
                </div>
                {open === run.id && <RunPanel engagementId={engagementId} runId={run.id} />}
              </li>
            ))}
          </ul>
          {creating ? (
            <CreateRunForm
              engagementId={engagementId}
              onDone={(id, text) => {
                setCreating(false);
                setMessage(text === null ? null : { ok: id !== null, text });
                if (id !== null) {
                  setOpen(id);
                }
              }}
            />
          ) : (
            runs.data.length < checklistLimits.runs && !frozen && (
              <button
                type="button"
                className={secondaryButton}
                onClick={() => {
                  setMessage(null);
                  setCreating(true);
                }}
              >
                Start a checklist
              </button>
            )
          )}
        </>
      )}
    </section>
  );
}

function CreateRunForm({
  engagementId,
  onDone,
}: {
  readonly engagementId: string;
  readonly onDone: (id: string | null, text: string | null) => void;
}) {
  const queryClient = useQueryClient();
  const templates = useQuery({ queryKey: keys.templates, queryFn: fetchTemplates });
  const [templateId, setTemplateId] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { data, error: problem, response } = await api.POST("/engagements/{id}/checklists", {
        params: { path: { id: engagementId } },
        body: { template_id: templateId, ...(name.trim() === "" ? {} : { name }) },
      });
      if (data !== undefined) {
        queryClient.setQueryData(keys.run(engagementId, data.id), data);
        await queryClient.invalidateQueries({ queryKey: keys.runs(engagementId), exact: true });
        onDone(data.id, `The checklist “${data.name}” was started.`);
        return;
      }
      setError(checklistErrorMessage(toProblem(response, problem)));
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  if (templates.isPending) {
    return <p className="text-ink-muted">Loading the templates…</p>;
  }
  if (templates.isError) {
    return <p role="alert">The templates could not be loaded. Please try again later.</p>;
  }
  if (templates.data.items.length === 0) {
    return (
      <div className="space-y-2 text-sm text-ink-soft">
        <p>There are no checklist templates yet. Create one on the Checklists page first.</p>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            onDone(null, null);
          }}
        >
          Cancel
        </button>
      </div>
    );
  }
  return (
    <form className="space-y-3 rounded-md bg-surface-alt p-3" onSubmit={(e) => void submit(e)} aria-label="Start a checklist">
      <label className={labelClass}>
        Template
        <select
          className={inputClass}
          value={templateId}
          required
          onChange={(e) => {
            setTemplateId(e.target.value);
          }}
        >
          <option value="">Choose a template</option>
          {templates.data.items.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name} ({t.item_count} items)
            </option>
          ))}
        </select>
      </label>
      <label className={labelClass}>
        Name (optional, the template's name otherwise)
        <input
          className={inputClass}
          value={name}
          maxLength={checklistLimits.name}
          onChange={(e) => {
            setName(e.target.value);
          }}
        />
      </label>
      {error !== null && (
        <p role="alert" className="text-sm text-red-800">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <button type="submit" className={primaryButton} disabled={busy || templateId === ""}>
          Start
        </button>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            onDone(null, null);
          }}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

function RunPanel({ engagementId, runId }: { readonly engagementId: string; readonly runId: string }) {
  const run = useQuery({ queryKey: keys.run(engagementId, runId), queryFn: () => fetchRun(engagementId, runId) });
  const [filter, setFilter] = useState<ChecklistItemStatus | "">("");
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set());

  if (run.isPending) {
    return <p className="text-ink-muted">Loading the checklist…</p>;
  }
  if (run.isError) {
    return <p role="alert">The checklist could not be loaded. It may have been deleted.</p>;
  }
  const items = run.data.items.filter((it) => filter === "" || it.status === filter);
  const sections: { title: string; items: ChecklistItem[] }[] = [];
  for (const it of items) {
    const last = sections[sections.length - 1];
    if (last?.title === it.section) {
      last.items.push(it);
    } else {
      sections.push({ title: it.section, items: [it] });
    }
  }

  return (
    <div className="space-y-4">
      <label className={`${labelClass} w-56`}>
        Show
        <select
          className={inputClass}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value as ChecklistItemStatus | "");
          }}
        >
          <option value="">All items</option>
          {(Object.keys(statusLabels) as ChecklistItemStatus[]).map((s) => (
            <option key={s} value={s}>
              {statusLabels[s]}
            </option>
          ))}
        </select>
      </label>
      {sections.length === 0 && <p className="text-sm text-ink-muted">No items with this status.</p>}
      {sections.map((s, i) => (
        <div key={`${s.title}-${String(i)}`} className="space-y-2">
          <h4 className="font-semibold">{s.title}</h4>
          <ul className="space-y-2">
            {s.items.map((it) => (
              <ItemRow
                key={`${it.id}-${String(it.version)}`}
                engagementId={engagementId}
                runId={runId}
                item={it}
                expanded={expanded.has(it.id)}
                onToggle={() => {
                  const next = new Set(expanded);
                  if (!next.delete(it.id)) {
                    next.add(it.id);
                  }
                  setExpanded(next);
                }}
              />
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

function ItemRow({
  engagementId,
  runId,
  item,
  expanded,
  onToggle,
}: {
  readonly engagementId: string;
  readonly runId: string;
  readonly item: ChecklistItem;
  readonly expanded: boolean;
  readonly onToggle: () => void;
}) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<ChecklistItemStatus>(item.status);
  const [note, setNote] = useState(item.note);
  const [findingIds, setFindingIds] = useState<readonly string[]>(item.findings.map((f) => f.id));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const frozen = useFrozen();
  const findings = useQuery({ ...findingsQuery(engagementId), enabled: expanded && status === "finding" });
  const dirty =
    status !== item.status ||
    note !== item.note ||
    findingIds.length !== item.findings.length ||
    findingIds.some((id) => !item.findings.some((f) => f.id === id));

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const { data, error: problem, response } = await api.PUT("/engagements/{id}/checklists/{checklistId}/items/{itemId}", {
        params: { path: { id: engagementId, checklistId: runId, itemId: item.id }, ...ifMatch(item.version) },
        body: { status, note, ...(status === "finding" ? { finding_ids: findingIds } : {}) },
      });
      if (data !== undefined) {
        // The row remounts with the new version (its key).
        queryClient.setQueryData(keys.run(engagementId, runId), data);
        await queryClient.invalidateQueries({ queryKey: keys.runs(engagementId), exact: true });
        return;
      }
      const p = toProblem(response, problem);
      setError(checklistErrorMessage(p));
      if (p.code === "version_mismatch") {
        await queryClient.invalidateQueries({ queryKey: keys.run(engagementId, runId) });
      }
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="space-y-2 rounded-md border border-line bg-surface p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded px-2 py-0.5 text-xs font-medium ${statusTone[item.status]}`}>{statusLabels[item.status]}</span>
        {item.ref !== "" && <span className="font-mono text-xs text-ink-muted">{item.ref}</span>}
        <span className="flex-1 text-sm">{item.title}</span>
        <button
          type="button"
          className={secondaryButton}
          aria-expanded={expanded}
          aria-label={`${expanded ? "Close" : "Open"} item ${item.title}`}
          onClick={onToggle}
        >
          {expanded ? "Close" : "Details"}
        </button>
      </div>
      {!expanded && item.findings.length > 0 && (
        <p className="text-xs text-ink-muted">Findings: {item.findings.map((f) => f.title).join(", ")}</p>
      )}
      {expanded && (
        <div className="space-y-3">
          {item.guidance !== "" && (
            <div className="rounded-md bg-surface-alt p-3">
              <MarkdownView doc={item.guidance_doc} label="Guidance" />
            </div>
          )}
          <fieldset className="flex flex-wrap gap-3 text-sm" disabled={frozen}>
            <legend className="sr-only">Status of {item.title}</legend>
            {(Object.keys(statusLabels) as ChecklistItemStatus[]).map((s) => (
              <label key={s} className="flex items-center gap-1">
                <input
                  type="radio"
                  name={`status-${item.id}`}
                  checked={status === s}
                  onChange={() => {
                    setStatus(s);
                  }}
                />
                {statusLabels[s]}
              </label>
            ))}
          </fieldset>
          {status === "finding" && (
            <fieldset className="space-y-1 text-sm" disabled={frozen}>
              <legend className="font-medium text-ink-soft">Findings (at most {checklistLimits.findings})</legend>
              {findings.isPending && <p className="text-ink-muted">Loading the findings…</p>}
              {findings.isError && <p role="alert">The findings could not be loaded.</p>}
              {findings.data?.items.length === 0 && <p className="text-ink-muted">The engagement has no findings yet.</p>}
              {findings.data?.items.map((f) => (
                <label key={f.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={findingIds.includes(f.id)}
                    disabled={!findingIds.includes(f.id) && findingIds.length >= checklistLimits.findings}
                    onChange={(e) => {
                      setFindingIds(e.target.checked ? [...findingIds, f.id] : findingIds.filter((x) => x !== f.id));
                    }}
                  />
                  <SeverityBadge severity={f.severity} />
                  {f.title}
                </label>
              ))}
            </fieldset>
          )}
          <label className={labelClass}>
            Note (internal, plain text)
            <textarea
              className={`${inputClass} text-sm`}
              rows={2}
              value={note}
              disabled={frozen}
              maxLength={checklistLimits.note}
              onChange={(e) => {
                setNote(e.target.value);
              }}
            />
          </label>
          {error !== null && (
            <p role="alert" className="text-sm text-red-800">
              {error}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {!frozen && (
            <button
              type="button"
              className={primaryButton}
              disabled={busy || !dirty}
              onClick={() => {
                void save();
              }}
            >
              Save item
            </button>
            )}
            {item.updated_by !== undefined && item.updated_at !== undefined && (
              <span className="text-xs text-ink-muted">
                Last changed by {item.updated_by.display_name} on {new Date(item.updated_at).toLocaleString("en")}
              </span>
            )}
          </div>
        </div>
      )}
    </li>
  );
}
