// Scoping questionnaires. Admins keep the templates (a
// JSON editor with a live preview of the form the client sees); admins and
// the team of an engagement send questionnaires, read the answers, return
// them with a reason, and turn target lists into scope items after a
// review. The server validates everything; this page only presents it.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem, type ProblemRow } from "../shared/problem";
import { AnswersView, parseSpec, QuestionnaireFields, type FormSpec, type FormValues } from "../shared/questionnaire";
import { Notice } from "../shared/Shell";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import {
  api,
  type Questionnaire,
  type QuestionnaireProposal as Proposal,
  type QuestionnaireSummary,
  type QuestionnaireTemplateSummary as TemplateSummary,
  type ScopeItemInput,
  type ScopeItemType,
} from "./api/client";
import { QuestionnaireBuilder } from "./questionnaireBuilder";
import { fromText, toText } from "./questionnaireModel";
import { reasonText, scopeTypeInfo, scopeTypes } from "./scope";

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

const templatesKey = ["questionnaire-templates"] as const;
const listKey = (engagementId: string) => ["engagements", engagementId, "questionnaires"] as const;
const scopeKey = (engagementId: string) => ["engagements", engagementId, "scope"] as const;

/** The limit of a template document (api/internal.openapi.yaml). */
const maxTemplate = 65536;
const maxReason = 2000;

function failed(response: Response): never {
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

function formatTime(s: string | undefined): string {
  return s === undefined ? "" : new Date(s).toLocaleString();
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

/** Why a template was refused: reason of a TemplateError, at a JSON pointer. */
function templateReasonText(pointer: string, reason: string): string {
  const where = pointer === "" ? "The template" : `At ${pointer}`;
  switch (reason) {
    case "malformed":
      return "The template is not valid JSON (or has a key twice, or is nested too deeply).";
    case "too_large":
      return `${where}: too large.`;
    case "unknown_keyword":
      return `${where}: this keyword is not supported in questionnaire templates.`;
    case "required":
      return `${where}: a required keyword is missing.`;
    case "too_many":
      return `${where}: too many entries.`;
    case "duplicate":
      return `${where}: duplicate entry.`;
    case "unsupported":
      return `${where}: this kind of question is not supported.`;
    case "unknown_question":
      return `${where}: names a question the template does not have.`;
    case "forward_reference":
      return `${where}: a condition must name an earlier question.`;
    case "too_deep":
      return `${where}: conditions can be chained at most 3 deep.`;
    default:
      return `${where}: not valid.`;
  }
}

/** User-facing message for a refused questionnaire request. */
function questionnaireErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_template":
      return templateReasonText(p.field ?? "", p.reason ?? "invalid");
    case "duplicate_title":
      return "Another template has this title.";
    case "too_many_templates":
      return "There are too many questionnaire templates (200). Delete one first.";
    case "too_many_questionnaires":
      return "This engagement has 20 questionnaires already. Delete an unanswered one first.";
    case "engagement_state":
      return "Questionnaires can be sent while the engagement is in scoping, ready or testing.";
    case "questionnaire_submitted":
      return "The client has submitted this questionnaire; it can no longer be withdrawn.";
    case "questionnaire_not_submitted":
      return "The client has not submitted this questionnaire yet.";
    case "version_mismatch":
      return "Someone else changed this in the meantime. The current state was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "invalid_rows":
      return "Some of the selected targets are not valid or already in the scope. Nothing was added.";
    case "invalid_field":
      if (p.field === "template_id") {
        return "The template no longer exists.";
      }
      if (p.field === "reason") {
        return p.reason === "required" ? "Write why the questionnaire is returned." : "The reason is not valid.";
      }
      return "Some of the entered values are not valid.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "It no longer exists, or you are no longer on the engagement's team.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

/** Runs a change, refreshes the given queries, reports the outcome; returns the problem on failure. */
function usePerform(setMessage: (m: Message) => void, keys: readonly (readonly string[])[]) {
  const queryClient = useQueryClient();
  return async (success: string, call: () => Promise<CallResult>): Promise<Problem | null> => {
    setMessage(null);
    let result: CallResult;
    try {
      result = await call();
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return toProblem(new Response(null, { status: 503 }), undefined);
    }
    await Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return null;
    }
    const p = toProblem(result.response, result.error);
    setMessage({ ok: false, text: questionnaireErrorMessage(p) });
    return p;
  };
}

async function fetchTemplates() {
  const { data, response } = await api.GET("/questionnaire-templates");
  if (data !== undefined) {
    return { templates: responseArray(data.templates), example: data.example };
  }
  return failed(response);
}

/** The form a schema draws, or why it cannot be drawn. */
function preview(text: string): { spec: FormSpec } | { error: string } {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return { error: "The template is not valid JSON yet." };
  }
  const spec = parseSpec(doc);
  return spec === null ? { error: "The template has no questions this form can show." } : { spec };
}

function Preview({ text }: { readonly text: string }) {
  const [values, setValues] = useState<FormValues>({});
  const p = preview(text);
  return (
    <div role="region" aria-label="Preview" className="space-y-3 rounded-md border border-dashed border-line-strong p-4">
      <p className="text-xs uppercase tracking-wide text-ink-muted">Preview: the form the client sees</p>
      {"error" in p ? (
        <p className="text-sm text-ink-muted">{p.error}</p>
      ) : (
        <>
          <h4 className="font-semibold">{p.spec.title}</h4>
          <QuestionnaireFields spec={p.spec} values={values} onChange={setValues} />
        </>
      )}
    </div>
  );
}

function TemplateEditor({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial: string;
  readonly submitLabel: string;
  readonly onSubmit: (schema: string) => Promise<Problem | null>;
  readonly onCancel: () => void;
}) {
  // The JSON text is what is saved; the builder edits a model of it and
  // writes it back.
  const [text, setText] = useState(initial);
  const [pending, setPending] = useState(false);
  const [builder, setBuilder] = useState(() => fromText(initial));
  const [tab, setTab] = useState<"builder" | "json">(() => ("model" in builder ? "builder" : "json"));
  // Remounts the builder whenever it is opened from the JSON.
  const [builderKey, setBuilderKey] = useState(0);
  const tabsId = useId();

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit(text);
    setPending(false);
  }

  const tabButton = (value: "builder" | "json", label: string) => (
    <button
      type="button"
      role="tab"
      id={`${tabsId}-${value}`}
      aria-selected={tab === value}
      aria-controls={`${tabsId}-panel`}
      className={`rounded-t-md border-b-2 px-3 py-1.5 text-sm font-medium ${
        tab === value ? "border-accent text-ink" : "border-transparent text-ink-muted"
      }`}
      onClick={() => {
        if (value === "builder" && tab !== "builder") {
          setBuilder(fromText(text));
          setBuilderKey((k) => k + 1);
        }
        setTab(value);
      }}
    >
      {label}
    </button>
  );

  return (
    <form
      aria-label="Questionnaire template"
      className={`${cardClass} grid gap-4 lg:grid-cols-2`}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <div className="space-y-3">
        <div role="tablist" aria-label="Template editor" className="flex gap-1 border-b border-line">
          {tabButton("builder", "Builder")}
          {tabButton("json", "JSON")}
        </div>
        <div role="tabpanel" id={`${tabsId}-panel`} aria-labelledby={`${tabsId}-${tab}`}>
          {tab === "json" ? (
            <label className={labelClass}>
              Template (JSON Schema)
              <textarea
                className={`${inputClass} h-[32rem] font-mono text-xs`}
                spellCheck={false}
                maxLength={maxTemplate}
                required
                value={text}
                onChange={(e) => {
                  setText(e.target.value);
                }}
              />
              <span className="mt-1 block text-xs font-normal text-ink-muted">
                Supported: text, long text (x-pentmax-widget textarea), choice, multiple choice, yes/no, whole number,
                date and target lists (x-pentmax-scope); conditions with x-pentmax-show-if. The server checks the
                template when it is saved.
              </span>
            </label>
          ) : "model" in builder ? (
            <QuestionnaireBuilder
              key={builderKey}
              model={builder.model}
              onChange={(model) => {
                setBuilder({ model });
                setText(toText(model));
              }}
            />
          ) : (
            <p role="alert" className="rounded-md bg-amber-50 px-4 py-2 text-sm text-amber-900">
              {builder.error}
            </p>
          )}
        </div>
      </div>
      <Preview text={text} />
      <div className="flex gap-3 lg:col-span-2">
        <button type="submit" className={primaryButton} disabled={pending}>
          {submitLabel}
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Admins only; the server refuses changes from everyone else. */
export function QuestionnaireTemplatesPage() {
  const templates = useQuery({ queryKey: templatesKey, queryFn: fetchTemplates });
  const [message, setMessage] = useState<Message>(null);
  // A template ID, "new", or null.
  const [editing, setEditing] = useState<string | null>(null);
  const [asking, setAsking] = useState<string | null>(null);
  const perform = usePerform(setMessage, [templatesKey]);

  if (templates.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (templates.isError) {
    return <Notice heading="Questionnaire templates">The templates could not be loaded. Please try again later.</Notice>;
  }
  const { templates: list, example } = templates.data;

  return (
    <section className="space-y-4" aria-labelledby="qtemplates-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="qtemplates-heading" className="text-2xl font-semibold tracking-tight text-ink">
          Questionnaire templates
        </h2>
        {editing === null && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setEditing("new");
              setMessage(null);
            }}
          >
            New template
          </button>
        )}
      </div>
      <p className="text-sm text-ink-muted">
        Scoping questionnaires are sent to clients from an engagement. A sent questionnaire keeps a copy of its
        template: changing or deleting a template does not affect questionnaires already sent.
      </p>
      <MessageLine message={message} />

      {editing === "new" && (
        <TemplateEditor
          initial={example}
          submitLabel="Create template"
          onCancel={() => {
            setEditing(null);
          }}
          onSubmit={async (schema) => {
            const p = await perform("The template was created.", () =>
              api.POST("/questionnaire-templates", { body: { schema } }),
            );
            if (p === null) {
              setEditing(null);
            }
            return p;
          }}
        />
      )}
      {editing !== null && editing !== "new" && (
        <EditTemplate
          key={editing}
          templateId={editing}
          onDone={() => {
            setEditing(null);
          }}
          perform={perform}
        />
      )}

      {list.length === 0 ? (
        <p className="text-sm text-ink-muted">No templates yet. Start from the example with “New template”.</p>
      ) : (
        <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
          {list.map((t: TemplateSummary) => (
            <li key={t.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
              <span>
                <span className="font-medium">{t.title}</span>{" "}
                <span className="text-ink-muted">
                  · {t.question_count} questions · changed {formatTime(t.updated_at)}
                </span>
              </span>
              {asking === t.id ? (
                <span role="group" aria-label={`Delete ${t.title}?`} className="inline-flex gap-2">
                  <button
                    type="button"
                    className={dangerButton}
                    onClick={() => {
                      setAsking(null);
                      void perform(`${t.title} was deleted.`, () =>
                        api.DELETE("/questionnaire-templates/{templateId}", {
                          params: { path: { templateId: t.id }, ...ifMatch(t.version) },
                        }),
                      );
                    }}
                  >
                    Yes, delete
                  </button>
                  <button
                    type="button"
                    className={secondaryButton}
                    onClick={() => {
                      setAsking(null);
                    }}
                  >
                    Keep
                  </button>
                </span>
              ) : (
                <span className="inline-flex gap-2">
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={editing !== null}
                    aria-label={`Edit ${t.title}`}
                    onClick={() => {
                      setEditing(t.id);
                      setMessage(null);
                    }}
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    className={dangerButton}
                    disabled={editing !== null}
                    aria-label={`Delete ${t.title}`}
                    onClick={() => {
                      setAsking(t.id);
                    }}
                  >
                    Delete
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

type Perform = ReturnType<typeof usePerform>;

function EditTemplate({
  templateId,
  onDone,
  perform,
}: {
  readonly templateId: string;
  readonly onDone: () => void;
  readonly perform: Perform;
}) {
  const tpl = useQuery({
    queryKey: [...templatesKey, templateId],
    queryFn: async () => {
      const { data, response } = await api.GET("/questionnaire-templates/{templateId}", {
        params: { path: { templateId } },
      });
      return data ?? failed(response);
    },
  });
  if (tpl.isPending) {
    return <p className="text-ink-muted">Loading the template…</p>;
  }
  if (tpl.isError) {
    return <p role="alert">The template could not be loaded. Please try again later.</p>;
  }
  const t = tpl.data;
  return (
    <TemplateEditor
      key={t.version}
      initial={t.schema}
      submitLabel="Save template"
      onCancel={onDone}
      onSubmit={async (schema) => {
        const p = await perform("The template was saved.", () =>
          api.PUT("/questionnaire-templates/{templateId}", {
            params: { path: { templateId }, ...ifMatch(t.version) },
            body: { schema },
          }),
        );
        if (p === null) {
          onDone();
        }
        return p;
      }}
    />
  );
}

const activeStates = new Set(["scoping", "ready", "testing"]);

function stateText(q: QuestionnaireSummary): string {
  if (q.state === "submitted") {
    return q.converted_at === undefined ? "Submitted" : "Submitted, converted";
  }
  if (q.return_reason !== undefined) {
    return "Returned to the client";
  }
  return q.answered_at === undefined ? "Not started" : "Draft by the client";
}

/** The questionnaires of an engagement; admins and its team. */
export function QuestionnairesSection({
  engagementId,
  engagementState,
}: {
  readonly engagementId: string;
  readonly engagementState: string;
}) {
  const list = useQuery({
    queryKey: listKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/questionnaires", {
        params: { path: { id: engagementId } },
      });
      return data === undefined ? failed(response) : responseArray(data.questionnaires);
    },
  });
  const [message, setMessage] = useState<Message>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const perform = usePerform(setMessage, [listKey(engagementId)]);
  const active = activeStates.has(engagementState);

  if (list.isPending) {
    return <p className="text-ink-muted">Loading the questionnaires…</p>;
  }
  if (list.isError) {
    return <p role="alert">The questionnaires could not be loaded. Please try again later.</p>;
  }

  return (
    <section className="space-y-3" aria-labelledby="questionnaires-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="questionnaires-heading" className="font-semibold">
          Scoping questionnaires
        </h3>
        {active && !sending && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setSending(true);
              setMessage(null);
            }}
          >
            Send questionnaire
          </button>
        )}
      </div>
      {!active && (
        <p className="text-sm text-ink-muted">
          Questionnaires can be sent while the engagement is in scoping, ready or testing. The client sees them in the
          portal once the engagement has left the draft state.
        </p>
      )}
      <MessageLine message={message} />
      {sending && (
        <SendForm
          onCancel={() => {
            setSending(false);
          }}
          onSend={async (templateId) => {
            const p = await perform("The questionnaire was sent. The client's portal users can answer it now.", () =>
              api.POST("/engagements/{id}/questionnaires", {
                params: { path: { id: engagementId } },
                body: { template_id: templateId },
              }),
            );
            if (p === null) {
              setSending(false);
            }
          }}
        />
      )}
      {list.data.length === 0 ? (
        <p className="text-sm text-ink-muted">No questionnaires were sent yet.</p>
      ) : (
        <ul className="divide-y divide-line rounded-md border border-line">
          {list.data.map((q) => (
            <li key={q.id} className="px-4 py-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span>
                  <span className="font-medium">{q.title}</span>{" "}
                  <span className="text-ink-muted">
                    · {stateText(q)} · sent {formatTime(q.sent_at)}
                    {q.submitted_at !== undefined && ` · submitted ${formatTime(q.submitted_at)}`}
                  </span>
                </span>
                <button
                  type="button"
                  className={secondaryButton}
                  aria-expanded={open === q.id}
                  aria-label={`Open ${q.title}`}
                  onClick={() => {
                    setOpen(open === q.id ? null : q.id);
                    setMessage(null);
                  }}
                >
                  {open === q.id ? "Hide" : "Open"}
                </button>
              </div>
              {open === q.id && (
                <QuestionnaireDetail
                  engagementId={engagementId}
                  questionnaireId={q.id}
                  perform={perform}
                  onClosed={() => {
                    setOpen(null);
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function SendForm({
  onSend,
  onCancel,
}: {
  readonly onSend: (templateId: string) => Promise<void>;
  readonly onCancel: () => void;
}) {
  const templates = useQuery({ queryKey: templatesKey, queryFn: fetchTemplates });
  const [choice, setChoice] = useState("");
  const [pending, setPending] = useState(false);
  if (templates.isPending) {
    return <p className="text-ink-muted">Loading the templates…</p>;
  }
  if (templates.isError) {
    return <p role="alert">The templates could not be loaded. Please try again later.</p>;
  }
  const list = templates.data.templates;
  if (list.length === 0) {
    return (
      <p className="rounded-md bg-amber-50 px-4 py-2 text-sm text-amber-900">
        There are no questionnaire templates yet. An admin creates them under Questionnaires.{" "}
        <button type="button" className="underline" onClick={onCancel}>
          Close
        </button>
      </p>
    );
  }
  const selected = choice === "" ? (list[0]?.id ?? "") : choice;
  return (
    <form
      aria-label="Send questionnaire"
      className={`${cardClass} flex flex-wrap items-end gap-3`}
      onSubmit={(e) => {
        e.preventDefault();
        setPending(true);
        void onSend(selected).finally(() => {
          setPending(false);
        });
      }}
    >
      <label className={`${labelClass} min-w-64 flex-1`}>
        Template
        <select
          className={inputClass}
          value={selected}
          onChange={(e) => {
            setChoice(e.target.value);
          }}
        >
          {list.map((t) => (
            <option key={t.id} value={t.id}>
              {t.title}
            </option>
          ))}
        </select>
      </label>
      <button type="submit" className={primaryButton} disabled={pending}>
        Send
      </button>
      <button type="button" className={secondaryButton} onClick={onCancel}>
        Cancel
      </button>
    </form>
  );
}

function QuestionnaireDetail({
  engagementId,
  questionnaireId,
  perform,
  onClosed,
}: {
  readonly engagementId: string;
  readonly questionnaireId: string;
  readonly perform: Perform;
  readonly onClosed: () => void;
}) {
  const queryKey = [...listKey(engagementId), questionnaireId];
  const qn = useQuery({
    queryKey,
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/questionnaires/{questionnaireId}", {
        params: { path: { id: engagementId, questionnaireId } },
      });
      return data ?? failed(response);
    },
  });
  // "return", "convert", "delete", or null.
  const [mode, setMode] = useState<string | null>(null);
  const frozen = useFrozen();
  if (qn.isPending) {
    return <p className="py-2 text-ink-muted">Loading…</p>;
  }
  if (qn.isError) {
    return <p role="alert">The questionnaire could not be loaded. Please try again later.</p>;
  }
  const q: Questionnaire = qn.data;
  const spec = parseSpec(q.schema);
  const path = { path: { id: engagementId, questionnaireId } };
  const hasTargets = spec?.questions.some((x) => x.kind === "targets") ?? false;

  return (
    <div className="mt-3 space-y-3 border-t border-line pt-3">
      {q.return_reason !== undefined && (
        <p className="rounded-md bg-amber-50 px-4 py-2 text-amber-900">
          Returned to the client: <span className="whitespace-pre-line">{q.return_reason}</span>
        </p>
      )}
      {q.converted_at !== undefined && (
        <p className="text-ink-muted">Targets were added to the scope on {formatTime(q.converted_at)}.</p>
      )}
      {spec === null ? (
        <p role="alert">This questionnaire's template cannot be shown.</p>
      ) : (
        <AnswersView spec={spec} answers={q.answers} />
      )}

      {mode === null && !frozen && (
        <div className="flex flex-wrap gap-2">
          {q.state === "submitted" && hasTargets && (
            <button
              type="button"
              className={primaryButton}
              onClick={() => {
                setMode("convert");
              }}
            >
              Add targets to the scope…
            </button>
          )}
          {q.state === "submitted" && (
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setMode("return");
              }}
            >
              Return to the client…
            </button>
          )}
          {q.submitted_at === undefined && (
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setMode("delete");
              }}
            >
              Withdraw
            </button>
          )}
        </div>
      )}

      {mode === "delete" && (
        <div role="group" aria-label={`Withdraw ${q.title}?`} className="flex flex-wrap items-center gap-2">
          <span>Withdraw this questionnaire? The client's draft answers are deleted.</span>
          <button
            type="button"
            className={dangerButton}
            onClick={() => {
              void perform(`${q.title} was withdrawn.`, () =>
                api.DELETE("/engagements/{id}/questionnaires/{questionnaireId}", {
                  params: { ...path, ...ifMatch(q.version) },
                }),
              ).then((p) => {
                setMode(null);
                if (p === null) {
                  onClosed();
                }
              });
            }}
          >
            Yes, withdraw
          </button>
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setMode(null);
            }}
          >
            Keep
          </button>
        </div>
      )}

      {mode === "return" && (
        <ReturnForm
          onCancel={() => {
            setMode(null);
          }}
          onReturn={async (reason) => {
            const p = await perform(`${q.title} was returned to the client.`, () =>
              api.POST("/engagements/{id}/questionnaires/{questionnaireId}/return", {
                params: { ...path, ...ifMatch(q.version) },
                body: { reason },
              }),
            );
            if (p === null) {
              setMode(null);
            }
          }}
        />
      )}

      {mode === "convert" && spec !== null && (
        <ConvertForm
          engagementId={engagementId}
          questionnaire={q}
          spec={spec}
          onDone={() => {
            setMode(null);
          }}
        />
      )}
    </div>
  );
}

function ReturnForm({
  onReturn,
  onCancel,
}: {
  readonly onReturn: (reason: string) => Promise<void>;
  readonly onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  return (
    <form
      aria-label="Return to the client"
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        setPending(true);
        void onReturn(reason).finally(() => {
          setPending(false);
        });
      }}
    >
      <label className={labelClass}>
        What should the client add or change?
        <textarea
          className={inputClass}
          rows={3}
          required
          maxLength={maxReason}
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">
          The client sees this text in the portal. The questionnaire opens for changes again.
        </span>
      </label>
      <div className="flex gap-2">
        <button type="submit" className={primaryButton} disabled={pending}>
          Return
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

interface Row {
  readonly key: string;
  readonly proposal: Proposal;
  include: boolean;
  type: ScopeItemType;
  value: string;
  inScope: boolean;
  ports: string;
  notes: string;
}

function initialRows(proposals: readonly Proposal[], title: string): Row[] {
  return proposals.map((p) => ({
    key: `${p.question}-${String(p.line)}`,
    proposal: p,
    include: p.reason === undefined && !p.exists && !p.repeated,
    type: p.type,
    value: p.value === "" ? p.input : p.value,
    inScope: p.in_scope,
    ports: "",
    notes: `From the questionnaire “${title}”`,
  }));
}

function ConvertForm({
  engagementId,
  questionnaire,
  spec,
  onDone,
}: {
  readonly engagementId: string;
  readonly questionnaire: Questionnaire;
  readonly spec: FormSpec;
  readonly onDone: () => void;
}) {
  const queryClient = useQueryClient();
  const params = { path: { id: engagementId, questionnaireId: questionnaire.id } };
  const proposals = useQuery({
    queryKey: [...listKey(engagementId), questionnaire.id, "proposals"],
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/questionnaires/{questionnaireId}/proposals", {
        params,
      });
      return data === undefined ? failed(response) : responseArray(data.proposals);
    },
    // The scope may have changed since the last look.
    staleTime: 0,
    gcTime: 0,
  });
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<ReadonlyMap<string, readonly ProblemRow[]>>(() => new Map());
  const [pending, setPending] = useState(false);

  if (proposals.isPending) {
    return <p className="text-ink-muted">Reading the target lists…</p>;
  }
  if (proposals.isError) {
    return <p role="alert">The targets could not be read. Please try again later.</p>;
  }
  const current = rows ?? initialRows(proposals.data, questionnaire.title);
  const titles = new Map(spec.questions.map((x) => [x.name, x.title]));
  const chosen = current.filter((r) => r.include);

  const update = (i: number, change: Partial<Row>) => {
    setRows(current.map((r, j) => (j === i ? { ...r, ...change } : r)));
  };

  async function convert() {
    setPending(true);
    setError(null);
    setRowErrors(new Map());
    const items: ScopeItemInput[] = chosen.map((r) => ({
      type: r.type,
      value: r.value.trim(),
      in_scope: r.inScope,
      ports: scopeTypeInfo(r.type)?.ports === true ? r.ports.trim() : "",
      notes: r.notes,
    }));
    try {
      const { data, error: body, response } = await api.POST(
        "/engagements/{id}/questionnaires/{questionnaireId}/convert",
        { params: { ...params, ...ifMatch(questionnaire.version) }, body: { items } },
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: listKey(engagementId) }),
        queryClient.invalidateQueries({ queryKey: scopeKey(engagementId) }),
      ]);
      if (data !== undefined) {
        onDone();
        return;
      }
      const p = toProblem(response, body);
      setError(questionnaireErrorMessage(p));
      // Rows are numbered by their position among the chosen items.
      const byKey = new Map<string, ProblemRow[]>();
      for (const r of p.rows ?? []) {
        const row = chosen[r.row - 1];
        if (row !== undefined) {
          byKey.set(row.key, [...(byKey.get(row.key) ?? []), r]);
        }
      }
      setRowErrors(byKey);
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  if (current.length === 0) {
    return (
      <p className="text-ink-muted">
        The client listed no targets.{" "}
        <button type="button" className="underline" onClick={onDone}>
          Close
        </button>
      </p>
    );
  }

  return (
    <div role="region" aria-label="Add targets to the scope" className="space-y-3">
      <p className="text-ink-soft">
        Check each target before adding it: the client's answers are a proposal. Either every selected target is added
        or none.
      </p>
      {error !== null && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-red-800">
          {error}
        </p>
      )}
      <div className="overflow-x-auto rounded-md border border-line">
        <table className="min-w-full divide-y divide-line">
          <thead className="bg-surface-alt text-left text-ink-muted">
            <tr>
              <th scope="col" className="px-2 py-1 font-medium">
                Add
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Answer
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Type
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Target
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Scope
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Ports
              </th>
              <th scope="col" className="px-2 py-1 font-medium">
                Notes
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line align-top">
            {current.map((r, i) => {
              const p = r.proposal;
              const problems = rowErrors.get(r.key) ?? [];
              const portsAllowed = scopeTypeInfo(r.type)?.ports === true;
              const label = `${titles.get(p.question) ?? p.question}, line ${String(p.line)}`;
              return (
                <tr key={r.key}>
                  <td className="px-2 py-1">
                    <input
                      type="checkbox"
                      aria-label={`Add ${p.input}`}
                      checked={r.include}
                      onChange={(e) => {
                        update(i, { include: e.target.checked });
                      }}
                    />
                  </td>
                  <td className="px-2 py-1">
                    <span className="block text-xs text-ink-muted">{label}</span>
                    <span className="break-all font-mono">{p.input}</span>
                    {p.reason !== undefined && (
                      <span className="block text-xs text-red-800">{reasonText("value", p.reason)}</span>
                    )}
                    {p.exists && <span className="block text-xs text-amber-800">Already in the scope.</span>}
                    {p.repeated && <span className="block text-xs text-amber-800">Listed earlier as well.</span>}
                    {problems.map((x) => (
                      <span key={`${x.field}-${x.reason}`} role="alert" className="block text-xs text-red-800">
                        {reasonText(x.field, x.reason)}
                      </span>
                    ))}
                  </td>
                  <td className="px-2 py-1">
                    <select
                      aria-label={`Type of ${p.input}`}
                      className={inputClass}
                      value={r.type}
                      onChange={(e) => {
                        update(i, { type: e.target.value as ScopeItemType });
                      }}
                    >
                      {scopeTypes.map((t) => (
                        <option key={t.value} value={t.value}>
                          {t.label}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="px-2 py-1">
                    <input
                      aria-label={`Target for ${p.input}`}
                      className={`${inputClass} min-w-48 font-mono`}
                      maxLength={2048}
                      spellCheck={false}
                      value={r.value}
                      onChange={(e) => {
                        update(i, { value: e.target.value });
                      }}
                    />
                  </td>
                  <td className="px-2 py-1">
                    <select
                      aria-label={`Scope of ${p.input}`}
                      className={inputClass}
                      value={r.inScope ? "in" : "out"}
                      onChange={(e) => {
                        update(i, { inScope: e.target.value === "in" });
                      }}
                    >
                      <option value="in">In</option>
                      <option value="out">Out</option>
                    </select>
                  </td>
                  <td className="px-2 py-1">
                    <input
                      aria-label={`Ports of ${p.input}`}
                      className={`${inputClass} w-28 font-mono`}
                      maxLength={600}
                      disabled={!portsAllowed}
                      placeholder={portsAllowed ? "all" : ""}
                      value={portsAllowed ? r.ports : ""}
                      onChange={(e) => {
                        update(i, { ports: e.target.value });
                      }}
                    />
                  </td>
                  <td className="px-2 py-1">
                    <input
                      aria-label={`Notes of ${p.input}`}
                      className={`${inputClass} min-w-48`}
                      maxLength={2000}
                      value={r.notes}
                      onChange={(e) => {
                        update(i, { notes: e.target.value });
                      }}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="flex gap-2">
        <button
          type="button"
          className={primaryButton}
          disabled={pending || chosen.length === 0}
          onClick={() => {
            void convert();
          }}
        >
          Add {chosen.length} {chosen.length === 1 ? "target" : "targets"} to the scope
        </button>
        <button type="button" className={secondaryButton} onClick={onDone}>
          Cancel
        </button>
      </div>
    </div>
  );
}

