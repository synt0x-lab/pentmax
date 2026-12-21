// Scoping questionnaires: the form both applications show.
// The internal app previews a template with it, the portal fills it in.
// The schema is the server-validated subset of JSON Schema; this module
// reads only what it needs to draw the form and never decides validity
// (the server validates every save). Generic code only, no API types:
// the schema and the answers arrive as parsed JSON.
import { useId } from "react";
import { inputClass, labelClass } from "./ui";

export type QuestionKind =
  | "text"
  | "long_text"
  | "choice"
  | "multi_choice"
  | "boolean"
  | "integer"
  | "date"
  | "targets";

interface FormQuestion {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly kind: QuestionKind;
  readonly required: boolean;
  readonly options: readonly string[];
  readonly maxLength?: number | undefined;
  readonly maxItems?: number | undefined;
  readonly minimum?: number | undefined;
  readonly maximum?: number | undefined;
  /** Target lists only: what the lines become in the scope. */
  readonly scope?: { readonly type: string; readonly inScope: boolean } | undefined;
  /** When the question is shown; undefined: always. */
  readonly showIf?: ShowIf | undefined;
}

/**
 * The condition of a question: shown while the earlier question it names
 * is shown and its answer is `equals` (yes/no), one of `in` (choice) or
 * includes `contains` (multiple choice).
 */
export interface ShowIf {
  readonly question: string;
  readonly equals?: boolean | undefined;
  readonly in?: readonly string[] | undefined;
  readonly contains?: string | undefined;
}

export interface FormSpec {
  readonly title: string;
  readonly description: string;
  readonly questions: readonly FormQuestion[];
}

type Json = Record<string, unknown>;

const obj = (v: unknown): Json | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : undefined;
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const num = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

function kindOf(p: Json): QuestionKind | null {
  switch (p["type"]) {
    case "boolean":
      return "boolean";
    case "integer":
      return "integer";
    case "string":
      if (Array.isArray(p["enum"])) {
        return "choice";
      }
      if (p["format"] === "date") {
        return "date";
      }
      return p["x-pentmax-widget"] === "textarea" ? "long_text" : "text";
    case "array":
      if (obj(p["x-pentmax-scope"]) !== undefined) {
        return "targets";
      }
      return Array.isArray(obj(p["items"])?.["enum"]) ? "multi_choice" : null;
    default:
      return null;
  }
}

/**
 * Reads the questions of a schema in their order; null when the document
 * is not a questionnaire schema (the editor then shows no preview).
 */
export function parseSpec(schema: unknown): FormSpec | null {
  const root = obj(schema);
  const props = obj(root?.["properties"]);
  if (root === undefined || props === undefined) {
    return null;
  }
  const required = new Set(strings(root["required"]));
  const questions: FormQuestion[] = [];
  for (const [name, value] of Object.entries(props)) {
    const p = obj(value);
    const kind = p === undefined ? null : kindOf(p);
    if (p === undefined || kind === null) {
      return null;
    }
    const items = obj(p["items"]);
    const scope = obj(p["x-pentmax-scope"]);
    questions.push({
      name,
      title: str(p["title"]) || name,
      description: str(p["description"]),
      kind,
      required: required.has(name),
      options: kind === "multi_choice" ? strings(items?.["enum"]) : strings(p["enum"]),
      maxLength: num(kind === "targets" ? items?.["maxLength"] : p["maxLength"]),
      maxItems: num(p["maxItems"]),
      minimum: num(p["minimum"]),
      maximum: num(p["maximum"]),
      scope: scope === undefined ? undefined : { type: str(scope["type"]), inScope: scope["in_scope"] === true },
      showIf: parseShowIf(p["x-pentmax-show-if"]),
    });
  }
  return { title: str(root["title"]), description: str(root["description"]), questions };
}

function parseShowIf(v: unknown): ShowIf | undefined {
  const c = obj(v);
  if (c === undefined) {
    return undefined;
  }
  return {
    question: str(c["question"]),
    equals: typeof c["equals"] === "boolean" ? c["equals"] : undefined,
    in: Array.isArray(c["in"]) ? strings(c["in"]) : undefined,
    contains: typeof c["contains"] === "string" ? c["contains"] : undefined,
  };
}

function meets(c: ShowIf, v: string | readonly string[] | undefined): boolean {
  if (v === undefined || v === "") {
    return false;
  }
  if (c.equals !== undefined) {
    return v === String(c.equals);
  }
  if (c.in !== undefined) {
    return typeof v === "string" && c.in.includes(v);
  }
  if (c.contains !== undefined) {
    return typeof v !== "string" && v.includes(c.contains);
  }
  return false;
}

/**
 * The names of the questions the form state shows, as the server decides
 * it: a conditional question is shown while the question it names is shown
 * and that answer meets the condition.
 */
export function shownQuestions(spec: FormSpec, values: FormValues): ReadonlySet<string> {
  const shown = new Set<string>();
  for (const q of spec.questions) {
    const c = q.showIf;
    if (c === undefined || (shown.has(c.question) && meets(c, values[c.question]))) {
      shown.add(q.name);
    }
  }
  return shown;
}

/**
 * The form's state: text for every kind except multiple choice. Target
 * lists are kept as the typed text, so that line breaks survive editing.
 */
export type FormValues = Readonly<Record<string, string | readonly string[]>>;

/** The form state of stored answers. */
export function toValues(spec: FormSpec, answers: unknown): FormValues {
  const a = obj(answers) ?? {};
  const out: Record<string, string | readonly string[]> = {};
  for (const q of spec.questions) {
    const v = a[q.name];
    switch (q.kind) {
      case "multi_choice":
        out[q.name] = strings(v);
        break;
      case "targets":
        out[q.name] = strings(v).join("\n");
        break;
      case "boolean":
        out[q.name] = typeof v === "boolean" ? String(v) : "";
        break;
      case "integer":
        out[q.name] = typeof v === "number" ? String(v) : "";
        break;
      case "text":
      case "long_text":
      case "choice":
      case "date":
        out[q.name] = str(v);
    }
  }
  return out;
}

/** Splits a target list into its non-empty lines. */
export function targetLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
}

/**
 * The answers document of the form state. Unanswered and hidden questions
 * are left out (the form keeps hidden answers, the server refuses them); an
 * integer that is not a whole number is sent as typed, so that the server
 * reports it.
 */
export function toAnswers(spec: FormSpec, values: FormValues): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const shown = shownQuestions(spec, values);
  for (const q of spec.questions) {
    const v = values[q.name];
    if (v === undefined || !shown.has(q.name)) {
      continue;
    }
    if (typeof v !== "string") {
      if (v.length > 0) {
        out[q.name] = [...v];
      }
      continue;
    }
    if (v.trim() === "") {
      continue;
    }
    switch (q.kind) {
      case "targets":
        out[q.name] = targetLines(v);
        break;
      case "boolean":
        out[q.name] = v === "true";
        break;
      case "integer":
        out[q.name] = /^-?\d{1,10}$/.test(v.trim()) ? Number(v.trim()) : v;
        break;
      case "multi_choice":
      case "text":
      case "long_text":
      case "choice":
      case "date":
        out[q.name] = v;
    }
  }
  return out;
}

/** Why the server refused an answer, in words. */
export function answerReasonText(reason: string): string {
  switch (reason) {
    case "required":
      return "This question must be answered.";
    case "unknown":
      return "This question is not part of the questionnaire.";
    case "hidden":
      return "This question does not apply to your other answers.";
    case "too_large":
      return "The answers are too long altogether (256 KiB at most).";
    case "malformed":
      return "The answers could not be read.";
    default:
      return "This answer is not valid: check the format and the length.";
  }
}

const hintClass = "mt-1 block text-xs font-normal text-ink-muted";

function Hint({ q }: { readonly q: FormQuestion }) {
  const parts: string[] = [];
  if (q.kind === "targets") {
    parts.push(`One per line${q.maxItems === undefined ? "" : `, at most ${String(q.maxItems)}`}.`);
  }
  if (q.kind === "integer" && q.minimum !== undefined && q.maximum !== undefined) {
    parts.push(`A whole number from ${String(q.minimum)} to ${String(q.maximum)}.`);
  }
  if (q.description === "" && parts.length === 0) {
    return null;
  }
  return (
    <span className={hintClass}>
      {q.description}
      {q.description !== "" && parts.length > 0 ? " " : ""}
      {parts.join(" ")}
    </span>
  );
}

function Question({
  q,
  value,
  error,
  disabled,
  onChange,
}: {
  readonly q: FormQuestion;
  readonly value: string | readonly string[];
  readonly error: string | undefined;
  readonly disabled: boolean;
  readonly onChange: (v: string | readonly string[]) => void;
}) {
  const id = useId();
  const errorId = `${id}-error`;
  const text = typeof value === "string" ? value : "";
  const common = {
    id,
    disabled,
    "aria-invalid": error !== undefined,
    "aria-describedby": error === undefined ? undefined : errorId,
    "aria-required": q.required,
  } as const;
  const title = (
    <>
      {q.title}
      {q.required && (
        <span className="text-red-700" aria-hidden="true">
          {" "}
          *
        </span>
      )}
    </>
  );
  const errorLine =
    error === undefined ? null : (
      <span id={errorId} className="mt-1 block text-sm font-normal text-red-800">
        {error}
      </span>
    );

  if (q.kind === "boolean" || q.kind === "multi_choice") {
    const choices =
      q.kind === "boolean"
        ? [
            { value: "true", label: "Yes" },
            { value: "false", label: "No" },
          ]
        : q.options.map((o) => ({ value: o, label: o }));
    const selected = typeof value === "string" ? [value] : value;
    return (
      <fieldset
        className="space-y-1"
        disabled={disabled}
        aria-invalid={error !== undefined}
        aria-describedby={error === undefined ? undefined : errorId}
      >
        <legend className={labelClass}>{title}</legend>
        <Hint q={q} />
        <div className="flex flex-wrap gap-x-5 gap-y-1 pt-1">
          {choices.map((c) => (
            <label key={c.value} className="inline-flex items-center gap-2 text-sm text-slate-800">
              <input
                type={q.kind === "boolean" ? "radio" : "checkbox"}
                name={`${id}-${q.name}`}
                value={c.value}
                checked={selected.includes(c.value)}
                onChange={(e) => {
                  if (q.kind === "boolean") {
                    onChange(c.value);
                  } else if (e.target.checked) {
                    // Keep the template's order.
                    onChange(q.options.filter((o) => o === c.value || selected.includes(o)));
                  } else {
                    onChange(selected.filter((o) => o !== c.value));
                  }
                }}
              />
              {c.label}
            </label>
          ))}
          {q.kind === "boolean" && !q.required && text !== "" && !disabled && (
            <button
              type="button"
              className="text-sm text-ink-muted underline"
              onClick={() => {
                onChange("");
              }}
            >
              Clear
            </button>
          )}
        </div>
        {errorLine}
      </fieldset>
    );
  }

  let input;
  switch (q.kind) {
    case "choice":
      input = (
        <select
          {...common}
          className={inputClass}
          value={text}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        >
          <option value="">— Choose —</option>
          {q.options.map((o) => (
            <option key={o} value={o}>
              {o}
            </option>
          ))}
        </select>
      );
      break;
    case "long_text":
    case "targets":
      input = (
        <textarea
          {...common}
          className={`${inputClass} ${q.kind === "targets" ? "font-mono" : ""}`}
          rows={q.kind === "targets" ? 4 : 5}
          spellCheck={q.kind !== "targets"}
          maxLength={q.kind === "long_text" ? q.maxLength : undefined}
          value={text}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      );
      break;
    case "text":
    case "integer":
    case "date":
      input = (
        <input
          {...common}
          className={inputClass}
          type={q.kind === "date" ? "date" : q.kind === "integer" ? "number" : "text"}
          step={q.kind === "integer" ? 1 : undefined}
          min={q.minimum}
          max={q.maximum}
          maxLength={q.kind === "text" ? q.maxLength : undefined}
          autoComplete="off"
          value={text}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      );
  }
  return (
    <div>
      <label htmlFor={id} className={labelClass}>
        {title}
      </label>
      {input}
      <Hint q={q} />
      {errorLine}
    </div>
  );
}

const noErrors: Readonly<Record<string, string>> = {};

/** The questions of a questionnaire as form fields. */
export function QuestionnaireFields({
  spec,
  values,
  onChange,
  disabled = false,
  errors = noErrors,
}: {
  readonly spec: FormSpec;
  readonly values: FormValues;
  readonly onChange: (values: FormValues) => void;
  readonly disabled?: boolean;
  /** Messages by question name. */
  readonly errors?: Readonly<Record<string, string>>;
}) {
  const shown = shownQuestions(spec, values);
  return (
    <div className="space-y-5">
      {spec.description !== "" && <p className="whitespace-pre-line text-sm text-ink-soft">{spec.description}</p>}
      {spec.questions.filter((q) => shown.has(q.name)).map((q) => (
        <Question
          key={q.name}
          q={q}
          value={values[q.name] ?? (q.kind === "multi_choice" ? [] : "")}
          error={errors[q.name]}
          disabled={disabled}
          onChange={(v) => {
            onChange({ ...values, [q.name]: v });
          }}
        />
      ))}
    </div>
  );
}

function answerText(v: unknown): string | readonly string[] | null {
  if (v === undefined || v === null) {
    return null;
  }
  if (Array.isArray(v)) {
    const lines = strings(v);
    return lines.length === 0 ? null : lines;
  }
  if (typeof v === "boolean") {
    return v ? "Yes" : "No";
  }
  if (typeof v === "number") {
    return v.toLocaleString();
  }
  return typeof v === "string" && v !== "" ? v : null;
}

/**
 * The answers, read-only, in the order of the questions; questions the
 * answers hide are left out.
 */
export function AnswersView({ spec, answers }: { readonly spec: FormSpec; readonly answers: unknown }) {
  const a = obj(answers) ?? {};
  const shown = shownQuestions(spec, toValues(spec, answers));
  return (
    <dl className="divide-y divide-line text-sm">
      {spec.questions.filter((q) => shown.has(q.name)).map((q) => {
        const text = answerText(a[q.name]);
        return (
          <div key={q.name} className="grid gap-1 py-2 sm:grid-cols-3 sm:gap-4">
            <dt className="font-medium text-ink-soft">{q.title}</dt>
            <dd className="sm:col-span-2">
              {text === null ? (
                <span className="text-ink-muted">Not answered</span>
              ) : typeof text === "string" ? (
                <span className="whitespace-pre-line break-words">{text}</span>
              ) : (
                <ul className={q.kind === "targets" ? "font-mono" : "list-disc pl-5"}>
                  {text.map((l, i) => (
                    // Lines may repeat; the position keeps the keys unique.
                    <li key={`${String(i)}-${l}`} className="break-all">
                      {l}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}
