// The model of the visual questionnaire template builder.
// The builder edits this model and writes it back as JSON text (2-space
// indentation); the JSON text is what is saved, and the server parser stays
// the authority on what is valid. A document is shown in the builder only
// when writing its model back gives the same document (key order aside), so
// the builder never drops what it does not understand.
import type { QuestionKind, ShowIf } from "../shared/questionnaire";

const schemaDialect = "https://json-schema.org/draft/2020-12/schema";

/** The largest chain of conditions the server accepts. */
const maxConditionDepth = 3;

export interface BuilderQuestion {
  readonly name: string;
  readonly kind: QuestionKind;
  readonly title: string;
  readonly description?: string | undefined;
  readonly required: boolean;
  /** Text and long text: the answer; target lists: each line. */
  readonly minLength?: number | undefined;
  readonly maxLength?: number | undefined;
  readonly minimum?: number | undefined;
  readonly maximum?: number | undefined;
  readonly options: readonly string[];
  readonly minItems?: number | undefined;
  readonly maxItems?: number | undefined;
  /** Target lists only; optional there (multiple choice always has it). */
  readonly uniqueItems?: boolean | undefined;
  readonly scopeType?: string | undefined;
  readonly inScope?: boolean | undefined;
  readonly showIf?: ShowIf | undefined;
}

export interface BuilderModel {
  readonly dialect: boolean;
  readonly title: string;
  readonly description?: string | undefined;
  readonly questions: readonly BuilderQuestion[];
}

type Json = Record<string, unknown>;

const obj = (v: unknown): Json | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : undefined;
const optStr = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const optNum = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** The names the server accepts for questions. */
const questionNamePattern = /^[a-z][a-z0-9_]{0,63}$/;

function kindOf(p: Json): QuestionKind | null {
  switch (p["type"]) {
    case "boolean":
      return "boolean";
    case "integer":
      return "integer";
    case "string":
      if ("enum" in p) {
        return "choice";
      }
      if ("format" in p) {
        return "date";
      }
      return "x-pentmax-widget" in p ? "long_text" : "text";
    case "array":
      if ("x-pentmax-scope" in p) {
        return "targets";
      }
      return "enum" in (obj(p["items"]) ?? {}) ? "multi_choice" : null;
    default:
      return null;
  }
}

function readShowIf(v: unknown): ShowIf | undefined {
  const c = obj(v);
  if (c === undefined) {
    return undefined;
  }
  const question = optStr(c["question"]) ?? "";
  if (typeof c["equals"] === "boolean") {
    return { question, equals: c["equals"] };
  }
  if (Array.isArray(c["in"])) {
    return { question, in: strs(c["in"]) };
  }
  if (typeof c["contains"] === "string") {
    return { question, contains: c["contains"] };
  }
  return { question };
}

function readQuestion(name: string, p: Json, required: boolean): BuilderQuestion | null {
  const kind = kindOf(p);
  if (kind === null) {
    return null;
  }
  const items = obj(p["items"]) ?? {};
  const scope = obj(p["x-pentmax-scope"]) ?? {};
  const targets = kind === "targets";
  return {
    name,
    kind,
    title: optStr(p["title"]) ?? "",
    description: optStr(p["description"]),
    required,
    minLength: optNum(targets ? items["minLength"] : p["minLength"]),
    maxLength: optNum(targets ? items["maxLength"] : p["maxLength"]),
    minimum: optNum(p["minimum"]),
    maximum: optNum(p["maximum"]),
    options: strs(kind === "multi_choice" ? items["enum"] : p["enum"]),
    minItems: optNum(p["minItems"]),
    maxItems: optNum(p["maxItems"]),
    uniqueItems: targets && typeof p["uniqueItems"] === "boolean" ? p["uniqueItems"] : undefined,
    scopeType: targets ? optStr(scope["type"]) : undefined,
    inScope: targets && typeof scope["in_scope"] === "boolean" ? scope["in_scope"] : undefined,
    showIf: readShowIf(p["x-pentmax-show-if"]),
  };
}

/** Sets the optional entries whose value is defined, in order. */
function compact(entries: readonly (readonly [string, unknown])[]): Json {
  const out: Json = {};
  for (const [k, v] of entries) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function writeShowIf(c: ShowIf): Json {
  return compact([
    ["question", c.question],
    ["equals", c.equals],
    ["in", c.in === undefined ? undefined : [...c.in]],
    ["contains", c.contains],
  ]);
}

function writeQuestion(q: BuilderQuestion): Json {
  const head: [string, unknown][] = [
    ["title", q.title],
    ["description", q.description],
  ];
  const tail: [string, unknown][] = [["x-pentmax-show-if", q.showIf === undefined ? undefined : writeShowIf(q.showIf)]];
  let body: [string, unknown][];
  switch (q.kind) {
    case "text":
    case "long_text":
      body = [
        ["type", "string"],
        ["minLength", q.minLength],
        ["maxLength", q.maxLength],
        ["x-pentmax-widget", q.kind === "long_text" ? "textarea" : undefined],
      ];
      break;
    case "choice":
      body = [
        ["type", "string"],
        ["enum", [...q.options]],
      ];
      break;
    case "multi_choice":
      body = [
        ["type", "array"],
        ["items", { type: "string", enum: [...q.options] }],
        ["uniqueItems", true],
        ["minItems", q.minItems],
        ["maxItems", q.maxItems],
      ];
      break;
    case "boolean":
      body = [["type", "boolean"]];
      break;
    case "integer":
      body = [
        ["type", "integer"],
        ["minimum", q.minimum],
        ["maximum", q.maximum],
      ];
      break;
    case "date":
      body = [
        ["type", "string"],
        ["format", "date"],
      ];
      break;
    case "targets":
      body = [
        ["type", "array"],
        [
          "items",
          compact([
            ["type", "string"],
            ["minLength", q.minLength],
            ["maxLength", q.maxLength],
          ]),
        ],
        ["uniqueItems", q.uniqueItems],
        ["minItems", q.minItems],
        ["maxItems", q.maxItems],
        ["x-pentmax-scope", compact([["type", q.scopeType], ["in_scope", q.inScope]])],
      ];
  }
  return compact([...head, ...body, ...tail]);
}

/** The template document of a model. */
function toSchema(m: BuilderModel): Json {
  const required = m.questions.filter((q) => q.required).map((q) => q.name);
  const properties: Json = {};
  for (const q of m.questions) {
    properties[q.name] = writeQuestion(q);
  }
  return compact([
    ["$schema", m.dialect ? schemaDialect : undefined],
    ["title", m.title],
    ["description", m.description],
    ["type", "object"],
    ["additionalProperties", false],
    ["required", required.length > 0 ? required : undefined],
    ["properties", properties],
  ]);
}

/** The JSON text the builder writes: always 2-space indentation. */
export function toText(m: BuilderModel): string {
  return `${JSON.stringify(toSchema(m), null, 2)}\n`;
}

/**
 * Compares two documents. Object key order does not matter, except for
 * the questions (their order is the form's order); an empty "required" is
 * the same as none, and its order does not matter.
 */
function sameDocument(a: unknown, b: unknown, path = ""): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) {
      return false;
    }
    if (path === "/required") {
      return sameDocument([...strs(a)].sort(), [...strs(b)].sort(), "/required/sorted") && a.length === b.length;
    }
    return a.length === b.length && a.every((v, i) => sameDocument(v, b[i], `${path}/${String(i)}`));
  }
  const oa = obj(a);
  const ob = obj(b);
  if (oa === undefined || ob === undefined) {
    return a === b && oa === ob;
  }
  const drop = (o: Json) =>
    path === "" && Array.isArray(o["required"]) && o["required"].length === 0
      ? Object.keys(o).filter((k) => k !== "required")
      : Object.keys(o);
  const ka = drop(oa);
  const kb = drop(ob);
  if (ka.length !== kb.length) {
    return false;
  }
  if (path === "/properties" && ka.some((k, i) => kb[i] !== k)) {
    return false;
  }
  return ka.every((k) => Object.hasOwn(ob, k) && sameDocument(oa[k], ob[k], `${path}/${k}`));
}

/**
 * Reads JSON text into a model; an error says why the builder cannot show
 * it (the JSON tab can).
 */
export function fromText(text: string): { model: BuilderModel } | { error: string } {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return { error: "The JSON is not valid. Fix it in the JSON tab to use the builder." };
  }
  const root = obj(doc);
  const props = obj(root?.["properties"]);
  if (root === undefined || props === undefined) {
    return { error: "The template has no questions object. Fix it in the JSON tab to use the builder." };
  }
  const required = new Set(strs(root["required"]));
  const questions: BuilderQuestion[] = [];
  for (const [name, value] of Object.entries(props)) {
    const p = obj(value);
    const q = p === undefined || !questionNamePattern.test(name) ? null : readQuestion(name, p, required.has(name));
    if (q === null) {
      return { error: `The builder cannot show the question “${name}”. Edit it in the JSON tab.` };
    }
    questions.push(q);
  }
  const model: BuilderModel = {
    dialect: "$schema" in root,
    title: optStr(root["title"]) ?? "",
    description: optStr(root["description"]),
    questions,
  };
  if (!sameDocument(toSchema(model), doc)) {
    return {
      error:
        "The template uses keywords or values the builder cannot show (or the server would refuse). " +
        "Edit it in the JSON tab; the server checks it when it is saved.",
    };
  }
  return { model };
}

/** The question name a title suggests, unique among taken. */
export function nameFor(title: string, taken: readonly string[]): string {
  let base = title
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 50);
  if (base === "") {
    base = "question";
  } else if (!/^[a-z]/.test(base)) {
    base = `q_${base}`;
  }
  let name = base;
  for (let i = 2; taken.includes(name); i++) {
    name = `${base}_${String(i)}`;
  }
  return name;
}

/** What a new question of a kind starts with. */
export function newQuestion(kind: QuestionKind, taken: readonly string[]): BuilderQuestion {
  const title = "New question";
  const base: BuilderQuestion = { name: nameFor(title, taken), kind, title, required: false, options: [] };
  switch (kind) {
    case "text":
      return { ...base, maxLength: 300 };
    case "long_text":
      return { ...base, maxLength: 5000 };
    case "choice":
    case "multi_choice":
      return { ...base, options: ["Option 1", "Option 2"] };
    case "targets":
      return { ...base, minLength: 1, maxLength: 253, maxItems: 100, scopeType: "domain", inScope: true };
    case "boolean":
    case "integer":
    case "date":
      return base;
  }
}

/** Kinds a condition may refer to. */
export function canBeReferred(kind: QuestionKind): boolean {
  return kind === "boolean" || kind === "choice" || kind === "multi_choice";
}

/** The condition a newly chosen question starts with. */
export function defaultCondition(ref: BuilderQuestion): ShowIf {
  switch (ref.kind) {
    case "choice":
      return { question: ref.name, in: ref.options.slice(0, 1) };
    case "multi_choice":
      return { question: ref.name, contains: ref.options[0] ?? "" };
    case "boolean":
    case "text":
    case "long_text":
    case "integer":
    case "date":
    case "targets":
      return { question: ref.name, equals: true };
  }
}

/** The questions whose condition names the question. */
export function dependants(m: BuilderModel, name: string): BuilderQuestion[] {
  return m.questions.filter((q) => q.showIf?.question === name);
}

/**
 * Whether question i may move by delta (-1 up, +1 down): not past the
 * question its condition names, nor past a question whose condition names
 * it (both would make a condition refer to a later question).
 */
export function canMove(m: BuilderModel, i: number, delta: -1 | 1): boolean {
  const j = i + delta;
  const q = m.questions[i];
  const other = m.questions[j];
  if (q === undefined || other === undefined) {
    return false;
  }
  const [first, second] = delta < 0 ? [other, q] : [q, other];
  return second.showIf?.question !== first.name;
}

export function move(m: BuilderModel, i: number, delta: -1 | 1): BuilderModel {
  if (!canMove(m, i, delta)) {
    return m;
  }
  const qs = [...m.questions];
  const [q] = qs.splice(i, 1);
  if (q !== undefined) {
    qs.splice(i + delta, 0, q);
  }
  return { ...m, questions: qs };
}

/** Removes question i unless a condition names it. */
export function remove(m: BuilderModel, i: number): BuilderModel {
  const q = m.questions[i];
  if (q === undefined || dependants(m, q.name).length > 0) {
    return m;
  }
  return { ...m, questions: m.questions.filter((_, k) => k !== i) };
}

/** Replaces question i; a new name is carried into the conditions naming it. */
export function update(m: BuilderModel, i: number, next: BuilderQuestion): BuilderModel {
  const old = m.questions[i];
  if (old === undefined) {
    return m;
  }
  return {
    ...m,
    questions: m.questions.map((q, k) => {
      if (k === i) {
        return next;
      }
      if (old.name !== next.name && q.showIf?.question === old.name) {
        return { ...q, showIf: { ...q.showIf, question: next.name } };
      }
      return q;
    }),
  };
}

/** Why a new name cannot be used, or null. */
export function nameProblem(m: BuilderModel, i: number, name: string): string | null {
  if (!questionNamePattern.test(name)) {
    return "Use lowercase letters, digits and _, starting with a letter (at most 64).";
  }
  if (m.questions.some((q, k) => k !== i && q.name === name)) {
    return "Another question has this name.";
  }
  return null;
}

/**
 * Problems of the conditions the server would refuse, by question index.
 * The builder prevents most of them; they can still come from the JSON tab
 * or from changing the options of a question a condition refers to.
 */
export function conditionProblems(m: BuilderModel): ReadonlyMap<number, string> {
  const out = new Map<number, string>();
  const depth = new Map<string, number>();
  m.questions.forEach((q, i) => {
    const c = q.showIf;
    if (c === undefined) {
      depth.set(q.name, 0);
      return;
    }
    const k = m.questions.findIndex((r) => r.name === c.question);
    const ref = m.questions[k];
    let problem: string | null = null;
    if (ref === undefined) {
      problem = "The condition names a question the template does not have.";
    } else if (k >= i) {
      problem = "The condition must name an earlier question.";
    } else if (!canBeReferred(ref.kind)) {
      problem = "Conditions can only use yes/no, choice and multiple-choice questions.";
    } else if (ref.kind === "boolean" && c.equals === undefined) {
      problem = "Choose the answer that shows this question.";
    } else if (ref.kind === "choice" && (c.in === undefined || c.in.length === 0)) {
      problem = "Choose at least one option that shows this question.";
    } else if (ref.kind === "choice" && c.in?.some((o) => !ref.options.includes(o)) === true) {
      problem = "The condition uses an option the question no longer has.";
    } else if (ref.kind === "multi_choice" && !ref.options.includes(c.contains ?? "")) {
      problem = "The condition uses an option the question no longer has.";
    }
    const d = (depth.get(c.question) ?? 0) + 1;
    depth.set(q.name, d);
    if (problem === null && d > maxConditionDepth) {
      problem = `Conditions can be chained at most ${String(maxConditionDepth)} deep.`;
    }
    if (problem !== null) {
      out.set(i, problem);
    }
  });
  return out;
}
