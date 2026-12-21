import { describe, expect, it } from "vitest";
// The example the server offers (internal/questionnaire/example.json).
import example from "../../../internal/questionnaire/example.json?raw";
import {
  canMove,
  conditionProblems,
  fromText,
  move,
  nameFor,
  nameProblem,
  newQuestion,
  remove,
  toText,
  update,
  type BuilderModel,
} from "./questionnaireModel";

function model(text: string): BuilderModel {
  const r = fromText(text);
  if (!("model" in r)) {
    throw new Error(r.error);
  }
  return r.model;
}

const conditional = JSON.stringify({
  title: "T",
  type: "object",
  additionalProperties: false,
  required: ["web", "urls"],
  properties: {
    web: { title: "Web?", type: "boolean" },
    urls: { title: "URLs", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "web", equals: true } },
    env: { title: "Env", type: "string", enum: ["Production", "Test"] },
    window: { title: "Window", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "env", in: ["Production"] } },
  },
});

describe("questionnaire builder model", () => {
  it("shows the server's example and writes it back unchanged but for formatting", () => {
    const m = model(example);
    expect(m.questions).toHaveLength(11);
    expect(m.questions.find((q) => q.name === "roles")?.showIf).toEqual({ question: "authenticated", equals: true });
    const text = toText(m);
    expect(JSON.parse(text)).toEqual(JSON.parse(example));
    // Writing is stable: the builder's text reads back to the same text.
    expect(toText(model(text))).toBe(text);
    expect(text.startsWith('{\n  "$schema"')).toBe(true);
  });

  it("refuses to show what it would drop or change", () => {
    const base = JSON.parse(conditional) as Record<string, unknown>;
    const props = base["properties"] as Record<string, Record<string, unknown>>;
    const variants: Record<string, unknown> = {
      "not JSON": "{",
      "unknown root keyword": { ...base, $id: "x" },
      "unknown question keyword": { ...base, properties: { ...props, web: { ...props["web"], pattern: "a" } } },
      "unknown kind": { ...base, properties: { ...props, web: { title: "W", type: "object" } } },
      "bad name": { ...base, properties: { "Bad name": { title: "W", type: "boolean" } } },
      "condition with two operators": {
        ...base,
        properties: { ...props, urls: { ...props["urls"], "x-pentmax-show-if": { question: "web", equals: true, in: ["x"] } } },
      },
      "required twice": { ...base, required: ["web", "web"] },
      "open object": { ...base, additionalProperties: true },
    };
    for (const [name, doc] of Object.entries(variants)) {
      const text = typeof doc === "string" ? doc : JSON.stringify(doc);
      expect("error" in fromText(text), name).toBe(true);
    }
    // Equivalent documents are shown: another key order, required in
    // another order, an empty required.
    expect("model" in fromText(JSON.stringify({ ...base, required: ["urls", "web"] }))).toBe(true);
    expect("model" in fromText(JSON.stringify({ properties: props, required: [], additionalProperties: false, type: "object", title: "T" }))).toBe(true);
  });

  it("renames a question together with the conditions naming it", () => {
    const m = model(conditional);
    const web = m.questions[0];
    if (web === undefined) {
      throw new Error("no question");
    }
    const next = update(m, 0, { ...web, name: "has_web" });
    expect(next.questions[1]?.showIf).toEqual({ question: "has_web", equals: true });
    expect(JSON.parse(toText(next))).toMatchObject({ required: ["has_web", "urls"] });
    expect(nameProblem(m, 0, "urls")).toBe("Another question has this name.");
    expect(nameProblem(m, 0, "Has web")).not.toBeNull();
    expect(nameProblem(m, 0, "fine_name")).toBeNull();
  });

  it("does not move or delete against a condition", () => {
    const m = model(conditional);
    // urls depends on web: neither can pass the other.
    expect(canMove(m, 1, -1)).toBe(false);
    expect(canMove(m, 0, 1)).toBe(false);
    expect(move(m, 1, -1)).toBe(m);
    expect(canMove(m, 2, -1)).toBe(true);
    expect(move(m, 2, -1).questions.map((q) => q.name)).toEqual(["web", "env", "urls", "window"]);
    expect(remove(m, 0)).toBe(m);
    expect(remove(m, 1).questions.map((q) => q.name)).toEqual(["web", "env", "window"]);
  });

  it("names new questions after their title, uniquely", () => {
    expect(nameFor("Which environment do we test?", [])).toBe("which_environment_do_we_test");
    expect(nameFor("Árvíztűrő tükörfúrógép", [])).toBe("arvizturo_tukorfurogep");
    expect(nameFor("1st", [])).toBe("q_1st");
    expect(nameFor("!!!", ["question"])).toBe("question_2");
    const q = newQuestion("targets", ["new_question"]);
    expect(q.name).toBe("new_question_2");
    expect(q.maxItems).toBeGreaterThan(0);
  });

  it("reports conditions the server would refuse", () => {
    const m = model(conditional);
    expect(conditionProblems(m).size).toBe(0);
    // Removing the option a condition uses.
    const env = m.questions[2];
    if (env === undefined) {
      throw new Error("no question");
    }
    const changed = update(m, 2, { ...env, options: ["Test"] });
    expect(conditionProblems(changed).get(3)).toBe("The condition uses an option the question no longer has.");
    // A chain of four conditions.
    let deep = model(JSON.stringify({ title: "T", type: "object", additionalProperties: false, properties: { a: { title: "A", type: "boolean" } } }));
    for (const name of ["b", "c", "d", "e"]) {
      const prev = deep.questions[deep.questions.length - 1]?.name ?? "";
      deep = { ...deep, questions: [...deep.questions, { ...newQuestion("boolean", []), name, showIf: { question: prev, equals: true } }] };
    }
    expect([...conditionProblems(deep).keys()]).toEqual([4]);
  });
});
