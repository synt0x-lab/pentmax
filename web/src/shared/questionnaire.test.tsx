import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import {
  AnswersView,
  parseSpec,
  QuestionnaireFields,
  shownQuestions,
  targetLines,
  toAnswers,
  toValues,
  type FormSpec,
  type FormValues,
} from "./questionnaire";

const schema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "Web test",
  description: "Tell us what to test.",
  type: "object",
  additionalProperties: false,
  required: ["apps", "env"],
  properties: {
    apps: {
      title: "Applications",
      description: "Full URLs.",
      type: "array",
      items: { type: "string", minLength: 1, maxLength: 2048 },
      maxItems: 10,
      "x-pentmax-scope": { type: "url", in_scope: true },
    },
    env: { title: "Environment", type: "string", enum: ["Production", "Staging"] },
    auth: { title: "Authenticated?", type: "boolean" },
    roles: { title: "Roles", type: "array", items: { type: "string", enum: ["Admin", "User"] }, uniqueItems: true },
    users: { title: "Users", type: "integer", minimum: 0, maximum: 1000 },
    start: { title: "Start", type: "string", format: "date" },
    contact: { title: "Contact", type: "string", maxLength: 300 },
    notes: { title: "Notes", type: "string", maxLength: 5000, "x-pentmax-widget": "textarea" },
  },
};

function spec(): FormSpec {
  const s = parseSpec(schema);
  if (s === null) {
    throw new Error("no spec");
  }
  return s;
}

function Harness({ errors }: { readonly errors?: Readonly<Record<string, string>> }) {
  const [values, setValues] = useState<FormValues>({});
  const s = spec();
  return (
    <>
      <QuestionnaireFields spec={s} values={values} onChange={setValues} {...(errors === undefined ? {} : { errors })} />
      <output data-testid="answers">{JSON.stringify(toAnswers(s, values))}</output>
    </>
  );
}

describe("questionnaire form", () => {
  it("reads the questions in their order with their kinds", () => {
    const s = spec();
    expect(s.title).toBe("Web test");
    expect(s.questions.map((q) => `${q.name}:${q.kind}${q.required ? "*" : ""}`)).toEqual([
      "apps:targets*",
      "env:choice*",
      "auth:boolean",
      "roles:multi_choice",
      "users:integer",
      "start:date",
      "contact:text",
      "notes:long_text",
    ]);
    expect(s.questions[0]?.scope).toEqual({ type: "url", inScope: true });
    expect(s.questions[0]?.maxLength).toBe(2048);
    expect(s.questions[3]?.options).toEqual(["Admin", "User"]);
  });

  it("refuses documents it cannot draw", () => {
    expect(parseSpec(null)).toBeNull();
    expect(parseSpec({ properties: { a: { type: "object" } } })).toBeNull();
    expect(parseSpec({ properties: { a: { type: "array", items: { type: "string" } } } })).toBeNull();
  });

  it("collects the answers the server expects", () => {
    render(<Harness />);
    fireEvent.change(screen.getByLabelText(/^Applications/), {
      target: { value: " https://a.test/ \n\n https://b.test/\n" },
    });
    fireEvent.change(screen.getByLabelText(/^Environment/), { target: { value: "Staging" } });
    fireEvent.click(screen.getByLabelText("No"));
    fireEvent.click(screen.getByLabelText("User"));
    fireEvent.click(screen.getByLabelText("Admin"));
    fireEvent.change(screen.getByLabelText(/^Users/), { target: { value: "42" } });
    fireEvent.change(screen.getByLabelText(/^Notes/), { target: { value: "line 1\nline 2" } });
    expect(JSON.parse(screen.getByTestId("answers").textContent)).toEqual({
      apps: ["https://a.test/", "https://b.test/"],
      env: "Staging",
      auth: false,
      roles: ["Admin", "User"], // the template's order
      users: 42,
      notes: "line 1\nline 2",
    });
    // Unchecking removes the choice; a blank text is no answer.
    fireEvent.click(screen.getByLabelText("Admin"));
    fireEvent.change(screen.getByLabelText(/^Notes/), { target: { value: "  " } });
    const after = JSON.parse(screen.getByTestId("answers").textContent) as Record<string, unknown>;
    expect(after["roles"]).toEqual(["User"]);
    expect("notes" in after).toBe(false);
  });

  it("sends a number that is not whole as typed, for the server to refuse", () => {
    expect(toAnswers(spec(), { users: "1.5" })).toEqual({ users: "1.5" });
  });

  it("round-trips stored answers", () => {
    const answers = { apps: ["https://a.test/"], env: "Production", auth: true, roles: ["User"], users: 3, start: "2026-12-01" };
    const values = toValues(spec(), answers);
    expect(values["apps"]).toBe("https://a.test/");
    expect(values["auth"]).toBe("true");
    expect(toAnswers(spec(), values)).toEqual(answers);
    expect(targetLines("a\r\n b \n")).toEqual(["a", "b"]);
  });

  it("marks the questions the server refused", () => {
    render(<Harness errors={{ env: "This question must be answered." }} />);
    const select = screen.getByLabelText(/^Environment/);
    expect(select.getAttribute("aria-invalid")).toBe("true");
    const describedBy = select.getAttribute("aria-describedby") ?? "";
    expect(document.getElementById(describedBy)?.textContent).toBe("This question must be answered.");
  });

  it("shows answers read-only, unanswered ones as such", () => {
    render(<AnswersView spec={spec()} answers={{ apps: ["https://a.test/", "https://b.test/"], auth: false }} />);
    expect(screen.getByText("https://b.test/")).toBeDefined();
    expect(screen.getByText("No")).toBeDefined();
    expect(screen.getAllByText("Not answered")).toHaveLength(6);
  });
});

const conditional = {
  title: "Conditional",
  type: "object",
  additionalProperties: false,
  required: ["web", "urls"],
  properties: {
    web: { title: "Web application?", type: "boolean" },
    env: { title: "Environment", type: "string", enum: ["Production", "Staging", "Test"] },
    roles: { title: "Roles", type: "array", items: { type: "string", enum: ["Admin", "User"] }, uniqueItems: true },
    urls: { title: "URLs", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "web", equals: true } },
    window: { title: "Window", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "env", in: ["Production"] } },
    admins: { title: "Admins", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "roles", contains: "Admin" } },
    sso: { title: "SSO?", type: "boolean", "x-pentmax-show-if": { question: "web", equals: true } },
    // Depends on a conditional question.
    idp: { title: "IdP", type: "string", maxLength: 50, "x-pentmax-show-if": { question: "sso", equals: false } },
  },
};

function conditionalSpec(): FormSpec {
  const s = parseSpec(conditional);
  if (s === null) {
    throw new Error("no spec");
  }
  return s;
}

function firstLabelled(label: string): HTMLElement {
  const el = screen.getAllByLabelText(label)[0];
  if (el === undefined) {
    throw new Error(`no ${label}`);
  }
  return el;
}

describe("conditional questions", () => {
  it("reads the conditions", () => {
    const s = conditionalSpec();
    expect(s.questions[3]?.showIf).toEqual({ question: "web", equals: true, in: undefined, contains: undefined });
    expect(s.questions[4]?.showIf?.in).toEqual(["Production"]);
    expect(s.questions[5]?.showIf?.contains).toBe("Admin");
    expect(s.questions[0]?.showIf).toBeUndefined();
  });

  it("shows a question only while its condition is met, through chains", () => {
    const s = conditionalSpec();
    const names = (v: FormValues) => [...shownQuestions(s, v)];
    expect(names({})).toEqual(["web", "env", "roles"]);
    expect(names({ web: "true", env: "Production", roles: ["User", "Admin"] })).toEqual([
      "web",
      "env",
      "roles",
      "urls",
      "window",
      "admins",
      "sso",
    ]);
    expect(names({ web: "true", sso: "false" })).toContain("idp");
    // A hidden question hides what depends on it, whatever its kept value.
    expect(names({ web: "false", sso: "false" })).not.toContain("idp");
    expect(names({ env: "Test", roles: ["User"] })).toEqual(["web", "env", "roles"]);
  });

  it("keeps hidden answers in the form but does not send them", () => {
    function Form() {
      const [values, setValues] = useState<FormValues>({});
      const s = conditionalSpec();
      return (
        <>
          <QuestionnaireFields spec={s} values={values} onChange={setValues} />
          <output data-testid="answers">{JSON.stringify(toAnswers(s, values))}</output>
        </>
      );
    }
    render(<Form />);
    expect(screen.queryByLabelText(/^URLs/)).toBeNull();
    fireEvent.click(firstLabelled("Yes"));
    fireEvent.change(screen.getByLabelText(/^URLs/), { target: { value: "https://a.test/" } });
    expect(JSON.parse(screen.getByTestId("answers").textContent)).toEqual({ web: true, urls: "https://a.test/" });
    // Required while shown: the marker follows the question.
    expect(screen.getByLabelText(/^URLs/).getAttribute("aria-required")).toBe("true");

    fireEvent.click(firstLabelled("No"));
    expect(screen.queryByLabelText(/^URLs/)).toBeNull();
    expect(JSON.parse(screen.getByTestId("answers").textContent)).toEqual({ web: false });

    // Shown again with the kept answer.
    fireEvent.click(firstLabelled("Yes"));
    expect(screen.getByLabelText<HTMLInputElement>(/^URLs/).value).toBe("https://a.test/");
  });

  it("leaves hidden questions out of the answers view", () => {
    render(<AnswersView spec={conditionalSpec()} answers={{ web: false }} />);
    expect(screen.queryByText("URLs")).toBeNull();
    expect(screen.getByText("Web application?")).toBeDefined();
  });
});
