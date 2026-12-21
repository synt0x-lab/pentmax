import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { QuestionnairesSection, QuestionnaireTemplatesPage } from "./questionnaires";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const qID = "0190a5e4-7b1c-7d2e-8f3a-123456789b01";
const tID = "0190a5e4-7b1c-7d2e-8f3a-123456789c01";
const t = "2026-11-17T09:00:00Z";
const base = `/api/internal/engagements/${gID}/questionnaires`;

const schema = {
  title: "Web test",
  type: "object",
  additionalProperties: false,
  properties: {
    apps: {
      title: "Applications",
      type: "array",
      items: { type: "string", maxLength: 2048 },
      maxItems: 10,
      "x-pentmax-scope": { type: "url", in_scope: true },
    },
    hosts: {
      title: "Hosts",
      type: "array",
      items: { type: "string", maxLength: 253 },
      maxItems: 10,
      "x-pentmax-scope": { type: "domain", in_scope: true },
    },
    env: { title: "Environment", type: "string", enum: ["Production", "Staging"] },
  },
};
const schemaText = JSON.stringify(schema, null, 2);

const summary = {
  id: qID,
  template_id: tID,
  title: "Web test",
  state: "submitted",
  sent_at: t,
  answered_at: t,
  submitted_at: t,
  version: 3,
};
const questionnaire = {
  ...summary,
  schema,
  answers: { apps: ["https://a.test/", "https://b.test/"], hosts: ["old.test", "bad host"], env: "Staging" },
  editable: false,
  sent_by: tID,
  submitted_by: tID,
};
const proposal = (o: Record<string, unknown>) => ({ type: "url", in_scope: true, exists: false, repeated: false, ...o });

function wrap(node: ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      {node}
    </QueryClientProvider>,
  );
}

function renderSection(handlers: Record<string, Handler> = {}, state = "scoping") {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { questionnaires: [summary] }),
    [`GET ${base}/${qID}`]: () => json(200, questionnaire),
    ...handlers,
  });
  wrap(<QuestionnairesSection engagementId={gID} engagementState={state} />);
  return fetchMock;
}

function ifMatchOf(fetchMock: ReturnType<typeof stubApi>, key: string): (string | null)[] {
  return fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));
}

describe("questionnaire templates", () => {
  it("starts a new template from the example and previews it live", async () => {
    const fetchMock = stubApi({
      "GET /api/internal/questionnaire-templates": () => json(200, { templates: [], example: schemaText }),
      "POST /api/internal/questionnaire-templates": () =>
        problem(400, "invalid_template", { field: "/properties/env", reason: "unknown_keyword" }),
    });
    wrap(<QuestionnaireTemplatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "New template" }));
    const preview = screen.getByRole("region", { name: "Preview" });
    expect(within(preview).getByLabelText(/^Environment/)).toBeDefined();
    // A template the builder can show opens in the builder.
    expect(screen.getByRole("tab", { name: "Builder" }).getAttribute("aria-selected")).toBe("true");

    fireEvent.click(screen.getByRole("tab", { name: "JSON" }));
    const editor = screen.getByLabelText(/^Template \(JSON Schema\)/);
    fireEvent.change(editor, { target: { value: "{ not json" } });
    expect(within(preview).getByText("The template is not valid JSON yet.")).toBeDefined();

    fireEvent.change(editor, { target: { value: schemaText.replace("Environment", "Stage") } });
    expect(within(preview).getByLabelText(/^Stage/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Create template" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "At /properties/env: this keyword is not supported in questionnaire templates.",
    );
    expect(await bodiesOf(fetchMock, "POST /api/internal/questionnaire-templates")).toEqual([
      { schema: schemaText.replace("Environment", "Stage") },
    ]);
  });

  it("builds a conditional template whose JSON tab is exactly what is saved", async () => {
    const start = JSON.stringify({
      title: "Built",
      type: "object",
      additionalProperties: false,
      properties: { web: { title: "Web application?", type: "boolean" } },
    });
    const fetchMock = stubApi({
      "GET /api/internal/questionnaire-templates": () => json(200, { templates: [], example: start }),
      "POST /api/internal/questionnaire-templates": () => json(201, { id: tID, title: "Built", schema: "", version: 1 }),
    });
    wrap(<QuestionnaireTemplatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "New template" }));

    fireEvent.change(screen.getByLabelText("New question of kind"), { target: { value: "targets" } });
    fireEvent.click(screen.getByRole("button", { name: "Add question" }));
    const card = screen.getByRole("listitem", { name: /^Question 2/ });
    fireEvent.change(within(card).getByLabelText("Question"), { target: { value: "Web applications" } });
    // The name followed the title.
    expect(within(card).getByLabelText<HTMLInputElement>(/^Name/).value).toBe("web_applications");
    fireEvent.change(within(card).getByLabelText("Scope type of the lines"), { target: { value: "url" } });
    fireEvent.click(within(card).getByLabelText("Required"));
    fireEvent.change(within(card).getByLabelText("Show this question"), { target: { value: "web" } });
    expect(within(card).getByText("Required only while it is shown.")).toBeDefined();
    // The question its condition uses cannot be deleted, nor can they swap.
    const first = screen.getByRole("listitem", { name: /^Question 1/ });
    expect(within(card).getByRole<HTMLButtonElement>("button", { name: /up$/ }).disabled).toBe(true);
    fireEvent.click(within(first).getByRole("button", { name: "Delete Web application?" }));
    expect(within(first).getByRole("alert").textContent).toContain("“Web applications” uses it");

    // The preview applies the condition.
    const preview = screen.getByRole("region", { name: "Preview" });
    expect(within(preview).queryByLabelText(/^Web applications/)).toBeNull();
    fireEvent.click(within(preview).getByLabelText("Yes"));
    expect(within(preview).getByLabelText(/^Web applications/)).toBeDefined();

    fireEvent.click(screen.getByRole("tab", { name: "JSON" }));
    const shown = screen.getByLabelText<HTMLTextAreaElement>(/^Template \(JSON Schema\)/).value;
    expect(JSON.parse(shown)).toEqual({
      title: "Built",
      type: "object",
      additionalProperties: false,
      required: ["web_applications"],
      properties: {
        web: { title: "Web application?", type: "boolean" },
        web_applications: {
          title: "Web applications",
          type: "array",
          items: { type: "string", minLength: 1, maxLength: 253 },
          maxItems: 100,
          "x-pentmax-scope": { type: "url", in_scope: true },
          "x-pentmax-show-if": { question: "web", equals: true },
        },
      },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create template" }));
    expect(await bodiesOf(fetchMock, "POST /api/internal/questionnaire-templates")).toEqual([{ schema: shown }]);
  });

  it("keeps the builder closed for a template it cannot show", async () => {
    stubApi({
      "GET /api/internal/questionnaire-templates": () => json(200, { templates: [], example: '{"title":"T","$id":"x","properties":{"a":{"title":"A","type":"boolean"}}}' }),
    });
    wrap(<QuestionnaireTemplatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "New template" }));
    expect(screen.getByRole("tab", { name: "JSON" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("tab", { name: "Builder" }));
    expect(screen.getByRole("alert").textContent).toContain("Edit it in the JSON tab");
  });

  it("deletes a template with its version", async () => {
    const fetchMock = stubApi({
      "GET /api/internal/questionnaire-templates": () =>
        json(200, {
          templates: [{ id: tID, title: "Web test", question_count: 3, version: 4, created_at: t, updated_at: t }],
          example: schemaText,
        }),
      [`DELETE /api/internal/questionnaire-templates/${tID}`]: () => new Response(null, { status: 204 }),
    });
    wrap(<QuestionnaireTemplatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete Web test" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("Web test was deleted.");
    expect(ifMatchOf(fetchMock, `DELETE /api/internal/questionnaire-templates/${tID}`)).toEqual(['"4"']);
  });
});

describe("questionnaires of an engagement", () => {
  it("sends a questionnaire from a template", async () => {
    const fetchMock = renderSection({
      "GET /api/internal/questionnaire-templates": () =>
        json(200, {
          templates: [{ id: tID, title: "Web test", question_count: 3, version: 1, created_at: t, updated_at: t }],
          example: schemaText,
        }),
      [`POST ${base}`]: () => json(201, { ...questionnaire, state: "open", editable: true }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Send questionnaire" }));
    const form = await screen.findByRole("form", { name: "Send questionnaire" });
    fireEvent.click(within(form).getByRole("button", { name: "Send" }));
    expect((await screen.findByRole("status")).textContent).toContain("The questionnaire was sent.");
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([{ template_id: tID }]);
  });

  it("cannot send outside scoping, ready and testing", async () => {
    renderSection({}, "draft");
    await screen.findByText("Web test");
    expect(screen.queryByRole("button", { name: "Send questionnaire" })).toBeNull();
  });

  it("shows the answers and returns the questionnaire with a reason", async () => {
    const fetchMock = renderSection({
      [`POST ${base}/${qID}/return`]: () => json(200, { ...questionnaire, state: "open", return_reason: "More" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Open Web test" }));
    expect(await screen.findByText("https://b.test/")).toBeDefined();
    // A submitted questionnaire is not withdrawn.
    expect(screen.queryByRole("button", { name: "Withdraw" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Return to the client…" }));
    const form = screen.getByRole("form", { name: "Return to the client" });
    fireEvent.change(within(form).getByLabelText(/^What should the client add/), {
      target: { value: "Please add the staging URL." },
    });
    fireEvent.click(within(form).getByRole("button", { name: "Return" }));
    expect((await screen.findByRole("status")).textContent).toBe("Web test was returned to the client.");
    expect(await bodiesOf(fetchMock, `POST ${base}/${qID}/return`)).toEqual([{ reason: "Please add the staging URL." }]);
    expect(ifMatchOf(fetchMock, `POST ${base}/${qID}/return`)).toEqual(['"3"']);
  });

  it("adds the checked targets and maps refused ones to their rows", async () => {
    let calls = 0;
    const fetchMock = renderSection({
      [`GET ${base}/${qID}/proposals`]: () =>
        json(200, {
          proposals: [
            proposal({ question: "apps", line: 1, input: "https://a.test/", value: "https://a.test/" }),
            proposal({ question: "apps", line: 2, input: "https://b.test/", value: "https://b.test/" }),
            proposal({ question: "hosts", line: 1, input: "old.test", type: "domain", value: "old.test", exists: true }),
            proposal({ question: "hosts", line: 2, input: "bad host", type: "domain", value: "", reason: "invalid" }),
          ],
        }),
      [`POST ${base}/${qID}/convert`]: () => {
        calls++;
        return calls === 1
          ? problem(400, "invalid_rows", { rows: [{ row: 2, field: "value", reason: "duplicate" }] })
          : json(200, { added: 1, in_scope: 1 });
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Open Web test" }));
    fireEvent.click(await screen.findByRole("button", { name: "Add targets to the scope…" }));
    const region = await screen.findByRole("region", { name: "Add targets to the scope" });
    // Valid new targets are preselected; existing and invalid ones are not.
    const box = (input: string) => within(region).getByRole<HTMLInputElement>("checkbox", { name: `Add ${input}` });
    expect([box("https://a.test/"), box("https://b.test/"), box("old.test"), box("bad host")].map((b) => b.checked)).toEqual(
      [true, true, false, false],
    );
    expect(within(region).getByText("Already in the scope.")).toBeDefined();
    fireEvent.change(within(region).getByLabelText("Notes of https://a.test/"), { target: { value: "Main app" } });

    fireEvent.click(within(region).getByRole("button", { name: "Add 2 targets to the scope" }));
    expect(await within(region).findByText("This target is already in the scope list (in or out of scope).")).toBeDefined();

    fireEvent.click(box("https://b.test/"));
    fireEvent.click(within(region).getByRole("button", { name: "Add 1 target to the scope" }));
    await screen.findByRole("button", { name: "Return to the client…" }); // the form closed
    const bodies = await bodiesOf(fetchMock, `POST ${base}/${qID}/convert`);
    expect(bodies[1]).toEqual({
      items: [{ type: "url", value: "https://a.test/", in_scope: true, ports: "", notes: "Main app" }],
    });
    expect(ifMatchOf(fetchMock, `POST ${base}/${qID}/convert`)).toEqual(['"3"', '"3"']);
  });

  it("withdraws a questionnaire that was never submitted", async () => {
    const open = { ...summary, state: "open", submitted_at: undefined, answered_at: undefined, version: 1 };
    const fetchMock = renderSection({
      [`GET ${base}`]: () => json(200, { questionnaires: [open] }),
      [`GET ${base}/${qID}`]: () => json(200, { ...questionnaire, ...open, answers: {}, editable: true }),
      [`DELETE ${base}/${qID}`]: () => new Response(null, { status: 204 }),
    });
    expect(await screen.findByText(/Not started/)).toBeDefined();
    fireEvent.click(await screen.findByRole("button", { name: "Open Web test" }));
    fireEvent.click(await screen.findByRole("button", { name: "Withdraw" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, withdraw" }));
    expect((await screen.findByRole("status")).textContent).toBe("Web test was withdrawn.");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${qID}`)).toEqual(['"1"']);
  });
});
