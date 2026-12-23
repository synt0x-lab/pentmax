import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { CVSSScore, Finding, FindingSummary, MarkdownNode } from "./api/client";
import { FindingsSection, findingErrorMessage, findingReasonText, severityInput } from "./findings";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const peteID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const base = `/api/internal/engagements/${gID}/findings`;
const t = "2026-11-17T09:00:00Z";
const payload = '<img src=x onerror="alert(1)">';

const empty: MarkdownNode = { type: "document" };
const summary: FindingSummary = {
  id: fID,
  title: `Stored XSS ${payload}`,
  severity: "high",
  severity_source: "manual",
  asset_count: 2,
  translation_needed: false,
  status: "draft",
  approved: false,
  comment_count: 0,
  remediation_status: "open",
  version: 3,
  created_at: t,
  updated_at: t,
};
const finding: Finding = {
  ...summary,
  severity_reason: "",
  description: payload,
  impact: "",
  recommendation: "",
  references: "",
  docs: {
    description: { type: "document", children: [{ type: "paragraph", children: [{ type: "text", text: payload }] }] },
    impact: empty,
    recommendation: empty,
    references: empty,
  },
  assets: [
    { type: "url", value: "https://app.example.com/search", ports: "", coverage: "in_scope", acknowledged: false },
    { type: "ip", value: "10.0.0.9", ports: "443", coverage: "out_of_scope", acknowledged: true },
  ],
  created_by: { id: peteID, display_name: "Pete" },
  updated_by: { id: peteID, display_name: "Pete" },
  editors: [{ id: peteID, display_name: "Pete" }],
};

const pete = { id: peteID, email: "pete@example.test", display_name: "Pete", role: "pentester" };
const rita = { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b2", email: "rita@example.test", display_name: "Rita", role: "pentester" };
const sessionOf =(user: object) => ({ user, state: "full", password_change_required: false });
const settingsOf = (review: boolean) => ({ review_required: review, version: 1, updated_at: t });

function renderFindings(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    "GET /api/internal/session": () => json(200, sessionOf(pete)),
    "GET /api/internal/settings": () => json(200, settingsOf(false)),
    [`GET ${base}`]: () => json(200, { items: [summary], cvss_default_version: "3.1", review_required: false }),
    [`GET ${base}/${fID}`]: () => json(200, finding),
    [`GET ${base}/${fID}/comments`]: () => json(200, { items: [] }),
    ...handlers,
  });
  const { container } = render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <FindingsSection engagementId={gID} />
    </QueryClientProvider>,
  );
  return { fetchMock, container };
}

const ifMatchOf = (fetchMock: ReturnType<typeof stubApi>, key: string) =>
  fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));

afterEach(() => {
  vi.restoreAllMocks();
});

describe("findings section", () => {
  it("lists findings and shows one with its content as text", async () => {
    const { container } = renderFindings();
    const open = await screen.findByRole("button", { name: summary.title });
    expect(screen.getByText("High")).toBeDefined();
    fireEvent.click(open);
    const article = await screen.findByRole("article", { name: summary.title });
    // The payload is visible text, not an element.
    expect(within(article).getByLabelText("Description").textContent).toBe(payload);
    expect(container.querySelector("img")).toBeNull();
    const assets = within(article).getByRole("list", { name: "Affected assets" });
    expect(within(assets).getByText("Out of scope (acknowledged)")).toBeDefined();
    expect(within(assets).getByText("In scope")).toBeDefined();
    expect(within(assets).getByText("ports 443")).toBeDefined();
  });

  it("shows the CWE and sends only a change of it", async () => {
    const cwe = { id: 20, name: "Improper Input Validation", warnings: ["discouraged"] };
    const { fetchMock } = renderFindings({
      [`GET ${base}`]: () => json(200, { items: [{ ...summary, cwe }], cvss_default_version: "3.1", review_required: false }),
      [`GET ${base}/${fID}`]: () => json(200, { ...finding, assets: [], cwe }),
      "GET /api/internal/cwe": () => json(200, { version: "5.0", items: [cwe] }),
      [`PUT ${base}/${fID}`]: () => json(200, { ...finding, cwe }),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    expect(within(within(article).getByRole("region", { name: "CWE" })).getByText(/MITRE discourages/)).toBeDefined();
    for (const change of [false, true]) {
      fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
      const form = await screen.findByRole("form", { name: "Edit finding" });
      if (change) {
        fireEvent.click(within(form).getByRole("button", { name: "Remove CWE" }));
      }
      fireEvent.click(within(form).getByRole("button", { name: "Save finding" }));
      await screen.findByRole("status");
    }
    const [same, cleared] = (await bodiesOf(fetchMock, `PUT ${base}/${fID}`)) as { cwe?: number }[];
    expect(same).not.toHaveProperty("cwe");
    expect(cleared?.cwe).toBe(0);
    expect(findingReasonText("cwe", "unknown_cwe")).toContain("does not have that CWE number");
  });

  it("acknowledges assets outside the scope with a reason", async () => {
    let calls = 0;
    const { fetchMock } = renderFindings({
      [`POST ${base}`]: () => {
        calls++;
        return calls === 1
          ? json(409, { status: 409, code: "preconditions_unmet", warnings: ["asset.out_of_scope@0"] })
          : json(201, { ...finding, title: "Weak TLS" });
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "Weak TLS" } });
    fireEvent.change(within(form).getByLabelText("Severity"), { target: { value: "low" } });
    fireEvent.change(within(form).getByRole("textbox", { name: "Description" }), { target: { value: "TLS 1.0 *enabled*" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add asset" }));
    fireEvent.change(within(form).getByLabelText("Asset 1 type"), { target: { value: "ip" } });
    fireEvent.change(within(form).getByLabelText("Asset 1 value"), { target: { value: "10.0.0.9" } });
    fireEvent.change(within(form).getByLabelText("Asset 1 ports"), { target: { value: "443" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add finding" }));

    const ack = await screen.findByRole("form", { name: "Scope warnings of the finding" });
    expect(within(ack).getByText(/Affected asset 1 \(10\.0\.0\.9\) is explicitly out of scope\./)).toBeDefined();
    fireEvent.click(within(ack).getByRole("checkbox"));
    fireEvent.change(within(ack).getByLabelText(/Reason/), { target: { value: "Shared load balancer" } });
    fireEvent.click(within(ack).getByRole("button", { name: "Continue despite the warnings" }));

    expect((await screen.findByRole("status")).textContent).toBe("The finding “Weak TLS” was added.");
    const sent = {
      title: "Weak TLS",
      severity: "low",
      description: "TLS 1.0 *enabled*",
      impact: "",
      recommendation: "",
      references: "",
      assets: [{ type: "ip", value: "10.0.0.9", ports: "443" }],
    };
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([
      sent,
      { ...sent, acknowledge: ["asset.out_of_scope@0"], reason: "Shared load balancer" },
    ]);
  });

  it("edits and deletes with the version read", async () => {
    const { fetchMock } = renderFindings({
      [`PUT ${base}/${fID}`]: () => json(200, { ...finding, version: 4 }),
      [`DELETE ${base}/${fID}`]: () => json(204, null),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const form = screen.getByRole("form", { name: "Edit finding" });
    expect(within(form).getByLabelText<HTMLInputElement>("Asset 2 value").value).toBe("10.0.0.9");
    fireEvent.click(within(form).getByRole("button", { name: "Remove asset 1" }));
    fireEvent.click(within(form).getByRole("button", { name: "Save finding" }));
    expect((await screen.findByRole("status")).textContent).toContain("was saved");
    const [body] = await bodiesOf(fetchMock, `PUT ${base}/${fID}`);
    expect((body as { assets: unknown[] }).assets).toEqual([{ type: "ip", value: "10.0.0.9", ports: "443" }]);
    expect(ifMatchOf(fetchMock, `PUT ${base}/${fID}`)).toEqual(['"3"']);

    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete for good" }));
    expect((await screen.findByRole("status")).textContent).toContain("was deleted");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${fID}`)).toEqual(['"3"']);
  });

  it("explains a refused asset", async () => {
    renderFindings({ [`POST ${base}`]: () => problem(400, "invalid_field", { field: "assets[1].ports", reason: "ports_not_allowed" }) });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "T" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add finding" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/^Affected asset 2: Ports can be given/);
  });
});

const v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const score31: CVSSScore = { version: "3.1", vector: v31, score: 9.8, base_score: 9.8, kind: "base", rating: "critical" };

/** Clicks one value of every 3.1 base metric: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H. */
function chooseCritical31(form: HTMLElement) {
  for (const [metric, value] of [
    ["Attack Vector (AV)", "Network"],
    ["Attack Complexity (AC)", "Low"],
    ["Privileges Required (PR)", "None"],
    ["User Interaction (UI)", "None"],
    ["Scope (S)", "Unchanged"],
    ["Confidentiality (C)", "High"],
    ["Integrity (I)", "High"],
    ["Availability (A)", "High"],
  ] as const) {
    fireEvent.click(within(within(form).getByRole("radiogroup", { name: metric })).getByRole("radio", { name: value }));
  }
}

describe("CVSS in findings", () => {
  it("builds a vector, shows the server's score and derives the severity", async () => {
    const { fetchMock } = renderFindings({
      "POST /api/internal/cvss/score": () => json(200, score31),
      [`POST ${base}`]: () => json(201, { ...finding, title: "RCE" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    // A new finding starts with the configured version.
    expect(within(form).getByRole<HTMLInputElement>("radio", { name: "CVSS 3.1" }).checked).toBe(true);
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "RCE" } });
    chooseCritical31(form);
    expect(within(form).getByLabelText<HTMLInputElement>("Vector").value).toBe(v31);
    expect(await within(form).findByText("Score 9.8 · Critical")).toBeDefined();
    expect(within(form).getByRole("option", { name: "From CVSS (Critical)" })).toBeDefined();
    expect(within(form).queryByLabelText(/Reason for overriding/)).toBeNull();
    fireEvent.click(within(form).getByRole("button", { name: "Add finding" }));
    expect((await screen.findByRole("status")).textContent).toBe("The finding “RCE” was added.");
    const [body] = await bodiesOf(fetchMock, `POST ${base}`);
    expect(body).toMatchObject({ title: "RCE", cvss: v31 });
    expect(body).not.toHaveProperty("severity");
    expect(await bodiesOf(fetchMock, "POST /api/internal/cvss/score")).toContainEqual({ vector: v31 });
  });

  it("asks for a reason when the severity overrides the score", async () => {
    const { fetchMock } = renderFindings({
      "POST /api/internal/cvss/score": () => json(200, score31),
      [`POST ${base}`]: () => json(201, { ...finding, title: "RCE" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "RCE" } });
    fireEvent.change(within(form).getByLabelText("Vector"), { target: { value: v31 } });
    await within(form).findByText("Score 9.8 · Critical");
    fireEvent.change(within(form).getByLabelText("Severity"), { target: { value: "critical" } });
    // The rating itself is no override.
    expect(within(form).queryByLabelText(/Reason for overriding/)).toBeNull();
    fireEvent.change(within(form).getByLabelText("Severity"), { target: { value: "high" } });
    fireEvent.change(within(form).getByLabelText(/Reason for overriding/), { target: { value: "VPN only" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add finding" }));
    await screen.findByRole("status");
    const [body] = await bodiesOf(fetchMock, `POST ${base}`);
    expect(body).toMatchObject({ cvss: v31, severity: "high", severity_reason: "VPN only" });
  });

  it("switches the version when a vector of the other one is pasted", async () => {
    const v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    renderFindings({
      "POST /api/internal/cvss/score": () => json(200, { ...score31, version: "4.0", vector: v40, score: 9.3, base_score: 9.3, kind: "CVSS-B" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    fireEvent.change(within(form).getByLabelText("Vector"), { target: { value: v40 } });
    expect(within(form).getByRole<HTMLInputElement>("radio", { name: "CVSS 4.0" }).checked).toBe(true);
    expect(await within(form).findByText("Score 9.3 · Critical")).toBeDefined();
    const ui = within(form).getByRole("radiogroup", { name: "User Interaction (UI)" });
    expect(within(ui).getByRole("radio", { name: "None" }).getAttribute("aria-checked")).toBe("true");
  });

  it("explains a refused vector without a request for an incomplete one", async () => {
    const { fetchMock } = renderFindings({
      "POST /api/internal/cvss/score": () => problem(400, "invalid_field", { field: "vector", reason: "unsupported_version" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add finding" }));
    const form = screen.getByRole("form", { name: "New finding" });
    fireEvent.click(within(within(form).getByRole("radiogroup", { name: "Attack Vector (AV)" })).getByRole("radio", { name: "Network" }));
    expect(within(form).getByText("Choose every base metric to get a score.")).toBeDefined();
    fireEvent.change(within(form).getByLabelText("Vector"), { target: { value: "CVSS:3.0/AV:N" } });
    expect(await within(form).findByText("Only CVSS 3.1 and 4.0 vectors are supported.")).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/internal/cvss/score")).toEqual([{ vector: "CVSS:3.0/AV:N" }]);
  });

  it("shows the score and an override with its reason", async () => {
    renderFindings({
      [`GET ${base}`]: () => json(200, { items: [{ ...summary, cvss: score31 }], cvss_default_version: "4.0" }),
      [`GET ${base}/${fID}`]: () => json(200, { ...finding, cvss: score31, severity_reason: "Reachable from the VPN only." }),
    });
    expect(await screen.findByText("CVSS 3.1 9.8")).toBeDefined();
    expect(screen.getByText("(overridden)")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    expect(within(article).getByText(v31)).toBeDefined();
    expect(within(article).getByText(/The severity is overridden: the CVSS score rates it Critical/)).toBeDefined();
    expect(within(article).getByText("Reachable from the VPN only.")).toBeDefined();
  });
});

describe("severity input", () => {
  it("sends what the server expects", () => {
    expect(severityInput("none", "", "low", undefined, "")).toEqual({ severity: "low" });
    expect(severityInput("3.1", "", "", undefined, "")).toEqual({});
    expect(severityInput("3.1", v31, "", "critical", "")).toEqual({ cvss: v31 });
    expect(severityInput("3.1", v31, "critical", "critical", "x")).toEqual({ cvss: v31, severity: "critical" });
    expect(severityInput("3.1", v31, "high", "critical", "x")).toEqual({ cvss: v31, severity: "high", severity_reason: "x" });
    // Unknown rating (no preview yet): the reason goes along.
    expect(severityInput("3.1", v31, "high", undefined, "x")).toEqual({ cvss: v31, severity: "high", severity_reason: "x" });
  });
});

describe("finding texts", () => {
  it("explains errors", () => {
    const p = { status: 400, code: "invalid_field", violations: [] };
    expect(findingErrorMessage({ ...p, field: "assets[0].value", reason: "duplicate" })).toBe("Affected asset 1 is listed twice.");
    expect(findingErrorMessage({ ...p, field: "title", reason: "too_long" })).toBe("The title is too long.");
    expect(findingErrorMessage({ ...p, field: "reason", reason: "required" })).toContain("Give a reason");
    expect(findingErrorMessage({ status: 409, code: "too_many_records", violations: [] })).toContain("2,000");
    expect(findingErrorMessage({ status: 412, code: "version_mismatch", violations: [] })).toContain("changed this finding");
    expect(findingErrorMessage({ ...p, field: "cvss", reason: "invalid" })).toBe("The CVSS vector is incomplete or not valid.");
    expect(findingErrorMessage({ ...p, field: "severity_reason", reason: "required" })).toContain("differs from the CVSS score");
    expect(findingErrorMessage({ ...p, field: "severity", reason: "required" })).toBe("The severity is missing.");
  });
});


describe("findings and the library", () => {
  const tplID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
  const copy: Finding = {
    ...finding,
    assets: [],
    translation_needed: true,
    template: { id: tplID, version: 2, locale: "en" },
  };
  const templates = {
    items: [
      {
        id: tplID,
        title: "SQL injection",
        source_locale: "en",
        locales: ["en"],
        severity: "critical",
        severity_source: "manual",
        version: 2,
        created_at: t,
        updated_at: t,
      },
    ],
  };

  const translation = (locale: string, sourceChanged = false) => ({
    locale,
    title: `SQL injection (${locale})`,
    description: "",
    impact: "",
    recommendation: "",
    references: "",
    docs: finding.docs,
    source_changed: sourceChanged,
    updated_by: finding.updated_by,
    updated_at: t,
  });
  const template = {
    ...templates.items[0],
    severity_reason: "",
    created_by: finding.created_by,
    updated_by: finding.updated_by,
    translations: [translation("en")],
  };
  const templateURL = `GET /api/internal/library/templates/${tplID}`;
  const origin = {
    id: "VX-SQLI-01",
    version: "0.3.0",
    local_edit: false,
    note: { cwe: 89, cwe_unknown: false, cwe_rationale: "", cwe_related: [] },
    retired: { since: "0.3.0", reason: "Split into two findings.", replaced_by: "VX-SQLI-02" },
  };

  it("adds a finding from a template and shows the translation mark", async () => {
    const { fetchMock } = renderFindings({
      "GET /api/internal/library/templates": () => json(200, templates),
      [templateURL]: () => json(200, template),
      [`POST ${base}/from-template`]: () => json(201, copy),
      [`GET ${base}/${fID}`]: () => json(200, copy),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add from library" }));
    fireEvent.click(await screen.findByRole("button", { name: "Use template “SQL injection”" }));
    expect((await screen.findByRole("status")).textContent).toContain("translate it");
    expect(await bodiesOf(fetchMock, `POST ${base}/from-template`)).toEqual([{ template_id: tplID }]);
    const article = await screen.findByRole("article", { name: copy.title });
    expect(within(article).getByText("Needs translation")).toBeDefined();
    expect(within(article).getByText(/from library template version 2 \(en\)/)).toBeDefined();
  });

  it("warns before it copies a withdrawn template, with the reason and the successor", async () => {
    const successor = { ...templates.items[0], id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c2", title: "Blind SQL injection", vulnatrix_id: "VX-SQLI-02" };
    const { fetchMock } = renderFindings({
      "GET /api/internal/library/templates": () => json(200, { items: [...templates.items, successor] }),
      [templateURL]: () => json(200, { ...template, vulnatrix: origin }),
      [`POST ${base}/from-template`]: () => json(201, copy),
      [`GET ${base}/${fID}`]: () => json(200, copy),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add from library" }));
    fireEvent.click(await screen.findByRole("button", { name: "Use template “SQL injection”" }));
    const warning = await screen.findByRole("alertdialog", { name: "Check before you use “SQL injection”" });
    expect(warning.textContent).toContain("withdrew this finding in version 0.3.0: Split into two findings.");
    expect(warning.textContent).toContain("Its successor is VX-SQLI-02, in the library as “Blind SQL injection”.");
    // Nothing is copied until the user says so, and going back copies nothing.
    fireEvent.click(within(warning).getByRole("button", { name: "Choose another template" }));
    fireEvent.click(await screen.findByRole("button", { name: "Use template “SQL injection”" }));
    const again = await screen.findByRole("alertdialog");
    expect(await bodiesOf(fetchMock, `POST ${base}/from-template`)).toEqual([]);
    fireEvent.click(within(again).getByRole("button", { name: "Use it anyway" }));
    await screen.findByRole("article", { name: copy.title });
    expect(await bodiesOf(fetchMock, `POST ${base}/from-template`)).toEqual([{ template_id: tplID }]);
  });

  it("warns about an outdated translation only when that one is copied", async () => {
    // The report language of the engagement is English, so the German text does not matter.
    const { fetchMock } = renderFindings({
      "GET /api/internal/library/templates": () => json(200, templates),
      [templateURL]: () => json(200, { ...template, translations: [translation("de", true), translation("en")] }),
      [`POST ${base}/from-template`]: () => json(201, copy),
      [`GET ${base}/${fID}`]: () => json(200, copy),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add from library" }));
    fireEvent.click(await screen.findByRole("button", { name: "Use template “SQL injection”" }));
    await screen.findByRole("article", { name: copy.title });
    expect(await bodiesOf(fetchMock, `POST ${base}/from-template`)).toHaveLength(1);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("copies nothing when the template cannot be checked", async () => {
    const { fetchMock } = renderFindings({
      "GET /api/internal/library/templates": () => json(200, templates),
      [templateURL]: () => problem(503),
      [`POST ${base}/from-template`]: () => json(201, copy),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add from library" }));
    fireEvent.click(await screen.findByRole("button", { name: "Use template “SQL injection”" }));
    expect((await screen.findByRole("alert")).textContent).toContain("nothing was added");
    expect(await bodiesOf(fetchMock, `POST ${base}/from-template`)).toEqual([]);
  });

  it("says what the SARIF export holds, and leaves drafts out unless asked", async () => {
    const asked: (string | null)[] = [];
    const saved: string[] = [];
    URL.createObjectURL = vi.fn(() => "blob:sarif");
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved.push(this.download);
    });
    renderFindings({
      [`GET /api/internal/engagements/${gID}/sarif`]: (req) => {
        asked.push(new URL(req.url).searchParams.get("include_drafts"));
        return new Response("{}", { headers: { "Content-Disposition": `attachment; filename="findings-${gID}.sarif"` } });
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Export SARIF" }));
    const panel = await screen.findByRole("region", { name: "Export as SARIF" });
    expect(panel.textContent).toContain("The file holds client data");
    const button = within(panel).getByRole("button", { name: "Download SARIF" });
    fireEvent.click(button);
    await waitFor(() => {
      expect(saved).toEqual([`findings-${gID}.sarif`]);
    });
    fireEvent.click(within(panel).getByRole("checkbox", { name: /Include findings that are not final/ }));
    expect(panel.textContent).toContain("1 finding");
    await waitFor(() => {
      expect((button as HTMLButtonElement).disabled).toBe(false);
    });
    fireEvent.click(button);
    await waitFor(() => {
      expect(saved).toHaveLength(2);
    });
    expect(asked).toEqual(["false", "true"]);
    expect(within(panel).queryByRole("alert")).toBeNull();
  });

  it("says why there is no SARIF file", async () => {
    let answer = () => problem(409, "export_too_large");
    renderFindings({ [`GET /api/internal/engagements/${gID}/sarif`]: () => answer() });
    fireEvent.click(await screen.findByRole("button", { name: "Export SARIF" }));
    const button = await screen.findByRole("button", { name: "Download SARIF" });
    fireEvent.click(button);
    expect((await screen.findByRole("alert")).textContent).toContain("too much text for one SARIF file");
    answer = () => problem(500);
    await waitFor(() => {
      expect((button as HTMLButtonElement).disabled).toBe(false);
    });
    fireEvent.click(button);
    expect((await screen.findByText(/could not be exported/)).getAttribute("role")).toBe("alert");
  });

  it("clears the translation mark in the editor", async () => {
    const { fetchMock } = renderFindings({
      [`GET ${base}/${fID}`]: () => json(200, copy),
      [`PUT ${base}/${fID}`]: () => json(200, { ...copy, translation_needed: false }),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const form = screen.getByRole("form", { name: "Edit finding" });
    const box = within(form).getByRole("checkbox", { name: /still needs translating/ });
    expect((box as HTMLInputElement).checked).toBe(true);
    fireEvent.click(box);
    fireEvent.click(within(form).getByRole("button", { name: "Save finding" }));
    await screen.findByRole("status");
    const [body] = await bodiesOf(fetchMock, `PUT ${base}/${fID}`);
    expect(body).toMatchObject({ translation_needed: false });
  });

  it("does not send the mark for a finding written by hand", async () => {
    const { fetchMock } = renderFindings({ [`PUT ${base}/${fID}`]: () => json(200, finding) });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const form = screen.getByRole("form", { name: "Edit finding" });
    expect(within(form).queryByRole("checkbox", { name: /still needs translating/ })).toBeNull();
    fireEvent.click(within(form).getByRole("button", { name: "Save finding" }));
    await screen.findByRole("status");
    const [body] = await bodiesOf(fetchMock, `PUT ${base}/${fID}`);
    expect(body).not.toHaveProperty("translation_needed");
  });

  it("saves a finding as a template only after the client-data warning", async () => {
    const { fetchMock } = renderFindings({
      [`POST ${base}/${fID}/template`]: () => problem(409, "evidence_referenced"),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    fireEvent.click(await screen.findByRole("button", { name: "Save as template" }));
    const dialog = screen.getByRole("alertdialog", { name: "Save as template" });
    expect(dialog.textContent).toContain("Every internal user can read and change the library.");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/template`)).toHaveLength(0);
    fireEvent.click(within(dialog).getByRole("button", { name: "Save to the library" }));
    expect(await screen.findByText(/shows evidence/)).toBeDefined();
    expect(fetchMock.mock.calls.filter((call) => call[0].url.endsWith("/template"))).toHaveLength(1);
  });
});

describe("finalization and review", () => {
  const final: Finding = {
    ...finding,
    status: "final",
    approved: true,
    version: 4,
    submitted: { by: { id: peteID, display_name: "Pete" }, at: t },
    finalized: { by: { id: rita.id, display_name: "Rita" }, at: t },
  };

  it("finalizes a draft after acknowledging the warnings", async () => {
    let calls = 0;
    const { fetchMock } = renderFindings({
      [`POST ${base}/${fID}/status`]: () => {
        calls++;
        return calls === 1
          ? problem(409, "preconditions_unmet", { warnings: ["asset.out_of_scope@1", "finding.translation_needed"] })
          : json(200, { ...final, approved: false });
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    expect(within(article).getByText("Draft")).toBeDefined();
    fireEvent.click(await within(article).findByRole("button", { name: "Finalize" }));
    const ack = await screen.findByRole("form", { name: "Warnings of the finalization" });
    expect(within(ack).getByText(/Affected asset 2 \(10\.0\.0\.9\) is now explicitly out of scope\./)).toBeDefined();
    expect(within(ack).getByText(/still marked as needing a translation/)).toBeDefined();
    for (const box of within(ack).getAllByRole("checkbox")) {
      fireEvent.click(box);
    }
    fireEvent.change(within(ack).getByLabelText(/Reason/), { target: { value: "Tested before the exclusion" } });
    fireEvent.click(within(ack).getByRole("button", { name: "Continue despite the warnings" }));
    expect((await screen.findByRole("status")).textContent).toContain("is final");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/status`)).toEqual([
      { action: "finalize" },
      { action: "finalize", acknowledge: ["asset.out_of_scope@1", "finding.translation_needed"], reason: "Tested before the exclusion" },
    ]);
    expect(ifMatchOf(fetchMock, `POST ${base}/${fID}/status`)).toEqual(['"3"', '"3"']);
  });

  it("locks a final finding and reopens it with a reason", async () => {
    const { fetchMock } = renderFindings({
      [`GET ${base}/${fID}`]: () => json(200, final),
      [`POST ${base}/${fID}/status`]: () => json(200, { ...finding, version: 5 }),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    expect(within(article).getByText("Final · approved")).toBeDefined();
    expect(within(article).getByText(/approved by Rita/)).toBeDefined();
    // Locked: no editing, no deletion, no evidence changes.
    expect(within(article).queryByRole("button", { name: "Edit" })).toBeNull();
    expect(within(article).queryByRole("button", { name: "Delete" })).toBeNull();
    expect(within(article).queryByText("Add evidence")).toBeNull();
    fireEvent.click(await within(article).findByRole("button", { name: "Reopen" }));
    const form = screen.getByRole("form", { name: "Reopen the finding" });
    const submit = within(form).getByRole("button", { name: "Reopen" });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(form).getByLabelText(/Why is the finding reopened/), { target: { value: "Client found a second parameter" } });
    fireEvent.click(submit);
    expect((await screen.findByRole("status")).textContent).toContain("reopened as a draft");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/status`)).toEqual([{ action: "reopen", reason: "Client found a second parameter" }]);
  });

  it("does not offer approval to an editor and explains a refusal", async () => {
    const inReview: Finding = { ...finding, status: "in_review", submitted: { by: { id: peteID, display_name: "Pete" }, at: t } };
    renderFindings({
      "GET /api/internal/settings": () => json(200, settingsOf(true)),
      [`GET ${base}/${fID}`]: () => json(200, inReview),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    const approve = await within(article).findByRole("button", { name: "Approve" });
    expect((approve as HTMLButtonElement).disabled).toBe(true);
    expect(within(article).getByText(/another member of the team has to approve it/)).toBeDefined();
  });

  it("lets a reviewer approve", async () => {
    const inReview: Finding = { ...finding, status: "in_review", submitted: { by: { id: peteID, display_name: "Pete" }, at: t } };
    const { fetchMock } = renderFindings({
      "GET /api/internal/session": () => json(200, sessionOf(rita)),
      "GET /api/internal/settings": () => json(200, settingsOf(true)),
      [`GET ${base}/${fID}`]: () => json(200, inReview),
      [`POST ${base}/${fID}/status`]: () => problem(409, "approver_is_editor"),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const article = await screen.findByRole("article", { name: summary.title });
    const approve = await within(article).findByRole("button", { name: "Approve" });
    await waitFor(() => {
      expect((approve as HTMLButtonElement).disabled).toBe(false);
    });
    fireEvent.click(approve);
    expect((await screen.findByText(/you cannot approve it/)).getAttribute("role")).toBe("alert");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/status`)).toEqual([{ action: "approve" }]);
  });

  it("shows the status in the list", async () => {
    renderFindings({
      [`GET ${base}`]: () => json(200, { items: [{ ...summary, status: "in_review", comment_count: 2 }], cvss_default_version: "3.1", review_required: true }),
    });
    expect(await screen.findByText("In review")).toBeDefined();
    expect(screen.getByText("2 comments")).toBeDefined();
  });
});

describe("comments", () => {
  const ritaComment = {
    id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d1",
    body: payload,
    doc: { type: "document", children: [{ type: "paragraph", children: [{ type: "text", text: payload }] }] },
    author: { id: rita.id, display_name: "Rita" },
    created_at: t,
  };
  const peteComment = { ...ritaComment, id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d2", body: "Mine", author: { id: peteID, display_name: "Pete" } };

  it("shows comments as text, adds one and deletes only one's own", async () => {
    const { fetchMock, container } = renderFindings({
      [`GET ${base}/${fID}/comments`]: () => json(200, { items: [ritaComment, { ...peteComment, doc: { type: "document", children: [{ type: "paragraph", children: [{ type: "text", text: "Mine" }] }] } }] }),
      [`POST ${base}/${fID}/comments`]: () => json(201, peteComment),
      [`DELETE ${base}/${fID}/comments/${peteComment.id}`]: () => json(204, null),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const list = await screen.findByRole("list", { name: "Comments" });
    expect(within(list).getByText(payload)).toBeDefined();
    expect(container.querySelector("img")).toBeNull();
    // Pete may delete his own comment, not Rita's.
    await waitFor(() => {
      expect(within(list).getAllByRole("button", { name: /^Delete the comment by/ })).toHaveLength(1);
    });
    expect(within(list).getByRole("button", { name: /^Delete the comment by Pete/ })).toBeDefined();

    const form = screen.getByRole("form", { name: "New comment" });
    fireEvent.change(within(form).getByLabelText(/Comment/), { target: { value: "Check **this**" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add comment" }));
    expect((await screen.findByText("The comment was added.")).getAttribute("role")).toBe("status");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/comments`)).toEqual([{ body: "Check **this**" }]);

    fireEvent.click(within(list).getByRole("button", { name: /^Delete the comment by Pete/ }));
    fireEvent.click(within(list).getByRole("button", { name: "Yes, delete" }));
    expect(await screen.findByText("The comment was deleted.")).toBeDefined();
  });

  it("lets an admin delete any comment", async () => {
    renderFindings({
      "GET /api/internal/session": () => json(200, sessionOf({ ...pete, role: "admin" })),
      [`GET ${base}/${fID}/comments`]: () => json(200, { items: [ritaComment] }),
    });
    fireEvent.click(await screen.findByRole("button", { name: summary.title }));
    const list = await screen.findByRole("list", { name: "Comments" });
    expect(await within(list).findByRole("button", { name: /^Delete the comment by Rita/ })).toBeDefined();
  });
});