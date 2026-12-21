import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, problem, stubApi, type Handler } from "../shared/test-api";
import { RulesSection, documentUrl, fromLocalInput, reasonText, rulesErrorMessage, toLocalInput, validityState } from "./roe";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const aID = "0190a5e4-7b1c-7d2e-8f3a-1234567890a1";
const wID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const cID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-123456789f01";
const base = `/api/internal/engagements/${gID}`;

const doc = {
  id: fID,
  filename: "signed SoW.pdf",
  content_type: "application/pdf",
  size: 2048,
  sha256: "b".repeat(64),
  uploaded_by: "0190a5e4-7b1c-7d2e-8f3a-123456789f02",
  uploader_name: "Pete",
  created_at: "2026-11-17T09:00:00Z",
};

const authorization = {
  id: aID,
  type: "signed_document",
  granted_by: "Jane Doe, CISO",
  granted_at: "2026-11-10T09:00:00Z",
  valid_until: "2099-01-01T00:00:00Z",
  notes: "All of *.example.com",
  recorded_by: "0190a5e4-7b1c-7d2e-8f3a-123456789f02",
  recorder_name: "Pete",
  documents: [doc],
  version: 3,
  created_at: "2026-11-10T10:00:00Z",
  updated_at: "2026-11-10T10:00:00Z",
};

const window_ = {
  id: wID,
  starts_at: "2026-12-01T08:00:00Z",
  ends_at: "2026-12-01T18:00:00Z",
  notes: "office hours",
  version: 1,
  created_at: "2026-11-10T10:00:00Z",
  updated_at: "2026-11-10T10:00:00Z",
};

const contact = {
  id: cID,
  name: "Sam Soc",
  role: "SOC on call",
  phone: "+36 1 555 0100",
  email: "soc@example.test",
  notes: "",
  version: 2,
  created_at: "2026-11-10T10:00:00Z",
  updated_at: "2026-11-10T10:00:00Z",
};

function renderRules(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}/authorizations`]: () => json(200, { items: [authorization], document_max_bytes: 1024 * 1024 }),
    [`GET ${base}/testing-windows`]: () => json(200, { items: [window_] }),
    [`GET ${base}/emergency-contacts`]: () => json(200, { items: [contact] }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RulesSection engagementId={gID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function requestsTo(fetchMock: ReturnType<typeof stubApi>, key: string): Request[] {
  return fetchMock.mock.calls.map((c) => c[0]).filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
}

const authLabel = "Signed document from Jane Doe, CISO";

describe("rules of engagement section", () => {
  it("shows the authorization with its documents, the windows and the contacts", async () => {
    renderRules();
    const card = await screen.findByRole("listitem", { name: authLabel });
    expect(within(card).getByText(/recorded by Pete/)).toBeDefined();
    expect(within(card).getByText("All of *.example.com")).toBeDefined();
    const link = within(card).getByRole("link", { name: doc.filename });
    expect(link.getAttribute("href")).toBe(`${window.location.origin}${base}/authorizations/${aID}/documents/${fID}/content`);
    expect(link.getAttribute("download")).toBe(doc.filename);
    expect(await screen.findByText("office hours")).toBeDefined();
    expect((await screen.findByRole("link", { name: contact.phone })).getAttribute("href")).toBe(`tel:${contact.phone}`);
    expect(screen.getByRole("link", { name: contact.email }).getAttribute("href")).toBe(`mailto:${contact.email}`);
  });

  it("warns when nothing is recorded", async () => {
    renderRules({
      [`GET ${base}/authorizations`]: () => json(200, { items: [], document_max_bytes: 1024 }),
      [`GET ${base}/testing-windows`]: () => json(200, { items: [] }),
      [`GET ${base}/emergency-contacts`]: () => json(200, { items: [] }),
    });
    expect(await screen.findByText("No authorization recorded yet.")).toBeDefined();
    expect(await screen.findByText("No testing window agreed yet.")).toBeDefined();
    expect(await screen.findByText("No emergency contact recorded yet.")).toBeDefined();
  });

  it("records an authorization with UTC times", async () => {
    const fetchMock = renderRules({ [`POST ${base}/authorizations`]: () => json(201, authorization) });
    fireEvent.click(await screen.findByRole("button", { name: "Record authorization" }));
    const form = screen.getByRole("form", { name: "New authorization" });
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "verbal" } });
    fireEvent.change(within(form).getByLabelText(/Granted by/), { target: { value: "Jane Doe" } });
    fireEvent.change(within(form).getByLabelText(/Granted at/), { target: { value: "2026-11-10T09:30" } });
    fireEvent.change(within(form).getByLabelText(/What was agreed/), { target: { value: "Phone call" } });
    fireEvent.click(within(form).getByRole("button", { name: "Record" }));
    expect((await screen.findByRole("status")).textContent).toBe("The authorization was recorded.");
    const [req] = requestsTo(fetchMock, `POST ${base}/authorizations`);
    const body = (await req?.json()) as Record<string, unknown>;
    expect(body).toEqual({
      type: "verbal",
      granted_by: "Jane Doe",
      granted_at: new Date("2026-11-10T09:30").toISOString(),
      notes: "Phone call",
    });
    expect(screen.queryByRole("form", { name: "New authorization" })).toBeNull();
  });

  it("explains a refused field and keeps the form open", async () => {
    renderRules({
      [`POST ${base}/testing-windows`]: () => problem(400, "invalid_field", { field: "ends_at", reason: "window_too_long" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add testing window" }));
    const form = screen.getByRole("form", { name: "New testing window" });
    fireEvent.change(within(form).getByLabelText(/From/), { target: { value: "2026-12-01T08:00" } });
    fireEvent.change(within(form).getByLabelText(/Until/), { target: { value: "2028-12-01T08:00" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("alert")).textContent).toBe("A testing window can be at most 366 days long.");
    expect(screen.getByRole("form", { name: "New testing window" })).toBeDefined();
  });

  it("saves a contact with the version it was loaded at", async () => {
    const fetchMock = renderRules({ [`PUT ${base}/emergency-contacts/${cID}`]: () => json(200, { ...contact, version: 3 }) });
    fireEvent.click(await screen.findByRole("button", { name: `Edit ${contact.name}` }));
    const form = screen.getByRole("form", { name: `Edit ${contact.name}` });
    fireEvent.change(within(form).getByLabelText("Phone"), { target: { value: "+36 1 555 0199" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toBe("The emergency contact was saved.");
    const [req] = requestsTo(fetchMock, `PUT ${base}/emergency-contacts/${cID}`);
    expect(req?.headers.get("If-Match")).toBe('"2"');
    expect(((await req?.json()) as { phone: string }).phone).toBe("+36 1 555 0199");
  });

  it("deletes an authorization after confirmation", async () => {
    const fetchMock = renderRules({ [`DELETE ${base}/authorizations/${aID}`]: () => json(204, null) });
    const card = await screen.findByRole("listitem", { name: authLabel });
    fireEvent.click(within(card).getByRole("button", { name: `Delete ${authLabel}` }));
    expect(requestsTo(fetchMock, `DELETE ${base}/authorizations/${aID}`)).toHaveLength(0);
    fireEvent.click(within(screen.getByRole("group", { name: `Delete ${authLabel}?` })).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("The authorization and its documents were deleted.");
    const [req] = requestsTo(fetchMock, `DELETE ${base}/authorizations/${aID}`);
    expect(req?.headers.get("If-Match")).toBe('"3"');
  });

  it("attaches a document as a raw upload", async () => {
    const fetchMock = renderRules({ [`POST ${base}/authorizations/${aID}/documents`]: () => json(201, doc) });
    const card = await screen.findByRole("listitem", { name: authLabel });
    fireEvent.change(within(card).getByLabelText(`Attach document to ${authLabel}`), {
      target: { files: [new File(["%PDF"], "mail.eml")] },
    });
    expect((await screen.findByRole("status")).textContent).toBe("mail.eml was attached.");
    const [req] = requestsTo(fetchMock, `POST ${base}/authorizations/${aID}/documents`);
    expect(new URL(req?.url ?? "").searchParams.get("filename")).toBe("mail.eml");
    expect(req?.headers.get("Content-Type")).toBe("application/octet-stream");
  });

  it("refuses a document above the limit without sending it", async () => {
    const fetchMock = renderRules();
    const card = await screen.findByRole("listitem", { name: authLabel });
    fireEvent.change(within(card).getByLabelText(`Attach document to ${authLabel}`), {
      target: { files: [new File([new Uint8Array(1024 * 1024 + 1)], "big.pdf")] },
    });
    expect((await screen.findByRole("alert")).textContent).toContain("larger than the upload limit");
    expect(requestsTo(fetchMock, `POST ${base}/authorizations/${aID}/documents`)).toHaveLength(0);
  });
});

describe("rules helpers", () => {
  it("converts between local inputs and UTC instants", () => {
    const iso = fromLocalInput("2026-12-01T08:30");
    expect(iso).toBe(new Date("2026-12-01T08:30").toISOString());
    expect(toLocalInput(iso)).toBe("2026-12-01T08:30");
    expect(fromLocalInput("")).toBeUndefined();
    expect(fromLocalInput("nonsense")).toBeUndefined();
    expect(toLocalInput(undefined)).toBe("");
  });

  it("tells where a validity stands", () => {
    const now = new Date("2026-11-17T12:00:00Z");
    expect(validityState({}, now)).toBe("valid");
    expect(validityState({ valid_from: "2026-11-18T00:00:00Z" }, now)).toBe("not_yet");
    expect(validityState({ valid_until: "2026-11-17T12:00:00Z" }, now)).toBe("expired");
    expect(validityState({ valid_from: "2026-11-01T00:00:00Z", valid_until: "2026-12-01T00:00:00Z" }, now)).toBe("valid");
  });

  it("names the reason of refused changes", () => {
    expect(reasonText("granted_by", "required")).toBe("The grantor is missing.");
    expect(reasonText("phone", "phone_or_email")).toContain("phone number or an e-mail");
    expect(reasonText("valid_until", "end_before_start")).toContain("after the start");
    expect(rulesErrorMessage({ status: 409, code: "too_many_records", violations: [] })).toContain("maximum number");
    expect(rulesErrorMessage({ status: 412, code: "version_mismatch", violations: [] })).toContain("changed this record");
    expect(rulesErrorMessage({ status: 404, code: undefined, violations: [] })).toContain("no longer exists");
  });

  it("escapes IDs in document URLs", () => {
    expect(documentUrl("a/b", "c", "d?e")).toBe(
      `${window.location.origin}/api/internal/engagements/a%2Fb/authorizations/c/documents/d%3Fe/content`,
    );
  });
});
