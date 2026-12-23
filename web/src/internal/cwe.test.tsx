import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { json, stubApi, type Handler } from "../shared/test-api";
import type { CWE } from "./api/client";
import { CWEField, cweRequest, cweWarnings, matchCWE, type CWEEntry } from "./cwe";

const payload = '<img src=x onerror="alert(1)">';
const items = [
  { id: 7, name: `J2EE ${payload}`, warnings: ["deprecated", "category", "prohibited"] },
  { id: 74, name: "Injection", terms: ["Injection of XSS"], warnings: ["discouraged"] },
  { id: 79, name: "Improper Neutralization of Input", terms: ["XSS", "Cross-site Scripting"], warnings: [] },
  { id: 790, name: "Improper Filtering", warnings: [] },
];
const entries = items.map((e) => ({ terms: [], ...e })) as readonly CWEEntry[];

function renderField(initial?: CWE, handlers: Record<string, Handler> = {}) {
  stubApi({ "GET /api/internal/cwe": () => json(200, { version: "5.0", items }), ...handlers });
  const onSubmit = vi.fn();
  function Host() {
    const [value, setValue] = useState(initial);
    return (
      <form
        aria-label="host"
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit(value?.id);
        }}
      >
        <CWEField value={value} onChange={setValue} />
        <button type="submit">Save</button>
      </form>
    );
  }
  const { container } = render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <Host />
    </QueryClientProvider>,
  );
  return { container, onSubmit, input: screen.getByLabelText<HTMLInputElement>("Search the CWE List") };
}

const type = (input: HTMLInputElement, value: string) => {
  fireEvent.change(input, { target: { value } });
};

describe("matchCWE", () => {
  it("finds numbers and names, entries without warnings first", () => {
    const ids = (q: string) => matchCWE(entries, q).map((e) => e.id);
    expect(ids("79")).toEqual([79, 790]);
    expect(ids("cwe-79")).toEqual([79, 790]);
    expect(ids("CWE79")).toEqual([79, 790]);
    expect(ids("xss")).toEqual([79, 74]);
    expect(ids("improper input")).toEqual([79]);
    expect(ids(" ")).toEqual([]);
    expect(ids("nothing")).toEqual([]);
  });
});

describe("cweWarnings and cweRequest", () => {
  it("does not repeat that a category is prohibited", () => {
    expect(cweWarnings({ id: 7, name: "x", warnings: ["category", "prohibited"] })).toHaveLength(1);
    expect(cweWarnings({ id: 7, name: "x", warnings: ["prohibited"] })).toHaveLength(1);
  });

  it("sends only a change, and 0 for none", () => {
    const xss: CWE = { id: 79, name: "XSS", warnings: [] };
    expect(cweRequest(undefined, undefined)).toEqual({});
    expect(cweRequest(xss, { ...xss })).toEqual({});
    expect(cweRequest(undefined, xss)).toEqual({ cwe: 79 });
    expect(cweRequest(xss, undefined)).toEqual({ cwe: 0 });
  });
});

describe("CWE field", () => {
  it("chooses, shows warnings and removes an entry", async () => {
    const { container, input, onSubmit } = renderField();
    type(input, "7");
    const list = await screen.findByRole("list", { name: "Matching CWE entries" });
    expect(within(list).getAllByRole("button")).toHaveLength(4);
    fireEvent.click(within(list).getByRole("button", { name: /^CWE-7 / }));
    expect(input.value).toBe("");
    expect(screen.getByText("MITRE has deprecated this entry.")).toBeDefined();
    expect(container.querySelector("img")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenLastCalledWith(7);
    fireEvent.click(screen.getByRole("button", { name: "Remove CWE" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenLastCalledWith(undefined);
  });

  it("keeps the form from being sent while typed text is no choice", async () => {
    const { input, onSubmit } = renderField();
    type(input, "79");
    await screen.findByRole("list", { name: "Matching CWE entries" });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).not.toHaveBeenCalled();
    // Enter takes the exact number.
    fireEvent.keyDown(input, { key: "Enter" });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenCalledWith(79);
  });

  it("keeps the stored entry when the list cannot be loaded", async () => {
    const { input, onSubmit } = renderField({ id: 99999, name: "", warnings: ["unknown"] }, { "GET /api/internal/cwe": () => json(500, {}) });
    expect(screen.getByText(/does not have this number/)).toBeDefined();
    type(input, "79");
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
    type(input, "");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenCalledWith(99999);
  });
});
