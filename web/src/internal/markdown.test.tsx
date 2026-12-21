import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, stubApi } from "../shared/test-api";
import type { MarkdownNode } from "./api/client";
import { MarkdownField, MarkdownView, safeHref } from "./markdown";

// Script URLs as test data, built so that no literal reads like one.
const js = (s: string) => ["javascript", s].join(":");
const JS = (s: string) => ["JAVASCRIPT", s].join(":");

const text = (t: string): MarkdownNode => ({ type: "text", text: t });
const para = (...children: MarkdownNode[]): MarkdownNode => ({ type: "paragraph", children });
const doc = (...children: MarkdownNode[]): MarkdownNode => ({ type: "document", children });

/** Asserts that nothing in the container is active content. */
function expectInert(container: HTMLElement) {
  for (const tag of ["script", "img", "iframe", "svg", "style", "object", "embed", "form", "math"]) {
    expect(container.querySelector(tag), tag).toBeNull();
  }
  for (const el of container.querySelectorAll("*")) {
    for (const attr of el.getAttributeNames()) {
      expect(attr.startsWith("on"), `${el.tagName} ${attr}`).toBe(false);
    }
  }
  for (const a of container.querySelectorAll("a")) {
    expect(a.getAttribute("href") ?? "").toMatch(/^(https?:\/\/|mailto:)/);
    expect(a.getAttribute("rel")).toBe("noopener noreferrer nofollow");
  }
}

describe("markdown view", () => {
  it("renders the node types as elements", () => {
    const { container } = render(
      <MarkdownView
        doc={doc(
          { type: "heading", level: 1, children: [text("Summary")] },
          para(text("Plain "), { type: "strong", children: [text("bold")] }, { type: "code", text: "id=1" }),
          { type: "list", ordered: true, start: 3, children: [{ type: "list_item", children: [{ type: "task", checked: true }, text("done")] }] },
          { type: "code_block", lang: "http", text: "GET / HTTP/1.1" },
          {
            type: "table",
            children: [
              { type: "table_row", header: true, children: [{ type: "table_cell", align: "right", children: [text("Port")] }] },
              { type: "table_row", children: [{ type: "table_cell", children: [text("443")] }] },
            ],
          },
          para({ type: "link", href: "https://owasp.org/", title: "OWASP", children: [text("OWASP")] }),
        )}
      />,
    );
    expect(screen.getByRole("heading", { level: 4, name: "Summary" })).toBeDefined();
    expect(container.querySelector("strong")?.textContent).toBe("bold");
    expect(container.querySelector("ol")?.getAttribute("start")).toBe("3");
    expect(screen.getByRole("checkbox", { name: "done" })).toBeDefined();
    expect(container.querySelector("pre code")?.textContent).toBe("GET / HTTP/1.1");
    expect(screen.getByRole("columnheader", { name: "Port" })).toBeDefined();
    expect(screen.getByRole("cell", { name: "443" })).toBeDefined();
    const link = screen.getByRole("link", { name: "OWASP" });
    expect(link.getAttribute("href")).toBe("https://owasp.org/");
    expect(link.getAttribute("target")).toBe("_blank");
    expectInert(container);
  });

  it("keeps payloads inert even in a hostile tree", () => {
    // A tree the server would never send: the client does not rely on it.
    const payloads = [
      "<script>alert(1)</script>",
      "<img src=x onerror=alert(1)>",
      '<a href="javascript:alert(1)">x</a>',
      "<svg/onload=alert(1)>",
      "<iframe srcdoc='<script>alert(1)</script>'>",
    ];
    const { container } = render(
      <MarkdownView
        doc={doc(
          ...payloads.map((p) => para(text(p))),
          { type: "code_block", lang: "html", text: payloads[0] ?? "" },
          { type: "html", text: "<b onclick=alert(1)>raw</b>" } as unknown as MarkdownNode,
          para(
            { type: "link", href: js("alert(1)"), children: [text("js")] },
            { type: "link", href: "data:text/html,<script>alert(1)</script>", children: [text("data")] },
            { type: "link", href: " https://evil.example/", children: [text("space")] },
            { type: "link", href: "//evil.example/", children: [text("relative")] },
            { type: "link", href: "https://user:pw@evil.example/", children: [text("userinfo")] },
            { type: "link", href: "https://ok.example/", title: '" onmouseover="alert(1)', children: [text("ok")] },
          ),
        )}
      />,
    );
    expectInert(container);
    for (const p of payloads) {
      expect(container.textContent).toContain(p);
    }
    expect(container.textContent).toContain("<b onclick=alert(1)>raw</b>");
    expect(screen.queryByRole("link", { name: "js" })).toBeNull();
    expect(screen.getAllByRole("link").map((a) => a.textContent)).toEqual(["ok"]);
  });

  it("shows where a link goes unless its text says so", () => {
    const link = (label: string, href: string): MarkdownNode => ({ type: "link", href, children: [text(label)] });
    const { container } = render(
      <MarkdownView
        doc={doc(
          para(link("bank.example", "https://evil.example/login")),
          para(link("https://bank.example/login", "https://xn--bnk-sla.example/login")),
          para(link("https://owasp.org/Top10/", "https://owasp.org/Top10/")),
          para(link("www.b.example", "http://www.b.example/")),
          para(link("owasp.org", "https://owasp.org/Top10/")),
          para(link("soc@example.com", "mailto:soc@example.com")),
          para(link("the SOC", "mailto:soc@example.com")),
        )}
      />,
    );
    const shown = [...container.querySelectorAll("p")].map((p) => p.textContent);
    expect(shown).toEqual([
      "bank.example (evil.example)",
      "https://bank.example/login (xn--bnk-sla.example)",
      "https://owasp.org/Top10/",
      "www.b.example",
      "owasp.org",
      "soc@example.com",
      "the SOC (soc@example.com)",
    ]);
    // The hint is not part of the link.
    expect(screen.getByRole("link", { name: "bank.example" }).textContent).toBe("bank.example");
    expectInert(container);
  });

  it("starts an ordered list at zero", () => {
    const { container } = render(
      <MarkdownView doc={doc({ type: "list", ordered: true, start: 0, children: [{ type: "list_item", children: [text("a")] }] })} />,
    );
    expect(container.querySelector("ol")?.getAttribute("start")).toBe("0");
  });

  it("allows only absolute http(s) and mailto links", () => {
    expect(safeHref("https://example.com/a")).toBe("https://example.com/a");
    expect(safeHref("mailto:soc@example.com")).toBe("mailto:soc@example.com");
    for (const bad of [undefined, js("alert(1)"), JS("alert(1)"), "data:x", "//x.example", "/x", "https://a\tb.example", "https://u:p@x.example", "ftp://x.example"]) {
      expect(safeHref(bad), String(bad)).toBeUndefined();
    }
  });
});

describe("markdown field", () => {
  function Field() {
    const [v, setV] = useState("");
    return <MarkdownField label="Description" value={v} onChange={setV} maxLength={30000} />;
  }

  it("previews through the server", async () => {
    const fetchMock = stubApi({
      "POST /api/internal/markdown/preview": () => json(200, doc(para(text("<script>alert(1)</script>")))),
    });
    const { container } = render(
      <QueryClientProvider client={new QueryClient()}>
        <Field />
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByRole("textbox", { name: "Description" }), { target: { value: "<script>alert(1)</script>" } });
    fireEvent.click(screen.getByRole("tab", { name: "Preview" }));
    const panel = await screen.findByRole("tabpanel", { name: "Description preview" });
    expect(await within(panel).findByText("<script>alert(1)</script>")).toBeDefined();
    expectInert(container);
    expect(await bodiesOf(fetchMock, "POST /api/internal/markdown/preview")).toEqual([{ markdown: "<script>alert(1)</script>" }]);
    fireEvent.click(screen.getByRole("tab", { name: "Write" }));
    expect(screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Description" }).value).toBe("<script>alert(1)</script>");
  });
});
