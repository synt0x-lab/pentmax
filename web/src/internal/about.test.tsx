import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { AboutPage, versionText } from "./about";

const rev = "0123456789abcdef0123456789abcdef01234567";

function renderAbout(handlers: Parameters<typeof stubApi>[0]) {
  stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AboutPage />
    </QueryClientProvider>,
  );
}

describe("about", () => {
  it("describes the version", () => {
    const base = { version: "v0.1.0", modified: false, go_version: "go1.27.4", source_url: "https://example.test" };
    expect(versionText(base)).toBe("v0.1.0");
    expect(versionText({ ...base, revision: rev })).toBe("v0.1.0 (0123456789ab)");
    expect(versionText({ ...base, version: "dev", revision: rev, modified: true })).toBe("dev (0123456789ab, modified)");
  });

  it("shows the version and links the source", async () => {
    const url = `https://github.com/synt0x-lab/pentmax/tree/v0.1.0-rc.1`;
    renderAbout({
      "GET /api/internal/system/version": () =>
        json(200, { version: "v0.1.0-rc.1", revision: rev, modified: false, go_version: "go1.27.4", source_url: url }),
    });
    expect(await screen.findByText("v0.1.0-rc.1 (0123456789ab)")).toBeDefined();
    expect(screen.getByText("go1.27.4")).toBeDefined();
    expect(screen.getByRole("link", { name: url }).getAttribute("href")).toBe(url);
  });

  it("says when the version cannot be loaded", async () => {
    renderAbout({ "GET /api/internal/system/version": () => json(500, {}) });
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });
});
