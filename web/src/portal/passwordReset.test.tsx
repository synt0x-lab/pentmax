import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi } from "../shared/test-api";
import { createPortalRouter } from "./router";

function renderAt(path: string) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={createPortalRouter(createMemoryHistory({ initialEntries: [path] }))} />
    </QueryClientProvider>,
  );
}

const token = "R".repeat(43);

describe("portal password reset", () => {
  it("offers the reset on the sign-in form", async () => {
    stubApi({ "GET /api/portal/session": () => problem(401), "GET /api/portal/password-reset": () => json(200, { available: true }) });
    renderAt("/portal/");
    fireEvent.click(await screen.findByRole("link", { name: "Forgot your password?" }));
    expect(await screen.findByRole("heading", { name: "Reset your password" })).toBeDefined();
  });

  it("asks for a link without a session", async () => {
    const fetchMock = stubApi({ "POST /api/portal/password-reset": () => json(202, {}) });
    renderAt("/portal/forgot-password");
    fireEvent.change(await screen.findByLabelText("E-mail address"), { target: { value: "carol@client.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Send link" }));
    expect(await screen.findByRole("heading", { name: "Check your e-mail" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/portal/password-reset")).toEqual([{ email: "carol@client.test" }]);
    expect(fetchMock.mock.calls.every((c) => new URL(c[0].url).pathname.startsWith("/api/portal/"))).toBe(true);
  });

  it("explains a weak password and a used or expired link", async () => {
    window.history.replaceState(null, "", `/portal/reset-password#${token}`);
    let calls = 0;
    stubApi({
      "POST /api/portal/password-reset/confirm": () => {
        calls++;
        return calls === 1
          ? problem(400, "password_policy", { violations: ["too_short"] })
          : problem(404, "password_reset_invalid");
      },
    });
    renderAt("/portal/reset-password");
    const submit = async (pw: string) => {
      fireEvent.change(await screen.findByLabelText(/^New password/), { target: { value: pw } });
      fireEvent.change(screen.getByLabelText("Repeat new password"), { target: { value: pw } });
      fireEvent.click(screen.getByRole("button", { name: "Set new password" }));
    };
    await submit("short phrase");
    expect((await screen.findByRole("alert")).textContent).toBe("The password is shorter than 12 characters.");
    await submit("copper heron folds 17 maps");
    expect(await screen.findByText(/This link cannot be used/)).toBeDefined();
    expect(screen.getByRole("link", { name: "Ask for a new link" })).toBeDefined();
  });
});
