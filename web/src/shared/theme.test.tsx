import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { applyTheme, readTheme, ThemeToggle } from "./theme";

afterEach(() => {
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
});

describe("theme", () => {
  it("follows the system until a theme is picked", () => {
    expect(readTheme()).toBe("system");
    applyTheme("graphite");
    expect(document.documentElement.getAttribute("data-theme")).toBe("graphite");
    expect(readTheme()).toBe("graphite");
    applyTheme("system");
    expect(document.documentElement.hasAttribute("data-theme")).toBe(false);
    expect(window.localStorage.getItem("pentmax.theme")).toBeNull();
  });

  it("ignores a stored value it does not know", () => {
    window.localStorage.setItem("pentmax.theme", "neon");
    expect(readTheme()).toBe("system");
  });

  it("steps through system, light and Graphite", () => {
    render(<ThemeToggle />);
    const button = screen.getByRole("button", { name: "Theme: System. Switch to Light" });
    fireEvent.click(button);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(button.getAttribute("aria-label")).toBe("Theme: Light. Switch to Graphite (dark)");
    fireEvent.click(button);
    expect(document.documentElement.getAttribute("data-theme")).toBe("graphite");
    fireEvent.click(button);
    expect(document.documentElement.hasAttribute("data-theme")).toBe(false);
    expect(button.getAttribute("aria-label")).toBe("Theme: System. Switch to Light");
  });
});
