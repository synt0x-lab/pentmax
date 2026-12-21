import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it } from "vitest";
import { TabPanel, Tabs } from "./tabs";

type K = "one" | "two" | "three";

function Harness() {
  const [tab, setTab] = useState<K>("one");
  return (
    <>
      <Tabs<K>
        label="Sections"
        prefix="t"
        tabs={[
          { key: "one", label: "One" },
          { key: "two", label: "Two", count: 4 },
          { key: "three", label: "Three" },
        ]}
        current={tab}
        onChange={setTab}
      />
      <TabPanel prefix="t" tab={tab}>
        Panel {tab}
      </TabPanel>
    </>
  );
}

describe("tabs", () => {
  it("links the tabs and the panel and keeps one tab stop", () => {
    render(<Harness />);
    const one = screen.getByRole("tab", { name: "One" });
    expect(one.getAttribute("aria-selected")).toBe("true");
    expect(one.tabIndex).toBe(0);
    expect(screen.getByRole("tab", { name: "Two (4)" }).tabIndex).toBe(-1);
    const panel = screen.getByRole("tabpanel", { name: "One" });
    expect(panel.id).toBe(one.getAttribute("aria-controls"));
    expect(panel.textContent).toBe("Panel one");
  });

  it("moves with clicks, the arrow keys, Home and End", () => {
    render(<Harness />);
    fireEvent.click(screen.getByRole("tab", { name: /Two/ }));
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel two");
    const list = screen.getByRole("tablist", { name: "Sections" });
    fireEvent.keyDown(list, { key: "ArrowRight" });
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel three");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Three" }));
    fireEvent.keyDown(list, { key: "ArrowRight" });
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel one");
    fireEvent.keyDown(list, { key: "ArrowLeft" });
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel three");
    fireEvent.keyDown(list, { key: "Home" });
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel one");
    fireEvent.keyDown(list, { key: "End" });
    expect(screen.getByRole("tabpanel").textContent).toBe("Panel three");
  });
});
