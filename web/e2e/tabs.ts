import type { Page } from "@playwright/test";

/** Shows a tab of the open engagement; its label may carry a count. */
export async function showTab(page: Page, tab: string): Promise<void> {
  const label = tab.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  await page.getByRole("tab", { name: new RegExp(`^${label}(\\s*\\(\\s*\\d+\\s*\\))?$`) }).click();
}
