// A closed or cancelled engagement is read-only: the server refuses every
// change of its content (409 engagement_state). The engagement page
// provides the flag; its sections hide what would change the content.

import { createContext, use } from "react";
import type { EngagementState } from "./api/client";

/** Whether the content of an engagement in state is read-only. */
export function isFrozen(state: EngagementState): boolean {
  return state === "closed" || state === "cancelled" || state === "purged";
}

/** FrozenContext is true inside a closed or cancelled engagement's page. */
export const FrozenContext = createContext(false);

/** useFrozen tells a section whether to hide its changes. */
export function useFrozen(): boolean {
  return use(FrozenContext);
}
