// Typed client for /api/portal/, generated from api/portal.openapi.yaml.
// Never import internal API code here.
import createClient from "openapi-fetch";
import { apiBaseUrl, sameOriginFetch } from "../../shared/api";
import type { components, paths } from "./schema.gen";

export type PortalSession = components["schemas"]["PortalSession"];
export type PortalEngagement = components["schemas"]["PortalEngagement"];
export type PortalQuestionnaire = components["schemas"]["PortalQuestionnaire"];
export type PortalQuestionnaireSummary = components["schemas"]["PortalQuestionnaireSummary"];
export type PortalVaultEntry = components["schemas"]["PortalVaultEntry"];
export type PortalReport = components["schemas"]["PortalReport"];
export type PortalFindingSummary = components["schemas"]["PortalFindingSummary"];
export type PortalFinding = components["schemas"]["PortalFinding"];

export const api = createClient<paths>({
  baseUrl: apiBaseUrl("portal"),
  fetch: sameOriginFetch,
});
