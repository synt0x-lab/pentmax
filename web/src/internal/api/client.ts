// Typed client for /api/internal/, generated from api/internal.openapi.yaml.
// Regenerate the schema with `task gen:api`.
import createClient from "openapi-fetch";
import { apiBaseUrl, responseArray, sameOriginFetch } from "../../shared/api";
import type { components, paths } from "./schema.gen";

export type Session = components["schemas"]["Session"];
export type AdminUser = components["schemas"]["AdminUser"];
export type ApiToken = components["schemas"]["ApiToken"];
export type ApiTokenScope = components["schemas"]["ApiTokenScope"];
export type Role = AdminUser["role"];
/** Roles an administrator can assign: portal accounts come from client contacts. */
export type InternalRole = components["schemas"]["CreateUserRequest"]["role"];
export type ClientSummary = components["schemas"]["ClientSummary"];
export type Client = components["schemas"]["Client"];
export type Contact = components["schemas"]["Contact"];
export type ClientInput = components["schemas"]["ClientInput"];
export type ContactInput = components["schemas"]["ContactInput"];
export type EngagementSummary = components["schemas"]["EngagementSummary"];
export type Engagement = components["schemas"]["Engagement"];
export type EngagementUpdate = components["schemas"]["EngagementUpdate"];
export type ScopeItem = components["schemas"]["ScopeItem"];
export type ScopeItemType = components["schemas"]["ScopeItemType"];
export type ScopeItemInput = components["schemas"]["ScopeItemInput"];
export type QuestionnaireTemplateSummary = components["schemas"]["QuestionnaireTemplateSummary"];
export type Questionnaire = components["schemas"]["Questionnaire"];
export type QuestionnaireSummary = components["schemas"]["QuestionnaireSummary"];
export type QuestionnaireProposal = components["schemas"]["QuestionnaireProposal"];
export type VaultEntry = components["schemas"]["VaultEntry"];
export type ScopeWarning = components["schemas"]["ScopeWarning"];
export type ScopeImportResult = components["schemas"]["ScopeImportResult"];
export type EngagementFile = components["schemas"]["EngagementFile"];
export type Authorization = components["schemas"]["Authorization"];
export type AuthorizationType = components["schemas"]["AuthorizationType"];
export type AuthorizationInput = components["schemas"]["AuthorizationInput"];
export type TestingWindow = components["schemas"]["TestingWindow"];
export type TestingWindowInput = components["schemas"]["TestingWindowInput"];
export type EmergencyContact = components["schemas"]["EmergencyContact"];
export type EmergencyContactInput = components["schemas"]["EmergencyContactInput"];
export type EngagementState = components["schemas"]["EngagementState"];
export type SeverityCounts = components["schemas"]["SeverityCounts"];
export type TimelineEvent = components["schemas"]["TimelineEvent"];
export type MarkdownNode = components["schemas"]["MarkdownNode"];
export type Severity = components["schemas"]["Severity"];
export type FindingSummary = components["schemas"]["FindingSummary"];
export type Finding = components["schemas"]["Finding"];
export type FindingInput = components["schemas"]["FindingInput"];
export type FindingAsset = components["schemas"]["FindingAsset"];
export type CVSSScore = components["schemas"]["CVSSScore"];
export type CVSSVersion = components["schemas"]["CVSSVersion"];
export type CWE = components["schemas"]["CWE"];
export type Evidence = components["schemas"]["Evidence"];
export type TemplateSummary = components["schemas"]["TemplateSummary"];
export type Template = components["schemas"]["Template"];
type TemplateTranslation = components["schemas"]["TemplateTranslation"];
export type VulnatrixNote = components["schemas"]["VulnatrixNote"];
export type VulnatrixPreview = components["schemas"]["VulnatrixPreview"];
export type VulnatrixItem = components["schemas"]["VulnatrixItem"];
export type VulnatrixImportRequest = components["schemas"]["VulnatrixImportRequest"];
export type FindingStatus = components["schemas"]["FindingStatus"];
export type FindingStatusRequest = components["schemas"]["FindingStatusRequest"];
export type FindingComment = components["schemas"]["Comment"];
export type Settings = components["schemas"]["Settings"];
export type RendererStatus = components["schemas"]["RendererStatus"];
export type RetentionStatus = components["schemas"]["RetentionStatus"];
export type PurgeReport = components["schemas"]["PurgeReport"];
export type AuditAnchor = components["schemas"]["AuditAnchor"];
export type DiskStatus = components["schemas"]["DiskStatus"];
export type SystemVersion = components["schemas"]["SystemVersion"];
export type DiskFilesystem = components["schemas"]["DiskFilesystem"];
export type BackupStatus = components["schemas"]["BackupStatus"];
export type Tombstone = components["schemas"]["Tombstone"];
export type ReportTemplate = components["schemas"]["ReportTemplate"];
export type ReportTemplateVersion = components["schemas"]["ReportTemplateVersion"];
type UserRef = components["schemas"]["UserRef"];
export type ReportVersion = components["schemas"]["ReportVersion"];
export type ImportSummary = components["schemas"]["ImportSummary"];
export type ImportFinding = components["schemas"]["ImportFinding"];
export type ImportHost = components["schemas"]["ImportHost"];
export type ChecklistTemplateSummary = components["schemas"]["ChecklistTemplateSummary"];
export type ChecklistTemplateInput = components["schemas"]["ChecklistTemplateInput"];
export type ChecklistTemplate = components["schemas"]["ChecklistTemplate"];
export type ChecklistTemplateSource = components["schemas"]["ChecklistTemplateSource"];
export type ChecklistSummary = components["schemas"]["ChecklistSummary"];
export type ChecklistCounts = components["schemas"]["ChecklistCounts"];
export type Checklist = components["schemas"]["Checklist"];
export type ChecklistItem = components["schemas"]["ChecklistItem"];
export type ChecklistItemStatus = components["schemas"]["ChecklistItemStatus"];
export type SearchKind = components["schemas"]["SearchKind"];
export type SearchResult = components["schemas"]["SearchResult"];
export type SearchResults = components["schemas"]["SearchResults"];

/**
 * Restores the type of a Markdown document tree in a response. The tree is
 * recursive with readonly `children` arrays, which openapi-fetch's
 * Readable<T> turns into plain objects at every level (see responseArray).
 * Only the static type is repaired, by accepting the node through its one
 * required member (every other member of MarkdownNode is optional); the
 * renderer checks every node anyway.
 */
export function responseDoc(value: { readonly type: MarkdownNode["type"] }): MarkdownNode {
  return value;
}

/** An object with a CWE as openapi-fetch types it (see responseArray). */
interface ResponseCWE {
  readonly cwe?: Omit<CWE, "warnings"> & { readonly warnings: ResponseList<CWE["warnings"][number]> };
}

/** Restores the array type of a CWE's warnings; only the static type changes. */
export function plainCWE<T extends ResponseCWE>(
  value: T,
): Omit<T, "cwe"> & (T extends { readonly cwe: object } ? { readonly cwe: CWE } : { readonly cwe?: CWE }) {
  return value as unknown as ReturnType<typeof plainCWE<T>>;
}

/** The Vulnatrix origin of a template or a finding as openapi-fetch types it. */
interface ResponseOrigin<T extends { readonly note: VulnatrixNote }> {
  readonly vulnatrix?: Omit<T, "note"> & {
    readonly note: Omit<VulnatrixNote, "cwe_related"> & { readonly cwe_related: ResponseList<number> };
  };
}

/** Restores the array type in an origin; only the static type changes. */
function plainOrigin<T extends { readonly note: VulnatrixNote }>(value: ResponseOrigin<T>): { readonly vulnatrix?: T } {
  return value.vulnatrix === undefined ? {} : { vulnatrix: value.vulnatrix as unknown as T };
}

type DocsKey = keyof Finding["docs"];

/** Restores the array and tree types of a finding response. */
export function responseFinding(
  value: Omit<Finding, "assets" | "docs" | "editors" | "cwe" | "vulnatrix"> & ResponseCWE & ResponseOrigin<NonNullable<Finding["vulnatrix"]>> & {
    readonly assets: { readonly [index: number]: FindingAsset; readonly length: number };
    readonly docs: Readonly<Record<DocsKey, { readonly type: MarkdownNode["type"] }>>;
    readonly editors: { readonly [index: number]: UserRef; readonly length: number };
  },
): Finding {
  const { docs } = value;
  const { vulnatrix, ...rest } = value;
  return {
    ...plainCWE(rest),
    ...plainOrigin<NonNullable<Finding["vulnatrix"]>>(vulnatrix === undefined ? {} : { vulnatrix }),
    assets: responseArray(value.assets),
    editors: responseArray(value.editors),
    docs: {
      description: responseDoc(docs.description),
      impact: responseDoc(docs.impact),
      recommendation: responseDoc(docs.recommendation),
      references: responseDoc(docs.references),
    },
  };
}

/** Restores the tree types of a document set (FindingDocs). */
function responseDocs(docs: Readonly<Record<DocsKey, { readonly type: MarkdownNode["type"] }>>): Finding["docs"] {
  return {
    description: responseDoc(docs.description),
    impact: responseDoc(docs.impact),
    recommendation: responseDoc(docs.recommendation),
    references: responseDoc(docs.references),
  };
}

interface ResponseList<T> {
  readonly [index: number]: T;
  readonly length: number;
}

/** Restores the array and tree types of a library template response. */
export function responseTemplate(
  value: Omit<Template, "locales" | "translations" | "cwe" | "vulnatrix"> & ResponseCWE & ResponseOrigin<NonNullable<Template["vulnatrix"]>> & {
    readonly locales: ResponseList<string>;
    readonly translations: ResponseList<
      Omit<TemplateTranslation, "docs"> & { readonly docs: Readonly<Record<DocsKey, { readonly type: MarkdownNode["type"] }>> }
    >;
  },
): Template {
  const { vulnatrix, ...rest } = value;
  return {
    ...plainCWE(rest),
    ...plainOrigin<NonNullable<Template["vulnatrix"]>>(vulnatrix === undefined ? {} : { vulnatrix }),
    locales: responseArray(value.locales),
    translations: responseArray(value.translations).map((tr) => ({ ...tr, docs: responseDocs(tr.docs) })),
  };
}

/** Restores the array types of a Vulnatrix preview; only the static type changes. */
export function responseVulnatrixPreview(
  value: Omit<VulnatrixPreview, "items"> & { readonly items: ResponseList<{ readonly id: string }> },
): VulnatrixPreview {
  return value as unknown as VulnatrixPreview;
}

export const api = createClient<paths>({
  baseUrl: apiBaseUrl("internal"),
  fetch: sameOriginFetch,
});
