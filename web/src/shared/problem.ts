// RFC 9457 problem details as the UI needs them, and the user-facing
// messages for password-related problems. Shared by both applications:
// only generic code, no API-surface types.

export interface Problem {
  readonly status: number;
  /** Stable machine-readable reason (e.g. "reauthentication_required"). */
  readonly code: string | undefined;
  readonly violations: readonly string[];
  /** The request field the problem is about (e.g. "email"), if any. */
  readonly field?: string | undefined;
  /** Why the field is invalid, where the API distinguishes it. */
  readonly reason?: string | undefined;
  /** Invalid lines of an import (code "invalid_rows"). */
  readonly rows?: readonly ProblemRow[];
  /** Invalid answers of a questionnaire (code "invalid_answers"). */
  readonly fields?: readonly ProblemField[];
  /** Warning codes that need acknowledgement (code "preconditions_unmet"). */
  readonly warnings?: readonly string[];
  /** Storage numbers of a refused upload (code "quota_exceeded"). */
  readonly quota?: { readonly used: number; readonly needed: number; readonly quota: number } | undefined;
  /** Why an uploaded report template was refused (code "template_invalid"). */
  readonly problems?: readonly FileProblem[];
  /** The version an upload duplicates (code "template_duplicate"). */
  readonly number?: number | undefined;
  /** Renderer messages of a template that does not render (code "render_failed"). */
  readonly diagnostics?: string | undefined;
}

/** A problem in a file of an uploaded package; line 0 is the whole file. */
interface FileProblem {
  readonly file: string;
  readonly line: number;
  readonly message: string;
}

function toFileProblems(v: unknown): FileProblem[] {
  if (!Array.isArray(v)) {
    return [];
  }
  return v.flatMap((x: unknown) => {
    const o = typeof x === "object" && x !== null ? (x as Record<string, unknown>) : {};
    const message = o["message"];
    const file = o["file"];
    const line = o["line"];
    return typeof message === "string"
      ? [{ message, file: typeof file === "string" ? file : "", line: typeof line === "number" ? line : 0 }]
      : [];
  });
}

function toQuota(o: Record<string, unknown>): Problem["quota"] {
  const used = o["used_bytes"];
  const needed = o["needed_bytes"];
  const quota = o["quota_bytes"];
  return typeof used === "number" && typeof needed === "number" && typeof quota === "number" ? { used, needed, quota } : undefined;
}

/** An invalid line of an import: line 1 is the header, 0 the whole file. */
export interface ProblemRow {
  readonly row: number;
  readonly field: string;
  readonly reason: string;
}

/** An invalid answer of a questionnaire: a question name, or "answers". */
interface ProblemField {
  readonly field: string;
  readonly reason: string;
}

function toFields(v: unknown): ProblemField[] {
  if (!Array.isArray(v)) {
    return [];
  }
  return v.flatMap((x: unknown) => {
    const o = typeof x === "object" && x !== null ? (x as Record<string, unknown>) : {};
    const field = o["field"];
    const reason = o["reason"];
    return typeof field === "string" && typeof reason === "string" ? [{ field, reason }] : [];
  });
}

function toRows(v: unknown): ProblemRow[] {
  if (!Array.isArray(v)) {
    return [];
  }
  return v.flatMap((x: unknown) => {
    const o = typeof x === "object" && x !== null ? (x as Record<string, unknown>) : {};
    const row = o["row"];
    const field = o["field"];
    const reason = o["reason"];
    return typeof row === "number" && typeof field === "string" && typeof reason === "string"
      ? [{ row, field, reason }]
      : [];
  });
}

/** Extracts the fields the UI reacts to from an error response body. */
export function toProblem(response: Response, body: unknown): Problem {
  const o = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
  const violations = Array.isArray(o["violations"])
    ? o["violations"].filter((v): v is string => typeof v === "string")
    : [];
  return {
    status: response.status,
    code: typeof o["code"] === "string" ? o["code"] : undefined,
    violations,
    field: typeof o["field"] === "string" ? o["field"] : undefined,
    reason: typeof o["reason"] === "string" ? o["reason"] : undefined,
    rows: toRows(o["rows"]),
    fields: toFields(o["fields"]),
    warnings: Array.isArray(o["warnings"]) ? o["warnings"].filter((v): v is string => typeof v === "string") : [],
    quota: toQuota(o),
    problems: toFileProblems(o["problems"]),
    number: typeof o["number"] === "number" ? o["number"] : undefined,
    diagnostics: typeof o["diagnostics"] === "string" ? o["diagnostics"] : undefined,
  };
}

/** Minimum password length of the policy; shown as a hint. */
export const minPasswordLength = 12;

const violationText: Record<string, string> = {
  too_short: `is shorter than ${String(minPasswordLength)} characters`,
  too_long: "is longer than 128 characters",
  invalid_character: "contains characters that are not allowed",
  common: "is too common and easy to guess",
  contains_context: "is based on the e-mail address or name",
  repetitive: "is too repetitive",
};

function joinParts(parts: readonly string[]): string {
  if (parts.length <= 1) {
    return parts.join("");
  }
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1] ?? ""}`;
}

/** Message for a rejected new password, or null if p is not about that. */
export function newPasswordMessage(p: Problem, subject = "The new password"): string | null {
  if (p.code === "password_policy") {
    const parts = [...new Set(p.violations.map((v) => violationText[v] ?? "does not meet the password policy"))];
    return `${subject} ${parts.length === 0 ? "does not meet the password policy" : joinParts(parts)}.`;
  }
  if (p.code === "same_password") {
    return "The new password must differ from the current one.";
  }
  return null;
}

/** Message for a rejected confirmation of the user's own password. */
function ownPasswordMessage(p: Problem): string {
  if (p.status === 403 && p.code === "invalid_password") {
    return "The current password is incorrect.";
  }
  if (p.status === 429) {
    return p.code === "account_locked"
      ? "Too many failed attempts. Your account is locked for a few minutes."
      : "Too many attempts. Please wait a few minutes and try again.";
  }
  if (p.status === 401) {
    return "Your session has ended. Please sign in again.";
  }
  return "Something went wrong. Please try again later.";
}

/** Message for a failed change of the user's own password. */
export function passwordChangeMessage(p: Problem): string {
  return newPasswordMessage(p) ?? ownPasswordMessage(p);
}
