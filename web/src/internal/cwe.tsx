// The CWE of a finding or a library template: one entry of the MITRE CWE
// List that Pentmax is pinned to. The server sends the whole list once; the
// picker filters it in the browser. Entries MITRE advises against are shown
// with the reason, not refused.
import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { inputClass, labelClass, secondaryButton } from "../shared/ui";
import { api, type CWE } from "./api/client";

export const cweLabel = (id: number) => `CWE-${String(id)}`;

const warningText: Record<CWE["warnings"][number], string> = {
  deprecated: "MITRE has deprecated this entry.",
  category: "This is a category that groups weaknesses, not a weakness.",
  view: "This is a view of the CWE List, not a weakness.",
  prohibited: "MITRE does not allow mapping a finding to this entry.",
  discouraged: "MITRE discourages mapping a finding to this entry. A more specific one is usually better.",
  unknown: "The CWE List of this Pentmax version does not have this number.",
};

/** What speaks against an entry, in words. */
export function cweWarnings(c: CWE): readonly string[] {
  // "Prohibited" only repeats what the first reason says.
  const reasons = c.warnings.length > 1 ? c.warnings.filter((w) => w !== "prohibited") : c.warnings;
  return reasons.map((w) => warningText[w]);
}

/** An entry of the list, with its other names (XSS for CWE-79). */
export type CWEEntry = CWE & { readonly terms: readonly string[] };

async function fetchCWE(): Promise<readonly CWEEntry[]> {
  const { data, response } = await api.GET("/cwe");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return responseArray(data.items).map((e) => ({
    id: e.id,
    name: e.name,
    terms: e.terms === undefined ? [] : responseArray(e.terms),
    warnings: responseArray(e.warnings),
  }));
}

/** The number for a table cell; the name is its tooltip. */
export function CWECell({ cwe }: { readonly cwe: CWE | undefined }) {
  if (cwe === undefined) {
    return <span className="text-ink-muted">–</span>;
  }
  const warnings = cweWarnings(cwe);
  return (
    <span className="whitespace-nowrap" title={[cwe.name, ...warnings].filter((s) => s !== "").join(" – ")}>
      {cweLabel(cwe.id)}
      {warnings.length > 0 && <span className="ml-1 text-xs text-ink-muted">(check)</span>}
    </span>
  );
}

/**
 * The entry with its warnings. A rationale stands next to them: it says why the
 * entry was chosen all the same, so that the warning does not read as an error.
 */
export function CWEView({ cwe, rationale }: { readonly cwe: CWE; readonly rationale?: string | undefined }) {
  return (
    <div className="space-y-1">
      <p className="text-sm">
        <span className="font-medium">{cweLabel(cwe.id)}</span>
        {cwe.name !== "" && ` ${cwe.name}`}
      </p>
      {cweWarnings(cwe).map((w) => (
        <p key={w} className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
          {w}
          {rationale !== undefined && rationale !== "" && (
            <span className="mt-1 block">
              <span className="font-medium">Chosen on purpose by Vulnatrix:</span> {rationale}
            </span>
          )}
        </p>
      ))}
    </div>
  );
}

const maxMatches = 20;

/** The number in "79" or "CWE-79". */
function cweNumber(query: string): number | undefined {
  const m = /^(?:cwe-?)?(\d{1,9})$/.exec(query);
  return m?.[1] === undefined ? undefined : Number(m[1]);
}

/** Matches of a number or of words in its names; entries without warnings first. */
export function matchCWE(all: readonly CWEEntry[], query: string): readonly CWEEntry[] {
  const q = query.trim().toLowerCase();
  if (q === "") {
    return [];
  }
  const n = cweNumber(q);
  if (n !== undefined) {
    const digits = String(n);
    return all
      .filter((e) => String(e.id).startsWith(digits))
      .sort((a, b) => Number(b.id === n) - Number(a.id === n) || a.id - b.id);
  }
  const words = q.split(/\s+/);
  return all
    .filter((e) => {
      const names = [e.name, ...e.terms].join("\n").toLowerCase();
      return words.every((w) => names.includes(w));
    })
    .sort((a, b) => Number(a.warnings.length > 0) - Number(b.warnings.length > 0) || a.id - b.id);
}

/**
 * The field of an editor. Text that was typed but not turned into a choice
 * keeps the form from being sent: it would be lost without a word.
 */
export function CWEField({ value, onChange }: { readonly value: CWE | undefined; readonly onChange: (c: CWE | undefined) => void }) {
  const [query, setQuery] = useState("");
  const list = useQuery({ queryKey: ["cwe"], queryFn: fetchCWE, staleTime: Infinity });
  const hintId = useId();
  const matches = matchCWE(list.data ?? [], query);
  const choose = ({ id, name, warnings }: CWEEntry) => {
    onChange({ id, name, warnings });
    setQuery("");
  };

  return (
    <fieldset className="space-y-2">
      <legend className={labelClass}>CWE</legend>
      {value !== undefined && (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <CWEView cwe={value} />
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              onChange(undefined);
            }}
          >
            Remove CWE
          </button>
        </div>
      )}
      <label className={`${labelClass} sm:max-w-md`}>
        Search the CWE List
        <input
          type="search"
          className={inputClass}
          autoComplete="off"
          maxLength={100}
          placeholder="79, XSS, path traversal…"
          aria-describedby={hintId}
          value={query}
          ref={(el) => {
            el?.setCustomValidity(query.trim() === "" ? "" : "Choose an entry from the list, or clear this field.");
          }}
          onChange={(e) => {
            setQuery(e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.key !== "Enter") {
              return;
            }
            // Enter takes the only or the exact match; it never sends the form.
            e.preventDefault();
            const first = matches[0];
            if (first !== undefined && (matches.length === 1 || first.id === cweNumber(query.trim().toLowerCase()))) {
              choose(first);
            }
          }}
        />
      </label>
      <p id={hintId} className="text-xs text-ink-muted">
        Optional. The weakness behind the finding, from the MITRE CWE List.
      </p>
      {query.trim() !== "" &&
        (list.isError ? (
          <p role="alert" className="text-sm text-red-800">
            The CWE List could not be loaded. Please try again later.
          </p>
        ) : list.isPending ? (
          <p className="text-sm text-ink-muted">Loading the CWE List…</p>
        ) : matches.length === 0 ? (
          <p className="text-sm text-ink-muted">No entry matches.</p>
        ) : (
          <>
            <ul aria-label="Matching CWE entries" className="max-h-64 divide-y divide-line overflow-y-auto rounded-md border border-line">
              {matches.slice(0, maxMatches).map((c) => (
                <li key={c.id}>
                  <button
                    type="button"
                    className="w-full px-3 py-2 text-left text-sm"
                    onClick={() => {
                      choose(c);
                    }}
                  >
                    <span className="font-medium">{cweLabel(c.id)}</span> {c.name}
                    {c.terms.length > 0 && <span className="block text-xs text-ink-muted">{c.terms.join(", ")}</span>}
                    {cweWarnings(c).map((w) => (
                      <span key={w} className="block text-xs text-amber-900">
                        {w}
                      </span>
                    ))}
                  </button>
                </li>
              ))}
            </ul>
            {matches.length > maxMatches && (
              <p className="text-xs text-ink-muted">
                {String(maxMatches)} of {String(matches.length)} matches are shown. Type more to narrow them down.
              </p>
            )}
          </>
        ))}
    </fieldset>
  );
}

/**
 * The part of a request that changes the CWE: empty when it is as before
 * (the server keeps it), 0 for none.
 */
export function cweRequest(before: CWE | undefined, now: CWE | undefined): { readonly cwe?: number } {
  return before?.id === now?.id ? {} : { cwe: now?.id ?? 0 };
}
