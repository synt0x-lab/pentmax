// Search: engagements, findings, library templates and
// clients the user may see, by words. The words are sent in a POST body and
// kept in the browser history's state, never in the URL, so they reach no
// access log, referrer or bookmark. Results come in a fixed order (by kind,
// then most recently changed first), not by relevance.
import { useQuery } from "@tanstack/react-query";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { useState, type ReactNode, type SyntheticEvent } from "react";
import { ApiError } from "../shared/api";
import { toProblem } from "../shared/problem";
import { cardClass, inputClass, primaryButton } from "../shared/ui";
import { api, type SearchKind, type SearchResult, type SearchResults } from "./api/client";
import { SeverityBadge } from "./findings";
import { StateBadge } from "./lifecycle";

declare module "@tanstack/react-router" {
  interface HistoryState {
    /** The words of the search page. */
    search?: string;
    /** The object a page opens with (a search result). */
    open?: string;
    /** The engagement tab it opens on. */
    tab?: string;
  }
}

const searchLimits = { min: 2, max: 200, terms: 10, perKind: 20 } as const;

const kindLabels: Record<SearchKind, string> = {
  engagement: "Engagements",
  finding: "Findings",
  template: "Library templates",
  client: "Clients",
};

const fieldLabels: Partial<Record<string, string>> = {
  description: "Description",
  impact: "Impact",
  recommendation: "Recommendation",
  references: "References",
};

/** Thrown for a refused query; carries the message to show. */
class QueryError extends Error {}

/** User-facing message for a refused search. */
export function searchErrorMessage(field: string | undefined, reason: string | undefined): string {
  if (field === "query") {
    switch (reason) {
      case "required":
        return `Enter at least ${String(searchLimits.min)} characters.`;
      case "too_long":
        return `The search is longer than ${String(searchLimits.max)} characters.`;
      case "too_many":
        return `Search for at most ${String(searchLimits.terms)} words or phrases.`;
      case undefined:
      default:
        return "The search contains characters that are not allowed.";
    }
  }
  return "The search is not valid.";
}

/** User-facing message for a search over the per-user limit. */
export function rateLimitedMessage(retryAfter: string | null): string {
  const seconds = Number(retryAfter);
  if (Number.isInteger(seconds) && seconds > 0) {
    return `Too many searches in a short time. Try again in ${String(seconds)} seconds.`;
  }
  return "Too many searches in a short time. Try again shortly.";
}

async function runSearch(query: string): Promise<SearchResults> {
  const { data, error, response } = await api.POST("/search", { body: { query } });
  if (data !== undefined) {
    return data as unknown as SearchResults;
  }
  const p = toProblem(response, error);
  if (p.code === "invalid_field") {
    throw new QueryError(searchErrorMessage(p.field, p.reason));
  }
  if (p.code === "rate_limited") {
    throw new QueryError(rateLimitedMessage(response.headers.get("Retry-After")));
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

/**
 * Splits text into plain parts and marked parts: a mark is a word of the
 * search at the start of a word of the text (the search matches prefixes),
 * ignoring case. Only text nodes are made, never HTML.
 */
export function highlight(text: string, words: readonly string[]): ReactNode[] {
  const lower = words.map((w) => w.toLowerCase()).filter((w) => w !== "");
  if (lower.length === 0) {
    return [text];
  }
  const out: ReactNode[] = [];
  const hay = text.toLowerCase();
  let plain = 0;
  let i = 0;
  while (i < text.length) {
    const atWordStart = i === 0 || !/[\p{L}\p{N}_]/u.test(text.charAt(i - 1));
    const w = atWordStart ? lower.find((x) => hay.startsWith(x, i)) : undefined;
    if (w === undefined) {
      i++;
      continue;
    }
    if (plain < i) {
      out.push(text.slice(plain, i));
    }
    out.push(
      <mark key={i} className="rounded bg-yellow-100 px-0.5 text-inherit">
        {text.slice(i, i + w.length)}
      </mark>,
    );
    i += w.length;
    plain = i;
  }
  if (plain < text.length) {
    out.push(text.slice(plain));
  }
  return out;
}

/** The search box of the header. */
export function SearchBox() {
  const navigate = useNavigate();
  const [text, setText] = useState("");

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const q = text.trim();
    if (q === "") {
      return;
    }
    setText("");
    void navigate({ to: "/search", state: { search: q } });
  }

  return (
    <form role="search" onSubmit={submit} className="mr-auto">
      <input
        type="search"
        aria-label="Search"
        placeholder="Search"
        value={text}
        maxLength={searchLimits.max}
        onChange={(e) => {
          setText(e.target.value);
        }}
        className="w-72 max-w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-ink-muted focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30"
      />
    </form>
  );
}

function ResultLink({ result }: { readonly result: SearchResult }) {
  const navigate = useNavigate();
  let target: { to: "/engagements" | "/library" | "/clients"; open: string; tab?: string };
  switch (result.kind) {
    case "engagement":
      target = { to: "/engagements", open: result.id };
      break;
    case "finding":
      target = { to: "/engagements", open: result.engagement_id ?? "", tab: "findings" };
      break;
    case "template":
      target = { to: "/library", open: result.id };
      break;
    case "client":
      target = { to: "/clients", open: result.id };
      break;
  }
  return (
    <button
      type="button"
      className="text-left font-medium text-ink underline"
      onClick={() => {
        void navigate({ to: target.to, state: target.tab === undefined ? { open: target.open } : { open: target.open, tab: target.tab } });
      }}
    >
      {result.title}
    </button>
  );
}

function ResultItem({ result, words }: { readonly result: SearchResult; readonly words: readonly string[] }) {
  return (
    <li className="space-y-1 border-b border-line py-2">
      <div className="flex flex-wrap items-center gap-2">
        <ResultLink result={result} />
        {result.severity !== undefined && <SeverityBadge severity={result.severity} />}
        {result.state !== undefined && <StateBadge state={result.state} />}
        {result.locale !== undefined && <span className="text-xs uppercase text-ink-muted">{result.locale}</span>}
      </div>
      <p className="text-xs text-ink-muted">
        {result.kind === "finding" && result.engagement_name !== undefined && <>In {result.engagement_name} · </>}
        {result.kind === "engagement" && result.client_name !== undefined && <>{result.client_name} · </>}
        Changed {new Date(result.updated_at).toLocaleDateString("en")}
      </p>
      <p className="text-sm text-ink-soft">{highlight(result.title, words)}</p>
      {result.excerpt !== "" && (
        <p className="text-sm text-ink-muted">
          {result.field !== undefined && (
            <span className="mr-1 font-medium text-ink-soft">{fieldLabels[result.field] ?? result.field}:</span>
          )}
          {highlight(result.excerpt, words)}
        </p>
      )}
    </li>
  );
}

export function SearchPage() {
  const navigate = useNavigate();
  const query = useLocation({ select: (l) => l.state.search }) ?? "";
  const [text, setText] = useState(query);
  const results = useQuery({
    queryKey: ["search", query],
    queryFn: () => runSearch(query),
    enabled: query !== "",
    retry: false,
    gcTime: 60_000,
  });

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const q = text.trim();
    if (q !== "") {
      void navigate({ to: "/search", state: { search: q } });
    }
  }

  return (
    <section className={`${cardClass} space-y-4`}>
      <h1 className="text-2xl font-semibold tracking-tight text-ink">Search</h1>
      <form role="search" className="flex gap-2" onSubmit={submit}>
        <input
          type="search"
          aria-label="Search words"
          className={`${inputClass} mt-0 flex-1`}
          value={text}
          maxLength={searchLimits.max}
          onChange={(e) => {
            setText(e.target.value);
          }}
        />
        <button type="submit" className={primaryButton}>
          Search
        </button>
      </form>
      <p className="text-xs text-ink-muted">
        Searches the names and descriptions of engagements, the texts of findings and library templates, and client
        names, within what you may see. Words match at their start; put a phrase in quotes. Words shorter than 3 characters
        and very common words are ignored.
      </p>
      {query === "" && <p className="text-ink-muted">Enter words to search for.</p>}
      {results.isFetching && <p className="text-ink-muted">Searching…</p>}
      {results.isError && (
        <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          {results.error instanceof QueryError ? results.error.message : "The search failed. Please try again later."}
        </p>
      )}
      {results.data !== undefined && <ResultList data={results.data} />}
    </section>
  );
}

function ResultList({ data }: { readonly data: SearchResults }) {
  const kinds = (Object.keys(kindLabels) as SearchKind[]).filter((k) => data.items.some((it) => it.kind === k));
  return (
    <div className="space-y-4">
      {data.ignored.length > 0 && (
        <p className="text-sm text-ink-muted">
          Ignored (too short or too common): {data.ignored.join(", ")}
          {data.words.length === 0 && ". Nothing was searched."}
        </p>
      )}
      {data.words.length > 0 && data.items.length === 0 && <p className="text-ink-muted">Nothing found.</p>}
      {kinds.map((k) => (
        <div key={k}>
          <h2 className="text-lg font-semibold">{kindLabels[k]}</h2>
          <ul>
            {data.items
              .filter((it) => it.kind === k)
              .map((it) => (
                <ResultItem key={`${it.kind}-${it.id}-${it.locale ?? ""}`} result={it} words={data.words} />
              ))}
          </ul>
          {data.more.includes(k) && (
            <p className="text-sm text-ink-muted">
              Only the {searchLimits.perKind} most recently changed are shown. Add words to narrow the search.
            </p>
          )}
        </div>
      ))}
    </div>
  );
}
