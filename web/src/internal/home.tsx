// The home page: the engagements in progress and their open findings at a
// glance, from the engagement list (scoped like it).
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { cardClass } from "../shared/ui";
import type { EngagementSummary } from "./api/client";
import { engagementsQuery, filterOf, OpenFindings } from "./engagements";
import { StateBadge } from "./lifecycle";

function Stat({ label, value, note }: { readonly label: string; readonly value: number; readonly note?: string }) {
  return (
    <div className={cardClass}>
      <dt className="text-sm font-medium text-ink-muted">{label}</dt>
      <dd className="mt-1 text-3xl font-semibold tracking-tight text-ink tabular-nums">{value}</dd>
      {note !== undefined && <dd className="mt-1 text-xs text-ink-muted">{note}</dd>}
    </div>
  );
}

const sum = (list: readonly EngagementSummary[], pick: (g: EngagementSummary) => number) =>
  list.reduce((n, g) => n + pick(g), 0);

export function HomePage({ name }: { readonly name: string }) {
  const list = useQuery(engagementsQuery());
  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">Welcome, {name}</h1>
        <p className="text-sm text-ink-muted">Your engagements in progress and what is still open.</p>
      </div>
      {list.isPending ? (
        <p className="text-ink-muted">Loading…</p>
      ) : list.isError ? (
        <p role="alert" className="text-ink-muted">
          The engagements could not be loaded. Please try again later.
        </p>
      ) : (
        <Overview list={list.data} />
      )}
    </div>
  );
}

function Overview({ list }: { readonly list: readonly EngagementSummary[] }) {
  const navigate = useNavigate();
  const active = list.filter((g) => filterOf(g.state) !== "closed");
  const open = (g: EngagementSummary) => {
    const c = g.open_findings;
    return c === undefined ? 0 : c.critical + c.high + c.medium + c.low + c.info;
  };
  const severe = sum(active, (g) => (g.open_findings?.critical ?? 0) + (g.open_findings?.high ?? 0));
  const recent = [...active].sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, 8);
  return (
    <>
      <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Active engagements" value={active.length} note={`of ${String(list.length)} in all`} />
        <Stat label="In testing" value={active.filter((g) => g.state === "testing" || g.state === "retest").length} />
        <Stat label="Open findings" value={sum(active, open)} note="in active engagements" />
        <Stat label="Critical and high" value={severe} note="open, in active engagements" />
      </dl>
      <section className="space-y-3" aria-labelledby="recent-heading">
        <div className="flex items-baseline justify-between gap-4">
          <h2 id="recent-heading" className="text-lg font-semibold text-ink">
            Recently changed
          </h2>
          <Link to="/engagements" className="text-sm font-medium text-accent hover:text-accent-hover">
            Full list →
          </Link>
        </div>
        {recent.length === 0 ? (
          <p className="text-sm text-ink-muted">No engagement is in progress.</p>
        ) : (
          <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
            {recent.map((g) => (
              <li key={g.id} className="flex flex-wrap items-center gap-x-6 gap-y-2 px-5 py-3">
                <div className="min-w-48 flex-1">
                  <button
                    type="button"
                    className="text-left font-semibold text-ink hover:text-accent hover:underline"
                    onClick={() => {
                      void navigate({ to: "/engagements", state: { open: g.id } });
                    }}
                  >
                    {g.name}
                  </button>
                  <div className="text-xs text-ink-muted">{g.client.name}</div>
                </div>
                <StateBadge state={g.state} />
                <div className="w-44">
                  <OpenFindings counts={g.open_findings} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
