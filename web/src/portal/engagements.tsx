// The engagements of the client's own organization: a
// minimal read-only view, the questionnaires to answer, the
// credentials for the testers, the published reports and the
// remediation of their findings and their retests. The
// server scopes every request to the portal user's client; drafts are not
// shown.
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ApiError, responseArray } from "../shared/api";
import { Notice } from "../shared/Shell";
import { cardClass } from "../shared/ui";
import { api, type PortalEngagement } from "./api/client";
import { PortalFindings } from "./findings";
import { QuestionnaireList } from "./questionnaires";
import { PortalReports } from "./reports";
import { PortalRetests } from "./retests";
import { PortalVault } from "./vault";

const stateLabels: Record<PortalEngagement["state"], string> = {
  scoping: "Scoping",
  ready: "Ready to start",
  testing: "Testing",
  reporting: "Reporting",
  delivered: "Report delivered",
  remediation: "Remediation",
  retest: "Retest",
  closed: "Closed",
  cancelled: "Cancelled",
};

function stateLabel(s: PortalEngagement["state"]): string {
  return stateLabels[s];
}

// The internal application's colours: work in the accent, waiting in amber,
// delivered in green.
const stateTones: Record<PortalEngagement["state"], string> = {
  scoping: "bg-accent-soft text-accent-soft-ink",
  ready: "bg-accent-soft text-accent-soft-ink",
  testing: "bg-accent-soft text-accent-soft-ink",
  reporting: "bg-amber-100 text-amber-900",
  delivered: "bg-green-100 text-green-900",
  remediation: "bg-amber-100 text-amber-900",
  retest: "bg-amber-100 text-amber-900",
  closed: "bg-slate-200 text-slate-800",
  cancelled: "bg-slate-200 text-slate-800",
};

function StatePill({ state }: { readonly state: PortalEngagement["state"] }) {
  return (
    <span className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${stateTones[state]}`}>
      {stateLabel(state)}
    </span>
  );
}

function since(at: string | undefined): string {
  return at === undefined ? "" : ` since ${new Date(at).toLocaleDateString()}`;
}

async function fetchEngagements(): Promise<readonly PortalEngagement[]> {
  const { data, response } = await api.GET("/engagements");
  if (data !== undefined) {
    return responseArray(data.engagements);
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

async function fetchEngagement(id: string): Promise<PortalEngagement | null> {
  const { data, response } = await api.GET("/engagements/{engagementId}", {
    params: { path: { engagementId: id } },
  });
  if (data !== undefined) {
    return data;
  }
  if (response.status === 404 || response.status === 400) {
    return null;
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

export function EngagementList() {
  const list = useQuery({ queryKey: ["portal-engagements"], queryFn: fetchEngagements });
  if (list.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (list.isError) {
    return <Notice heading="Engagements">The engagements could not be loaded. Please try again later.</Notice>;
  }
  return (
    <section className="space-y-4" aria-labelledby="engagements-heading">
      <h2 id="engagements-heading" className="text-2xl font-semibold tracking-tight text-ink">
        Engagements
      </h2>
      {list.data.length === 0 ? (
        <p className="text-ink-muted">There are no engagements for your organization yet.</p>
      ) : (
        <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
          {list.data.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-4 hover:bg-surface-alt">
              <Link
                to="/engagements/$engagementId"
                params={{ engagementId: e.id }}
                className="font-semibold text-ink hover:text-accent hover:underline"
              >
                {e.name}
              </Link>
              <span className="flex items-center gap-2 text-sm text-ink-muted">
                <StatePill state={e.state} />
                {since(e.state_changed_at)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function EngagementDetail({ engagementId }: { readonly engagementId: string }) {
  const engagement = useQuery({
    queryKey: ["portal-engagements", engagementId],
    queryFn: () => fetchEngagement(engagementId),
  });
  if (engagement.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (engagement.isError) {
    return <Notice heading="Engagement">The engagement could not be loaded. Please try again later.</Notice>;
  }
  if (engagement.data === null) {
    return <Notice heading="Engagement">This engagement does not exist.</Notice>;
  }
  const e = engagement.data;
  return (
    <section className="space-y-6" aria-labelledby="engagement-heading">
      <div className="space-y-2">
        <Link to="/" className="text-sm font-medium text-accent hover:text-accent-hover">
          ← All engagements
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <h1 id="engagement-heading" className="text-2xl font-semibold tracking-tight text-ink">
            {e.name}
          </h1>
          <StatePill state={e.state} />
        </div>
        {e.state_changed_at !== undefined && (
          <p className="text-sm text-ink-muted">{stateLabel(e.state)}{since(e.state_changed_at)}</p>
        )}
      </div>
      {/* The reports and the findings to fix first; what the client provides and the retests beside them. */}
      <div className="grid items-start gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <div className={cardClass}>
            <PortalReports engagementId={e.id} />
          </div>
          <div className={cardClass}>
            <PortalFindings engagementId={e.id} />
          </div>
        </div>
        <div className="space-y-6">
          <div className={cardClass}>
            <PortalRetests engagementId={e.id} engagementState={e.state} />
          </div>
          <div className={`${cardClass} empty:hidden`}>
            <QuestionnaireList engagementId={e.id} />
          </div>
          <div className={cardClass}>
            <PortalVault engagementId={e.id} engagementState={e.state} />
          </div>
        </div>
      </div>
    </section>
  );
}
