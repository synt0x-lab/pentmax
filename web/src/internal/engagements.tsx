// Engagements and their teams. Every internal user sees
// the engagements they are assigned to (admins: all); only admins create,
// change and delete engagements and manage teams. The server enforces both;
// canEdit only hides controls that would be refused. Changes of the
// engagement carry its version (If-Match); team changes are
// idempotent and need none.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { Notice } from "../shared/Shell";
import {
  cardClass,
  dangerButton,
  inputClass,
  labelClass,
  primaryButton,
  secondaryButton,
} from "../shared/ui";
import {
  api,
  type AdminUser,
  type ClientSummary,
  type Engagement,
  type EngagementState,
  type EngagementSummary,
  type EngagementUpdate,
  type SeverityCounts,
} from "./api/client";
import { ChecklistsSection } from "./checklists";
import { FilesSection } from "./files";
import { FindingsSection, findingsQuery } from "./findings";
import { FrozenContext, isFrozen } from "./frozen";
import { ImportsSection } from "./imports";
import { LifecycleBar, LifecycleSection, StateBadge } from "./lifecycle";
import { localeLabel, localeOptions, useReportLocales } from "./locales";
import { QuestionnairesSection } from "./questionnaires";
import { blobText, deletedText, purgedByText } from "./retention";
import { RetestsSection } from "./retests";
import { VaultSection } from "./vault";
import { ReportsSection } from "./reports";
import { RulesSection } from "./roe";
import { ScopeSection, scopeQuery } from "./scope";
import { TabPanel, Tabs, type Tab } from "./tabs";

const engagementsQueryKey = ["engagements"] as const;
const engagementQueryKey = (id: string) => ["engagements", id] as const;

/** Field limits of the API (api/internal.openapi.yaml). */
const limits = { name: 200, description: 10000 } as const;

const ifMatch = (version: number) => ({
  header: { "If-Match": `"${String(version)}"` },
});

function requestId(response: Response): string | undefined {
  return response.headers.get("X-Request-ID") ?? undefined;
}

/** The engagement list query, shared with the home page. */
export const engagementsQuery = () => ({ queryKey: engagementsQueryKey, queryFn: fetchEngagements });

async function fetchEngagements(): Promise<readonly EngagementSummary[]> {
  const { data, response } = await api.GET("/engagements");
  if (data !== undefined) {
    return responseArray(data.engagements);
  }
  throw new ApiError(response.status, requestId(response));
}

async function fetchEngagement(id: string): Promise<Engagement | null> {
  const { data, response } = await api.GET("/engagements/{id}", {
    params: { path: { id } },
  });
  if (data !== undefined) {
    return {
      ...data,
      team: responseArray(data.team),
      transitions: responseArray(data.transitions),
    };
  }
  if (response.status === 404) {
    return null;
  }
  throw new ApiError(response.status, requestId(response));
}

async function fetchClients(): Promise<readonly ClientSummary[]> {
  const { data, response } = await api.GET("/clients");
  if (data !== undefined) {
    return responseArray(data.clients);
  }
  throw new ApiError(response.status, requestId(response));
}

/** Active internal users: the only ones the server accepts in a team. */
async function fetchAssignableUsers(): Promise<readonly AdminUser[]> {
  const { data, response } = await api.GET("/users");
  if (data !== undefined) {
    return responseArray(data.users).filter(
      (u) => u.active && u.role !== "client",
    );
  }
  throw new ApiError(response.status, requestId(response));
}

const fieldNames: Partial<Record<string, string>> = {
  name: "name",
  description: "description",
  report_locale: "report language",
  client_id: "client",
};

/** User-facing message for a refused change of an engagement or its team. */
function engagementErrorMessage(p: Problem): string {
  switch (p.code) {
    case "version_mismatch":
      return "Someone else changed this engagement in the meantime. The current data was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "not_assignable":
      return "Only active admins and pentesters can be the owner or team members.";
    case "owner_assignment":
      return "The owner stays on the team. Choose another owner first.";
    case "engagement_not_draft":
      return "Only drafts can be deleted. Cancel the engagement instead; an admin can purge it later.";
    case "engagement_purged":
      return "The engagement is purged and cannot be changed.";
    case "report_locale_locked":
      return "The report language is fixed once a report version exists: every version of a report is in the same language.";
    case "invalid_field": {
      const name = p.field === undefined ? undefined : fieldNames[p.field];
      return name === undefined
        ? "Some of the entered values are not valid."
        : `The ${name} is missing or not valid.`;
    }
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement no longer exists.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

type Message = { ok: boolean; text: string } | null;

/** Runs a change; returns whether it succeeded. Messages go to the page. */
type Perform = (
  success: string,
  call: () => Promise<CallResult>,
) => Promise<boolean>;

function usePerform(setMessage: (m: Message) => void): Perform {
  const queryClient = useQueryClient();
  return async (success, call) => {
    setMessage(null);
    let result: CallResult;
    try {
      result = await call();
    } catch {
      setMessage({
        ok: false,
        text: "The server could not be reached. Please try again later.",
      });
      return false;
    }
    // Success or not, the shown data may be stale now (412, 404). Client
    // lists depend on engagements too (a pentester's visible clients).
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: engagementsQueryKey }),
      queryClient.invalidateQueries({ queryKey: ["clients"] }),
    ]);
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return true;
    }
    setMessage({
      ok: false,
      text: engagementErrorMessage(toProblem(result.response, result.error)),
    });
    return false;
  };
}

function formatTime(s: string): string {
  return new Date(s).toLocaleString();
}

function MessageLine({ message }: { readonly message: Message }) {
  if (message === null) {
    return null;
  }
  return message.ok ? (
    <p
      role="status"
      className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900"
    >
      {message.text}
    </p>
  ) : (
    <p
      role="alert"
      className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800"
    >
      {message.text}
    </p>
  );
}

/** canEdit shows the admin controls; the server refuses changes from others. */
type StateFilter = "all" | "progress" | "reporting" | "followup" | "closed";

const stateFilters: readonly { key: StateFilter; label: string }[] = [
  { key: "all", label: "All" },
  { key: "progress", label: "In progress" },
  { key: "reporting", label: "Reporting" },
  { key: "followup", label: "Remediation" },
  { key: "closed", label: "Closed" },
];

/** The filter chip an engagement's state belongs to. */
export function filterOf(state: EngagementState): Exclude<StateFilter, "all"> {
  switch (state) {
    case "draft":
    case "scoping":
    case "ready":
    case "testing":
      return "progress";
    case "reporting":
    case "delivered":
      return "reporting";
    case "remediation":
    case "retest":
      return "followup";
    case "closed":
    case "cancelled":
    case "purged":
      return "closed";
  }
}

const severityOrder = [
  { key: "critical", short: "C", tone: "bg-red-800 text-white" },
  { key: "high", short: "H", tone: "bg-orange-100 text-orange-900" },
  { key: "medium", short: "M", tone: "bg-amber-100 text-amber-900" },
  { key: "low", short: "L", tone: "bg-blue-100 text-blue-800" },
  { key: "info", short: "I", tone: "bg-slate-100 text-ink-soft" },
] as const;

/** The open findings by severity, as compact counts. */
export function OpenFindings({ counts }: { readonly counts: SeverityCounts | undefined }) {
  const shown = severityOrder.filter((s) => (counts?.[s.key] ?? 0) > 0);
  if (counts === undefined || shown.length === 0) {
    return <span className="text-ink-muted">None</span>;
  }
  const text = shown.map((s) => `${String(counts[s.key])} ${s.key}`).join(", ");
  return (
    <span className="flex flex-wrap gap-1" role="img" aria-label={text} title={text}>
      {shown.map((s) => (
        <span key={s.key} className={`rounded-md px-1.5 py-0.5 text-xs font-semibold tabular-nums ${s.tone}`}>
          {s.short}
          {counts[s.key]}
        </span>
      ))}
    </span>
  );
}

function EngagementList({
  engagements,
  onOpen,
}: {
  readonly engagements: readonly EngagementSummary[];
  readonly onOpen: (id: string) => void;
}) {
  const [filter, setFilter] = useState<StateFilter>("all");
  const [owner, setOwner] = useState("");
  const [text, setText] = useState("");
  const owners = [...new Map(engagements.map((g) => [g.owner.id, g.owner.display_name])).entries()].sort((a, b) =>
    a[1].localeCompare(b[1]),
  );
  const count = (f: StateFilter) => (f === "all" ? engagements.length : engagements.filter((g) => filterOf(g.state) === f).length);
  const needle = text.trim().toLocaleLowerCase();
  const shown = engagements.filter(
    (g) =>
      (filter === "all" || filterOf(g.state) === filter) &&
      (owner === "" || g.owner.id === owner) &&
      (needle === "" || g.name.toLocaleLowerCase().includes(needle) || g.client.name.toLocaleLowerCase().includes(needle)),
  );
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div role="group" aria-label="State" className="flex flex-wrap gap-2">
          {stateFilters.map((f) => {
            const pressed = f.key === filter;
            return (
              <button
                key={f.key}
                type="button"
                aria-pressed={pressed}
                className={`rounded-full border px-3 py-1.5 text-sm font-medium ${
                  pressed ? "border-accent bg-accent text-on-accent" : "border-line-strong bg-surface text-ink-soft hover:bg-surface-alt"
                }`}
                onClick={() => {
                  setFilter(f.key);
                }}
              >
                {f.label} <span className="opacity-80 tabular-nums">{count(f.key)}</span>
              </button>
            );
          })}
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-3">
          <input
            type="search"
            aria-label="Filter by name or client"
            placeholder="Filter by name or client"
            className="w-56 rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-ink-muted focus:border-accent focus:ring-2 focus:ring-accent/30 focus:outline-none"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
            }}
          />
          <label className="flex items-center gap-2 text-sm text-ink-muted">
            Owner
            <select
              className="rounded-md border border-line-strong bg-surface px-2.5 py-2 text-sm text-ink"
              value={owner}
              onChange={(e) => {
                setOwner(e.target.value);
              }}
            >
              <option value="">Anyone</option>
              {owners.map(([id, name]) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>
      <div className="overflow-x-auto rounded-lg border border-line bg-surface">
        <table className="min-w-full text-sm">
          <caption className="sr-only">Engagements</caption>
          <thead className="bg-surface-alt text-left text-ink-muted">
            <tr>
              <th scope="col" className="px-5 py-2.5 font-semibold">
                Engagement
              </th>
              <th scope="col" className="px-3 py-2.5 font-semibold">
                State
              </th>
              <th scope="col" className="px-3 py-2.5 font-semibold">
                Owner
              </th>
              <th scope="col" className="px-3 py-2.5 font-semibold">
                Open findings
              </th>
              <th scope="col" className="px-5 py-2.5 font-semibold">
                Last changed
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((g) => (
              <tr key={g.id} className="border-t border-line hover:bg-surface-alt">
                <td className="px-5 py-3">
                  <button
                    type="button"
                    className="text-left font-semibold text-ink hover:text-accent hover:underline"
                    aria-label={`Open ${g.name}`}
                    onClick={() => {
                      onOpen(g.id);
                    }}
                  >
                    {g.name}
                  </button>
                  <div className="text-xs text-ink-muted">{g.client.name}</div>
                </td>
                <td className="px-3 py-3">
                  <StateBadge state={g.state} />
                </td>
                <td className="px-3 py-3 text-ink-soft">{g.owner.display_name}</td>
                <td className="px-3 py-3">
                  <OpenFindings counts={g.open_findings} />
                </td>
                <td className="px-5 py-3 whitespace-nowrap text-ink-muted">{formatTime(g.updated_at)}</td>
              </tr>
            ))}
            {shown.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-6 text-center text-ink-muted">
                  No engagement matches the filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** The tabs of an engagement. */
export type EngagementTab = "overview" | "scope" | "rules" | "findings" | "checklists" | "report" | "retests" | "vault" | "files";

const engagementTabs: readonly Tab<EngagementTab>[] = [
  { key: "overview", label: "Overview" },
  { key: "scope", label: "Scope" },
  { key: "rules", label: "Rules of engagement" },
  { key: "findings", label: "Findings" },
  { key: "checklists", label: "Checklists" },
  { key: "report", label: "Report" },
  { key: "retests", label: "Retests" },
  { key: "vault", label: "Vault" },
  { key: "files", label: "Files" },
];

export function isEngagementTab(s: string | undefined): s is EngagementTab {
  return engagementTabs.some((t) => t.key === s);
}

export function EngagementsPage({
  canEdit,
  openId,
  openTab,
}: {
  readonly canEdit: boolean;
  readonly openId?: string | undefined;
  /** The tab an engagement opened with openId shows first. */
  readonly openTab?: EngagementTab | undefined;
}) {
  const engagements = useQuery({
    queryKey: engagementsQueryKey,
    queryFn: fetchEngagements,
  });
  const [selectedId, setSelectedId] = useState<string | null>(openId ?? null);
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<Message>(null);
  const perform = usePerform(setMessage);

  if (engagements.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (engagements.isError) {
    return (
      <Notice heading="Engagements">
        The engagement list could not be loaded. Please try again later.
      </Notice>
    );
  }

  // An open engagement takes the page; its back link returns to the list.
  if (selectedId !== null) {
    return (
      <div className="space-y-4">
        <MessageLine message={message} />
        <EngagementDetail
          key={selectedId}
          engagementId={selectedId}
          initialTab={selectedId === openId ? openTab : undefined}
          canEdit={canEdit}
          perform={perform}
          onClose={() => {
            setSelectedId(null);
          }}
        />
      </div>
    );
  }

  const active = engagements.data.filter((g) => filterOf(g.state) !== "closed").length;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-ink">Engagements</h1>
          <p className="text-sm text-ink-muted">
            {engagements.data.length === 1 ? "1 engagement" : `${String(engagements.data.length)} engagements`} · {active} active
          </p>
        </div>
        {canEdit && !creating && (
          <button
            type="button"
            className={primaryButton}
            onClick={() => {
              setCreating(true);
              setMessage(null);
            }}
          >
            New engagement
          </button>
        )}
      </div>

      <MessageLine message={message} />

      {canEdit && creating && (
        <section
          className={cardClass}
          aria-labelledby="create-engagement-heading"
        >
          <h2
            id="create-engagement-heading"
            className="mb-4 text-lg font-semibold"
          >
            New engagement
          </h2>
          <CreateEngagement
            perform={perform}
            onDone={(createdId) => {
              setCreating(false);
              if (createdId !== undefined) {
                setSelectedId(createdId);
              }
            }}
          />
        </section>
      )}

      {engagements.data.length === 0 ? (
        <p className="text-ink-muted">
          {canEdit
            ? "There are no engagements yet."
            : "You are not assigned to any engagement yet."}
        </p>
      ) : (
        <EngagementList
          engagements={engagements.data}
          onOpen={(id) => {
            setSelectedId(id);
            setMessage(null);
          }}
        />
      )}
    </div>
  );
}

function SelectField({
  label,
  value,
  onChange,
  options,
  placeholder,
  disabled = false,
}: {
  readonly label: string;
  readonly value: string;
  readonly onChange: (v: string) => void;
  readonly options: readonly { value: string; label: string }[];
  readonly placeholder?: string;
  readonly disabled?: boolean;
}) {
  return (
    <label className={labelClass}>
      {label}
      <select
        className={inputClass}
        required
        disabled={disabled}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      >
        {placeholder !== undefined && (
          <option value="" disabled>
            {placeholder}
          </option>
        )}
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function userOptions(
  users: readonly AdminUser[],
): { value: string; label: string }[] {
  return users.map((u) => ({
    value: u.id,
    label: `${u.display_name} (${u.email})`,
  }));
}

/** Name, description, language and owner: the fields of create and edit. */
function EngagementFields({
  value,
  onChange,
  users,
  ownerOnly = false,
}: {
  readonly value: EngagementUpdate;
  readonly onChange: (v: EngagementUpdate) => void;
  readonly users: readonly AdminUser[];
  /** A closed or cancelled engagement changes only its owner. */
  readonly ownerOnly?: boolean;
}) {
  // Configured on the server; a locale removed from the
  // configuration stays selectable for the engagement that has it.
  const { locales } = useReportLocales();
  return (
    <>
      <label className={labelClass}>
        Name
        <input
          className={inputClass}
          required
          maxLength={limits.name}
          autoComplete="off"
          disabled={ownerOnly}
          value={value.name}
          onChange={(e) => {
            onChange({ ...value, name: e.target.value });
          }}
        />
      </label>
      <SelectField
        label="Owner"
        value={value.owner_id}
        placeholder="Choose the owner"
        options={userOptions(users)}
        onChange={(owner_id) => {
          onChange({ ...value, owner_id });
        }}
      />
      <SelectField
        label="Report language"
        disabled={ownerOnly}
        value={value.report_locale ?? "en"}
        options={localeOptions(locales, value.report_locale)}
        onChange={(report_locale) => {
          onChange({ ...value, report_locale });
        }}
      />
      <label className={`${labelClass} sm:col-span-2`}>
        Description
        <textarea
          className={inputClass}
          rows={4}
          maxLength={limits.description}
          disabled={ownerOnly}
          value={value.description ?? ""}
          onChange={(e) => {
            onChange({ ...value, description: e.target.value });
          }}
        />
      </label>
    </>
  );
}

function CreateEngagement({
  perform,
  onDone,
}: {
  readonly perform: Perform;
  readonly onDone: (createdId?: string) => void;
}) {
  const clients = useQuery({ queryKey: ["clients"], queryFn: fetchClients });
  const users = useQuery({
    queryKey: ["users", "assignable"],
    queryFn: fetchAssignableUsers,
  });
  const [clientId, setClientId] = useState("");
  const [fields, setFields] = useState<EngagementUpdate>({
    name: "",
    description: "",
    report_locale: "en",
    owner_id: "",
  });
  const [pending, setPending] = useState(false);

  if (clients.isPending || users.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (clients.isError || users.isError) {
    return (
      <p role="alert">
        The clients or users could not be loaded. Please try again later.
      </p>
    );
  }
  if (clients.data.length === 0) {
    return (
      <div className="space-y-3 text-sm text-ink-muted">
        <p>Create a client first: every engagement belongs to a client.</p>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            onDone();
          }}
        >
          Cancel
        </button>
      </div>
    );
  }

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    let createdId: string | undefined;
    const ok = await perform(`${fields.name} was created.`, async () => {
      const r = await api.POST("/engagements", {
        body: { ...fields, client_id: clientId },
      });
      createdId = r.data?.id;
      return r;
    });
    setPending(false);
    if (ok) {
      onDone(createdId);
    }
  }

  return (
    <form
      className="grid gap-4 sm:grid-cols-2"
      aria-label="New engagement"
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <SelectField
        label="Client"
        value={clientId}
        placeholder="Choose the client"
        options={clients.data.map((c) => ({ value: c.id, label: c.name }))}
        onChange={setClientId}
      />
      <EngagementFields
        value={fields}
        onChange={setFields}
        users={users.data}
      />
      <p className="text-xs text-ink-muted sm:col-span-2">
        The client cannot be changed later. The owner is added to the team.
      </p>
      <div className="flex gap-3 sm:col-span-2">
        <button type="submit" disabled={pending} className={primaryButton}>
          Create engagement
        </button>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            onDone();
          }}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

function EditEngagement({
  engagement: g,
  perform,
}: {
  readonly engagement: Engagement;
  readonly perform: Perform;
}) {
  const users = useQuery({
    queryKey: ["users", "assignable"],
    queryFn: fetchAssignableUsers,
  });
  const initial: EngagementUpdate = {
    name: g.name,
    description: g.description,
    report_locale: g.report_locale,
    owner_id: g.owner.id,
  };
  const [fields, setFields] = useState<EngagementUpdate>(initial);
  const [pending, setPending] = useState(false);
  const unchanged =
    fields.name === initial.name &&
    fields.description === initial.description &&
    fields.report_locale === initial.report_locale &&
    fields.owner_id === initial.owner_id;

  if (users.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (users.isError) {
    return (
      <p role="alert">The users could not be loaded. Please try again later.</p>
    );
  }
  // The current owner stays selectable even when no longer assignable, so
  // that other fields can be saved; the server refuses a new invalid owner.
  const owners = users.data.some((u) => u.id === g.owner.id)
    ? users.data
    : [
        ...users.data,
        {
          id: g.owner.id,
          display_name: g.owner.display_name,
          email: "inactive",
          role: "pentester",
          active: false,
          has_password: false,
          password_change_required: false,
          mfa_enabled: false,
          failed_logins: 0,
          created_at: g.created_at,
        } satisfies AdminUser,
      ];

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await perform("The engagement was saved.", () =>
      api.PUT("/engagements/{id}", {
        params: { path: { id: g.id }, ...ifMatch(g.version) },
        body: fields,
      }),
    );
    setPending(false);
  }

  return (
    <form
      className="grid gap-4 sm:grid-cols-2"
      aria-label={`Edit ${g.name}`}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <EngagementFields value={fields} onChange={setFields} users={owners} ownerOnly={isFrozen(g.state)} />
      <div className="sm:col-span-2">
        <button
          type="submit"
          disabled={pending || unchanged}
          className={primaryButton}
        >
          Save engagement
        </button>
      </div>
    </form>
  );
}

function AddMember({
  engagement: g,
  perform,
}: {
  readonly engagement: Engagement;
  readonly perform: Perform;
}) {
  const users = useQuery({
    queryKey: ["users", "assignable"],
    queryFn: fetchAssignableUsers,
  });
  const [userId, setUserId] = useState("");
  if (users.isPending || users.isError) {
    return null;
  }
  const candidates = users.data.filter(
    (u) => !g.team.some((m) => m.user_id === u.id),
  );
  if (candidates.length === 0) {
    return (
      <p className="text-sm text-ink-muted">
        Every active admin and pentester is on the team.
      </p>
    );
  }
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      aria-label="Add team member"
      onSubmit={(e) => {
        e.preventDefault();
        void perform("The team member was added.", () =>
          api.PUT("/engagements/{id}/assignments/{userId}", {
            params: { path: { id: g.id, userId } },
          }),
        ).then((ok) => {
          if (ok) {
            setUserId("");
          }
        });
      }}
    >
      <SelectField
        label="Add team member"
        value={userId}
        placeholder="Choose a user"
        options={userOptions(candidates)}
        onChange={setUserId}
      />
      <button
        type="submit"
        className={secondaryButton}
        disabled={userId === ""}
      >
        Add
      </button>
    </form>
  );
}

/** A delete button that asks for confirmation in place. */
function ConfirmButton({
  label,
  question,
  confirmLabel,
  onConfirm,
}: {
  readonly label: string;
  readonly question: string;
  readonly confirmLabel: string;
  readonly onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button
        type="button"
        className={dangerButton}
        onClick={() => {
          setAsking(true);
        }}
      >
        {label}
      </button>
    );
  }
  return (
    <span
      role="group"
      aria-label={question}
      className="inline-flex flex-wrap items-center gap-2 text-sm"
    >
      <span className="text-red-800">{question}</span>
      <button
        type="button"
        className={dangerButton}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
      </button>
      <button
        type="button"
        className={secondaryButton}
        onClick={() => {
          setAsking(false);
        }}
      >
        Keep
      </button>
    </span>
  );
}

interface EngagementDetailProps {
  readonly engagementId: string;
  readonly initialTab?: EngagementTab | undefined;
  readonly canEdit: boolean;
  readonly perform: Perform;
  readonly onClose: () => void;
}

function EngagementDetail({
  engagementId,
  initialTab,
  canEdit,
  perform,
  onClose,
}: EngagementDetailProps) {
  const engagement = useQuery({
    queryKey: engagementQueryKey(engagementId),
    queryFn: () => fetchEngagement(engagementId),
  });
  const [tab, setTab] = useState<EngagementTab>(initialTab ?? "overview");

  if (engagement.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (engagement.isError) {
    return (
      <Notice heading="Engagement">
        The engagement could not be loaded. Please try again later.
      </Notice>
    );
  }
  if (engagement.data === null) {
    return null; // deleted or unassigned; the list no longer shows it
  }
  const g = engagement.data;
  const locale = localeLabel(g.report_locale);

  if (g.purged !== undefined) {
    // A tombstone: only admins see it, and nothing of it remains
    // to work on.
    return (
      <section
        className={`${cardClass} space-y-3`}
        aria-labelledby="engagement-detail-heading"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <h2
              id="engagement-detail-heading"
              className="text-lg font-semibold"
            >
              {g.name}
            </h2>
            <StateBadge state={g.state} />
          </div>
          <button type="button" className={secondaryButton} onClick={onClose}>
            Close
          </button>
        </div>
        <p className="text-sm text-ink-muted">
          {g.client.name} · owner {g.owner.display_name}
        </p>
        <p className="text-sm text-ink-soft">
          Purged {g.purged.mode === "retention" ? "" : "by "}
          {purgedByText(g.purged)} on {formatTime(g.purged.at)}.
          Its scope, findings, files, reports, rules of engagement, timeline and team were deleted.
        </p>
        <p className="text-xs text-ink-muted">
          {deletedText(g.purged.report)} {blobText(g.purged.report)}
        </p>
      </section>
    );
  }

  // A boolean, not a call, as the context value (a tombstone returned above).
  const frozen = g.state === "closed" || g.state === "cancelled";
  return (
    <FrozenContext value={frozen}>
      <section className="space-y-6" aria-labelledby="engagement-detail-heading">
        <div className="space-y-4">
          <button type="button" className="text-sm font-medium text-accent hover:text-accent-hover" onClick={onClose}>
            ← Back to engagements
          </button>
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-3">
                <h2 id="engagement-detail-heading" className="text-2xl font-semibold tracking-tight text-ink">
                  {g.name}
                </h2>
                <StateBadge state={g.state} />
              </div>
              <p className="text-sm text-ink-muted">
                {g.client.name} · owner {g.owner.display_name} · report in {locale}
              </p>
              <p className="text-xs text-ink-muted">
                Created {formatTime(g.created_at)} · last changed {formatTime(g.updated_at)}
              </p>
            </div>
          </div>
          <LifecycleBar state={g.state} />
        </div>

        {frozen && (
          <p role="note" className="rounded-md border border-line-strong bg-surface-alt px-4 py-3 text-sm text-ink-soft">
            This engagement is {g.state === "closed" ? "closed" : "cancelled"}: its content is read-only.
            Downloads, the withdrawal of a published report, the owner, the team and the purge stay available.
          </p>
        )}

        <div>
          <EngagementTabs engagementId={g.id} current={tab} onChange={setTab} />
          <TabPanel prefix="engagement" tab={tab}>
            {tab === "overview" && (
              <>
                {/* Admins and the team move the engagement; admins purge it. */}
                <div className={cardClass}>
                  <LifecycleSection engagement={g} canPurge={canEdit} />
                </div>
                <div className={`${cardClass} space-y-6`}>
                  {canEdit ? (
                    // Keyed by version: after a save or a reload the form shows the stored data.
                    <EditEngagement key={g.version} engagement={g} perform={perform} />
                  ) : g.description !== "" ? (
                    <p className="whitespace-pre-line text-sm text-ink-soft">{g.description}</p>
                  ) : (
                    <p className="text-sm text-ink-muted">No description.</p>
                  )}
                </div>
                <TeamCard engagement={g} canEdit={canEdit} perform={perform} />
                {/* Admins and the team send scoping questionnaires. */}
                <QuestionnairesSection engagementId={g.id} engagementState={g.state} />
                {/* Only drafts are deleted; later states are cancelled and purged. */}
                {canEdit && g.state === "draft" && (
                  <div className="border-t border-line pt-4">
                    <ConfirmButton
                      label="Delete engagement"
                      question={`Delete ${g.name} and its team assignments?`}
                      confirmLabel="Yes, delete"
                      onConfirm={() => {
                        void perform(`${g.name} was deleted.`, () =>
                          api.DELETE("/engagements/{id}", {
                            params: { path: { id: g.id }, ...ifMatch(g.version) },
                          }),
                        ).then((ok) => {
                          if (ok) {
                            onClose();
                          }
                        });
                      }}
                    />
                  </div>
                )}
              </>
            )}
            {/* Admins and the team may change the scope. */}
            {tab === "scope" && <ScopeSection engagementId={g.id} />}
            {/* Admins and the team record the rules of engagement. */}
            {tab === "rules" && <RulesSection engagementId={g.id} />}
            {tab === "findings" && (
              <>
                {/* Admins and the team record findings and import scanner output. */}
                <FindingsSection engagementId={g.id} reportLocale={g.report_locale} />
                <ImportsSection engagementId={g.id} />
              </>
            )}
            {/* Admins and the team work through methodology checklists. */}
            {tab === "checklists" && <ChecklistsSection engagementId={g.id} />}
            {/* Admins and the team write the summary and make report versions. */}
            {tab === "report" && <ReportsSection engagementId={g.id} reportLocale={g.report_locale} engagementState={g.state} />}
            {/* Admins and the team run retest rounds. */}
            {tab === "retests" && <RetestsSection engagementId={g.id} engagementState={g.state} />}
            {/* Admins and the team keep the test credentials. */}
            {tab === "vault" && <VaultSection engagementId={g.id} engagementState={g.state} />}
            {/* Admins and the team may manage the files. */}
            {tab === "files" && <FilesSection engagementId={g.id} />}
          </TabPanel>
        </div>
      </section>
    </FrozenContext>
  );
}

/** The tab list, with the number of scope items and findings once loaded. */
function EngagementTabs({
  engagementId,
  current,
  onChange,
}: {
  readonly engagementId: string;
  readonly current: EngagementTab;
  readonly onChange: (tab: EngagementTab) => void;
}) {
  const scope = useQuery(scopeQuery(engagementId));
  const findings = useQuery(findingsQuery(engagementId));
  const counts: Partial<Record<EngagementTab, number | undefined>> = {
    scope: scope.data?.items.length,
    findings: findings.data?.items.length,
  };
  const tabs = engagementTabs.map((t) => {
    const n = counts[t.key];
    return n === undefined ? t : { key: t.key, label: t.label, count: n };
  });
  return <Tabs label="Engagement sections" prefix="engagement" tabs={tabs} current={current} onChange={onChange} />;
}

function TeamCard({
  engagement: g,
  canEdit,
  perform,
}: {
  readonly engagement: Engagement;
  readonly canEdit: boolean;
  readonly perform: Perform;
}) {
  return (
    <section className={`${cardClass} space-y-3`} aria-labelledby="team-heading">
      <h3 id="team-heading" className="font-semibold text-ink">
        Team
      </h3>
      <ul className="divide-y divide-line rounded-md border border-line">
        {g.team.map((m) => (
          <li key={m.user_id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2 text-sm">
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-ink">{m.display_name}</span>
              <span className="text-ink-muted">
                {m.email} · {m.role === "admin" ? "Admin" : "Pentester"}
              </span>
              {m.user_id === g.owner.id && (
                <span className="rounded-full bg-accent-soft px-2 py-0.5 text-xs font-semibold text-accent-soft-ink">Owner</span>
              )}
              {!m.active && (
                <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-semibold text-amber-900">Deactivated</span>
              )}
            </span>
            {canEdit && m.user_id !== g.owner.id && (
              <ConfirmButton
                label="Remove"
                question={`Remove ${m.display_name} from the team?`}
                confirmLabel="Yes, remove"
                onConfirm={() => {
                  void perform(`${m.display_name} was removed from the team.`, () =>
                    api.DELETE("/engagements/{id}/assignments/{userId}", {
                      params: { path: { id: g.id, userId: m.user_id } },
                    }),
                  );
                }}
              />
            )}
          </li>
        ))}
      </ul>
      {canEdit && <AddMember engagement={g} perform={perform} />}
    </section>
  );
}
