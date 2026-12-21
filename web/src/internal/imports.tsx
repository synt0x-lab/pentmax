// Tool imports: a Burp Suite, Nessus or Nmap
// file is read on the server into proposed findings and scope suggestions.
// The file itself is not kept; the proposals wait up to a day to be applied
// or discarded. Applying creates the chosen findings as drafts and adds the
// chosen hosts to the scope, all or nothing.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, primaryButton, secondaryButton } from "../shared/ui";
import { AcknowledgeForm } from "./acknowledge";
import { api, type ImportFinding, type ImportHost, type ImportSummary, type Severity } from "./api/client";
import { formatSize, problemOf, uploadTo } from "./files";
import { coverageInfo, findingReasonText, SeverityBadge, severities } from "./findings";
import { warningText } from "./lifecycle";

const keys = {
  list: (eid: string) => ["engagements", eid, "imports"] as const,
  one: (eid: string, iid: string) => ["engagements", eid, "imports", iid] as const,
};

const toolNames: Record<ImportSummary["tool"], string> = { burp: "Burp Suite", nessus: "Nessus", nmap: "Nmap" };

/** A preview with plain arrays (openapi-fetch's readonly response arrays repaired). */
interface Preview {
  readonly import: ImportSummary;
  readonly findings: readonly ImportFinding[];
  readonly hosts: readonly ImportHost[];
  readonly skippedAssets: number;
}

interface List<T> {
  readonly [index: number]: T;
  readonly length: number;
}

type ResponseFinding = Omit<ImportFinding, "assets"> & { readonly assets: List<ImportFinding["assets"][number]> };

interface PreviewResponse {
  readonly import: ImportSummary;
  readonly findings: List<ResponseFinding>;
  readonly hosts: List<ImportHost>;
  readonly skipped_assets: number;
}

function toPreview(data: PreviewResponse): Preview {
  return {
    import: data.import,
    findings: responseArray(data.findings).map((f) => ({ ...f, assets: responseArray(f.assets) })),
    hosts: responseArray(data.hosts),
    skippedAssets: data.skipped_assets,
  };
}

async function fetchImports(eid: string) {
  const { data, response } = await api.GET("/engagements/{id}/imports", { params: { path: { id: eid } } });
  if (data !== undefined) {
    return { items: responseArray(data.items), maxBytes: data.max_bytes };
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

async function fetchPreview(eid: string, iid: string): Promise<Preview> {
  const { data, response } = await api.GET("/engagements/{id}/imports/{importId}", {
    params: { path: { id: eid, importId: iid } },
  });
  if (data !== undefined) {
    return toPreview(data);
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

const importsUrl = (eid: string) => `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(eid)}/imports`;

const fileReasons: Partial<Record<string, string>> = {
  malformed: "is not well-formed XML, uses entities other than the five predefined ones, or is cut off",
  unknown_format: "is not a Burp Suite issue export, a Nessus (.nessus) file or Nmap XML output",
  unsupported_encoding: "uses a character encoding other than UTF-8, US-ASCII or ISO-8859-1",
  too_large: "is larger than the import limit",
  too_deep: "nests elements more than 64 levels deep",
  too_many_elements: "has more than 2,000,000 elements",
  too_many_attributes: "has an element with more than 64 attributes",
  token_too_large: "has a single text or tag larger than 8 MiB",
  record_too_large: "has a single issue, report item or host with more than 8 MiB of text",
  too_much_text: "yields more than 16 MiB of text",
  too_many_findings: "yields more than 2,000 findings",
  too_many_hosts: "names more than 5,000 hosts",
  empty: "contains nothing to import",
};

/** User-facing message for a refused import operation. */
export function importErrorMessage(p: Problem, maxBytes?: number): string {
  switch (p.code) {
    case "import_invalid": {
      const row = p.rows?.[0];
      const what = fileReasons[row?.reason ?? ""] ?? "cannot be read";
      const where = row !== undefined && row.row > 0 ? ` (line ${String(row.row)})` : "";
      return `The file ${what}${where}. Nothing was imported.`;
    }
    case "import_busy":
      return "Another import is being processed. Please try again in a few seconds.";
    case "too_many_records":
      return "The limit is reached: an engagement keeps at most 5 pending imports and 2,000 findings. Apply or discard pending imports first.";
    case "invalid_field":
      return selectionMessage(p.field ?? "", p.reason ?? "");
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or import no longer exists (imports expire after a day), or you are no longer on its team.";
    case 411:
    case 415:
      return "The browser sent the file in a way the server does not accept. Please try another browser.";
    case 413:
      return maxBytes === undefined ? "The file is larger than the import limit." : `The file is larger than the import limit of ${formatSize(maxBytes)}.`;
    default:
      return "The operation failed. Please try again later.";
  }
}

function selectionMessage(field: string, reason: string): string {
  if (field === "filename") {
    return "The file name is not allowed (it may be too long or contain control characters or slashes). Rename the file and try again.";
  }
  if (field === "reason") {
    return "Give a reason for continuing despite the warnings.";
  }
  if (field === "findings" && reason === "required") {
    return "Choose at least one finding or host.";
  }
  if (field === "hosts" && reason === "scope_full") {
    return "The scope would exceed 5,000 items.";
  }
  const m = /^(findings|hosts)\[(\d+)\]$/.exec(field);
  const what = m?.[1] === "hosts" ? "A chosen host" : "A chosen finding";
  switch (reason) {
    case "duplicate":
      return m?.[1] === "hosts" ? "A chosen host is already in the scope. Reload the import." : `${what} is chosen twice.`;
    case "not_importable":
      return `${what} cannot be imported.`;
    default:
      return `${what} no longer matches the import. Reload it.`;
  }
}

type Message = { ok: boolean; text: string } | null;

function Notice({ message }: { readonly message: Message }) {
  if (message === null) {
    return null;
  }
  return message.ok ? (
    <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
      {message.text}
    </p>
  ) : (
    <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
      {message.text}
    </p>
  );
}

export function ImportsSection({ engagementId }: { readonly engagementId: string }) {
  const queryClient = useQueryClient();
  const imports = useQuery({ queryKey: keys.list(engagementId), queryFn: () => fetchImports(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [uploading, setUploading] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const frozen = useFrozen();

  if (imports.isPending) {
    return <p className="text-ink-muted">Loading the imports…</p>;
  }
  if (imports.isError) {
    return <p role="alert">The imports could not be loaded. Please try again later.</p>;
  }
  const { items, maxBytes } = imports.data;

  async function upload(file: File) {
    setMessage(null);
    if (file.size > maxBytes) {
      setMessage({ ok: false, text: importErrorMessage({ status: 413, code: undefined, violations: [] }, maxBytes) });
      return;
    }
    setUploading(file.name);
    try {
      const response = await uploadTo(importsUrl(engagementId), file);
      if (response.ok) {
        const preview = toPreview((await response.json()) as PreviewResponse);
        queryClient.setQueryData(keys.one(engagementId, preview.import.id), preview);
        setOpen(preview.import.id);
      } else {
        setMessage({ ok: false, text: importErrorMessage(await problemOf(response), maxBytes) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setUploading(null);
      await queryClient.invalidateQueries({ queryKey: keys.list(engagementId), exact: true });
    }
  }

  return (
    <section className="space-y-3" aria-labelledby="imports-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="imports-heading" className="font-semibold">
          Tool imports
        </h3>
        {!frozen && (
        <label className={`${secondaryButton} cursor-pointer`}>
          {uploading === null ? "Import scan results" : `Reading ${uploading}…`}
          <input
            ref={inputRef}
            type="file"
            accept=".xml,.nessus"
            className="sr-only"
            disabled={uploading !== null}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (inputRef.current !== null) {
                inputRef.current.value = "";
              }
              if (file !== undefined) {
                void upload(file);
              }
            }}
          />
        </label>
        )}
      </div>
      <p className="text-xs text-ink-muted">
        Burp Suite issue exports (XML), Nessus files (.nessus) and Nmap XML, up to {formatSize(maxBytes)}. The file is not
        stored: its issues and hosts wait here for a day to be reviewed. Burp&apos;s requests and responses are not imported.
      </p>
      <Notice message={message} />

      {items.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line text-sm">
          {items.map((im) => (
            <li key={im.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
              <span>
                <span className="font-medium">{toolNames[im.tool]}</span> · <span className="break-all">{im.filename}</span>
                <span className="block text-xs text-ink-muted">
                  {String(im.finding_count)} findings, {String(im.host_count)} hosts · by {im.created_by.display_name} · expires{" "}
                  {new Date(im.expires_at).toLocaleString()}
                </span>
              </span>
              <button
                type="button"
                className={secondaryButton}
                aria-expanded={open === im.id}
                onClick={() => {
                  setMessage(null);
                  setOpen(open === im.id ? null : im.id);
                }}
              >
                {open === im.id ? "Close" : "Review"}
              </button>
            </li>
          ))}
        </ul>
      )}

      {open !== null && (
        <ImportReview
          key={open}
          engagementId={engagementId}
          importId={open}
          onDone={(m) => {
            setOpen(null);
            setMessage(m);
          }}
        />
      )}
    </section>
  );
}

function severityOf(s: string): Severity | undefined {
  return severities.find((x) => x.value === s)?.value;
}

/** Coverage counts of a proposal's assets, e.g. "2 in scope, 1 not in scope". */
function coverageSummary(f: ImportFinding): string {
  const counts = new Map<string, number>();
  for (const a of f.assets) {
    counts.set(a.coverage, (counts.get(a.coverage) ?? 0) + 1);
  }
  const parts = (["in_scope", "out_of_scope", "not_in_scope"] as const).flatMap((c) => {
    const n = counts.get(c);
    return n === undefined ? [] : [`${String(n)} ${coverageInfo[c].label.toLowerCase()}`];
  });
  if (f.extra_assets > 0) {
    parts.push(`${String(f.extra_assets)} more in the description`);
  }
  return parts.length === 0 ? "No assets" : parts.join(", ");
}

function ImportReview({
  engagementId,
  importId,
  onDone,
}: {
  readonly engagementId: string;
  readonly importId: string;
  readonly onDone: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  // A closed engagement takes nothing from an import; it may be discarded.
  const frozen = useFrozen();
  const preview = useQuery({ queryKey: keys.one(engagementId, importId), queryFn: () => fetchPreview(engagementId, importId) });
  const [chosen, setChosen] = useState<ReadonlySet<number> | null>(null);
  const [hosts, setHosts] = useState<ReadonlyMap<number, boolean>>(() => new Map());
  const [warnings, setWarnings] = useState<readonly string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>(null);

  if (preview.isPending) {
    return <p className="text-ink-muted">Loading the import…</p>;
  }
  if (preview.isError) {
    const status = preview.error instanceof ApiError ? preview.error.status : 0;
    return (
      <p role="alert">{importErrorMessage({ status, code: status === 503 ? "import_busy" : undefined, violations: [] })}</p>
    );
  }
  const p = preview.data;
  const selected = chosen ?? new Set(p.findings.flatMap((f, i) => (f.selected ? [i] : [])));

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
  }

  async function apply(acknowledge?: readonly string[], reason?: string) {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/engagements/{id}/imports/{importId}/apply", {
        params: { path: { id: engagementId, importId } },
        body: {
          findings: [...selected].sort((a, b) => a - b),
          hosts: [...hosts].map(([index, inScope]) => ({ index, in_scope: inScope })),
          ...(acknowledge === undefined || reason === undefined
            ? {}
            : { acknowledge: [...acknowledge] as ("asset.out_of_scope" | "asset.not_in_scope")[], reason }),
        },
      });
      if (data !== undefined) {
        await refresh();
        onDone({
          ok: true,
          text: `${String(data.finding_ids.length)} draft findings created, ${String(data.scope_items_added)} scope items added.`,
        });
        return;
      }
      const problem = toProblem(response, error);
      if (problem.code === "preconditions_unmet" && problem.warnings !== undefined) {
        setWarnings(problem.warnings);
        return;
      }
      setWarnings(null);
      setMessage({ ok: false, text: importErrorMessage(problem) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  async function discard() {
    setBusy(true);
    try {
      const { error, response } = await api.DELETE("/engagements/{id}/imports/{importId}", {
        params: { path: { id: engagementId, importId } },
      });
      await queryClient.invalidateQueries({ queryKey: keys.list(engagementId), exact: true });
      onDone(
        response.ok || response.status === 404
          ? { ok: true, text: "The import was discarded." }
          : { ok: false, text: importErrorMessage(toProblem(response, error)) },
      );
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  const nothing = selected.size === 0 && hosts.size === 0;

  return (
    <div className={`${cardClass} space-y-4`} role="region" aria-label={`Import ${p.import.filename}`}>
      <p className="text-sm">
        <span className="font-medium">{toolNames[p.import.tool]}</span> · <span className="break-all">{p.import.filename}</span>
      </p>
      <Notice message={message} />

      {p.hosts.length > 0 && (
        <fieldset className="space-y-2">
          <legend className="font-medium">Add hosts to the scope</legend>
          <p className="text-xs text-ink-muted">Hosts are not added unless you choose them. Hosts the scope already lists cannot be chosen.</p>
          <ul className="max-h-72 space-y-1 overflow-y-auto text-sm">
            {p.hosts.map((h, i) => {
              const choice = hosts.get(i);
              const label = `${h.value}${h.ports === "" ? "" : ` (ports ${h.ports})`}`;
              return (
                <li key={`${h.type}-${h.value}`} className="flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={h.exists || busy}
                      checked={choice !== undefined}
                      onChange={(e) => {
                        const next = new Map(hosts);
                        if (e.target.checked) {
                          next.set(i, true);
                        } else {
                          next.delete(i);
                        }
                        setHosts(next);
                      }}
                    />
                    <span className="break-all font-mono text-xs">{label}</span>
                  </label>
                  {h.exists ? (
                    <span className={`rounded px-2 py-0.5 text-xs ${coverageInfo[h.coverage].tone}`}>Listed: {coverageInfo[h.coverage].label.toLowerCase()}</span>
                  ) : (
                    choice !== undefined && (
                      <select
                        aria-label={`Scope of ${h.value}`}
                        className="rounded border border-line-strong px-1 py-0.5 text-xs"
                        value={choice ? "in" : "out"}
                        onChange={(e) => {
                          setHosts(new Map(hosts).set(i, e.target.value === "in"));
                        }}
                      >
                        <option value="in">In scope</option>
                        <option value="out">Out of scope</option>
                      </select>
                    )
                  )}
                </li>
              );
            })}
          </ul>
        </fieldset>
      )}

      {p.findings.length > 0 && (
        <fieldset className="space-y-2">
          <legend className="font-medium">Create findings</legend>
          <p className="text-xs text-ink-muted">
            Low and more severe issues are chosen by default; informational ones, tentative Burp issues and issues imported
            before are not. Findings are created as drafts. Coverage is shown against the scope as it is now.
            {p.skippedAssets > 0 && ` ${String(p.skippedAssets)} affected hosts are not valid scope targets and are named in the descriptions.`}
          </p>
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="min-w-full divide-y divide-line text-sm">
              <thead className="bg-surface-alt text-left text-ink-muted">
                <tr>
                  <th scope="col" className="px-3 py-2">
                    <span className="sr-only">Create</span>
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">Severity</th>
                  <th scope="col" className="px-3 py-2 font-medium">Title</th>
                  <th scope="col" className="px-3 py-2 font-medium">Assets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {p.findings.map((f, i) => {
                  const sev = severityOf(f.severity);
                  return (
                    <tr key={`${String(i)}-${f.title}`}>
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          aria-label={`Create ${f.title}`}
                          disabled={f.problem !== undefined || busy}
                          checked={selected.has(i)}
                          onChange={(e) => {
                            const next = new Set(selected);
                            if (e.target.checked) {
                              next.add(i);
                            } else {
                              next.delete(i);
                            }
                            setChosen(next);
                          }}
                        />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">{sev === undefined ? f.severity : <SeverityBadge severity={sev} />}</td>
                      <td className="px-3 py-2">
                        <span className="break-words">{f.title}</span>
                        {f.confidence !== undefined && <span className="ml-2 text-xs text-ink-muted">({f.confidence})</span>}
                        {f.existing && <span className="ml-2 rounded bg-slate-100 px-2 py-0.5 text-xs text-ink-soft">Imported before</span>}
                        {f.problem !== undefined && (
                          <span className="block text-xs text-red-800">Cannot be imported: {findingReasonText(f.problem.field, f.problem.reason)}</span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-xs text-ink-muted">{coverageSummary(f)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </fieldset>
      )}

      {warnings === null ? (
        <div className="flex flex-wrap gap-3">
          {!frozen && (
          <button
            type="button"
            className={primaryButton}
            disabled={busy || nothing}
            onClick={() => {
              void apply();
            }}
          >
            Apply: {String(selected.size)} findings, {String(hosts.size)} hosts
          </button>
          )}
          <button
            type="button"
            className={dangerButton}
            disabled={busy}
            onClick={() => {
              void discard();
            }}
          >
            Discard import
          </button>
        </div>
      ) : (
        <AcknowledgeForm
          label="Acknowledge scope warnings"
          intro="Affected assets of the chosen findings lie outside the scope (counting the hosts chosen above)."
          warnings={warnings}
          describe={warningText}
          busy={busy}
          onSubmit={(reason) => {
            void apply(warnings, reason);
          }}
          onCancel={() => {
            setWarnings(null);
          }}
        />
      )}
    </div>
  );
}
