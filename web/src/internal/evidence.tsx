// Evidence of a finding: screenshots and other files kept
// as uploaded, with a re-encoded preview for images. Pieces are numbered per
// finding and referenced from the finding's Markdown as ![alt](evidence:N).
// Uploads count against the engagement's storage quota.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { dangerButton, inputClass, secondaryButton } from "../shared/ui";
import { api, type Evidence } from "./api/client";
import { fileErrorMessage, formatSize, problemOf, StorageLine, storageQueryKey, uploadTo } from "./files";
import { EvidenceContext, type EvidenceImage } from "./markdown";

/** Field limits of the API (api/internal.openapi.yaml). */
const evidenceLimits = { caption: 500, items: 100 } as const;

const evidenceKey = (eid: string, fid: string) => ["engagements", eid, "findings", fid, "evidence"] as const;

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

interface EvidenceList {
  readonly items: readonly Evidence[];
  readonly maxBytes: number;
}

async function fetchEvidence(eid: string, fid: string): Promise<EvidenceList> {
  const { data, response } = await api.GET("/engagements/{id}/findings/{findingId}/evidence", {
    params: { path: { id: eid, findingId: fid } },
  });
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return { items: responseArray(data.items), maxBytes: data.max_bytes };
}

/** The evidence of a finding, shared by the panel and the Markdown view. */
function useEvidence(eid: string, fid: string) {
  return useQuery({ queryKey: evidenceKey(eid, fid), queryFn: () => fetchEvidence(eid, fid) });
}

const evidenceUrl = (eid: string, fid: string) =>
  `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(eid)}/findings/${encodeURIComponent(fid)}/evidence`;

/** URL of the re-encoded preview, served inline (images only). */
export const previewUrl = (eid: string, fid: string, vid: string) => `${evidenceUrl(eid, fid)}/${encodeURIComponent(vid)}/preview`;

/** URL of the original, served as an attachment; downloads are audited. */
export const originalUrl = (eid: string, fid: string, vid: string) => `${evidenceUrl(eid, fid)}/${encodeURIComponent(vid)}/content`;

/** The Markdown that shows a piece of evidence. Brackets and newlines are kept out of the alt text. */
export function evidenceReference(ev: Pick<Evidence, "number" | "caption">): string {
  const alt = ev.caption.replace(/[[\]\\\r\n]/g, " ").trim();
  return `![${alt}](evidence:${String(ev.number)})`;
}

/** A name for a pasted image, which has none (or the browser's "image.png"). */
export function pastedName(type: string, now: Date): string {
  const ext = type === "image/jpeg" ? "jpg" : type === "image/gif" ? "gif" : type === "image/webp" ? "webp" : "png";
  const stamp = now.toISOString().replace(/[:.]/g, "-").replace(/Z$/, "");
  return `pasted-${stamp}.${ext}`;
}

/** Why a piece of evidence has no preview, in words. */
export function previewText(status: Evidence["preview"]): string {
  switch (status) {
    case "available":
      return "";
    case "not_image":
      return "Not an image: kept as a file only.";
    case "too_large":
      return "The image is too large to preview (more than 32 megapixels); the original is kept.";
    case "unreadable":
      return "The image could not be read; the original is kept as uploaded.";
    default:
      return "No preview.";
  }
}

/** User-facing message for a refused evidence operation. */
export function evidenceErrorMessage(p: Problem, maxBytes?: number): string {
  switch (p.code) {
    case "invalid_field":
      if (p.field === "caption") {
        return p.reason === "too_long"
          ? `The caption is too long (at most ${String(evidenceLimits.caption)} characters).`
          : "The caption must be one line without control characters.";
      }
      if (p.field === "order") {
        return "The evidence changed in the meantime. The current list was loaded; try again.";
      }
      return fileErrorMessage(p, maxBytes);
    case "evidence_referenced":
      return "The finding's text still shows this evidence. Remove the reference ![…](evidence:N) first.";
    case "finding_locked":
      return "The finding is in review or final, so its evidence cannot change. Return or reopen it first.";
    case "version_mismatch":
      return "Someone else changed this evidence in the meantime. The current version was loaded; check it and try again.";
    case undefined:
    default:
  }
  if (p.status === 404) {
    return "The finding or evidence no longer exists, or you are no longer on the engagement's team.";
  }
  return fileErrorMessage(p, maxBytes);
}

type Message = { ok: boolean; text: string } | null;

/** Whether a paste lands in a text field, where it must stay text. */
function isEditable(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLElement &&
    (target.isContentEditable || target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement)
  );
}

/** Provides the finding's evidence to the Markdown views below it. */
export function EvidenceProvider({
  engagementId,
  findingId,
  children,
}: {
  readonly engagementId: string;
  readonly findingId: string;
  readonly children: ReactNode;
}) {
  const evidence = useEvidence(engagementId, findingId);
  const items = evidence.data?.items;
  const resolve = useCallback(
    (n: number): EvidenceImage | undefined => {
      const ev = items?.find((x) => x.number === n);
      if (ev === undefined) {
        return undefined;
      }
      return {
        number: ev.number,
        src: ev.preview === "available" ? previewUrl(engagementId, findingId, ev.id) : undefined,
        caption: ev.caption,
        width: ev.width,
        height: ev.height,
      };
    },
    [items, engagementId, findingId],
  );
  return <EvidenceContext value={resolve}>{children}</EvidenceContext>;
}

/**
 * The evidence of a finding. locked: the finding is in review or final,
 * so evidence is shown and downloaded but not changed; the
 * server refuses changes anyway.
 */
export function EvidenceSection({
  engagementId,
  findingId,
  locked = false,
}: {
  readonly engagementId: string;
  readonly findingId: string;
  readonly locked?: boolean;
}) {
  const queryClient = useQueryClient();
  const evidence = useEvidence(engagementId, findingId);
  const frozen = useFrozen();
  const [message, setMessage] = useState<Message>(null);
  const [uploading, setUploading] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const uploadRef = useRef<((file: File) => Promise<void>) | null>(null);

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: evidenceKey(engagementId, findingId) });
    await queryClient.invalidateQueries({ queryKey: storageQueryKey(engagementId) });
  }

  const maxBytes = evidence.data?.maxBytes;
  const items = evidence.data?.items ?? [];

  async function upload(file: File) {
    setMessage(null);
    if (maxBytes !== undefined && file.size > maxBytes) {
      setMessage({ ok: false, text: fileErrorMessage({ status: 413, code: undefined, violations: [] }, maxBytes) });
      return;
    }
    setUploading(file.name);
    try {
      const response = await uploadTo(evidenceUrl(engagementId, findingId), file);
      if (response.ok) {
        const ev = (await response.json()) as Evidence;
        setMessage({ ok: true, text: `${file.name} was added as evidence ${String(ev.number)}. Reference it as ${evidenceReference(ev)}.` });
      } else {
        setMessage({ ok: false, text: evidenceErrorMessage(await problemOf(response), maxBytes) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setUploading(null);
      await refresh();
    }
  }
  uploadRef.current = upload;

  // Paste-to-upload: an image pasted anywhere on the page outside a text
  // field becomes evidence of the finding shown.
  useEffect(() => {
    if (locked) {
      return undefined;
    }
    function onPaste(e: ClipboardEvent) {
      if (isEditable(e.target)) {
        return;
      }
      const item = [...(e.clipboardData?.items ?? [])].find((i) => i.kind === "file" && i.type.startsWith("image/"));
      const blob = item?.getAsFile();
      if (item === undefined || blob === null || blob === undefined) {
        return;
      }
      e.preventDefault();
      void uploadRef.current?.(new File([blob], pastedName(item.type, new Date()), { type: item.type }));
    }
    window.addEventListener("paste", onPaste);
    return () => {
      window.removeEventListener("paste", onPaste);
    };
  }, [locked]);

  /** Runs a change and reports it; true if it succeeded. */
  async function act(run: () => Promise<{ response: Response; error?: unknown }>, ok: string): Promise<boolean> {
    setMessage(null);
    let done = false;
    try {
      const { response, error } = await run();
      done = response.ok;
      setMessage(done ? { ok: true, text: ok } : { ok: false, text: evidenceErrorMessage(toProblem(response, error), maxBytes) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await refresh();
    return done;
  }

  const path = { id: engagementId, findingId };

  function move(i: number, by: -1 | 1) {
    const order = items.map((x) => x.id);
    const j = i + by;
    const a = order[i];
    const b = order[j];
    if (a === undefined || b === undefined) {
      return;
    }
    order[i] = b;
    order[j] = a;
    void act(() => api.PUT("/engagements/{id}/findings/{findingId}/evidence/order", { params: { path }, body: { order } }), "The order was saved.");
  }

  return (
    <section className="space-y-3" aria-labelledby="evidence-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h5 id="evidence-heading" className="text-sm font-semibold text-ink-muted">
          Evidence
        </h5>
        {!locked && items.length < evidenceLimits.items && (
          <label className={`${secondaryButton} cursor-pointer`}>
            {uploading === null ? "Add evidence" : `Uploading ${uploading}…`}
            <input
              ref={inputRef}
              type="file"
              className="sr-only"
              disabled={uploading !== null || evidence.data === undefined}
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
      {locked ? (
        <p className="text-xs text-ink-muted">
          {frozen ? "The engagement is read-only" : "The finding is in review or final"}: its evidence can be viewed and
          downloaded, not changed.
        </p>
      ) : (
        <p className="text-xs text-ink-muted">
          Screenshots, requests, tool output: up to {maxBytes === undefined ? "the upload limit" : formatSize(maxBytes)} each. Paste an
          image (Ctrl+V) anywhere outside a text field to add it. The original is kept unchanged; images are shown from a re-encoded copy
          without metadata. Reference evidence in the text as ![alt](evidence:N).
        </p>
      )}
      <StorageLine engagementId={engagementId} />
      {message !== null &&
        (message.ok ? (
          <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm break-words text-green-900">
            {message.text}
          </p>
        ) : (
          <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
            {message.text}
          </p>
        ))}
      {evidence.isPending ? (
        <p className="text-sm text-ink-muted">Loading the evidence…</p>
      ) : evidence.isError ? (
        <p role="alert">The evidence could not be loaded. Please try again later.</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-ink-muted">No evidence yet.</p>
      ) : (
        <ol aria-label="Evidence" className="space-y-3">
          {items.map((ev, i) => (
            <EvidenceItem
              key={ev.id}
              ev={ev}
              engagementId={engagementId}
              findingId={findingId}
              locked={locked}
              first={i === 0}
              last={i === items.length - 1}
              onMove={(by) => {
                move(i, by);
              }}
              onCaption={(caption) =>
                act(
                  () =>
                    api.PUT("/engagements/{id}/findings/{findingId}/evidence/{evidenceId}", {
                      params: { path: { ...path, evidenceId: ev.id }, ...ifMatch(ev.version) },
                      body: { caption },
                    }),
                  `The caption of evidence ${String(ev.number)} was saved.`,
                )
              }
              onDelete={() =>
                act(
                  () =>
                    api.DELETE("/engagements/{id}/findings/{findingId}/evidence/{evidenceId}", {
                      params: { path: { ...path, evidenceId: ev.id }, ...ifMatch(ev.version) },
                    }),
                  `Evidence ${String(ev.number)} was deleted.`,
                )
              }
              onCopied={(ok) => {
                setMessage(
                  ok
                    ? { ok: true, text: `Copied ${evidenceReference(ev)}. Paste it into the finding's text.` }
                    : { ok: false, text: `The clipboard is not available. Type ${evidenceReference(ev)} instead.` },
                );
              }}
            />
          ))}
        </ol>
      )}
    </section>
  );
}

function EvidenceItem({
  ev,
  engagementId,
  findingId,
  locked,
  first,
  last,
  onMove,
  onCaption,
  onDelete,
  onCopied,
}: {
  readonly ev: Evidence;
  readonly engagementId: string;
  readonly findingId: string;
  readonly locked: boolean;
  readonly first: boolean;
  readonly last: boolean;
  readonly onMove: (by: -1 | 1) => void;
  readonly onCaption: (caption: string) => Promise<boolean>;
  readonly onDelete: () => Promise<boolean>;
  readonly onCopied: (ok: boolean) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [caption, setCaption] = useState(ev.caption);
  const [asking, setAsking] = useState(false);
  const n = String(ev.number);
  const name = `evidence ${n}`;

  return (
    <li className="grid gap-3 rounded-md border border-line p-3 sm:grid-cols-[12rem_1fr]">
      <div>
        {ev.preview === "available" ? (
          <a href={previewUrl(engagementId, findingId, ev.id)} target="_blank" rel="noopener noreferrer">
            <img
              src={previewUrl(engagementId, findingId, ev.id)}
              alt={ev.caption !== "" ? ev.caption : `Evidence ${n}`}
              width={ev.width}
              height={ev.height}
              loading="lazy"
              className="h-auto max-h-48 w-full rounded border border-line-strong object-contain"
            />
          </a>
        ) : (
          <p className="rounded border border-dashed border-line-strong p-3 text-xs text-ink-muted">{previewText(ev.preview)}</p>
        )}
      </div>
      <div className="min-w-0 space-y-2 text-sm">
        <p className="flex flex-wrap items-baseline gap-2">
          <span className="font-semibold">Evidence {n}</span>
          <code className="rounded bg-slate-100 px-1 text-xs">evidence:{n}</code>
        </p>
        {editing ? (
          <form
            className="flex flex-wrap gap-2"
            aria-label={`Caption of ${name}`}
            onSubmit={(e) => {
              e.preventDefault();
              void onCaption(caption).then((ok) => {
                setEditing(!ok);
              });
            }}
          >
            <input
              aria-label={`Caption of ${name}`}
              className={`${inputClass} mt-0 min-w-0 flex-1`}
              maxLength={evidenceLimits.caption}
              value={caption}
              onChange={(e) => {
                setCaption(e.target.value);
              }}
            />
            <button type="submit" className={secondaryButton}>
              Save
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setCaption(ev.caption);
                setEditing(false);
              }}
            >
              Cancel
            </button>
          </form>
        ) : (
          <p className="break-words">{ev.caption !== "" ? ev.caption : <span className="text-ink-muted">No caption.</span>}</p>
        )}
        <p className="text-xs break-all text-ink-muted">
          <a className="text-blue-700 underline" href={originalUrl(engagementId, findingId, ev.id)} download={ev.filename}>
            {ev.filename}
          </a>{" "}
          · {formatSize(ev.size)} · {ev.content_type} · {new Date(ev.created_at).toLocaleString()}
          {ev.uploader_name !== "" && ` by ${ev.uploader_name}`}
          <span className="block font-mono" title={ev.sha256}>
            SHA-256 {ev.sha256.slice(0, 16)}…
          </span>
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className={secondaryButton}
            aria-label={`Copy the reference to ${name}`}
            onClick={() => {
              const text = evidenceReference(ev);
              navigator.clipboard.writeText(text).then(
                () => {
                  onCopied(true);
                },
                () => {
                  onCopied(false);
                },
              );
            }}
          >
            Copy reference
          </button>
          {!locked && (
            <>
              {!editing && (
                <button
                  type="button"
                  className={secondaryButton}
                  aria-label={`Edit the caption of ${name}`}
                  onClick={() => {
                    setCaption(ev.caption);
                    setEditing(true);
                  }}
                >
                  Caption
                </button>
              )}
              <button
                type="button"
                className={secondaryButton}
                aria-label={`Move ${name} up`}
                disabled={first}
                onClick={() => {
                  onMove(-1);
                }}
              >
                ↑
              </button>
              <button
                type="button"
                className={secondaryButton}
                aria-label={`Move ${name} down`}
                disabled={last}
                onClick={() => {
                  onMove(1);
                }}
              >
                ↓
              </button>
              {asking ? (
                <span role="group" aria-label={`Delete ${name}?`} className="inline-flex flex-wrap gap-2">
                  <button
                    type="button"
                    className={dangerButton}
                    onClick={() => {
                      setAsking(false);
                      void onDelete();
                    }}
                  >
                    Yes, delete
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
              ) : (
                <button
                  type="button"
                  className={dangerButton}
                  aria-label={`Delete ${name}`}
                  onClick={() => {
                    setAsking(true);
                  }}
                >
                  Delete
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </li>
  );
}
