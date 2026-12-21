// The files of an engagement: stored encrypted
// on the server, listed with their checksum, downloaded as attachments.
// Everyone who sees the engagement (admins, its team) may upload, download
// and delete; the server enforces that through the query scope.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray, sameOriginFetch } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { dangerButton, secondaryButton } from "../shared/ui";
import { api, type EngagementFile } from "./api/client";

const filesQueryKey = (engagementId: string) => ["engagements", engagementId, "files"] as const;
export const storageQueryKey = (engagementId: string) => ["engagements", engagementId, "storage"] as const;

async function fetchStorage(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/storage", { params: { path: { id: engagementId } } });
  if (data !== undefined) {
    return data;
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

/** The engagement's storage use against its quota. */
export function StorageLine({ engagementId }: { readonly engagementId: string }) {
  const usage = useQuery({ queryKey: storageQueryKey(engagementId), queryFn: () => fetchStorage(engagementId) });
  if (usage.data === undefined) {
    return null;
  }
  const { used_bytes: used, reserved_bytes: reserved, quota_bytes: quota } = usage.data;
  const percent = quota > 0 ? Math.min(100, Math.round(((used + reserved) * 100) / quota)) : 0;
  return (
    <p className="text-xs text-ink-muted">
      Engagement storage: {formatSize(used)} of {formatSize(quota)} used ({String(percent)}%)
      {reserved > 0 && `, ${formatSize(reserved)} reserved by running uploads`}. Files, documents and evidence count together.
    </p>
  );
}

async function fetchFiles(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/files", { params: { path: { id: engagementId } } });
  if (data !== undefined) {
    return { items: responseArray(data.items), maxBytes: data.max_bytes };
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

const filesUrl = (engagementId: string) => `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(engagementId)}/files`;

/** URL of a file's content; the server sends it as an attachment. */
export function downloadUrl(engagementId: string, fileId: string): string {
  return `${filesUrl(engagementId)}/${encodeURIComponent(fileId)}/content`;
}

/**
 * Uploads a file as a raw body: the generated client only sends
 * JSON. The browser sets Content-Length from the file.
 */
async function uploadFile(engagementId: string, file: File): Promise<Response> {
  return uploadTo(filesUrl(engagementId), file);
}

/** Uploads a file as a raw body to an upload route (`url` without query). */
export async function uploadTo(url: string, file: File): Promise<Response> {
  const target = `${url}?${new URLSearchParams({ filename: file.name }).toString()}`;
  return sameOriginFetch(
    new Request(target, { method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } }),
  );
}

/** Human-readable size with binary units. */
export function formatSize(bytes: number): string {
  if (bytes < 1024) {
    return `${String(bytes)} B`;
  }
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i] ?? "GiB"}`;
}

/** User-facing message for a refused file operation. */
export function fileErrorMessage(p: Problem, maxBytes?: number): string {
  switch (p.code) {
    case "invalid_field":
      return "The file name is not allowed (it may be too long or contain control characters or slashes). Rename the file and try again.";
    case "incomplete_upload":
      return "The upload was interrupted. Please try again.";
    case "too_many_files":
      return "The maximum number of files is reached (1,000 per engagement, 20 per authorization, 100 pieces of evidence per finding). Delete files you no longer need.";
    case "quota_exceeded":
      return p.quota === undefined
        ? "The engagement's storage quota is full. Delete files or evidence you no longer need."
        : `The engagement's storage quota of ${formatSize(p.quota.quota)} would be exceeded: ${formatSize(p.quota.used)} is in use, the upload needs ${formatSize(p.quota.needed)}. Delete files or evidence you no longer need.`;
    case "image_busy":
      return "The server is busy preparing other images. Please try again in a minute.";
    case "file_unavailable":
      return "The file cannot be read: the stored copy is damaged or its key is missing. Contact the administrator.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or file no longer exists, or you are no longer on its team.";
    case 411:
    case 415:
      return "The browser sent the file in a way the server does not accept. Please try another browser.";
    case 413:
      return maxBytes === undefined
        ? "The file is larger than the upload limit."
        : `The file is larger than the upload limit of ${formatSize(maxBytes)}.`;
    default:
      return "The operation failed. Please try again later.";
  }
}

type Message = { ok: boolean; text: string } | null;

/** The problem details of a failed raw request. */
export async function problemOf(response: Response): Promise<Problem> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = undefined;
  }
  return toProblem(response, body);
}

export function FilesSection({ engagementId }: { readonly engagementId: string }) {
  const queryClient = useQueryClient();
  const files = useQuery({ queryKey: filesQueryKey(engagementId), queryFn: () => fetchFiles(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [uploading, setUploading] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const frozen = useFrozen();

  if (files.isPending) {
    return <p className="text-ink-muted">Loading the files…</p>;
  }
  if (files.isError) {
    return <p role="alert">The files could not be loaded. Please try again later.</p>;
  }
  const { items, maxBytes } = files.data;

  async function upload(file: File) {
    setMessage(null);
    if (file.size > maxBytes) {
      setMessage({ ok: false, text: fileErrorMessage({ status: 413, code: undefined, violations: [] }, maxBytes) });
      return;
    }
    setUploading(file.name);
    try {
      const response = await uploadFile(engagementId, file);
      if (response.ok) {
        setMessage({ ok: true, text: `${file.name} was uploaded.` });
      } else {
        setMessage({ ok: false, text: fileErrorMessage(await problemOf(response), maxBytes) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setUploading(null);
      await queryClient.invalidateQueries({ queryKey: filesQueryKey(engagementId) });
      await queryClient.invalidateQueries({ queryKey: storageQueryKey(engagementId) });
    }
  }

  async function remove(f: EngagementFile) {
    setMessage(null);
    try {
      const { response } = await api.DELETE("/engagements/{id}/files/{fileId}", {
        params: { path: { id: engagementId, fileId: f.id } },
      });
      setMessage(
        response.ok ? { ok: true, text: `${f.filename} was deleted.` } : { ok: false, text: fileErrorMessage(await problemOf(response)) },
      );
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await queryClient.invalidateQueries({ queryKey: filesQueryKey(engagementId) });
    await queryClient.invalidateQueries({ queryKey: storageQueryKey(engagementId) });
  }

  return (
    <section className="space-y-3" aria-labelledby="files-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="files-heading" className="font-semibold">
          Files
        </h3>
        {!frozen && (
        <label className={`${secondaryButton} cursor-pointer`}>
          {uploading === null ? "Upload file" : `Uploading ${uploading}…`}
          <input
            ref={inputRef}
            type="file"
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
        Files are stored encrypted. Up to {formatSize(maxBytes)} per file. Downloads are recorded in the audit log.
      </p>
      <StorageLine engagementId={engagementId} />

      {message !== null &&
        (message.ok ? (
          <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
            {message.text}
          </p>
        ) : (
          <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
            {message.text}
          </p>
        ))}

      {items.length === 0 ? (
        <p className="text-sm text-ink-muted">No files yet.</p>
      ) : (
        <div className="overflow-x-auto rounded-md border border-line">
          <table className="min-w-full divide-y divide-line text-sm">
            <thead className="bg-surface-alt text-left text-ink-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Name</th>
                <th scope="col" className="px-3 py-2 font-medium">Size</th>
                <th scope="col" className="px-3 py-2 font-medium">Uploaded</th>
                <th scope="col" className="px-3 py-2 font-medium">SHA-256</th>
                <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {items.map((f) => (
                <FileRow
                  key={f.id}
                  file={f}
                  href={downloadUrl(engagementId, f.id)}
                  onDelete={
                    frozen
                      ? undefined
                      : () => {
                          void remove(f);
                        }
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function FileRow({
  file,
  href,
  onDelete,
}: {
  readonly file: EngagementFile;
  readonly href: string;
  /** Missing in a read-only engagement. */
  readonly onDelete: (() => void) | undefined;
}) {
  const [asking, setAsking] = useState(false);
  return (
    <tr>
      <td className="break-all px-3 py-2">
        {/* The server sends an attachment; download keeps the browser from navigating. */}
        <a className="text-blue-700 underline" href={href} download={file.filename}>
          {file.filename}
        </a>
      </td>
      <td className="whitespace-nowrap px-3 py-2">{formatSize(file.size)}</td>
      <td className="px-3 py-2 text-ink-muted">
        {new Date(file.created_at).toLocaleString()}
        {file.uploader_name !== "" && <span className="block text-xs">by {file.uploader_name}</span>}
      </td>
      <td className="px-3 py-2 font-mono text-xs text-ink-muted" title={file.sha256}>
        {file.sha256.slice(0, 16)}…
      </td>
      <td className="px-3 py-2 text-right">
        {onDelete === undefined ? null : asking ? (
          <span role="group" aria-label={`Delete ${file.filename}?`} className="inline-flex flex-wrap gap-2">
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setAsking(false);
                onDelete();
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
            aria-label={`Delete ${file.filename}`}
            onClick={() => {
              setAsking(true);
            }}
          >
            Delete
          </button>
        )}
      </td>
    </tr>
  );
}
