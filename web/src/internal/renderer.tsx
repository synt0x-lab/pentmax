// Renderer diagnostics for admins: the server asks the
// renderer container for its versions and renders a self-test document.
// The check runs on request only; it is not cached.
import { useState } from "react";
import { ApiError } from "../shared/api";
import { cardClass, secondaryButton } from "../shared/ui";
import { api, type RendererStatus } from "./api/client";
import { formatTime } from "./roe";

/** Explanations of the status codes (api/internal.openapi.yaml). */
const codeText: Record<string, string> = {
  not_configured: "No renderer is configured (renderer.url). Reports cannot be rendered.",
  unauthorized: "The renderer refused the token: PENTMAX_RENDERER_TOKEN_FILE and the renderer's RENDERER_TOKEN_FILE differ.",
  unavailable: "The renderer cannot be reached. Check that the renderer container is running.",
  busy: "The renderer is busy with another document. Try again in a moment.",
  timeout: "The self-test document took longer than the renderer's time limit.",
  killed: "The renderer process was killed, probably by the container's memory limit.",
};

export function rendererStatusText(s: RendererStatus): string {
  if (s.ok) {
    return `Working: the self-test document rendered in ${String(s.duration_ms ?? 0)} ms.`;
  }
  const code = s.code ?? "internal";
  return codeText[code] ?? `The self-test failed (${code}). See the renderer's log.`;
}

async function checkRenderer(): Promise<RendererStatus> {
  const { data, response } = await api.GET("/system/renderer");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return data;
}

/** Status block of the report renderer on the admin settings page. */
export function RendererStatusSection() {
  const [status, setStatus] = useState<RendererStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  async function check() {
    setBusy(true);
    setFailed(false);
    try {
      setStatus(await checkRenderer());
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="renderer-heading">
      <h2 id="renderer-heading" className="text-lg font-semibold">
        Report renderer
      </h2>
      <p className="text-sm text-ink-soft">
        Reports are rendered to PDF in a separate container without network access. The check renders a small test document.
      </p>
      {failed && <p role="alert">The check could not be run. Please try again later.</p>}
      {status !== null && (
        <div role="status" className={`rounded-md px-4 py-2 text-sm ${status.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}>
          <p>{rendererStatusText(status)}</p>
          {status.typst_version !== undefined && (
            <p className="text-xs">
              Renderer {status.renderer_version}, {status.typst_version}
              {status.pandoc_version !== undefined && status.pandoc_version !== ""
                ? `, ${status.pandoc_version}`
                : " · no Pandoc: report versions cannot include a DOCX"}
            </p>
          )}
          <p className="text-xs">Checked {formatTime(status.checked_at)}</p>
        </div>
      )}
      <button
        type="button"
        className={secondaryButton}
        disabled={busy}
        onClick={() => {
          void check();
        }}
      >
        {busy ? "Checking…" : "Check the renderer"}
      </button>
    </section>
  );
}
