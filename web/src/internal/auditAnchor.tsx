// Audit anchors for admins: the newest position of the
// audit chain and its hash, saved off the host. `pentmax audit verify
// -anchor-file` then detects a log whose newest events were deleted and
// whose head was moved back by someone with database root access.
import { useState } from "react";
import { saveBlob } from "../shared/download";
import { cardClass, secondaryButton } from "../shared/ui";
import { api, type AuditAnchor } from "./api/client";

/** "pentmax-audit-anchor-1234-20261128.json" */
export function anchorFileName(a: AuditAnchor): string {
  const day = a.recorded_at.slice(0, 10).replaceAll("-", "");
  return `pentmax-audit-anchor-${String(a.seq)}-${day}.json`;
}

/** Audit anchor block on the admin settings page. */
export function AuditAnchorSection() {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function download() {
    setBusy(true);
    setMessage(null);
    try {
      const { data } = await api.GET("/system/audit-anchor");
      if (data === undefined) {
        setMessage({ ok: false, text: "The anchor could not be read. Please try again later." });
        return;
      }
      if (data.seq === 0) {
        setMessage({ ok: false, text: "The audit log has no events yet; there is nothing to anchor." });
        return;
      }
      saveBlob(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }), anchorFileName(data));
      setMessage({ ok: true, text: `Anchor saved: event ${String(data.seq)}. Keep the file off this server.` });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="audit-anchor-heading">
      <h2 id="audit-anchor-heading" className="text-lg font-semibold">
        Audit anchor
      </h2>
      <p className="text-sm text-ink-soft">
        The audit log is a hash chain, and audit events are never deleted. The chain alone cannot show that its newest
        events were removed by someone with direct database access. An anchor file records the newest event and its
        hash. Keep it somewhere else, such as a ticket or a password manager. Later,{" "}
        <code className="text-xs">pentmax audit verify -anchor-file FILE</code> checks that the log still holds it. The
        server also writes an anchor to its log every day (&quot;audit checkpoint&quot;).
      </p>
      <button
        type="button"
        className={secondaryButton}
        disabled={busy}
        onClick={() => {
          void download();
        }}
      >
        Download anchor
      </button>
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={`text-sm ${message.ok ? "text-ink-soft" : "text-red-800"}`}>
          {message.text}
        </p>
      )}
    </section>
  );
}
