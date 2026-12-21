// Finalization, review and comments of a finding. Without
// review a finding goes draft → final; with review.required it
// is submitted and approved by a user who never changed its content. In
// review and final the finding is locked until it is returned or reopened.
// Finalizing re-checks the scope and the translation: warnings must be
// acknowledged with a reason, recorded on the engagement timeline. The
// server enforces every rule; the UI only offers what applies.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { AcknowledgeForm, maxReason } from "./acknowledge";
import { api, responseDoc, responseFinding, type Finding, type FindingComment, type FindingStatus, type FindingStatusRequest, type Settings } from "./api/client";
import { MarkdownView } from "./markdown";
import { useReauth } from "./reauth";
import { formatTime } from "./roe";
import { useSession } from "./session";

/** Maximum length of a comment (api/internal.openapi.yaml). */
const maxComment = 10000;

const statusInfo: Record<FindingStatus, { label: string; tone: string }> = {
  draft: { label: "Draft", tone: "bg-slate-100 text-slate-800" },
  in_review: { label: "In review", tone: "bg-sky-100 text-sky-900" },
  final: { label: "Final", tone: "bg-green-100 text-green-900" },
};

export function StatusBadge({ status, approved = false }: { readonly status: FindingStatus; readonly approved?: boolean }) {
  const info = statusInfo[status];
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${info.tone}`}>
      {info.label}
      {status === "final" && approved && " · approved"}
    </span>
  );
}

const settingsKey = ["settings"] as const;

async function fetchSettings(): Promise<Settings> {
  const { data, response } = await api.GET("/settings");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return data;
}

type Action = FindingStatusRequest["action"];

/** User-facing message for a refused status change or comment. */
export function reviewErrorMessage(p: Problem): string {
  switch (p.code) {
    case "approver_is_editor":
      return "You changed this finding, so you cannot approve it. Another member of the team has to review it.";
    case "invalid_status_change":
      return "This step does not apply any more: the finding or the review setting changed. The current state was loaded.";
    case "finding_locked":
      return "The finding is in review or final. Return or reopen it to change it.";
    case "not_comment_author":
      return "Only the author of a comment or an admin can delete it.";
    case "too_many_records":
      return "The finding has the maximum number of comments (500).";
    case "version_mismatch":
      return "Someone else changed this finding in the meantime. The current version was loaded; check it and try again.";
    case "invalid_field":
      if (p.field === "reason") {
        return p.reason === "required"
          ? "Give a reason."
          : "The reason is too long or contains characters that are not allowed.";
      }
      if (p.field === "body") {
        return p.reason === "too_long"
          ? `The comment is too long (at most ${maxComment.toLocaleString("en")} characters).`
          : p.reason === "required"
            ? "The comment is empty."
            : "The comment contains characters that are not allowed.";
      }
      break;
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The finding or comment no longer exists, or you are no longer on the engagement's team.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

/** What a warning of a finalization means, naming the asset. */
export function statusWarningText(warning: string, f: Pick<Finding, "assets">): string {
  if (warning === "finding.translation_needed") {
    return "The text was copied from the library in another language and is still marked as needing a translation.";
  }
  const m = /@(\d+)$/.exec(warning);
  const a = m?.[1] === undefined ? undefined : f.assets[Number(m[1])];
  const what = a === undefined ? "An affected asset" : `Affected asset ${String(Number(m?.[1]) + 1)} (${a.value})`;
  return warning.startsWith("asset.out_of_scope") ? `${what} is now explicitly out of scope.` : `${what} is not covered by the scope now.`;
}

type Message = { ok: boolean; text: string } | null;

const doneText: Record<Action, (title: string) => string> = {
  submit: (t) => `The finding “${t}” was submitted for review.`,
  approve: (t) => `The finding “${t}” was approved and is final.`,
  finalize: (t) => `The finding “${t}” is final.`,
  return: (t) => `The finding “${t}” was returned to its authors.`,
  reopen: (t) => `The finding “${t}” was reopened as a draft.`,
};

/**
 * The status of a finding and the steps that apply to it; the outcome of a
 * step goes to setMessage.
 */
export function FindingReview({
  engagementId,
  finding: f,
  setMessage,
}: {
  readonly engagementId: string;
  readonly finding: Finding;
  readonly setMessage: (m: Message) => void;
}) {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: settingsKey, queryFn: fetchSettings });
  const session = useSession();
  const me = session.data?.user.id;
  const [busy, setBusy] = useState(false);
  const [warnings, setWarnings] = useState<{ action: Action; codes: readonly string[] } | null>(null);
  const [asking, setAsking] = useState<"return" | "reopen" | null>(null);
  const [reason, setReason] = useState("");
  const review = settings.data?.review_required;
  const isEditor = me !== undefined && f.editors.some((e) => e.id === me);
  const frozen = useFrozen();

  async function change(action: Action, acknowledge?: readonly string[], why?: string) {
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/engagements/{id}/findings/{findingId}/status", {
        params: { path: { id: engagementId, findingId: f.id }, header: { "If-Match": `"${String(f.version)}"` } },
        body: {
          action,
          ...(acknowledge === undefined ? {} : { acknowledge: [...acknowledge] }),
          ...(why === undefined || why === "" ? {} : { reason: why }),
        },
      });
      if (data !== undefined) {
        queryClient.setQueryData(["engagements", engagementId, "findings", f.id], responseFinding(data));
        await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
        setWarnings(null);
        setAsking(null);
        setReason("");
        setMessage({ ok: true, text: doneText[action](data.title) });
        return;
      }
      const p = toProblem(response, error);
      if (p.code === "preconditions_unmet") {
        setWarnings({ action, codes: p.warnings ?? [] });
        return;
      }
      setMessage({ ok: false, text: reviewErrorMessage(p) });
      if (p.code === "version_mismatch" || p.code === "invalid_status_change") {
        await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId] });
        await queryClient.invalidateQueries({ queryKey: settingsKey });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  function submitReason(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (asking !== null) {
      void change(asking, undefined, reason);
    }
  }

  const button = (action: Action, label: string, extra: { disabled?: boolean; title?: string } = {}) => (
    <button
      type="button"
      className={action === "approve" || action === "finalize" ? primaryButton : secondaryButton}
      disabled={busy || extra.disabled === true}
      title={extra.title}
      onClick={() => {
        void change(action);
      }}
    >
      {label}
    </button>
  );

  const steps =
    review === undefined ? null : f.status === "draft" ? (
      review ? (
        button("submit", "Submit for review")
      ) : (
        button("finalize", "Finalize")
      )
    ) : f.status === "in_review" ? (
      <>
        {review
          ? button("approve", "Approve", isEditor ? { disabled: true, title: "You changed this finding, so someone else must approve it." } : {})
          : button("finalize", "Finalize")}
        <button
          type="button"
          className={secondaryButton}
          disabled={busy}
          onClick={() => {
            setAsking("return");
          }}
        >
          Return to draft
        </button>
      </>
    ) : (
      <button
        type="button"
        className={dangerButton}
        disabled={busy}
        onClick={() => {
          setAsking("reopen");
        }}
      >
        Reopen
      </button>
    );

  return (
    <section className="space-y-2" aria-label="Status">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <StatusBadge status={f.status} approved={f.approved} />
        {f.submitted !== undefined && (
          <span className="text-ink-muted">
            submitted by {f.submitted.by.display_name}, {formatTime(f.submitted.at)}
          </span>
        )}
        {f.finalized !== undefined && (
          <span className="text-ink-muted">
            · {f.approved ? "approved" : "finalized"} by {f.finalized.by.display_name}, {formatTime(f.finalized.at)}
          </span>
        )}
      </div>
      {f.status !== "draft" && !frozen && (
        <p className="text-xs text-ink-muted">
          The finding is locked: return or reopen it to change its content, assets or evidence. Comments stay open.
        </p>
      )}
      {review === true && f.status === "in_review" && isEditor && (
        <p className="text-xs text-ink-muted">You changed this finding, so another member of the team has to approve it.</p>
      )}
      {review === true && f.status === "draft" && (
        <p className="text-xs text-ink-muted">
          Review is required: a finding becomes final when someone who did not change it approves it. Editors:{" "}
          {f.editors.map((e) => e.display_name).join(", ")}.
        </p>
      )}
      {asking === null && warnings === null && !frozen && <div className="flex flex-wrap gap-2">{steps}</div>}
      {asking !== null && (
        <form className={`${cardClass} space-y-3`} aria-label={asking === "reopen" ? "Reopen the finding" : "Return the finding"} onSubmit={submitReason}>
          <label className={labelClass}>
            {asking === "reopen" ? "Why is the finding reopened?" : "What should change? (optional, added as a comment)"}
            <textarea
              className={inputClass}
              rows={3}
              required={asking === "reopen"}
              maxLength={maxReason}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
            />
          </label>
          {asking === "reopen" && (
            <p className="text-xs text-ink-muted">The reason is recorded in the engagement timeline and the approval is cleared.</p>
          )}
          <div className="flex gap-2">
            <button type="submit" className={primaryButton} disabled={busy || (asking === "reopen" && reason.trim() === "")}>
              {asking === "reopen" ? "Reopen" : "Return to draft"}
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setAsking(null);
                setReason("");
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
      {warnings !== null && (
        <AcknowledgeForm
          key={warnings.codes.join(",")}
          label="Warnings of the finalization"
          intro="The finding was checked again. You can still finalize it, but every warning must be acknowledged and the reason is recorded in the engagement timeline and the audit log."
          warnings={warnings.codes}
          describe={(w) => statusWarningText(w, f)}
          busy={busy}
          onSubmit={(why) => {
            void change(warnings.action, warnings.codes, why);
          }}
          onCancel={() => {
            setWarnings(null);
          }}
        />
      )}
    </section>
  );
}

const commentsKey = (eid: string, fid: string) => ["engagements", eid, "findings", fid, "comments"] as const;

async function fetchComments(eid: string, fid: string): Promise<readonly FindingComment[]> {
  const { data, response } = await api.GET("/engagements/{id}/findings/{findingId}/comments", {
    params: { path: { id: eid, findingId: fid } },
  });
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return responseArray(data.items).map((c) => ({ ...c, doc: responseDoc(c.doc) }));
}

/** The internal discussion of a finding: never part of a report. */
export function CommentsSection({ engagementId, findingId }: { readonly engagementId: string; readonly findingId: string }) {
  const queryClient = useQueryClient();
  const session = useSession();
  const user = session.data?.user;
  const comments = useQuery({ queryKey: commentsKey(engagementId, findingId), queryFn: () => fetchComments(engagementId, findingId) });
  const frozen = useFrozen();
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>(null);
  const [asking, setAsking] = useState<string | null>(null);

  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: ["engagements", engagementId, "findings"] });
  }

  async function add(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    try {
      const { data, error, response } = await api.POST("/engagements/{id}/findings/{findingId}/comments", {
        params: { path: { id: engagementId, findingId } },
        body: { body },
      });
      if (data !== undefined) {
        setBody("");
        setMessage({ ok: true, text: "The comment was added." });
      } else {
        setMessage({ ok: false, text: reviewErrorMessage(toProblem(response, error)) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
      await refresh();
    }
  }

  async function remove(id: string) {
    setAsking(null);
    setMessage(null);
    try {
      const { error, response } = await api.DELETE("/engagements/{id}/findings/{findingId}/comments/{commentId}", {
        params: { path: { id: engagementId, findingId, commentId: id } },
      });
      setMessage(response.ok ? { ok: true, text: "The comment was deleted." } : { ok: false, text: reviewErrorMessage(toProblem(response, error)) });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await refresh();
  }

  const items = comments.data ?? [];
  return (
    <section className="space-y-3" aria-labelledby="comments-heading">
      <h5 id="comments-heading" className="text-sm font-semibold text-ink-muted">
        Comments
      </h5>
      <p className="text-xs text-ink-muted">Internal to the team: comments are never part of a report.</p>
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={`rounded-md px-4 py-2 text-sm ${message.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}>
          {message.text}
        </p>
      )}
      {comments.isPending ? (
        <p className="text-sm text-ink-muted">Loading the comments…</p>
      ) : comments.isError ? (
        <p role="alert">The comments could not be loaded. Please try again later.</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-ink-muted">No comments yet.</p>
      ) : (
        <ol aria-label="Comments" className="space-y-2">
          {items.map((c) => {
            const label = `Comment by ${c.author.display_name}, ${formatTime(c.created_at)}`;
            const canDelete = !frozen && user !== undefined && (user.id === c.author.id || user.role === "admin");
            return (
              <li key={c.id} className="space-y-1 rounded-md border border-line p-3 text-sm">
                <p className="text-xs text-ink-muted">{label}</p>
                <MarkdownView doc={c.doc} label={label} />
                {canDelete &&
                  (asking === c.id ? (
                    <span role="group" aria-label="Delete the comment?" className="inline-flex gap-2">
                      <button
                        type="button"
                        className={dangerButton}
                        onClick={() => {
                          void remove(c.id);
                        }}
                      >
                        Yes, delete
                      </button>
                      <button
                        type="button"
                        className={secondaryButton}
                        onClick={() => {
                          setAsking(null);
                        }}
                      >
                        Keep
                      </button>
                    </span>
                  ) : (
                    <button
                      type="button"
                      className={secondaryButton}
                      aria-label={`Delete the ${label.charAt(0).toLowerCase()}${label.slice(1)}`}
                      onClick={() => {
                        setAsking(c.id);
                      }}
                    >
                      Delete
                    </button>
                  ))}
              </li>
            );
          })}
        </ol>
      )}
      {!frozen && (
      <form
        className="space-y-2"
        aria-label="New comment"
        onSubmit={(e) => {
          void add(e);
        }}
      >
        <label className={labelClass}>
          Comment
          <textarea
            className={inputClass}
            rows={3}
            required
            maxLength={maxComment}
            value={body}
            onChange={(e) => {
              setBody(e.target.value);
            }}
          />
          <span className="mt-1 block text-xs font-normal text-ink-muted">Markdown. A comment cannot be edited later.</span>
        </label>
        <button type="submit" className={secondaryButton} disabled={busy || body.trim() === ""}>
          Add comment
        </button>
      </form>
      )}
    </section>
  );
}

/** Organization settings: admins only; the server enforces it. */
export function SettingsPage() {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: settingsKey, queryFn: fetchSettings });
  const [message, setMessage] = useState<Message>(null);
  const [busy, setBusy] = useState(false);
  const { guard, dialog } = useReauth();

  if (settings.isPending) {
    return <p className="text-ink-muted">Loading the settings…</p>;
  }
  if (settings.isError) {
    return <p role="alert">The settings could not be loaded. Please try again later.</p>;
  }
  const s = settings.data;

  async function toggle(on: boolean) {
    setBusy(true);
    setMessage(null);
    try {
      const result = await guard(() =>
        api.PUT("/settings", { params: { header: { "If-Match": `"${String(s.version)}"` } }, body: { review_required: on } }),
      );
      if (result === null) {
        return;
      }
      if (result.data !== undefined) {
        queryClient.setQueryData(settingsKey, result.data);
        setMessage({
          ok: true,
          text: on
            ? "Review is now required: findings become final when someone who did not change them approves them."
            : "Review is no longer required: findings are finalized directly. Findings in review can be finalized now.",
        });
        return;
      }
      const p = toProblem(result.response, result.error);
      setMessage({
        ok: false,
        text:
          p.code === "version_mismatch"
            ? "Another admin changed the settings in the meantime. The current settings were loaded."
            : "The settings could not be saved. Please try again later.",
      });
      await queryClient.invalidateQueries({ queryKey: settingsKey });
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={`${cardClass} max-w-2xl space-y-4`} aria-labelledby="settings-heading">
      <h2 id="settings-heading" className="text-lg font-semibold">
        Finding review
      </h2>
      {message !== null && (
        <p role={message.ok ? "status" : "alert"} className={`rounded-md px-4 py-2 text-sm ${message.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}>
          {message.text}
        </p>
      )}
      <div className="space-y-2">
        <p className="text-sm text-ink-soft">
          {s.review_required
            ? "Required: a finding is submitted for review and becomes final when a team member who never changed it approves it."
            : "Not required: the authors of a finding finalize it themselves."}
        </p>
        <p className="text-xs text-ink-muted">
          Changing this needs your password. Findings already final stay final; findings in review can be finalized once review is
          turned off.
          {s.updated_by !== undefined && ` Last changed by ${s.updated_by.display_name}, ${formatTime(s.updated_at)}.`}
        </p>
        <button
          type="button"
          className={s.review_required ? secondaryButton : primaryButton}
          disabled={busy}
          onClick={() => {
            void toggle(!s.review_required);
          }}
        >
          {s.review_required ? "Stop requiring review" : "Require review"}
        </button>
      </div>
      {dialog}
    </section>
  );
}
