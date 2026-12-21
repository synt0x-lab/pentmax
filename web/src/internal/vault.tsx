// The credential vault of an engagement. Admins and the
// team record credentials and reveal secrets; a reveal needs a recent
// re-authentication and is audited. A revealed secret lives in this
// component's state only (never in the query cache), is masked until shown,
// and is dropped after 30 seconds.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useFrozen } from "./frozen";
import { ApiError, responseArray } from "../shared/api";
import { toProblem } from "../shared/problem";
import { kindLabel, secretStateText, VaultForm, vaultErrorMessage, type VaultInput } from "../shared/vault";
import { dangerButton, secondaryButton } from "../shared/ui";
import { api, type VaultEntry } from "./api/client";
import { useReauth } from "./reauth";

const listKey = (engagementId: string) => ["engagements", engagementId, "vault"] as const;
const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });
const writableStates = new Set(["scoping", "ready", "testing", "retest"]);

/** How long a revealed secret stays in the page. */
export const revealSeconds = 30;

type Message = { ok: boolean; text: string } | null;

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

function formatTime(s: string | undefined): string {
  return s === undefined ? "" : new Date(s).toLocaleString();
}

function MessageLine({ message }: { readonly message: Message }) {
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

/** A revealed secret: masked until shown, gone after revealSeconds. */
function Revealed({ secret, onGone }: { readonly secret: string; readonly onGone: () => void }) {
  const [shown, setShown] = useState(false);
  const [left, setLeft] = useState(revealSeconds);
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    const timer = setInterval(() => {
      setLeft((n) => n - 1);
    }, 1000);
    return () => {
      clearInterval(timer);
    };
  }, []);
  useEffect(() => {
    if (left <= 0) {
      onGone();
    }
  }, [left, onGone]);

  return (
    <div className="mt-2 space-y-2 rounded-md bg-amber-50 p-3" role="region" aria-label="Revealed secret">
      <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-sm" aria-live="polite">
        {shown ? secret : "•".repeat(Math.min(secret.length, 24))}
      </pre>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            setShown(!shown);
          }}
        >
          {shown ? "Mask" : "Show"}
        </button>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            void navigator.clipboard.writeText(secret).then(
              () => {
                setCopied(true);
              },
              () => {
                setCopied(false);
              },
            );
          }}
        >
          Copy
        </button>
        <button type="button" className={secondaryButton} onClick={onGone}>
          Hide
        </button>
        <span className="text-ink-muted">
          {copied && "Copied. "}Hidden in {String(Math.max(left, 0))} s.
        </span>
      </div>
    </div>
  );
}

/** The credential vault of an engagement; admins and its team. */
export function VaultSection({
  engagementId,
  engagementState,
}: {
  readonly engagementId: string;
  readonly engagementState: string;
}) {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: listKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{id}/vault", {
        params: { path: { id: engagementId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.entries);
    },
  });
  const { guard, dialog } = useReauth();
  const [message, setMessage] = useState<Message>(null);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<{ id: string; secret: string } | null>(null);
  const writable = writableStates.has(engagementState);
  // A closed or cancelled engagement keeps its entries, secrets shredded,
  // until the purge.
  const frozen = useFrozen();

  async function perform(success: string, call: () => Promise<CallResult>): Promise<boolean> {
    setMessage(null);
    let result: CallResult;
    try {
      result = await call();
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    await queryClient.invalidateQueries({ queryKey: listKey(engagementId) });
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return true;
    }
    setMessage({ ok: false, text: vaultErrorMessage(toProblem(result.response, result.error)) });
    return false;
  }

  async function reveal(e: VaultEntry) {
    setMessage(null);
    setRevealed(null);
    let result;
    try {
      result = await guard(() =>
        api.POST("/engagements/{id}/vault/{entryId}/reveal", {
          params: { path: { id: engagementId, entryId: e.id } },
        }),
      );
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return;
    }
    if (result === null) {
      return; // re-authentication cancelled
    }
    await queryClient.invalidateQueries({ queryKey: listKey(engagementId) });
    if (result.data !== undefined) {
      setRevealed({ id: e.id, secret: result.data.secret });
      return;
    }
    setMessage({ ok: false, text: vaultErrorMessage(toProblem(result.response, result.error)) });
  }

  if (list.isPending) {
    return <p className="text-ink-muted">Loading the credentials…</p>;
  }
  if (list.isError) {
    return <p role="alert">The credentials could not be loaded. Please try again later.</p>;
  }

  return (
    <section className="space-y-3" aria-labelledby="vault-heading">
      {dialog}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="vault-heading" className="font-semibold">
          Credentials
        </h3>
        {writable && !adding && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setAdding(true);
              setMessage(null);
            }}
          >
            Add credential
          </button>
        )}
      </div>
      <p className="text-sm text-ink-muted">
        Test credentials from the client or the team. Secrets are encrypted; showing one needs your password and second
        factor and is recorded in the audit log. All secrets are deleted when the engagement is closed or cancelled.
      </p>
      <MessageLine message={message} />
      {adding && (
        <VaultForm
          onCancel={() => {
            setAdding(false);
          }}
          onSubmit={async (input: VaultInput) => {
            const ok = await perform("The credential was stored.", () =>
              api.POST("/engagements/{id}/vault", { params: { path: { id: engagementId } }, body: input }),
            );
            if (ok) {
              setAdding(false);
            }
            return ok;
          }}
        />
      )}
      {list.data.length === 0 ? (
        <p className="text-sm text-ink-muted">No credentials were stored yet.</p>
      ) : (
        <ul className="divide-y divide-line rounded-md border border-line">
          {list.data.map((e) => (
            <li key={e.id} className="space-y-1 px-4 py-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span>
                  <span className="font-medium">{e.label}</span>{" "}
                  <span className="text-ink-muted">
                    · {kindLabel(e.kind)}
                    {e.username !== "" && ` · ${e.username}`}
                    {e.target !== "" && ` · ${e.target}`}
                  </span>
                </span>
                <span className="flex flex-wrap gap-2">
                  {e.shredded_at === undefined && (
                    <button
                      type="button"
                      className={secondaryButton}
                      aria-label={`Reveal ${e.label}`}
                      onClick={() => void reveal(e)}
                    >
                      Reveal
                    </button>
                  )}
                  {writable && (
                    <button
                      type="button"
                      className={secondaryButton}
                      aria-label={`Change ${e.label}`}
                      onClick={() => {
                        setEditing(editing === e.id ? null : e.id);
                        setMessage(null);
                      }}
                    >
                      Change
                    </button>
                  )}
                  {frozen ? null : deleting === e.id ? (
                    <button
                      type="button"
                      className={dangerButton}
                      onClick={() =>
                        void perform("The credential was deleted.", () =>
                          api.DELETE("/engagements/{id}/vault/{entryId}", {
                            params: { path: { id: engagementId, entryId: e.id }, ...ifMatch(e.version) },
                          }),
                        ).then(() => {
                          setDeleting(null);
                        })
                      }
                    >
                      Confirm deletion
                    </button>
                  ) : (
                    <button
                      type="button"
                      className={dangerButton}
                      aria-label={`Delete ${e.label}`}
                      onClick={() => {
                        setDeleting(e.id);
                      }}
                    >
                      Delete
                    </button>
                  )}
                </span>
              </div>
              <p className="text-ink-muted">
                {secretStateText(e)} · {e.created_via === "portal" ? "given by the client" : "recorded by the team"} (
                {e.created_by.display_name}, {formatTime(e.created_at)})
                {e.last_revealed_by !== undefined &&
                  ` · last revealed by ${e.last_revealed_by.display_name} ${formatTime(e.last_revealed_at)}`}
              </p>
              {e.notes !== "" && <p className="whitespace-pre-wrap text-ink-soft">{e.notes}</p>}
              {revealed?.id === e.id && (
                <Revealed
                  secret={revealed.secret}
                  onGone={() => {
                    setRevealed(null);
                  }}
                />
              )}
              {editing === e.id && (
                <VaultForm
                  initial={e}
                  onCancel={() => {
                    setEditing(null);
                  }}
                  onSubmit={async (input: VaultInput) => {
                    const ok = await perform("The credential was changed.", () =>
                      api.PUT("/engagements/{id}/vault/{entryId}", {
                        params: { path: { id: engagementId, entryId: e.id }, ...ifMatch(e.version) },
                        body: input,
                      }),
                    );
                    if (ok) {
                      setEditing(null);
                    }
                    return ok;
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
