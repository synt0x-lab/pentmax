// Credentials for the testing team in the portal. The
// vault is write-only for the client: a secret is never shown again after
// it is stored, but it can be replaced or deleted. Every portal user of the
// client sees the descriptions of all entries and may change the ones the
// client gave.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem } from "../shared/problem";
import { kindLabel, secretStateText, VaultForm, vaultErrorMessage, type VaultInput } from "../shared/vault";
import { dangerButton, secondaryButton } from "../shared/ui";
import { api } from "./api/client";

const listKey = (engagementId: string) => ["portal-engagements", engagementId, "vault"] as const;
const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

type Message = { ok: boolean; text: string } | null;

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

export function PortalVault({ engagementId, engagementState }: { readonly engagementId: string; readonly engagementState: string }) {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: listKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/vault", {
        params: { path: { engagementId } },
      });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return responseArray(data.entries);
    },
  });
  const [message, setMessage] = useState<Message>(null);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const writable = ["scoping", "ready", "testing", "retest"].includes(engagementState);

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

  if (list.isPending) {
    return <p className="text-ink-muted">Loading the credentials…</p>;
  }
  if (list.isError) {
    return <p role="alert">The credentials could not be loaded. Please try again later.</p>;
  }

  return (
    <section className="space-y-3" aria-labelledby="vault-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="vault-heading" className="text-lg font-semibold">
          Test credentials
        </h2>
        {writable && !adding && (
          <button
            type="button"
            className={secondaryButton}
            onClick={() => {
              setAdding(true);
              setMessage(null);
            }}
          >
            Give a credential
          </button>
        )}
      </div>
      <p className="text-sm text-ink-muted">
        Give the testing team the accounts and keys they need here instead of by e-mail. Secrets are encrypted and only
        the testing team can read them; they are not shown here again. All secrets are deleted when the engagement ends.
      </p>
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
      {adding && (
        <VaultForm
          onCancel={() => {
            setAdding(false);
          }}
          onSubmit={async (input: VaultInput) => {
            const ok = await perform("The credential was stored for the testing team.", () =>
              api.POST("/engagements/{engagementId}/vault", { params: { path: { engagementId } }, body: input }),
            );
            if (ok) {
              setAdding(false);
            }
            return ok;
          }}
        />
      )}
      {list.data.length === 0 ? (
        <p className="text-sm text-ink-muted">No credentials were given yet.</p>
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
                {e.editable && (
                  <span className="flex gap-2">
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
                    {deleting === e.id ? (
                      <button
                        type="button"
                        className={dangerButton}
                        onClick={() =>
                          void perform("The credential was deleted.", () =>
                            api.DELETE("/engagements/{engagementId}/vault/{entryId}", {
                              params: { path: { engagementId, entryId: e.id }, ...ifMatch(e.version) },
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
                )}
              </div>
              <p className="text-ink-muted">
                {secretStateText(e)} · {e.created_via === "portal" ? "given by your organization" : "recorded by the testing team"}
              </p>
              {editing === e.id && (
                <VaultForm
                  initial={e}
                  onCancel={() => {
                    setEditing(null);
                  }}
                  onSubmit={async (input: VaultInput) => {
                    const ok = await perform("The credential was changed.", () =>
                      api.PUT("/engagements/{engagementId}/vault/{entryId}", {
                        params: { path: { engagementId, entryId: e.id }, ...ifMatch(e.version) },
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
