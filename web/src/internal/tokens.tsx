// Personal API tokens. Internal users create tokens for
// the command-line client and scripts on their Account page; creating one
// needs a recent re-authentication. A new token's secret is shown once,
// lives in this component's state only (never in the query cache) and is
// gone when the user dismisses it. Admins list and revoke the tokens of any
// user on the user's detail.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, type ApiToken, type ApiTokenScope } from "./api/client";
import { useReauth } from "./reauth";

const ownKey = ["session", "tokens"] as const;
const userKey = (userId: string) => ["users", userId, "tokens"] as const;

type Message = { ok: boolean; text: string } | null;

function formatTime(s: string | undefined): string {
  return s === undefined ? "" : new Date(s).toLocaleString();
}

function scopeLabel(scope: ApiTokenScope): string {
  return scope === "write" ? "Read and write" : "Read only";
}

/** The user-facing text of a refused token request. */
export function tokenErrorMessage(p: Problem): string {
  if (p.code === "too_many_tokens") {
    return "You have as many tokens as allowed. Revoke one you no longer use first.";
  }
  if (p.code === "invalid_field") {
    const byField: Record<string, string> = {
      name: "Give the token a name of at most 100 characters.",
      scope: "Choose what the token may do.",
      expires_in_days: "Choose a lifetime within the allowed range.",
    };
    const text = p.field === undefined ? undefined : byField[p.field];
    if (text !== undefined) {
      return text;
    }
  }
  if (p.status === 404) {
    return "The token does not exist any more.";
  }
  return "The request failed. Please try again.";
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



/** The table of tokens; onRevoke is called with a token to revoke. */
function TokenTable({
  tokens,
  pending,
  onRevoke,
}: {
  readonly tokens: readonly ApiToken[];
  readonly pending: boolean;
  readonly onRevoke: (t: ApiToken) => void;
}) {
  if (tokens.length === 0) {
    return <p className="text-sm text-ink-muted">No API tokens.</p>;
  }
  return (
    <table className="w-full text-left text-sm">
      <thead className="text-ink-muted">
        <tr>
          <th className="py-2 pr-4 font-medium">Name</th>
          <th className="py-2 pr-4 font-medium">Access</th>
          <th className="py-2 pr-4 font-medium">Created</th>
          <th className="py-2 pr-4 font-medium">Expires</th>
          <th className="py-2 pr-4 font-medium">Last used</th>
          <th className="py-2 font-medium">
            <span className="sr-only">Actions</span>
          </th>
        </tr>
      </thead>
      <tbody className="divide-y divide-line">
        {tokens.map((t) => (
          <tr key={t.id}>
            <td className="py-2 pr-4 break-all">{t.name}</td>
            <td className="py-2 pr-4">{scopeLabel(t.scope)}</td>
            <td className="py-2 pr-4">{formatTime(t.created_at)}</td>
            <td className="py-2 pr-4">{formatTime(t.expires_at)}</td>
            <td className="py-2 pr-4">{t.last_used_at === undefined ? "Never" : formatTime(t.last_used_at)}</td>
            <td className="py-2 text-right">
              <button
                type="button"
                className={dangerButton}
                disabled={pending}
                aria-label={`Revoke ${t.name}`}
                onClick={() => {
                  onRevoke(t);
                }}
              >
                Revoke
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** A new token's secret, shown once. */
function NewSecret({ name, secret, onDone }: { readonly name: string; readonly secret: string; readonly onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-2 rounded-md bg-amber-50 p-4" role="region" aria-label="New API token">
      <p className="text-sm font-medium text-amber-900">
        Copy the token “{name}” now. It is shown only this once; pentmax stores only a hash of it.
      </p>
      <pre className="overflow-x-auto break-all whitespace-pre-wrap font-mono text-sm" data-testid="new-token">
        {secret}
      </pre>
      <div className="flex flex-wrap items-center gap-2 text-sm">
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
        <button type="button" className={secondaryButton} onClick={onDone}>
          Done
        </button>
        {copied && <span className="text-ink-muted">Copied.</span>}
      </div>
      <p className="text-xs text-ink-muted">
        Keep it like a password: in a secret store or a file only you can read, never in a repository or a command line.
      </p>
    </div>
  );
}

/** The API tokens of the signed-in user (Account page). */
export function OwnTokensSection() {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: ownKey,
    queryFn: async () => {
      const { data, response } = await api.GET("/session/tokens");
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return data;
    },
  });
  const { guard, dialog } = useReauth();
  const [message, setMessage] = useState<Message>(null);
  const [pending, setPending] = useState(false);
  const [name, setName] = useState("");
  const [scope, setScope] = useState<ApiTokenScope>("read");
  const [days, setDays] = useState<number | null>(null);
  const [created, setCreated] = useState<{ name: string; secret: string } | null>(null);

  const limits = list.data;
  const lifetime = days ?? limits?.default_lifetime_days ?? 30;

  async function create() {
    setMessage(null);
    setPending(true);
    try {
      const result = await guard(() =>
        api.POST("/session/tokens", { body: { name: name.trim(), scope, expires_in_days: lifetime } }),
      );
      if (result === null) {
        return;
      }
      if (result.data === undefined) {
        setMessage({ ok: false, text: tokenErrorMessage(toProblem(result.response, result.error)) });
        return;
      }
      setCreated({ name: result.data.token.name, secret: result.data.secret });
      setName("");
      await queryClient.invalidateQueries({ queryKey: ownKey });
    } catch {
      setMessage({ ok: false, text: "The request failed. Please try again." });
    } finally {
      setPending(false);
    }
  }

  async function revoke(t: ApiToken) {
    setMessage(null);
    setPending(true);
    try {
      const { response, error } = await api.DELETE("/session/tokens/{tokenId}", {
        params: { path: { tokenId: t.id } },
      });
      setMessage(
        response.ok
          ? { ok: true, text: `The token “${t.name}” was revoked.` }
          : { ok: false, text: tokenErrorMessage(toProblem(response, error)) },
      );
      await queryClient.invalidateQueries({ queryKey: ownKey });
    } catch {
      setMessage({ ok: false, text: "The request failed. Please try again." });
    } finally {
      setPending(false);
    }
  }

  return (
    <section className={`${cardClass} space-y-4`} aria-labelledby="api-tokens-heading">
      <div>
        <h2 id="api-tokens-heading" className="text-lg font-semibold">
          API tokens
        </h2>
        <p className="text-sm text-ink-muted">
          Tokens let the command-line client (pentmax-cli) and your scripts read your engagements and findings, and
          with write access create and change draft findings and upload evidence. A token can do no more than you can,
          and it ends when your password or role changes, your second factors are reset or your account is deactivated.
        </p>
      </div>
      <MessageLine message={message} />
      {created !== null && (
        <NewSecret
          name={created.name}
          secret={created.secret}
          onDone={() => {
            setCreated(null);
          }}
        />
      )}
      {list.isError ? (
        <p role="alert" className="text-sm text-red-800">
          The tokens could not be loaded.
        </p>
      ) : list.data === undefined ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : (
        <TokenTable
          tokens={responseArray(list.data.items)}
          pending={pending}
          onRevoke={(t) => {
            void revoke(t);
          }}
        />
      )}
      <form
        className="grid items-end gap-4 sm:grid-cols-[1fr_auto_auto_auto]"
        aria-label="Create an API token"
        onSubmit={(e) => {
          e.preventDefault();
          void create();
        }}
      >
        <label className={labelClass}>
          Token name
          <input
            className={inputClass}
            required
            maxLength={100}
            placeholder="CI pipeline"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Access
          <select
            className={inputClass}
            value={scope}
            onChange={(e) => {
              setScope(e.target.value === "write" ? "write" : "read");
            }}
          >
            <option value="read">Read only</option>
            <option value="write">Read and write</option>
          </select>
        </label>
        <label className={labelClass}>
          Expires in (days)
          <input
            className={inputClass}
            type="number"
            required
            min={1}
            max={limits?.max_lifetime_days ?? 90}
            value={lifetime}
            onChange={(e) => {
              setDays(Number(e.target.value));
            }}
          />
        </label>
        <button type="submit" className={primaryButton} disabled={pending || name.trim() === "" || limits === undefined}>
          Create token
        </button>
      </form>
      {limits !== undefined && (
        <p className="text-xs text-ink-muted">
          At most {String(limits.max_per_user)} tokens, each for at most {String(limits.max_lifetime_days)} days.
          Creating a token asks you to confirm your password and second factor.
        </p>
      )}
      {dialog}
    </section>
  );
}

/** The API tokens of a user, for admins (user detail). */
export function UserTokensSection({ userId }: { readonly userId: string }) {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: userKey(userId),
    queryFn: async () => {
      const { data, response } = await api.GET("/users/{id}/tokens", { params: { path: { id: userId } } });
      if (data === undefined) {
        throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
      }
      return data;
    },
  });
  const [message, setMessage] = useState<Message>(null);
  const [pending, setPending] = useState(false);

  async function revoke(t: ApiToken) {
    setMessage(null);
    setPending(true);
    try {
      const { response, error } = await api.DELETE("/users/{id}/tokens/{tokenId}", {
        params: { path: { id: userId, tokenId: t.id } },
      });
      setMessage(
        response.ok
          ? { ok: true, text: `The token “${t.name}” was revoked.` }
          : { ok: false, text: tokenErrorMessage(toProblem(response, error)) },
      );
      await queryClient.invalidateQueries({ queryKey: userKey(userId) });
    } catch {
      setMessage({ ok: false, text: "The request failed. Please try again." });
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-2" role="region" aria-labelledby={`user-tokens-${userId}`}>
      <h3 id={`user-tokens-${userId}`} className="font-semibold">
        API tokens
      </h3>
      <MessageLine message={message} />
      {list.isError ? (
        <p role="alert" className="text-sm text-red-800">
          The tokens could not be loaded.
        </p>
      ) : list.data === undefined ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : (
        <TokenTable
          tokens={responseArray(list.data.items)}
          pending={pending}
          onRevoke={(t) => {
            void revoke(t);
          }}
        />
      )}
    </div>
  );
}
