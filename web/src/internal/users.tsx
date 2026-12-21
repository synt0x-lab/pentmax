// User administration for admins. The server enforces every
// rule (admin policy, re-authentication, last admin, own account); the UI
// only hides actions that cannot succeed and explains refusals.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { minPasswordLength, newPasswordMessage, toProblem, type Problem } from "../shared/problem";
import { Notice } from "../shared/Shell";
import {
  cardClass,
  dangerButton,
  inputClass,
  labelClass,
  primaryButton,
  secondaryButton,
} from "../shared/ui";
import { api, type AdminUser, type InternalRole, type Role } from "./api/client";
import { useReauth } from "./reauth";
import { UserTokensSection } from "./tokens";

const usersQueryKey = ["users"] as const;

/** Roles an administrator can assign. */
const internalRoles: readonly { value: InternalRole; label: string }[] = [
  { value: "admin", label: "Admin" },
  { value: "pentester", label: "Pentester" },
];

const roleLabel = (r: Role) => (r === "client" ? "Client (portal)" : (internalRoles.find((x) => x.value === r)?.label ?? r));

async function fetchUsers(): Promise<readonly AdminUser[]> {
  const { data, response } = await api.GET("/users");
  if (data !== undefined) {
    return responseArray(data.users);
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

const codeMessages: Partial<Record<string, string>> = {
  self: "This change cannot be applied to your own account.",
  last_admin: "The last active admin cannot be deactivated or demoted.",
  conflict: "The user was changed in the meantime. Check the current data and try again.",
  email_taken: "This e-mail address is already in use.",
  surface_change: "Portal accounts and internal accounts cannot be converted into each other.",
  reauthentication_required: "Your password confirmation has expired. Please try again.",
  account_removed: "This account was removed; it cannot be changed any more.",
  account_active: "Deactivate the account before removing it.",
  owns_engagements: "The account owns engagements. Make someone else their owner first.",
  portal_account: "Portal accounts are removed by revoking their portal access at the client contact.",
};

/** User-facing message for a refused administrative change. */
function adminErrorMessage(p: Problem): string {
  const policy = newPasswordMessage(p, "The password");
  if (policy !== null) {
    return policy;
  }
  if (p.code === "invalid_field" && p.field === "confirm_email") {
    return "The typed e-mail address does not match the account.";
  }
  const byCode = p.code === undefined ? undefined : codeMessages[p.code];
  if (byCode !== undefined) {
    return byCode;
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The user no longer exists.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

interface AdminResult {
  readonly data?: AdminUser;
  readonly error?: unknown;
  readonly response: Response;
}

type Perform = (success: string, call: () => Promise<AdminResult>) => Promise<boolean>;

function formatTime(s: string | undefined): string {
  return s === undefined ? "—" : new Date(s).toLocaleString();
}

function isLocked(u: AdminUser): boolean {
  return u.locked_until !== undefined;
}

export function UsersPage({ currentUserId }: { readonly currentUserId: string }) {
  const queryClient = useQueryClient();
  const users = useQuery({ queryKey: usersQueryKey, queryFn: fetchUsers });
  const { guard, dialog } = useReauth();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const perform: Perform = async (success, call) => {
    setMessage(null);
    let result: AdminResult | null;
    try {
      result = await guard(call);
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return false;
    }
    if (result === null) {
      return false; // password confirmation cancelled
    }
    if (result.data !== undefined) {
      await queryClient.invalidateQueries({ queryKey: usersQueryKey });
      setMessage({ ok: true, text: success });
      return true;
    }
    setMessage({ ok: false, text: adminErrorMessage(toProblem(result.response, result.error)) });
    return false;
  };

  if (users.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (users.isError) {
    return <Notice heading="Users">The user list could not be loaded. Please try again later.</Notice>;
  }
  const selected = users.data.find((u) => u.id === selectedId);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">Users</h1>
        {!creating && (
          <button
            type="button"
            className={primaryButton}
            onClick={() => {
              setCreating(true);
              setMessage(null);
            }}
          >
            New user
          </button>
        )}
      </div>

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

      {creating && (
        <CreateUserForm
          perform={perform}
          onDone={() => {
            setCreating(false);
          }}
        />
      )}

      <div className="overflow-x-auto rounded-lg border border-line bg-surface shadow-sm">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-alt text-left text-ink-muted">
            <tr>
              <th scope="col" className="px-4 py-2 font-medium">Name</th>
              <th scope="col" className="px-4 py-2 font-medium">E-mail address</th>
              <th scope="col" className="px-4 py-2 font-medium">Role</th>
              <th scope="col" className="px-4 py-2 font-medium">Status</th>
              <th scope="col" className="px-4 py-2 font-medium">Last sign-in</th>
              <th scope="col" className="px-4 py-2"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {users.data.map((u) => (
              <tr key={u.id} className={u.id === selectedId ? "bg-surface-alt" : undefined}>
                <td className="px-4 py-2">
                  {u.display_name}
                  {u.id === currentUserId && <span className="ml-2 text-xs text-ink-muted">(you)</span>}
                </td>
                <td className="px-4 py-2">{u.email}</td>
                <td className="px-4 py-2">{roleLabel(u.role)}</td>
                <td className="px-4 py-2">
                  <StatusBadges user={u} />
                </td>
                <td className="px-4 py-2 text-ink-muted">{formatTime(u.last_login_at)}</td>
                <td className="px-4 py-2 text-right">
                  <button
                    type="button"
                    className={secondaryButton}
                    aria-label={`Manage ${u.email}`}
                    onClick={() => {
                      setSelectedId(u.id);
                      setMessage(null);
                    }}
                  >
                    Manage
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected !== undefined && (
        <UserDetail
          key={selected.id}
          user={selected}
          isSelf={selected.id === currentUserId}
          perform={perform}
          onClose={() => {
            setSelectedId(null);
          }}
        />
      )}
      {dialog}
    </div>
  );
}

function Badge({ tone, children }: { readonly tone: "green" | "slate" | "red" | "amber"; readonly children: ReactNode }) {
  const tones = {
    green: "bg-green-100 text-green-900",
    slate: "bg-slate-200 text-slate-800",
    red: "bg-red-100 text-red-900",
    amber: "bg-amber-100 text-amber-900",
  };
  return <span className={`mr-1 inline-block rounded px-2 py-0.5 text-xs ${tones[tone]}`}>{children}</span>;
}

function StatusBadges({ user }: { readonly user: AdminUser }) {
  if (user.removed_at !== undefined) {
    return <Badge tone="slate">Removed</Badge>;
  }
  return (
    <>
      {user.active ? <Badge tone="green">Active</Badge> : <Badge tone="slate">Deactivated</Badge>}
      {isLocked(user) && <Badge tone="red">Locked until {formatTime(user.locked_until)}</Badge>}
      {user.password_change_required && <Badge tone="amber">Must change password</Badge>}
      {!user.has_password && <Badge tone="slate">No password</Badge>}
      {!user.mfa_enabled && <Badge tone="amber">No second factor</Badge>}
    </>
  );
}

function CreateUserForm({ perform, onDone }: { readonly perform: Perform; readonly onDone: () => void }) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<InternalRole>("pentester");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    const ok = await perform(
      `${email} was created. Share the temporary password through a secure channel; it must be changed at the first sign-in.`,
      () => api.POST("/users", { body: { email, display_name: name, role, password } }),
    );
    setPending(false);
    setPassword("");
    if (ok) {
      onDone();
    }
  }

  return (
    <section className={cardClass} aria-labelledby="create-user-heading">
      <h2 id="create-user-heading" className="mb-4 text-lg font-semibold">
        New user
      </h2>
      <form
        className="grid gap-4 sm:grid-cols-2"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <label className={labelClass}>
          E-mail address
          <input
            className={inputClass}
            type="email"
            required
            maxLength={254}
            autoComplete="off"
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Display name
          <input
            className={inputClass}
            required
            maxLength={200}
            autoComplete="off"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
          />
        </label>
        <RoleSelect value={role} onChange={setRole} />
        <p className="text-xs text-ink-muted sm:col-span-2">
          Client portal accounts are not created here: they are invited from a client contact on the Clients page.
        </p>
        <label className={labelClass}>
          Temporary password
          <input
            className={inputClass}
            type="password"
            required
            minLength={minPasswordLength}
            maxLength={512}
            autoComplete="new-password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
          />
          <span className="mt-1 block text-xs font-normal text-ink-muted">
            At least {minPasswordLength} characters. The user must change it at the first sign-in.
          </span>
        </label>
        <div className="flex gap-3 sm:col-span-2">
          <button type="submit" disabled={pending} className={primaryButton}>
            {pending ? "Creating…" : "Create user"}
          </button>
          <button type="button" className={secondaryButton} onClick={onDone}>
            Cancel
          </button>
        </div>
      </form>
    </section>
  );
}

function RoleSelect({
  value,
  onChange,
  disabled = false,
}: {
  readonly value: InternalRole;
  readonly onChange: (r: InternalRole) => void;
  readonly disabled?: boolean;
}) {
  return (
    <label className={labelClass}>
      Role
      <select
        className={inputClass}
        value={value}
        disabled={disabled}
        onChange={(e) => {
          const r = internalRoles.find((x) => x.value === e.target.value);
          if (r !== undefined) {
            onChange(r.value);
          }
        }}
      >
        {internalRoles.map((r) => (
          <option key={r.value} value={r.value}>
            {r.label}
          </option>
        ))}
      </select>
    </label>
  );
}

interface UserDetailProps {
  readonly user: AdminUser;
  readonly isSelf: boolean;
  readonly perform: Perform;
  readonly onClose: () => void;
}

function UserDetail({ user, isSelf, perform, onClose }: UserDetailProps) {
  const [name, setName] = useState(user.display_name);
  const isPortal = user.role === "client";
  const [role, setRole] = useState<InternalRole>(user.role === "client" ? "pentester" : user.role);
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const path = { params: { path: { id: user.id } } };

  async function run(success: string, call: () => Promise<AdminResult>) {
    setPending(true);
    await perform(success, call);
    setPending(false);
  }

  if (user.removed_at !== undefined) {
    return (
      <section className={`${cardClass} space-y-4`} aria-labelledby="user-detail-heading">
        <div className="flex items-start justify-between">
          <h2 id="user-detail-heading" className="text-lg font-semibold">
            {user.display_name}
          </h2>
          <button type="button" className={secondaryButton} onClick={onClose}>
            Close
          </button>
        </div>
        <p className="text-sm text-ink-muted">
          This account was removed for good on {formatTime(user.removed_at)}. Its address and name were erased; what it
          did stays attributed to it in the history and the audit log.
        </p>
      </section>
    );
  }

  return (
    <section className={`${cardClass} space-y-6`} aria-labelledby="user-detail-heading">
      <div className="flex items-start justify-between">
        <div>
          <h2 id="user-detail-heading" className="text-lg font-semibold">
            {user.display_name}
          </h2>
          <p className="text-sm text-ink-muted">
            {user.email} · created {formatTime(user.created_at)}
            {user.failed_logins > 0 && ` · ${String(user.failed_logins)} failed sign-in attempts`}
          </p>
        </div>
        <button type="button" className={secondaryButton} onClick={onClose}>
          Close
        </button>
      </div>

      <form
        className="grid items-end gap-4 sm:grid-cols-[1fr_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          void run("The name was saved.", () => api.PATCH("/users/{id}", { ...path, body: { display_name: name } }));
        }}
      >
        <label className={labelClass}>
          Display name
          <input
            className={inputClass}
            required
            maxLength={200}
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={pending || name === user.display_name} className={secondaryButton}>
          Save name
        </button>
      </form>

      {isPortal ? (
        <p className="text-sm text-ink-muted">
          This is a client portal account. It belongs to a client through its contact, and its role cannot be
          changed.
        </p>
      ) : (
        <form
          className="grid items-end gap-4 sm:grid-cols-[1fr_auto]"
          onSubmit={(e) => {
            e.preventDefault();
            void run(
              `The role was changed to ${roleLabel(role)}. The user's sessions and API tokens were ended.`,
              () => api.PATCH("/users/{id}", { ...path, body: { role } }),
            );
          }}
        >
          <RoleSelect value={role} onChange={setRole} disabled={isSelf} />
          <button type="submit" disabled={pending || isSelf || role === user.role} className={secondaryButton}>
            Change role
          </button>
        </form>
      )}

      {isSelf ? (
        <p className="text-sm text-ink-muted">
          You cannot change the role, deactivate or set the password of your own account here. Change your own
          password and second factors on the Account page.
        </p>
      ) : (
        <>
          <form
            className="grid items-end gap-4 sm:grid-cols-[1fr_auto]"
            onSubmit={(e) => {
              e.preventDefault();
              void run(
                "A temporary password was set. The lockout was cleared and the user's sessions and API tokens were ended.",
                () => api.PUT("/users/{id}/password", { ...path, body: { password } }),
              ).then(() => {
                setPassword("");
              });
            }}
          >
            <label className={labelClass}>
              New temporary password
              <input
                className={inputClass}
                type="password"
                required
                minLength={minPasswordLength}
                maxLength={512}
                autoComplete="new-password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                }}
              />
            </label>
            <button type="submit" disabled={pending} className={secondaryButton}>
              Set password
            </button>
          </form>

          <div className="flex flex-wrap gap-3">
            {isLocked(user) && (
              <button
                type="button"
                disabled={pending}
                className={secondaryButton}
                onClick={() => {
                  void run("The account was unlocked.", () => api.POST("/users/{id}/unlock", path));
                }}
              >
                Unlock
              </button>
            )}
            {user.mfa_enabled && (
              <button
                type="button"
                disabled={pending}
                className={secondaryButton}
                onClick={() => {
                  void run(
                    "The second factors were removed and the user's sessions and API tokens were ended. The user sets up a new one at the next sign-in.",
                    () => api.DELETE("/users/{id}/mfa", path),
                  );
                }}
              >
                Reset second factors
              </button>
            )}
            {user.active ? (
              <button
                type="button"
                disabled={pending}
                className={dangerButton}
                onClick={() => {
                  void run("The user was deactivated, signed out everywhere and their API tokens were revoked.", () =>
                    api.POST("/users/{id}/deactivate", path),
                  );
                }}
              >
                Deactivate
              </button>
            ) : (
              <button
                type="button"
                disabled={pending}
                className={secondaryButton}
                onClick={() => {
                  void run("The user was reactivated.", () => api.POST("/users/{id}/reactivate", path));
                }}
              >
                Reactivate
              </button>
            )}
          </div>
          {!user.active && !isPortal && <RemoveUserForm user={user} perform={perform} />}
        </>
      )}
      {!isPortal && <UserTokensSection userId={user.id} />}
    </section>
  );
}


/**
 * Removing an account for good cannot be undone, so the admin
 * types the account's address to confirm. Only for deactivated internal
 * accounts; portal accounts are removed by revoking their portal access.
 */
function RemoveUserForm({ user, perform }: { readonly user: AdminUser; readonly perform: Perform }) {
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const matches = confirm.trim().toLowerCase() === user.email.toLowerCase();

  return (
    <form
      className="space-y-3 rounded-md border border-red-200 bg-red-50 p-4"
      aria-label="Remove account"
      onSubmit={(e) => {
        e.preventDefault();
        setPending(true);
        void perform(
          "The account was removed. Its address and name were erased, and it was taken off every engagement team.",
          () => api.POST("/users/{id}/remove", { params: { path: { id: user.id } }, body: { confirm_email: confirm } }),
        ).finally(() => {
          setPending(false);
        });
      }}
    >
      <h3 className="font-semibold text-red-900">Remove account for good</h3>
      <p className="text-sm text-red-900">
        Erases the account's e-mail address, name, password, second factors and sessions, and takes it off every
        engagement team. Findings, comments and the audit log keep referring to it as a removed user. This cannot be
        undone. Engagements it owns need another owner first.
      </p>
      <label className={labelClass}>
        Type {user.email} to confirm
        <input
          className={inputClass}
          autoComplete="off"
          maxLength={254}
          value={confirm}
          onChange={(e) => {
            setConfirm(e.target.value);
          }}
        />
      </label>
      <button type="submit" disabled={pending || !matches} className={dangerButton}>
        Remove account
      </button>
    </form>
  );
}