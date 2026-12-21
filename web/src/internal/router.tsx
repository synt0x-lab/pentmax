// Route tree of the internal application (code-based TanStack Router).
import {
  createRootRoute,
  createRoute,
  createRouter,
  Link,
  Navigate,
  Outlet,
  useLocation,
  type RouterHistory,
} from "@tanstack/react-router";
import { MFAEnrolmentForm, SecondFactorForm, SecuritySettings } from "../shared/mfa";
import { OwnTokensSection } from "./tokens";
import { PasswordChangeForm } from "../shared/PasswordChangeForm";
import { NavGroup, Notice, Shell, SidebarShell, sidebarLink } from "../shared/Shell";
import { ForgotPasswordPage, ResetPasswordPage } from "../shared/PasswordReset";
import { SignInForm } from "../shared/SignInForm";
import { passwordResetClient, usePasswordResetAvailable } from "./passwordReset";
import { useMFAClient } from "./mfa";
import { useSession, useSessionActions } from "./session";
import { ChecklistTemplatesPage } from "./checklists";
import { ClientsPage } from "./clients";
import { EngagementsPage, isEngagementTab } from "./engagements";
import { HomePage } from "./home";
import { LibraryPage } from "./library";
import { RendererStatusSection } from "./renderer";
import { AboutPage } from "./about";
import { RetentionSection } from "./retention";
import { AuditAnchorSection } from "./auditAnchor";
import { BackupSection } from "./backup";
import { DiskSection } from "./disk";
import { QuestionnaireTemplatesPage } from "./questionnaires";
import { ReportTemplatesPage } from "./reportTemplates";
import { SearchBox, SearchPage } from "./search";
import { SettingsPage } from "./review";
import { UsersPage } from "./users";


/**
 * Every page requires a session. Without one, the sign-in form is shown in
 * place of the page, so the URL is kept and no redirect parameter (an open
 * redirect risk) is needed. The password reset pages are for people who
 * cannot sign in.
 */
function Root() {
  const path = useLocation({ select: (l) => l.pathname });
  if (path === "/forgot-password" || path === "/reset-password") {
    return (
      <Shell title="Pentmax">
        <Outlet />
      </Shell>
    );
  }
  return <SessionRoot />;
}

function SessionRoot() {
  const session = useSession();
  const actions = useSessionActions();
  const mfa = useMFAClient();

  if (session.isPending) {
    return (
      <Shell title="Pentmax">
        <p className="text-ink-muted">Loading…</p>
      </Shell>
    );
  }
  if (session.isError) {
    return (
      <Shell title="Pentmax">
        <Notice heading="Something went wrong">
          The server could not be reached. Please try again later.
        </Notice>
      </Shell>
    );
  }
  if (session.data === null) {
    return (
      <Shell title="Pentmax">
        <SignIn onSignIn={actions.signIn} />
      </Shell>
    );
  }

  const { user } = session.data;
  const signOut = (
    <button
      type="button"
      className="rounded-md border border-nav-line px-3 py-1 text-nav-ink hover:bg-nav-active hover:text-nav-strong"
      onClick={() => {
        void actions.signOut();
      }}
    >
      Sign out
    </button>
  );

  // A partial session allows nothing but its pending step; the server enforces this, the UI shows only that step.
  if (session.data.state === "partial") {
    const step = session.data.pending_step ?? "password_change";
    return (
      <Shell
        title="Pentmax"
        nav={
          <div className="flex flex-1 items-center gap-6 text-sm">
            <span className="ml-auto text-nav-ink">{user.display_name}</span>
            {signOut}
          </div>
        }
      >
        {step === "mfa_verification" && <SecondFactorForm client={mfa} />}
        {step === "mfa_enrolment" && <MFAEnrolmentForm client={mfa} />}
        {step === "password_change" && (
          <PasswordChangeForm
            heading="Choose a new password"
            onChange={actions.changePassword}
          >
            Your password was set by an administrator. Choose your own password
            to continue. Enter the password you signed in with as the current
            password.
          </PasswordChangeForm>
        )}
      </Shell>
    );
  }

  return (
    <SidebarShell
      title="Pentmax"
      nav={
        <nav className="flex flex-col gap-5 text-sm" aria-label="Main">
          <NavGroup label="Work">
            <Link to="/" activeOptions={{ exact: true }} className={sidebarLink}>
              Home
            </Link>
            <Link to="/engagements" className={sidebarLink}>
              Engagements
            </Link>
            <Link to="/clients" className={sidebarLink}>
              Clients
            </Link>
          </NavGroup>
          <NavGroup label="Knowledge">
            <Link to="/library" className={sidebarLink}>
              Library
            </Link>
            <Link to="/checklists" className={sidebarLink}>
              Checklists
            </Link>
          </NavGroup>
          {user.role === "admin" && (
            <NavGroup label="Administration">
              <Link to="/users" className={sidebarLink}>
                Users
              </Link>
              <Link to="/report-templates" className={sidebarLink}>
                Report templates
              </Link>
              <Link to="/questionnaires" className={sidebarLink}>
                Questionnaires
              </Link>
              <Link to="/settings" className={sidebarLink}>
                Settings
              </Link>
            </NavGroup>
          )}
          <NavGroup label="Pentmax">
            <Link to="/about" className={sidebarLink}>
              About
            </Link>
          </NavGroup>
        </nav>
      }
      footer={
        <div className="flex flex-wrap items-center gap-2 px-1 text-sm">
          <Link to="/account" className="flex min-w-0 flex-1 flex-col rounded-md px-1.5 py-1 hover:bg-nav-active">
            <span className="truncate font-medium text-nav-strong">{user.display_name}</span>
            <span className="text-xs text-nav-muted">{user.role === "admin" ? "Administrator" : "Pentester"}</span>
          </Link>
          {signOut}
        </div>
      }
      tools={<SearchBox />}
    >
      <Outlet />
    </SidebarShell>
  );
}

/** The sign-in form; it offers the reset only when mail is configured. */
function SignIn({ onSignIn }: { readonly onSignIn: Parameters<typeof SignInForm>[0]["onSignIn"] }) {
  const resetAvailable = usePasswordResetAvailable();
  return (
    <SignInForm
      heading="Sign in to Pentmax"
      intro={{
        title: "Penetration tests, from scope to signed report.",
        text: "Scope, rules of engagement, findings, evidence, reviews, reports and the client portal, on your own server.",
        points: ["Findings with CVSS 3.1 and 4.0", "Versioned PDF and DOCX reports, with optional review", "A client portal for reports, fixes and retests"],
      }}
      onSignIn={onSignIn}
      footer={
        resetAvailable ? (
          <Link to="/forgot-password" className="font-medium text-accent hover:text-accent-hover">
            Forgot your password?
          </Link>
        ) : undefined
      }
    />
  );
}

const rootRoute = createRootRoute({
  component: Root,
  notFoundComponent: () => (
    <Notice heading="Page not found">This page does not exist.</Notice>
  ),
});

function Home() {
  const session = useSession();
  return <HomePage name={session.data?.user.display_name ?? ""} />;
}

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: Home,
});

const aboutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/about",
  component: AboutPage,
});

function AccountPage() {
  const actions = useSessionActions();
  const mfa = useMFAClient();
  return (
    <div className="space-y-6">
      <PasswordChangeForm
        heading="Change your password"
        onChange={actions.changePassword}
        successMessage="Your password was changed. You were signed out on all other devices and your API tokens were revoked."
      >
        After the change you stay signed in here; every other session of your
        account and every API token ends.
      </PasswordChangeForm>
      <SecuritySettings client={mfa} />
      <OwnTokensSection />
    </div>
  );
}

const accountRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/account",
  component: AccountPage,
});

/** Admins only; the server answers 404 to everyone else as well. */
function UsersRoute() {
  const session = useSession();
  const user = session.data?.user;
  if (user?.role !== "admin") {
    return <Notice heading="Page not found">This page does not exist.</Notice>;
  }
  return <UsersPage currentUserId={user.id} />;
}

const usersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/users",
  component: UsersRoute,
});

/** Admins only; the server refuses changes from everyone else. */
function SettingsRoute() {
  const session = useSession();
  if (session.data?.user.role !== "admin") {
    return <Notice heading="Page not found">This page does not exist.</Notice>;
  }
  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">Settings</h1>
        <p className="text-sm text-ink-muted">The finding review, the report renderer, retention, the audit anchor, disk and backups.</p>
      </div>
      <SettingsPage />
      <RendererStatusSection />
      <RetentionSection />
      <AuditAnchorSection />
      <DiskSection />
      <BackupSection />
    </div>
  );
}

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  component: SettingsRoute,
});

/** Admins only; the server answers 404 to everyone else as well. */
function ReportTemplatesRoute() {
  const session = useSession();
  if (session.data?.user.role !== "admin") {
    return <Notice heading="Page not found">This page does not exist.</Notice>;
  }
  return <ReportTemplatesPage />;
}

const reportTemplatesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/report-templates",
  component: ReportTemplatesRoute,
});

/** Admins only; the server refuses changes from everyone else. */
function QuestionnaireTemplatesRoute() {
  const session = useSession();
  if (session.data?.user.role !== "admin") {
    return <Notice heading="Page not found">This page does not exist.</Notice>;
  }
  return <QuestionnaireTemplatesPage />;
}

const questionnaireTemplatesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/questionnaires",
  component: QuestionnaireTemplatesRoute,
});

/** Every internal user; pentesters read the clients of their engagements. */
function ClientsRoute() {
  const session = useSession();
  const open = useLocation({ select: (l) => l.state.open });
  return <ClientsPage key={open ?? ""} canEdit={session.data?.user.role === "admin"} openId={open} />;
}

/** Every internal user; pentesters see their assigned engagements. */
function EngagementsRoute() {
  const session = useSession();
  const open = useLocation({ select: (l) => l.state.open });
  const tab = useLocation({ select: (l) => l.state.tab });
  return (
    <EngagementsPage
      key={open ?? ""}
      canEdit={session.data?.user.role === "admin"}
      openId={open}
      openTab={isEngagementTab(tab) ? tab : undefined}
    />
  );
}

const engagementsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements",
  component: EngagementsRoute,
});

/**
 * The link of a notification mail: the engagement opens from the
 * history state, as from the list; the address bar keeps /engagements.
 */
const engagementLinkRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId",
  component: function EngagementLink() {
    const { engagementId } = engagementLinkRoute.useParams();
    return <Navigate to="/engagements" state={{ open: engagementId }} replace />;
  },
});

const signInLink = (
  <Link to="/" className="text-ink-soft underline hover:text-ink">
    Back to sign-in
  </Link>
);

const forgotPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/forgot-password",
  component: () => <ForgotPasswordPage client={passwordResetClient} signInLink={signInLink} />,
});

const resetPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/reset-password",
  component: () => (
    <ResetPasswordPage
      client={passwordResetClient}
      signInLink={signInLink}
      forgotLink={
        <Link to="/forgot-password" className="text-ink-soft underline hover:text-ink">
          Ask for a new link
        </Link>
      }
    />
  ),
});

const clientsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/clients",
  component: ClientsRoute,
});

/** Every internal user edits the library; only admins delete templates. */
function LibraryRoute() {
  const session = useSession();
  const open = useLocation({ select: (l) => l.state.open });
  return <LibraryPage key={open ?? ""} canDelete={session.data?.user.role === "admin"} openId={open} />;
}

const libraryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/library",
  component: LibraryRoute,
});

/** Every internal user edits checklist templates; only admins delete them. */
function ChecklistsRoute() {
  const session = useSession();
  return <ChecklistTemplatesPage canDelete={session.data?.user.role === "admin"} />;
}

const checklistsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/checklists",
  component: ChecklistsRoute,
});

/** The words are kept in the history state, not in the URL. */
function SearchRoute() {
  const search = useLocation({ select: (l) => l.state.search });
  return <SearchPage key={search ?? ""} />;
}

const searchRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/search",
  component: SearchRoute,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  aboutRoute,
  accountRoute,
  checklistsRoute,
  clientsRoute,
  engagementsRoute,
  engagementLinkRoute,
  forgotPasswordRoute,
  libraryRoute,
  questionnaireTemplatesRoute,
  reportTemplatesRoute,
  resetPasswordRoute,
  searchRoute,
  settingsRoute,
  usersRoute,
]);

export function createAppRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    ...(history === undefined ? {} : { history }),
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
