// Route tree of the client portal (served under /portal/).
import {
  createRootRoute,
  createRoute,
  createRouter,
  Link,
  Outlet,
  useMatch,
  type RouterHistory,
} from "@tanstack/react-router";
import { MFAEnrolmentForm, SecondFactorForm, SecuritySettings } from "../shared/mfa";
import { PasswordChangeForm } from "../shared/PasswordChangeForm";
import { Notice, Shell } from "../shared/Shell";
import { ForgotPasswordPage, ResetPasswordPage } from "../shared/PasswordReset";
import { SignInForm } from "../shared/SignInForm";
import { EngagementDetail, EngagementList } from "./engagements";
import { InvitePage } from "./invite";
import { passwordResetClient, usePasswordResetAvailable } from "./passwordReset";
import { usePortalMFAClient } from "./mfa";
import { QuestionnairePage } from "./questionnaires";
import { usePortalSession, usePortalSessionActions } from "./session";

const title = "Pentmax Client Portal";

/** Every portal page requires a session; see the internal Root. */
function Root() {
  // The invitation and password reset pages are for people who cannot
  // sign in (yet).
  const invite = useMatch({ from: "/invite", shouldThrow: false });
  const forgot = useMatch({ from: "/forgot-password", shouldThrow: false });
  const reset = useMatch({ from: "/reset-password", shouldThrow: false });
  if (invite !== undefined || forgot !== undefined || reset !== undefined) {
    return (
      <Shell title={title}>
        <Outlet />
      </Shell>
    );
  }
  return <SessionRoot />;
}

/** Every other page requires a session. */
function SessionRoot() {
  const session = usePortalSession();
  const actions = usePortalSessionActions();
  const mfa = usePortalMFAClient();

  if (session.isPending) {
    return (
      <Shell title={title}>
        <p className="text-ink-muted">Loading…</p>
      </Shell>
    );
  }
  if (session.isError) {
    return (
      <Shell title={title}>
        <Notice heading="Something went wrong">Please try again later.</Notice>
      </Shell>
    );
  }
  if (session.data === null) {
    return (
      <Shell title={title}>
        <SignIn onSignIn={actions.signIn} />
      </Shell>
    );
  }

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
  const name = session.data.user.display_name;

  if (session.data.state === "partial") {
    const step = session.data.pending_step ?? "password_change";
    return (
      <Shell
        title={title}
        nav={
          <div className="flex flex-1 items-center gap-6 text-sm">
            <span className="ml-auto text-nav-ink">{name}</span>
            {signOut}
          </div>
        }
      >
        {step === "mfa_verification" && <SecondFactorForm client={mfa} />}
        {step === "mfa_enrolment" && <MFAEnrolmentForm client={mfa} />}
        {step === "password_change" && (
          <PasswordChangeForm heading="Choose a new password" onChange={actions.changePassword}>
            Your password was set by an administrator. Choose your own password to continue. Enter the password you
            signed in with as the current password.
          </PasswordChangeForm>
        )}
      </Shell>
    );
  }

  return (
    <Shell
      title={title}
      nav={
        <nav className="flex flex-1 items-center gap-6 text-sm" aria-label="Main">
          <Link to="/account" className="ml-auto text-nav-ink hover:text-nav-strong">
            {name}
          </Link>
          {signOut}
        </nav>
      }
    >
      <Outlet />
    </Shell>
  );
}

/** The sign-in form; it offers the reset only when mail is configured. */
function SignIn({ onSignIn }: { readonly onSignIn: Parameters<typeof SignInForm>[0]["onSignIn"] }) {
  const resetAvailable = usePasswordResetAvailable();
  return (
    <SignInForm
      heading="Sign in to the client portal"
      intro={{
        title: "Your penetration test, in one place.",
        text: "The reports your testers publish, the findings to fix, and the retests that confirm the fixes.",
        points: ["Download the published reports", "Report fixes and ask for a retest", "Answer scoping questions and share test credentials"],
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

function PortalHome() {
  const session = usePortalSession();
  const name = session.data?.user.display_name ?? "";
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight text-ink">Welcome, {name}</h1>
      <EngagementList />
    </div>
  );
}

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: PortalHome,
});

const inviteRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/invite",
  component: InvitePage,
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

const engagementRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId",
  component: function PortalEngagement() {
    const { engagementId } = engagementRoute.useParams();
    return <EngagementDetail key={engagementId} engagementId={engagementId} />;
  },
});

const questionnaireRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/engagements/$engagementId/questionnaires/$questionnaireId",
  component: function PortalQuestionnaire() {
    const { engagementId, questionnaireId } = questionnaireRoute.useParams();
    return <QuestionnairePage key={questionnaireId} engagementId={engagementId} questionnaireId={questionnaireId} />;
  },
});

function PortalAccount() {
  const actions = usePortalSessionActions();
  const mfa = usePortalMFAClient();
  return (
    <div className="space-y-6">
      <PasswordChangeForm
        heading="Change your password"
        onChange={actions.changePassword}
        successMessage="Your password was changed. You were signed out on all other devices."
      >
        After the change you stay signed in here; every other session of your account ends.
      </PasswordChangeForm>
      <SecuritySettings client={mfa} />
    </div>
  );
}

const accountRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/account",
  component: PortalAccount,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  inviteRoute,
  forgotPasswordRoute,
  resetPasswordRoute,
  engagementRoute,
  questionnaireRoute,
  accountRoute,
]);

export function createPortalRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    basepath: "/portal",
    ...(history === undefined ? {} : { history }),
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createPortalRouter>;
  }
}
