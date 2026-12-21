import type { ReactNode } from "react";
import { ThemeToggle } from "./theme";

interface ShellProps {
  readonly title: string;
  readonly nav?: ReactNode;
  readonly children: ReactNode;
}

/** The product mark: a shield with a check. */
export function LogoMark({ className = "h-6 w-6" }: { readonly className?: string }) {
  return (
    <svg
      className={`shrink-0 text-nav-accent ${className}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  );
}

/**
 * Page frame with a top bar: the portal, and the pages before a full
 * session (sign-in, second factor, password reset).
 */
export function Shell({ title, nav, children }: ShellProps) {
  return (
    <div className="min-h-screen bg-canvas font-sans text-ink">
      <header className="bg-nav text-nav-ink">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-8 gap-y-2 px-6 py-3">
          <span className="flex items-center gap-2.5">
            <LogoMark />
            <span className="text-lg font-semibold tracking-tight text-nav-strong">{title}</span>
          </span>
          {nav}
          <ThemeToggle className="ml-auto border-nav-line text-nav-ink hover:bg-nav-active" />
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-10">{children}</main>
    </div>
  );
}

interface SidebarShellProps {
  readonly title: string;
  /** The navigation groups of the sidebar. */
  readonly nav: ReactNode;
  /** The bottom of the sidebar: the account and signing out. */
  readonly footer: ReactNode;
  /** The top bar's tools, such as the search. */
  readonly tools?: ReactNode;
  readonly children: ReactNode;
}

/** Page frame of the internal application: a sidebar and a top bar. */
export function SidebarShell({ title, nav, footer, tools, children }: SidebarShellProps) {
  return (
    <div className="flex min-h-screen flex-wrap bg-canvas font-sans text-ink">
      <aside className="flex w-full flex-col gap-6 bg-nav px-3.5 py-5 text-nav-ink md:sticky md:top-0 md:h-screen md:w-60 md:overflow-y-auto">
        <span className="flex items-center gap-2.5 px-2">
          <LogoMark className="h-6.5 w-6.5" />
          <span className="text-[17px] font-bold tracking-tight text-nav-strong">{title}</span>
        </span>
        {nav}
        <div className="mt-auto border-t border-nav-line pt-3">{footer}</div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-end gap-3 border-b border-line bg-surface px-8 py-3">
          {tools}
          <ThemeToggle />
        </header>
        <main className="w-full max-w-6xl px-8 py-8">{children}</main>
      </div>
    </div>
  );
}

/** A labelled group of sidebar links. */
export function NavGroup({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="px-2.5 pb-1.5 text-[11px] font-medium tracking-[0.08em] text-nav-muted uppercase">{label}</span>
      {children}
    </div>
  );
}

/** Class of a sidebar link; the router marks the current one active. */
export const sidebarLink =
  "rounded-md px-2.5 py-2 text-nav-ink hover:bg-nav-active hover:text-nav-strong " +
  "[&.active]:bg-nav-active [&.active]:font-semibold [&.active]:text-nav-strong";

interface NoticeProps {
  readonly heading: string;
  readonly children: ReactNode;
}

/** A simple bordered card for status messages. */
export function Notice({ heading, children }: NoticeProps) {
  return (
    <section className="rounded-lg border border-line bg-surface p-6 shadow-sm">
      <h1 className="mb-2 text-xl font-semibold">{heading}</h1>
      <div className="text-ink-muted">{children}</div>
    </section>
  );
}
