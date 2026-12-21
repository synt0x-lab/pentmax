// Tailwind class strings shared by forms of both applications. They use
// the semantic colours of styles.css, so they follow the theme.

export const inputClass =
  "mt-1 block w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-ink placeholder:text-ink-muted " +
  "focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30";

export const labelClass = "block text-sm font-medium text-ink-soft";

export const primaryButton =
  "rounded-md bg-accent px-4 py-2 font-medium text-on-accent hover:bg-accent-hover disabled:opacity-60";

export const secondaryButton =
  "rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm text-ink hover:bg-surface-alt disabled:opacity-60";

export const dangerButton =
  "rounded-md border border-red-300 bg-surface px-3 py-1.5 text-sm text-red-800 hover:bg-red-50 disabled:opacity-60";

export const cardClass = "rounded-lg border border-line bg-surface p-6 shadow-sm";
