import { useState } from "react";

// The colour theme: the system's setting unless the user picks one. The
// choice stays in this browser only; styles.css reads it from data-theme.

export type ThemeChoice = "system" | "light" | "graphite";

const storageKey = "pentmax.theme";
const order: readonly ThemeChoice[] = ["system", "light", "graphite"];
const labels: Record<ThemeChoice, string> = { system: "System", light: "Light", graphite: "Graphite (dark)" };

/** The stored choice; "system" when there is none or storage is blocked. */
export function readTheme(): ThemeChoice {
  try {
    const v = window.localStorage.getItem(storageKey);
    return v === "light" || v === "graphite" ? v : "system";
  } catch {
    return "system";
  }
}

/** Applies a choice to the page and stores it. */
export function applyTheme(choice: ThemeChoice): void {
  const root = document.documentElement;
  if (choice === "system") {
    root.removeAttribute("data-theme");
  } else {
    root.setAttribute("data-theme", choice);
  }
  try {
    if (choice === "system") {
      window.localStorage.removeItem(storageKey);
    } else {
      window.localStorage.setItem(storageKey, choice);
    }
  } catch {
    // Storage blocked: the choice lasts until the page is left.
  }
}

/** A button that steps through system, light and Graphite. */
export function ThemeToggle({ className = "" }: { readonly className?: string }) {
  const [choice, setChoice] = useState(readTheme);
  const next = order[(order.indexOf(choice) + 1) % order.length] ?? "system";
  return (
    <button
      type="button"
      aria-label={`Theme: ${labels[choice]}. Switch to ${labels[next]}`}
      title={`Theme: ${labels[choice]}`}
      className={`inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-line-strong text-ink-soft hover:bg-surface-alt ${className}`}
      onClick={() => {
        applyTheme(next);
        setChoice(next);
      }}
    >
      <ThemeIcon choice={choice} />
    </button>
  );
}

function ThemeIcon({ choice }: { readonly choice: ThemeChoice }) {
  const common = {
    width: 18,
    height: 18,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 2,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    "aria-hidden": true,
  } as const;
  switch (choice) {
    case "light":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
        </svg>
      );
    case "graphite":
      return (
        <svg {...common}>
          <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
        </svg>
      );
    case "system":
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="12" rx="2" />
          <path d="M8 20h8M12 16v4" />
        </svg>
      );
  }
}
