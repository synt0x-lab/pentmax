import { useRef, type KeyboardEvent, type ReactNode } from "react";

export interface Tab<K extends string> {
  readonly key: K;
  readonly label: string;
  /** Shown after the label, e.g. the number of findings. */
  readonly count?: number;
}

const tabId = (prefix: string, key: string) => `${prefix}-tab-${key}`;
const panelId = (prefix: string, key: string) => `${prefix}-panel-${key}`;

/**
 * A tab list after the WAI-ARIA tabs pattern: the current tab is the one
 * tab stop, the arrow keys, Home and End move between tabs and select
 * them. Only the current panel is rendered (TabPanel).
 */
export function Tabs<K extends string>({
  label,
  prefix,
  tabs,
  current,
  onChange,
}: {
  readonly label: string;
  /** Makes the element ids unique on the page. */
  readonly prefix: string;
  readonly tabs: readonly Tab<K>[];
  readonly current: K;
  readonly onChange: (key: K) => void;
}) {
  const tabsRef = useRef(new Map<K, HTMLButtonElement>());

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const at = tabs.findIndex((t) => t.key === current);
    let next: number;
    switch (event.key) {
      case "ArrowRight":
        next = (at + 1) % tabs.length;
        break;
      case "ArrowLeft":
        next = (at - 1 + tabs.length) % tabs.length;
        break;
      case "Home":
        next = 0;
        break;
      case "End":
        next = tabs.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    const key = tabs[next]?.key;
    if (key !== undefined) {
      onChange(key);
      tabsRef.current.get(key)?.focus();
    }
  }

  return (
    <div role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-line" onKeyDown={onKeyDown}>
      {tabs.map((t) => {
        const selected = t.key === current;
        return (
          <button
            key={t.key}
            ref={(el) => {
              if (el === null) {
                tabsRef.current.delete(t.key);
              } else {
                tabsRef.current.set(t.key, el);
              }
            }}
            type="button"
            role="tab"
            id={tabId(prefix, t.key)}
            aria-selected={selected}
            aria-controls={panelId(prefix, t.key)}
            tabIndex={selected ? 0 : -1}
            className={`-mb-px border-b-2 px-3 py-2.5 text-sm ${
              selected ? "border-accent font-semibold text-ink" : "border-transparent font-medium text-ink-muted hover:text-ink"
            }`}
            onClick={() => {
              onChange(t.key);
            }}
          >
            {t.label}
            {t.count !== undefined && " "}
            {t.count !== undefined && (
              <span
                className={`ml-1 rounded-full px-1.5 py-px text-xs tabular-nums ${
                  selected ? "bg-accent-soft text-accent-soft-ink" : "bg-surface-alt text-ink-muted"
                }`}
              >
                <span className="sr-only">(</span>
                {t.count}
                <span className="sr-only">)</span>
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/** The panel of the current tab. */
export function TabPanel({ prefix, tab, children }: { readonly prefix: string; readonly tab: string; readonly children: ReactNode }) {
  return (
    <div role="tabpanel" id={panelId(prefix, tab)} aria-labelledby={tabId(prefix, tab)} tabIndex={0} className="space-y-8 pt-6 focus-visible:rounded-sm focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-accent">
      {children}
    </div>
  );
}
