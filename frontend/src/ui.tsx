import { useEffect, useId, useRef, type ReactNode } from "react";
import type { Counts, Severity } from "./api";
import { go } from "./lib";

export const SEVERITY: Record<Severity, { label: string; color: string }> = {
  critical: { label: "Critical", color: "text-critical" },
  high: { label: "High", color: "text-high" },
  unrated: { label: "Unrated", color: "text-ink" },
  medium: { label: "Medium", color: "text-medium" },
  low: { label: "Low", color: "text-low" },
  info: { label: "Info", color: "text-muted" },
};
export const SEVERITIES = Object.keys(SEVERITY) as Severity[];

export const total = (counts: Counts) => Object.values(counts).reduce((sum, n) => sum + n, 0);

/** A result that is not a measurement. The only place the hatch is used. */
export function Gap({ children }: { children: ReactNode }) {
  return (
    <span data-gap className="hatch rounded-xs border border-hairline px-1.5 font-semibold whitespace-nowrap">
      {children}
    </span>
  );
}

/** Filters the problem list to one check and moves focus there. */
export function ProblemsLink({ scan, check, children }: { scan: number; check: string; children: ReactNode }) {
  return (
    <a
      className="link inline-block py-0.5"
      href={`/?scan=${scan}&check=${check}`}
      onClick={(e) => {
        if (e.ctrlKey || e.metaKey || e.shiftKey) return;
        e.preventDefault();
        go({ scan, check });
        document.getElementById("problems")?.focus();
      }}
    >
      {children}
    </a>
  );
}

export function Chevron({ open }: { open: boolean }) {
  return (
    <svg aria-hidden viewBox="0 0 16 16" className={`size-4 shrink-0 ${open ? "rotate-90" : ""}`}>
      <path d="m6 3.5 4.5 4.5L6 12.5" fill="none" stroke="currentColor" strokeWidth="1.75" />
    </svg>
  );
}

export function Alert({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="border-l-4 border-critical bg-surface px-4 py-3">
      {children}
    </div>
  );
}

export function RemoveDialog(props: { name: string; error: string | null; onRemove: () => void; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const keep = useRef<HTMLButtonElement>(null);
  const id = useId();
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    ref.current?.showModal();
    keep.current?.focus(); // not the button that deletes
    return () => opener?.focus();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onClose={props.onClose}
      className="m-auto w-[min(480px,calc(100vw-32px))] rounded-sm border border-control bg-surface p-6 text-ink backdrop:bg-black/50"
    >
      <h2 id={id} className="font-semibold wrap-anywhere">
        Remove {props.name}?
      </h2>
      <p className="mt-2">This deletes every scan and result stored for it on this computer. It cannot be undone.</p>
      {props.error && <p role="alert" className="mt-2 text-critical">{props.error}</p>}
      <div className="mt-5 flex flex-wrap gap-3">
        <button
          type="button"
          onClick={props.onRemove}
          className="min-h-9 rounded-sm bg-action px-4 py-1.5 font-semibold text-on-action"
        >
          Remove repository and its results
        </button>
        <button ref={keep} type="button" onClick={() => ref.current?.close()} className="min-h-9 rounded-sm border border-control px-4">
          Keep it
        </button>
      </div>
    </dialog>
  );
}
