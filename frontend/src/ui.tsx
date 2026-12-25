import { createElement, useEffect, useId, useRef, type AnchorHTMLAttributes, type MouseEvent, type ReactNode } from "react";
import type { Check, Counts, Repository, Scan, Severity } from "./api";
import { ICONS, type IconName } from "./icons";
import { go, href, number, type Params } from "./lib";
import { scrollToPart } from "./motion";

export type Tone = "critical" | "high" | "medium" | "low" | "none" | "good" | "violet" | "";

/** Worst first, in the order of the server. */
export const SEVERITY: Record<Severity, { label: string; icon: IconName; tone: Tone }> = {
  critical: { label: "Critical", icon: "stop", tone: "critical" },
  high: { label: "High", icon: "warn", tone: "high" },
  unrated: { label: "Not rated", icon: "help", tone: "none" },
  medium: { label: "Medium", icon: "info", tone: "medium" },
  low: { label: "Low", icon: "minus", tone: "low" },
  info: { label: "Notice", icon: "info", tone: "none" },
};
export const SEVERITIES = Object.keys(SEVERITY) as Severity[];

/** Notices are limits that were reached. They are not problems. */
export const total = (counts: Counts | null) =>
  Object.entries(counts ?? {}).reduce((sum, [severity, n]) => sum + (severity === "info" ? 0 : n), 0);
export const serious = (counts: Counts | null) => (counts?.critical ?? 0) + (counts?.high ?? 0);
export const worst = (counts: Counts | null) => SEVERITIES.find((s) => s !== "info" && counts?.[s]);

export const CHECKS: Record<string, { name: string; icon: IconName; about: string }> = {
  safety: { name: "Dangerous files", icon: "shield", about: "Viruses, file bombs and hidden traps." },
  gitleaks: { name: "Passwords and keys", icon: "key", about: "Secrets left in the code by mistake." },
  history: { name: "Old passwords", icon: "clock", about: "Secrets that were deleted, but are still in old versions." },
  osv: { name: "Packages", icon: "package", about: "Packages with known security holes." },
  ruff: { name: "Python code", icon: "python", about: "Likely mistakes in Python." },
  eslint: { name: "JavaScript code", icon: "js", about: "Likely mistakes in JavaScript and TypeScript." },
  pmd: { name: "Java code", icon: "code", about: "Likely mistakes in Java." },
  readme: { name: "README", icon: "readme", about: "Does the project explain itself?" },
  links: { name: "Links", icon: "link", about: "Links that lead nowhere." },
};
export const checkName = (key: string) => CHECKS[key]?.name ?? key;
/** For the middle of a sentence: README and the languages keep their capital. */
export const inText = (name: string) => (/^(README|Python|Java)/.test(name) ? name : name.charAt(0).toLowerCase() + name.slice(1));

export const AREAS: Record<string, { name: string; icon: IconName; tone: Tone }> = {
  Security: { name: "Security", icon: "shield", tone: "violet" },
  Dependencies: { name: "Packages", icon: "package", tone: "" },
  "Code quality": { name: "Code", icon: "code", tone: "" },
  Documentation: { name: "Docs", icon: "docs", tone: "" },
};

/** What to say about a check that did not finish. The other states are not gaps. */
export const GAPS: Partial<Record<Check["status"], string>> = {
  partial: "Partly checked",
  unavailable: "Not checked",
  failed: "Failed",
  timed_out: "Took too long",
};
/** A control can find something and still have a gap. Then only its reason tells. */
export const safetyGap = (scan: Scan) =>
  !scan.safety || scan.safety.controls.some((c) => c.status === "limit" || c.status === "unverified" || c.reason);
export const listGap = ({ gaps, severities }: Repository["scan"]) => gaps !== 0 || !severities; // unknown is a gap too
export const listNothing = (scan: Repository["scan"]) => listGap(scan) && !scan.checked && !total(scan.severities);

/** Why a completed scan says nothing about the repository, or null when it does. */
export function nothingChecked(scan: Scan): string | null {
  if (total(scan.severities) || scan.checks.some((c) => ["passed", "findings", "partial"].includes(c.status))) return null;
  if (scan.safety?.blocked) return "It has more files than RepoDoctor reads. This says nothing about intent.";
  return safetyGap(scan) || scan.checks.some((c) => GAPS[c.status]) ? "No check gave a result, so nothing is known about its problems." : null;
}

export function Icon({ name, className = "" }: { name: IconName; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={`i ${className}`} aria-hidden>
      {ICONS[name].map(([tag, attributes], i) => createElement(tag, { key: i, ...attributes }))}
    </svg>
  );
}

export const Tile = ({ icon, tone = "", size = "" }: { icon: IconName; tone?: Tone; size?: "mini" | "big" | "" }) => (
  <span className={`tile ${tone && `t-${tone}`} ${size}`}><Icon name={icon} /></span>
);

export const Pill = ({ tone, icon, children }: { tone: Tone; icon: IconName; children: ReactNode }) => (
  <span className={`pill t-${tone || "low"}`}><Icon name={icon} />{children}</span>
);

export const SeverityPill = ({ severity, count }: { severity: Severity; count?: number }) => {
  const { label, icon, tone } = SEVERITY[severity];
  return <Pill tone={tone} icon={icon}>{count === undefined ? label : `${number(count)} ${label.toLowerCase()}`}</Pill>;
};

export const SeverityPills = ({ counts, children }: { counts: Counts; children?: ReactNode }) => (
  <div className="pills">{SEVERITIES.filter((s) => counts[s]).map((s) => <SeverityPill key={s} severity={s} count={counts[s]} />)}{children}</div>
);

/** A real link that changes the address without loading the page again. */
export function Link({ to, onGo, ...rest }: { to: Params; onGo?: () => void } & AnchorHTMLAttributes<HTMLAnchorElement>) {
  function click(event: MouseEvent) {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    go(to);
    onGo?.();
  }
  return <a {...rest} href={href(to)} onClick={click} />;
}

/** Scrolls to a part of the report and moves the focus there. */
export function show(id: string) {
  // After React has drawn the new address.
  setTimeout(() => {
    const target = document.getElementById(id);
    target?.focus({ preventScroll: true });
    if (target) scrollToPart(target);
  });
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
    <dialog ref={ref} aria-labelledby={id} onClose={props.onClose} className="small-dialog">
      <h2 id={id} className="any">Delete {props.name}?</h2>
      <p className="soft">
        This deletes every scan and result stored for it on this computer. It cannot be undone. The repository on GitHub does not change.
      </p>
      {props.error && <p role="alert" className="error"><Icon name="warn" className="s" />{props.error}</p>}
      <div className="row wrap">
        <button type="button" className="btn danger" onClick={props.onRemove}>Delete all results</button>
        <button ref={keep} type="button" className="btn" onClick={() => ref.current?.close()}>Keep it</button>
      </div>
    </dialog>
  );
}
