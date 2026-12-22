import { useState, type ReactNode } from "react";
import type { Safety as Result, SafetyStatus, Scan } from "./api";
import { plural } from "./lib";
import { Chevron, Gap, ProblemsLink } from "./ui";

// Worst first: a group is as bad as its worst control.
const LABEL: Record<SafetyStatus, string> = {
  threat: "Confirmed threat",
  suspicious: "Suspicious",
  limit: "Limit reached",
  unverified: "Not verified",
  passed: "Nothing found",
  not_applicable: "Does not apply",
};
const ORDER = Object.keys(LABEL) as SafetyStatus[];
const OVERALL: Partial<typeof LABEL> = {
  suspicious: "Suspicious files found",
  unverified: "No threats found, not fully verified",
  passed: "No threats found",
};

function Word({ status, children = LABEL[status] }: { status: SafetyStatus; children?: ReactNode }) {
  if (status === "limit" || status === "unverified") return <Gap>{children}</Gap>;
  const style = { threat: "font-semibold text-critical", suspicious: "font-semibold text-medium", passed: "", not_applicable: "text-muted" };
  return <span className={style[status]}>{children}</span>;
}

export function Safety({ scan, safety }: { scan: Scan; safety: Result }) {
  const [open, setOpen] = useState(false);
  const { status, controls, critical, suspicious } = safety;
  const group = (name: string) =>
    <Word status={ORDER.find((s) => controls.some((c) => c.group === name && c.status === s)) ?? "unverified"} />;
  const suspects = plural(suspicious, "finding");
  const facts: [string, ReactNode][] = [
    ["File bombs", group("bombs")],
    ["Malware", group("malware")],
    ["Critical findings", critical > 0 ? <span className="font-semibold text-critical">{critical}</span> : 0],
    ["Suspicious files", suspicious === 0 ? 0
      : scan.state === "completed" ? <ProblemsLink scan={scan.id} check="safety">{suspects}</ProblemsLink> : suspects],
  ];
  return (
    <section className="mt-5" aria-labelledby="safety">
      <div className="flex items-center justify-between">
        <h2 id="safety" className="font-semibold">Repository safety</h2>
        <button type="button" className="quiet" aria-expanded={open} onClick={() => setOpen(!open)}>
          Safety details
          <Chevron open={open} />
        </button>
      </div>
      <div className={`border-y border-hairline bg-surface text-sm ${status === "threat" ? "border-l-4 border-l-critical" : ""}`}>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-1 px-3 py-1.5">
          <p data-testid="safety-status" className="max-sm:basis-full sm:text-base">
            <Word status={status}>{OVERALL[status] ?? LABEL[status]}</Word>
          </p>
          <dl className="contents">
            {facts.map(([label, value]) => (
              <div key={label} className="flex items-center gap-x-2 max-sm:basis-full max-sm:justify-between">
                <dt className="text-muted">{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          {status === "limit" && (
            <p className="basis-full">RepoDoctor reached one of its limits. This says nothing about intent.</p>
          )}
        </div>
        {open && <Controls controls={controls} />}
      </div>
    </section>
  );
}

function Controls({ controls }: { controls: Result["controls"] }) {
  return (
    // Explicit roles: the narrow layout changes `display`, which can remove table semantics.
    <table role="table" aria-label="Safety details" className="w-full border-t border-control max-sm:block">
      <thead role="rowgroup" className="max-sm:sr-only">
        <tr role="row" className="text-left text-muted">
          {[["Check", "sm:w-[24%]"], ["Result", "sm:w-[18%]"], ["Explanation", ""]].map(([h, width]) => (
            <th role="columnheader" key={h} className={`px-3 py-1 font-normal ${width}`}>{h}</th>
          ))}
        </tr>
      </thead>
      <tbody role="rowgroup" className="max-sm:block">
        {controls.map((c) => (
          <tr role="row" key={c.key} className="border-t border-hairline align-top max-sm:flex max-sm:flex-wrap max-sm:justify-between max-sm:gap-x-3 max-sm:px-3 max-sm:py-1.5">
            <th role="rowheader" scope="row" className="px-3 py-1 text-left font-semibold max-sm:p-0">{c.label}</th>
            <td role="cell" className="px-3 py-1 whitespace-nowrap max-sm:p-0"><Word status={c.status} /></td>
            <td role="cell" className="px-3 py-1 wrap-anywhere max-sm:basis-full max-sm:p-0">
              {[c.count > 0 && `${plural(c.count, "finding")}.`, c.reason, c.status === "limit" && "This says nothing about intent."].filter(Boolean).join(" ")}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
