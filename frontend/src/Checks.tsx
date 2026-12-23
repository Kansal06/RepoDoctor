import { useState } from "react";
import type { Check, Scan, Skipped, Step } from "./api";
import { duration, number, plural } from "./lib";
import { CHECKS, checkName, GAPS, Icon, Link, Pill, SEVERITY, show, Tile } from "./ui";

export function Checks({ scan, steps }: { scan: Scan; steps: Step[] | null }) {
  const [open, setOpen] = useState(false);
  const finished = scan.checks.filter((c) => c.status === "passed" || c.status === "findings").length;
  const skipped = scan.inventory?.skipped ?? [];
  const unread = skipped.filter((s) => s.reason !== "generated").reduce((n, s) => n + s.count, 0);
  return (
    <section className="card" id="checks" tabIndex={-1} aria-labelledby="checks-title">
      <div className="head">
        <div>
          <h2 id="checks-title">What was checked</h2>
          <p className="soft small any">
            {plural(finished, "check")} finished{scan.commit && `, on commit ${scan.commit.slice(0, 7)}`}{scan.branch && ` of ${scan.branch}`}.
            {unread > 0 && ` ${plural(unread, "file was", "files were")} not read.`}
          </p>
        </div>
      </div>
      <div className="checks">{scan.checks.map((c) => <Card key={c.key} scan={scan} check={c} steps={steps} />)}</div>
      <button type="button" className="btn wide" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide the details" : unread ? "Show tools and skipped files" : "Show tools and details"}
      </button>
      {open && <Details scan={scan} skipped={skipped} />}
    </section>
  );
}

const unit = (check: Check) => ({ osv: "project", history: "version" }[check.key] ?? "file");
const coverage = (c: Check) => (c.eligible && c.analysed !== null ? `${number(c.analysed)} of ${plural(c.eligible, unit(c))}` : "");

function Card({ scan, check: c, steps }: { scan: Scan; check: Check; steps: Step[] | null }) {
  const about = CHECKS[c.key] ?? { name: c.label, icon: "file", about: "" };
  const off = c.status === "not_applicable", gap = GAPS[c.status], count = c.finding_count ?? 0;
  return (
    <div className="check">
      <div className="row">
        <Tile icon={about.icon} tone={off ? "none" : gap ? "medium" : count ? "" : "good"} />
        <div className="grow">
          <h3>{about.name}</h3>
          <p className="soft small any">
            {off ? "This project has no such files." : gap ? (c.reason ?? about.about) : `${about.about} ${coverage(c) && `${coverage(c)}.`}`}
          </p>
        </div>
      </div>
      <div className="row wrap state">
        <State scan={scan} check={c} steps={steps} />
      </div>
    </div>
  );
}

function State({ scan, check: c, steps }: { scan: Scan; check: Check; steps: Step[] | null }) {
  const gap = GAPS[c.status], count = c.finding_count ?? 0;
  const worst = steps?.find((s) => s.check === c.key)?.severity; // the steps come worst first
  if (c.status === "not_applicable") return <Pill tone="none" icon="minus">Not needed here</Pill>;
  if (!gap && !count) return c.status === "passed" ? <Pill tone="good" icon="check">No problems</Pill> : <Pill tone="medium" icon="warn">Not checked</Pill>;
  return (
    <>
      {gap && <Pill tone="medium" icon="warn">{gap}</Pill>}
      {count > 0 && (
        <Link to={{ scan: scan.id, check: c.key }} className={`pill stretch t-${worst ? SEVERITY[worst].tone : "low"}`} onGo={() => show("problems")}>
          {plural(count, "problem")}<Icon name="right" />
        </Link>
      )}
    </>
  );
}

const REASONS: Record<string, string> = {
  symlink: "Symbolic links. They are never followed.",
  submodule: "Submodules. They are separate repositories.",
  vendored: "Installed packages in node_modules.",
  scanner_control_file: "A .gitleaksignore file, withheld so that it cannot hide secrets.",
  unsafe_path: "Paths that could escape the scan folder.",
  not_valid_on_windows: "Names that Windows does not allow.",
  case_collision: "Names that differ from another file only in letter case.",
  path_too_long: "Paths that are too long for Windows.",
  binary: "Binary files.",
  not_plain_text: "Source and text files with null bytes, such as UTF-16 text. No check could read them.",
  lfs_pointer: "Git LFS files. Their content is not downloaded.",
  too_large: "Text files over 2 MB, or lockfiles over 20 MB.",
  write_failed: "Files that could not be written, possibly blocked by antivirus software.",
  generated: "Generated, built or vendored code. Only the secret check reads it.",
};

function Details({ scan, skipped }: { scan: Scan; skipped: Skipped[] }) {
  return (
    <div className="detail">
      <ul className="list14" aria-label="Checks and their tools">
        {scan.checks.map((c) => (
          <li key={c.key}>
            <Icon name={CHECKS[c.key]?.icon ?? "file"} className="s" />
            <b>{checkName(c.key)}: <span className="soft">{c.tool === "built in" ? "built into RepoDoctor" : `${c.tool} ${c.tool_version ?? ""}`.trim()}</span></b>
            <p className="soft small any">
              {[c.status === "not_applicable" ? "This project has no such files." : coverage(c) && `${coverage(c)} checked.`,
                c.status !== "not_applicable" && c.reason, ...c.notes,
                !!c.suppressed_count && `${plural(c.suppressed_count, "problem")} hidden by comments in the code.`,
                c.duration_ms !== null && `Took ${duration(c.duration_ms)}.`].filter(Boolean).join(" ")}
            </p>
          </li>
        ))}
      </ul>
      {skipped.length > 0 && (
        <>
          <h3>Files that were not read</h3>
          <ul className="list14" aria-label="Files that were not read">
            {skipped.map((s) => (
              <li key={s.reason}>
                <Icon name={s.gap ? "warn" : "file"} className={`s ${s.gap ? "amber" : ""}`} />
                <b>{number(s.count)}: <span className="soft">{REASONS[s.reason] ?? s.reason}{s.gap && " This is a gap in the check."}</span></b>
                <p className="mono soft any">
                  {s.examples.slice(0, 5).join(", ")}{s.count > 5 && `, and ${number(s.count - Math.min(5, s.examples.length))} more`}
                </p>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
