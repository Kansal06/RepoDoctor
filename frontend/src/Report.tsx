import { Fragment, useEffect, useState, type ReactNode } from "react";
import { addressOf, api, errorText, type Check, type Scan, type Skipped } from "./api";
import { date, duration, go, isActive, number, plural, useNow } from "./lib";
import { Problems } from "./Problems";
import { Alert, Chevron, Gap, RemoveDialog } from "./ui";

const STAGES: Record<string, string> = {
  resolving: "Finding the latest commit",
  fetching: "Downloading the code",
  inventory: "Reading the files",
  checking: "Running the checks",
  finalizing: "Writing the report",
};

export function Report({ scan, onScan, onChange }: { scan: Scan; onScan: (url: string) => void; onChange: (s: Scan) => void }) {
  const { owner, name } = scan.repository;
  const full = `${owner}/${name}`;
  const active = isActive(scan.state);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [skippedOpen, setSkippedOpen] = useState(false);

  useEffect(() => {
    document.title = `${full} - RepoDoctor`;
  }, [full]);

  async function cancel() {
    try {
      onChange(await api<Scan>(`/api/scans/${scan.id}/cancel`, { method: "POST" }));
    } catch (e) {
      setError(errorText(e));
    }
  }

  async function remove() {
    try {
      await api(`/api/repositories/${scan.repository.id}`, { method: "DELETE" });
      go({});
    } catch (e) {
      setError(errorText(e));
    }
  }

  const took = scan.started_at && scan.finished_at ? Date.parse(scan.finished_at) - Date.parse(scan.started_at) : null;
  const skipped = scan.inventory?.skipped ?? [];
  return (
    <article className="pt-5">
      <Announcer scan={scan} />
      <div className="gap-x-6 sm:grid sm:grid-cols-[minmax(0,1fr)_auto]">
        <h1 className="text-xl/7 font-semibold wrap-anywhere">{full}</h1>
        <div className="sm:col-span-2">
          {scan.metadata?.description && (
            <p className="line-clamp-2 text-sm wrap-anywhere">{scan.metadata.description}</p>
          )}
          <p className="text-sm text-muted">
            <Facts>
              {scan.branch && <span className="font-mono text-code wrap-anywhere">{scan.branch}</span>}
              {scan.commit && <span className="font-mono text-code">{scan.commit.slice(0, 7)}</span>}
              <span>{date(scan.finished_at ?? scan.started_at ?? scan.created_at)}</span>
              {took !== null && <span>{duration(took)}</span>}
            </Facts>
          </p>
          {scan.inventory && (
            <div className="text-sm text-muted">
              <Facts>
                {scan.inventory.languages.length > 0 && <span>{languages(scan.inventory.languages)}</span>}
                <span>{plural(scan.inventory.files, "file")}</span>
                {scan.metadata?.archived && <span>Archived on GitHub</span>}
                {skipped.length > 0 && (
                  <button
                    type="button"
                    className="quiet min-h-6"
                    aria-expanded={skippedOpen}
                    onClick={() => setSkippedOpen(!skippedOpen)}
                  >
                    {skippedLabel(skipped)}
                    <Chevron open={skippedOpen} />
                  </button>
                )}
              </Facts>
              {skippedOpen && <SkippedFiles skipped={skipped} />}
            </div>
          )}
        </div>
        <div className="flex gap-5 max-sm:mt-1 sm:col-start-2 sm:row-start-1">
          {active ? (
            <button type="button" className="quiet" onClick={() => void cancel()} disabled={scan.cancel_requested}>
              {scan.cancel_requested ? "Cancelling" : "Cancel"}
            </button>
          ) : (
            <>
              <button type="button" className="quiet" onClick={() => onScan(addressOf(scan))}>Scan again</button>
              <button type="button" className="quiet" onClick={() => { setError(null); setRemoving(true); }}>Remove</button>
            </>
          )}
        </div>
      </div>
      {error && !removing && <div className="mt-3"><Alert>{error}</Alert></div>}

      {active && <Progress scan={scan} />}
      {scan.state === "failed" && (
        <div className="mt-5">
          <Alert>
            <p className="text-lg/7">{scan.error?.message ?? "The scan stopped without a report."}</p>
          </Alert>
          <p className="mt-3 text-sm">No results were saved. Correct the address above, or scan again.</p>
        </div>
      )}
      {scan.state === "cancelled" && <p className="mt-5 text-verdict">Scan cancelled. No results were saved.</p>}
      {scan.verdict && (
        <p data-testid="verdict" className="mt-5 text-verdict">
          {/* A line breaks between sentences first, so that a number stays with its noun. */}
          {scan.verdict.split(/(?<=\.) /).map((sentence, i) => <Fragment key={i}>{i > 0 && " "}<span className="inline-block">{sentence}</span></Fragment>)}
        </p>
      )}

      {(active || scan.state === "completed") && <Checks scan={scan} />}
      {scan.state === "completed" && <Problems scan={scan} />}
      {removing && (
        <RemoveDialog name={full} error={error} onRemove={() => void remove()} onClose={() => { setRemoving(false); setError(null); }} />
      )}
    </article>
  );
}

/** Short facts on one line, separated by a middle dot that screen readers skip. */
function Facts({ children }: { children: ReactNode[] }) {
  const facts = children.filter(Boolean);
  return (
    <>
      {facts.map((fact, i) => (
        <Fragment key={i}>
          {fact}
          {i < facts.length - 1 && <span aria-hidden className="px-1">{"\u00a0· "}</span>}
        </Fragment>
      ))}
    </>
  );
}

function languages(list: [string, number][]): string {
  const sum = list.reduce((n, [, lines]) => n + lines, 0) || 1;
  const share = (lines: number) => Math.round((lines / sum) * 100);
  const shown = list.filter(([, lines]) => share(lines) >= 1).slice(0, 3);
  const rest = 100 - shown.reduce((n, [, lines]) => n + share(lines), 0);
  return shown.map(([name, lines]) => `${name} ${share(lines)}%`).join(", ") + (rest > 0 && list.length > shown.length ? `, other ${rest}%` : "");
}

/** Says what changed, once per stage, and nothing on the polls in between. */
function Announcer({ scan }: { scan: Scan }) {
  let text = "";
  if (scan.state === "queued") text = "Waiting for another scan to finish.";
  else if (scan.state === "running") text = `${STAGES[scan.stage ?? ""] ?? "Scanning"}.`;
  else if (scan.state === "completed") text = `Scan finished. ${scan.verdict ?? ""}`;
  else if (scan.state === "cancelled") text = "Scan cancelled.";
  return <p role="status" className="sr-only">{text}</p>;
}

function Progress({ scan }: { scan: Scan }) {
  const now = useNow(true);
  if (scan.state === "queued") return <p className="mt-5 text-verdict">Waiting for another scan to finish.</p>;
  return (
    <p className="mt-5 text-verdict">
      {scan.cancel_requested ? "Stopping the scan" : (STAGES[scan.stage ?? ""] ?? "Scanning")}
      {scan.started_at && (
        <span className="ml-3 text-base text-muted" data-testid="elapsed">{duration(Math.max(1000, now - Date.parse(scan.started_at)))}</span>
      )}
    </p>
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

function skippedLabel(skipped: Skipped[]): string {
  const count = (list: Skipped[]) => list.reduce((n, s) => n + s.count, 0);
  const unread = count(skipped.filter((s) => s.reason !== "generated"));
  return unread ? `${plural(unread, "file")} not checked` : `${plural(count(skipped), "generated file")}`;
}

function SkippedFiles({ skipped }: { skipped: Skipped[] }) {
  return (
    <ul className="mt-2 mb-1 border-t border-hairline text-ink">
      {skipped.map((s) => (
        <li key={s.reason} className="grid grid-cols-[3.5rem_1fr] gap-x-3 border-b border-hairline py-1.5">
          <span className="text-right">{number(s.count)}</span>
          <div className="min-w-0">
            <p>
              {REASONS[s.reason] ?? s.reason} {s.gap && <Gap>Counts as a gap</Gap>}
            </p>
            <p className="font-mono text-code text-muted wrap-anywhere">
              {s.examples.slice(0, 5).join(", ")}
              {s.count > 5 && `, and ${number(s.count - Math.min(5, s.examples.length))} more`}
            </p>
          </div>
        </li>
      ))}
    </ul>
  );
}

const GAP_LABEL: Partial<Record<Check["status"], string>> = {
  partial: "Partly checked",
  unavailable: "Not checked",
  failed: "Failed",
  timed_out: "Timed out",
};
const PLAIN_LABEL: Partial<Record<Check["status"], string>> = {
  pending: "Waiting",
  running: "Checking",
  passed: "No problems",
  not_applicable: "Does not apply",
  cancelled: "Cancelled",
};

function Result({ scan, check }: { scan: Scan; check: Check }) {
  const gap = GAP_LABEL[check.status];
  const count = check.finding_count ?? 0;
  const done = scan.state === "completed";
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
      {gap && <Gap>{gap}</Gap>}
      {!gap && PLAIN_LABEL[check.status] && (
        <span className={check.status === "passed" ? "" : "text-muted"}>{PLAIN_LABEL[check.status]}</span>
      )}
      {count > 0 && done && (
        <a
          className="link inline-block py-0.5"
          href={`/?scan=${scan.id}&check=${check.key}`}
          onClick={(e) => {
            if (e.ctrlKey || e.metaKey || e.shiftKey) return;
            e.preventDefault();
            go({ scan: scan.id, check: check.key });
            document.getElementById("problems")?.focus();
          }}
        >
          {plural(count, "problem")}
        </a>
      )}
      {count > 0 && !done && <span>{plural(count, "problem")}</span>}
    </span>
  );
}

function coverage(check: Check): string {
  if (check.status === "not_applicable" || check.eligible === null || check.eligible === 0) return "";
  const unit = check.key === "osv" ? "project" : "file";
  const all = plural(check.eligible, unit);
  if (check.analysed === null) return check.status === "running" ? all : `0 of ${all}`;
  return `${number(check.analysed)} of ${all}`;
}

function Checks({ scan }: { scan: Scan }) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const toggle = (key: string) => setOpen((old) => new Set(old.has(key) ? [...old].filter((k) => k !== key) : [...old, key]));
  return (
    <section className="mt-5">
      <h2 id="checked" className="font-semibold">What was checked</h2>
      {/* Explicit roles: the narrow layout changes `display`, which can remove table semantics. */}
      <table role="table" aria-labelledby="checked" className="mt-1 w-full border-b border-hairline bg-surface text-sm max-sm:block">
        <thead role="rowgroup" className="max-sm:sr-only">
          <tr role="row" className="border-b border-control text-left text-muted">
            {[["Area", "sm:w-[15%]"], ["Check", "sm:w-[17%]"], ["Tool", "sm:w-[17%]"], ["Result", ""], ["Coverage", "sm:w-[17%]"]].map(([h, width]) => (
              <th role="columnheader" key={h} className={`px-2 py-1 font-normal first:pl-3 lg:px-3 ${width}`}>{h}</th>
            ))}
            <th role="columnheader" className="w-10"><span className="sr-only">Details</span></th>
          </tr>
        </thead>
        <tbody role="rowgroup" className="max-sm:block">
          {scan.checks.map((check, i) => {
            const isOpen = open.has(check.key);
            const repeated = scan.checks[i - 1]?.category === check.category;
            return [
              <tr role="row" key={check.key} className="relative border-t border-hairline max-sm:flex max-sm:flex-wrap max-sm:gap-x-2 max-sm:py-2 max-sm:pr-12 max-sm:pl-3">
                <td role="cell" className="py-1 pr-2 pl-3 text-muted max-sm:sr-only">
                  <span className={repeated ? "sr-only" : ""}>{check.category}</span>
                </td>
                <th role="rowheader" scope="row" className="px-2 py-1 text-left font-semibold whitespace-nowrap max-sm:p-0 lg:px-3">{check.label}</th>
                <td role="cell" className="px-2 py-1 whitespace-nowrap max-sm:p-0 max-sm:text-muted lg:px-3">
                  {check.tool === "built in" ? "Built in" : `${check.tool} ${check.tool_version ?? ""}`}
                </td>
                <td role="cell" className="px-2 py-1 max-sm:basis-full max-sm:p-0 lg:px-3"><Result scan={scan} check={check} /></td>
                <td role="cell" className="px-2 py-1 whitespace-nowrap text-muted max-sm:p-0 lg:px-3">{coverage(check)}</td>
                <td role="cell" className="px-1 py-0.5 text-right max-sm:absolute max-sm:top-1 max-sm:right-1 max-sm:p-0">
                  <button
                    type="button"
                    className="inline-grid size-7 max-sm:size-10 place-items-center text-action"
                    aria-label={`Details: ${check.label}`}
                    aria-expanded={isOpen}
                    onClick={() => toggle(check.key)}
                  >
                    <Chevron open={isOpen} />
                  </button>
                </td>
              </tr>,
              isOpen && (
                <tr role="row" key={`${check.key}-details`} className="max-sm:block">
                  <td role="cell" className="max-sm:hidden" />
                  <td role="cell" colSpan={5} className="px-3 pb-3 max-sm:block sm:px-2 lg:px-3">
                    <CheckDetails check={check} />
                  </td>
                </tr>
              ),
            ];
          })}
        </tbody>
      </table>
    </section>
  );
}

function CheckDetails({ check }: { check: Check }) {
  return (
    <div className="max-w-[80ch] space-y-1">
      {check.reason && <p className="font-semibold wrap-anywhere">{check.reason}</p>}
      {check.notes.map((note) => <p key={note}>{note}</p>)}
      {!!check.suppressed_count && (
        <p>{plural(check.suppressed_count, "problem")} hidden by comments in the code.</p>
      )}
      {check.duration_ms !== null && <p className="text-muted">Took {duration(check.duration_ms)}.</p>}
      {!check.reason && check.notes.length === 0 && check.duration_ms === null && <p className="text-muted">Nothing to show yet.</p>}
    </div>
  );
}
