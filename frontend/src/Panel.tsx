import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { api, errorText, type Finding, type Findings, type Scan, type Step } from "./api";
import { go, goBack, plural, useQuery, withQuery } from "./lib";
import { RepairPanel } from "./Repair";
import { checkName, Icon, Link, SeverityPill } from "./ui";

const PAGE = 50;

/** The last answer of the server. While the path changes, `path` still names the old one. */
export function useLoad<T>(path: string) {
  const [answer, setAnswer] = useState<{ path: string; data?: T; error?: string } | null>(null);
  useEffect(() => {
    let stale = false;
    api<T>(path).then(
      (data) => { if (!stale) setAnswer({ path, data }); },
      (e) => { if (!stale) setAnswer({ path, error: errorText(e) }); },
    );
    return () => { stale = true; };
  }, [path]);
  return answer;
}

/** What to do, in plain words. */
export function describe(step: Step): { title: string; sub: string; fix: string } {
  const { check, fixed, path, versions } = step;
  if (check === "osv") {
    const name = step.package ?? step.title;
    return {
      title: fixed ? `Update ${name} to ${fixed}` : `Update or replace ${name}`,
      sub: versions.length === 1 ? `You have ${versions[0]}` : `${versions.length} old versions in use`,
      fix: fixed
        ? `Change ${name} to version ${fixed}, or to a later version that also has the fixes. Install it and run your tests. Then scan again.`
        : "Some of these problems have no simple update. Open each one below to see its fixed versions, or look for another package.",
    };
  }
  let title = step.title.replace(/^Disallow /, "Avoid ");
  // "AWS key" keeps its capitals.
  const secret = `Check the ${step.title.replace(/^[A-Z](?![A-Z])/, (c) => c.toLowerCase())}`;
  if (check === "gitleaks") title = secret + (step.count > 1 ? "s" : "");
  if (check === "history") title = secret;
  if (check === "safety" && path) title = `${step.severity === "critical" ? "Do not open" : "Look at"} ${path}`;
  return { title, sub: path ?? (step.files ? plural(step.files, "file") : "Whole project"), fix: step.remediation };
}

/** One problem in plain words: what it is, and the package or the check. */
export function words(f: Finding): [string, string] {
  // The message names the package and the flaw. Without a secret check it is withheld and equals the title.
  if (f.check_key === "osv" && f.message.includes(": "))
    return [f.message.slice(f.message.indexOf(": ") + 2), `${f.details.package ?? checkName("osv")} ${f.details.version ?? ""}`.trim()];
  const named = ["gitleaks", "history", "safety"].includes(f.check_key);
  return [(!named && f.message) || f.title, checkName(f.check_key)];
}

export function place(f: Finding, path = f.path): string {
  if (!path) return "Whole project";
  if (f.details.commit) return `${path}, line ${f.details.line}, in version ${f.details.commit.slice(0, 7)}`;
  return path + (f.details.member ? ` > ${f.details.member}` : f.start_line ? `, line ${f.start_line}` : "");
}

/** The open step, problem or repair, from the address. */
export function Panel({ scan }: { scan: Scan }) {
  const query = useQuery();
  const step = query.get("step");
  const finding = query.get("finding");
  const repair = query.get("fix");
  if (!step && !finding && !repair) return null;
  return (
    <Dialog key={scan.id}>
      {repair ? <RepairPanel scan={scan} /> : finding
        ? <FindingPanel key={`finding ${finding}`} scan={scan} id={finding} back={!!step} />
        : <StepPanel key={`step ${step}`} scan={scan} id={step!} />}
    </Dialog>
  );
}

function Dialog({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const opener = useRef<Element | null>(null);
  // Before the effect of the heading, which takes the focus.
  useLayoutEffect(() => {
    opener.current ??= document.activeElement;
    ref.current!.showModal();
  }, []);
  // After the dialog has left the page: until then nothing behind it can take the focus.
  useEffect(() => () => (opener.current as HTMLElement | null)?.focus({ preventScroll: true }), []);
  return (
    <dialog
      ref={ref}
      aria-labelledby="panel-title"
      onClose={() => go(withQuery({ step: null, finding: null, fix: null }), true)}
      onClick={(e) => {
        // The empty part of the panel is the dialog too. Only the area left of it is outside.
        if (e.target === e.currentTarget && e.clientX < e.currentTarget.getBoundingClientRect().left) e.currentTarget.close();
      }}
    >
      {children}
    </dialog>
  );
}

export function Frame({ left, title, sub, children }: { left?: ReactNode; title: string; sub?: string; children?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current!.closest("dialog")!.scrollTop = 0;
    heading.current!.focus({ preventScroll: true });
  }, [title]);
  return (
    <>
      <div className="ph">
        <div className="row wrap">{left}</div>
        <button type="button" className="btn plain" onClick={(e) => e.currentTarget.closest("dialog")!.close()}><Icon name="close" />Close</button>
      </div>
      <div className="pb">
        <div>
          <h2 id="panel-title" ref={heading} tabIndex={-1}>{title}</h2>
          {sub && <p className="soft">{sub}</p>}
        </div>
        {children}
      </div>
    </>
  );
}

export const Failed = ({ text }: { text: string }) => <p role="alert" className="error"><Icon name="warn" className="s" />{text}</p>;

const Fix = ({ children }: { children: ReactNode }) => (
  <div className="do"><h3><Icon name="wrench" className="s" />How to fix it</h3>{children}</div>
);

const Why = ({ text }: { text: string }) => (text ? <div><h3>Why it matters</h3><p>{text}</p></div> : null);

function StepPanel({ scan, id }: { scan: Scan; id: string }) {
  const answer = useLoad<{ items: Step[] }>(`/api/scans/${scan.id}/steps?limit=1&key=${encodeURIComponent(id)}`);
  const step = answer?.data?.items[0];
  const unknown = id.length > 200 || (!!answer?.data && !step);
  useEffect(() => { if (unknown) go(withQuery({ step: null }), true); }, [unknown]);
  if (answer?.error && !unknown) return <Frame title="This step could not be loaded"><Failed text={answer.error} /></Frame>;
  if (!step) return <Frame title="Loading" />;
  const { title, sub, fix } = describe(step);
  return (
    <Frame left={<SeverityPill severity={step.severity} />} title={title} sub={sub}>
      <Fix>
        <p>{fix}</p>
        {step.fixable && (
          <p className="get"><Link to={withQuery({ step: null, fix: 1 })} className="btn main"><Icon name="wrench" />Let RepoDoctor fix it</Link></p>
        )}
      </Fix>
      <Why text={step.why} />
      <Places scan={scan} step={step} />
    </Frame>
  );
}

function Places({ scan, step }: { scan: Scan; step: Step }) {
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<Finding[]>([]);
  const list = useRef<HTMLUListElement>(null);
  const path = `/api/scans/${scan.id}/findings?step=${encodeURIComponent(step.key)}&limit=${PAGE}&offset=${offset}`;
  const answer = useLoad<Findings>(path);
  const busy = answer?.path !== path;
  const page = answer?.data;

  useEffect(() => {
    if (page) setItems((old) => [...old.slice(0, offset), ...page.items]);
    // Only when an answer arrives: `offset` is then the one it was asked with.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page]);
  // The button may be gone now, so the focus goes to the first new problem.
  useEffect(() => {
    if (offset && items.length > offset) list.current?.children[offset]?.querySelector("a")?.focus();
  }, [items, offset]);

  return (
    <div>
      <h3>{step.check === "osv" ? `${plural(step.count, "problem")} in this package` : plural(step.count, "place")}</h3>
      <ul className="inside" ref={list}>
        {items.map((f) => (
          <li key={f.id}>
            <Link to={withQuery({ finding: f.id })}>
              <SeverityPill severity={f.severity} />
              <span className="grow any">{step.check === "osv" ? words(f)[0] : place(f)}</span>
              <Icon name="right" className="s" />
            </Link>
          </li>
        ))}
      </ul>
      {answer?.error && <Failed text={answer.error} />}
      {!answer && <p className="soft">Loading</p>}
      {page && items.length < page.filtered_total && (
        <button type="button" className="btn" disabled={busy} onClick={() => setOffset(items.length)}>Show more</button>
      )}
    </div>
  );
}

/** Addresses come from the tools and the repository. */
const web = (url: string | null) => (url && /^https?:\/\//i.test(url) ? url : null);

export function Out({ url, className, children }: { url: string | null; className: string; children: ReactNode }) {
  const safe = web(url);
  return safe && <a className={className} href={safe} target="_blank" rel="noreferrer">{children}<Icon name="out" /></a>;
}

function factsOf(f: Finding, scan: Scan): [string, string | null | undefined][] {
  const { advisories } = f.details;
  const files = f.details.files ?? f.details.sources;
  const found = f.detections[0];
  return [
    ["Message", f.message],
    ["Advisories", advisories?.join(", ")],
    ["Files", files && files.length > 1 ? files.join(", ") : null],
    ["Found by", found && [found.tool, found.version].filter(Boolean).join(" ")],
    ["Rule", f.rule_id.split(":").pop()],
    ["Confidence", f.confidence.charAt(0).toUpperCase() + f.confidence.slice(1)],
    ["Commit", (f.details.commit ?? scan.commit)?.slice(0, 7)],
  ];
}

function Code({ finding }: { finding: Finding }) {
  if (!finding.excerpt) return finding.excerpt_reason && <p className="soft small">{finding.excerpt_reason}</p>;
  return (
    // Focusable, so that keyboard users can scroll it sideways.
    <div className="code mono" data-testid="excerpt" role="region" aria-label="The code" tabIndex={0}>
      <table role="presentation">
        <tbody>
          {finding.excerpt.map((line) => <tr key={line.n} className={line.f ? "f" : ""}><td>{line.n}</td><td>{line.t}</td></tr>)}
        </tbody>
      </table>
    </div>
  );
}

function Advice({ finding: f }: { finding: Finding }) {
  if (f.severity === "info") return <div><h3>What this means</h3><p>{f.why}</p><p>{f.remediation}</p></div>;
  const fixed = f.details.fixed_versions;
  return (
    <>
      <Fix>
        <p>{f.remediation}</p>
        {!!fixed?.length && <p className="small">Fixed in {fixed.join(", ")}</p>}
      </Fix>
      <Why text={f.why} />
    </>
  );
}

const Links = ({ finding: f }: { finding: Finding }) => (web(f.github_url) || web(f.help_url)) && (
  <div className="row wrap">
    <Out url={f.github_url} className="btn">Open on GitHub</Out>
    <Out url={f.help_url} className="btn plain">{f.check_key === "osv" ? "Read the advisory" : "Read more"}</Out>
  </div>
);

function FindingPanel({ scan, id, back }: { scan: Scan; id: string; back: boolean }) {
  const answer = useLoad<Findings>(`/api/scans/${scan.id}/findings?limit=1&id=${encodeURIComponent(id)}`);
  const f = answer?.data?.items[0];
  const unknown = !/^[1-9]\d{0,17}$/.test(id) || (!!answer?.data && !f);
  useEffect(() => { if (unknown) go(withQuery({ finding: null }), true); }, [unknown]);

  const button = back && (
    <button type="button" className="btn plain back" onClick={() => goBack(withQuery({ finding: null }))}><Icon name="arrow" />Back</button>
  );
  if (answer?.error && !unknown) return <Frame left={button} title="This problem could not be loaded"><Failed text={answer.error} /></Frame>;
  if (!f) return <Frame left={button} title="Loading" />;

  const [title, sub] = words(f);
  return (
    <Frame left={<>{button}<SeverityPill severity={f.severity} /></>} title={title} sub={sub}>
      <Advice finding={f} />
      <div>
        <h3>Where it is</h3>
        <p className="mono">{place(f)}</p>
        <Code finding={f} />
      </div>
      <Links finding={f} />
      <div>
        <h3>Technical details</h3>
        <dl className="tech">
          {factsOf(f, scan).map(([name, value]) => value && [<dt key={name}>{name}</dt>, <dd key={`${name} value`}>{value}</dd>])}
        </dl>
      </div>
    </Frame>
  );
}
