import { useEffect, useRef, useState } from "react";
import { api, errorText, type Counts, type Scan, type Step } from "./api";
import { Checks } from "./Checks";
import { date, go, list, number, plural, withQuery, withYear } from "./lib";
import { gsap, Pulse, useMove, useReveal } from "./motion";
import { Panel } from "./Panel";
import { Problems } from "./Problems";
import { Safety } from "./Safety";
import { advice, band, hasTotal, Legend, Points, Ring } from "./Score";
import { Steps } from "./Steps";
import { Trend } from "./Trend";
import { AREAS, checkName, GAPS, Icon, inText, Link, nothingChecked, Pill, RemoveDialog, safetyGap, serious, SEVERITIES, SEVERITY, show, Tile, total } from "./ui";

type Props = { scan: Scan; problem: string | null; sending: boolean; onScan: () => void };

export function Report({ scan, problem, sending, onScan }: Props) {
  const full = `${scan.repository.owner}/${scan.repository.name}`;
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const done = scan.state === "completed";
  const nothing = done && !!nothingChecked(scan);
  const { bad, gaps } = summary(scan);
  const score = done && !bad && !nothing ? scan.score : null;
  const scored = hasTotal(score) ? score : null;

  async function remove() {
    try {
      await api(`/api/repositories/${scan.repository.id}`, { method: "DELETE" });
      go({});
    } catch (e) {
      setError(errorText(e));
    }
  }

  const page = useRef<HTMLDivElement>(null);
  useReveal(page, ":scope > .card:not(.hero), :scope > .cols > *", [scan.id]);
  return (
    <div className="inner" ref={page}>
      {problem && <p role="alert" className="card error"><Icon name="warn" />{problem}</p>}
      <Hero scan={scan} score={scored} sending={sending} onScan={onScan} onDelete={() => { setError(null); setRemoving(true); }} />

      {done && !bad && gaps.length > 0 && <Gaps scan={scan} gaps={gaps} />}
      {done && <Results scan={scan} score={score} plain={!bad && !score} />}
      {removing && (
        <RemoveDialog name={full} error={error} onRemove={() => void remove()} onClose={() => { setRemoving(false); setError(null); }} />
      )}
    </div>
  );
}

function Mark({ points }: { points: number }) {
  const { tone, icon, word } = band(points);
  return <p className="mark"><Pill tone={tone} icon={icon}>{word}</Pill></p>;
}

function Face({ bad, nothing }: { bad: boolean; nothing: boolean }) {
  if (bad) return <Tile icon="alert" tone="critical" size="big" />;
  return nothing ? <Tile icon="warn" tone="medium" size="big" /> : <Tile icon="folder" size="big" />;
}

function Hero({ scan, score, sending, onScan, onDelete }: {
  scan: Scan; score: Parameters<typeof advice>[0] | null; sending: boolean; onScan: () => void; onDelete: () => void;
}) {
  const done = scan.state === "completed", nothing = done && !!nothingChecked(scan), full = done && !nothing;
  const { bad, ...words } = summary(scan);
  const { title, text } = (score && advice(score)) ?? words;
  const box = useRef<HTMLElement>(null);
  useMove(box, () => {
    gsap.from(".who, .mark, h1, .say, .go > *", { y: 16, opacity: 0, duration: 0.45, stagger: 0.05, ease: "power3.out", clearProps: "all" });
  }, [scan.id]);
  // A healthy project has a calm heart.
  const heart = score && { tone: `--${band(score.total).tone}`, rate: Math.round(112 - score.total * 0.72) };
  return (
    <section ref={box} className={`card hero ${heart ? "alive" : ""} ${bad ? "bad" : ""} ${full ? "" : "ended"}`}>
      <div>
        <div className="who">
          <Face bad={bad} nothing={nothing} />
          <div className="grow">
            <b className="any">{scan.repository.owner}/{scan.repository.name}</b>
            <About scan={scan} />
          </div>
        </div>
        {score && <Mark points={score.total} />}
        <h1 id="title" tabIndex={-1}>{title}</h1>
        <p role={scan.state === "failed" ? "alert" : undefined} className="say">{text}</p>
        {!score && !bad && !nothing && <p className="soft">{noScore(scan)}</p>}
        {done && <Origin scan={scan} />}
        <Buttons scan={scan} sending={sending} onScan={onScan} onDelete={onDelete} />
      </div>
      {heart && <Pulse {...heart} base={0.74} height={0.6} className="heart" />}
      {score ? <Ring scan={scan} score={score} /> : full && <Donut scan={scan} />}
    </section>
  );
}

/** Why there are no points. */
const noScore = ({ state, score }: Scan) => (state !== "completed" ? "No results were saved." : score ? score.reason : "Scan again to get a score out of 100.");

function Buttons({ scan, sending, onScan, onDelete }: { scan: Scan; sending: boolean; onScan: () => void; onDelete: () => void }) {
  const done = scan.state === "completed", bad = summary(scan).bad, nothing = done && !!nothingChecked(scan);
  return (
    <div className="go">
      {scan.fixable && !bad && <Link to={withQuery({ fix: 1 })} className="btn main"><Icon name="wrench" />Fix the easy ones</Link>}
      {done && !bad && total(scan.severities) > 0 && (
        <button type="button" className={`btn ${scan.fixable ? "" : "main"}`} onClick={() => show("fix")}><Icon name="docs" />See what to fix</button>
      )}
      <button type="button" className={`btn ${done ? "" : "main"}`} disabled={sending} onClick={onScan}><Icon name="refresh" />Scan again</button>
      {done && !nothing && <button type="button" className="btn" title="Opens the print window. Choose “Save as PDF” there." onClick={() => window.print()}><Icon name="download" />Save as PDF</button>}
      <button type="button" className="btn plain" onClick={onDelete}><Icon name="trash" />Delete</button>
    </div>
  );
}

function About({ scan }: { scan: Scan }) {
  const done = scan.state === "completed";
  return (
    <p className="soft small">
      {done ? "Scanned" : "Started"} {date(scan.finished_at ?? scan.created_at)}
      {scan.inventory && `, ${plural(scan.inventory.files, "file")}`}
      {scan.metadata?.visibility && scan.metadata.visibility !== "public" && ", private"}
      {scan.metadata?.archived && ", archived on GitHub"}
    </p>
  );
}

/** Only on paper: which version this report is about. */
const Origin = ({ scan }: { scan: Scan }) => (
  <p className="paper soft small any">
    Report by RepoDoctor on {withYear(scan.finished_at!)}{scan.commit && ` for commit ${scan.commit.slice(0, 7)}`}{scan.branch && ` of ${scan.branch}`}.
    It is a guide and can miss problems.
  </p>
);

const Gaps = ({ scan, gaps }: { scan: Scan; gaps: string[] }) => (
  <div className="gap">
    <Icon name="warn" />
    <p>
      <b>Not everything could be checked: {list(gaps.map(inText))}.</b> There may be problems we could not see.{" "}
      <button type="button" className="see" onClick={() => show(scan.checks.some((c) => GAPS[c.status]) ? "checks" : "safety")}>See why</button>
    </p>
  </div>
);

function Results({ scan, score, plain }: { scan: Scan; score: Scan["score"]; plain: boolean }) {
  const { steps, count, covered, stepsError } = useSteps(scan.id);
  const nothing = !!nothingChecked(scan);
  return (
    <>
      {score && <Points scan={scan} score={score} />}
      {plain && (
        <div className="cols even">
          <Trend scan={scan} />
          <Where scan={scan} />
        </div>
      )}
      <div className={nothing ? "" : "cols"}>
        {!nothing && <Steps scan={scan} steps={steps} count={count} covered={covered} error={stepsError} />}
        <Safety scan={scan} />
      </div>
      {score && <Trend scan={scan} />}
      <Checks scan={scan} steps={steps} />
      <Problems scan={scan} />
      <Panel scan={scan} />
    </>
  );
}

type StepList = { items: Step[]; total: number; filtered_total: number };

function useSteps(id: number) {
  const [result, setResult] = useState<StepList | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stale = false;
    api<StepList>(`/api/scans/${id}/steps?limit=100`).then(
      (r) => { if (!stale) setResult(r); },
      (e) => { if (!stale) setError(errorText(e)); },
    );
    return () => { stale = true; };
  }, [id]);
  return { steps: result?.items ?? null, count: result?.total ?? 0, covered: result?.filtered_total ?? 0, stepsError: error };
}

/** Problems per area. Together they are all problems, notices left out. */
function areas(scan: Scan): [string, number][] {
  const sums: Record<string, number> = { Security: (scan.safety?.critical ?? 0) + (scan.safety?.suspicious ?? 0) };
  for (const c of scan.checks) sums[c.category] = (sums[c.category] ?? 0) + (c.finding_count ?? 0);
  return Object.entries(sums).sort((a, b) => b[1] - a[1]);
}

/** The main sentence. What was not checked is always part of it. */
function summary(scan: Scan) {
  if (scan.state === "failed") return { title: "The scan failed", text: scan.error?.message ?? "The scan stopped without a report.", bad: false, gaps: [] };
  if (scan.state !== "completed") return { title: "Scan cancelled", text: "You stopped this scan.", bad: false, gaps: [] };
  const threats = scan.safety?.critical ?? 0;
  const gaps = [...(safetyGap(scan) ? ["Dangerous files"] : []), ...scan.checks.filter((k) => GAPS[k.status]).map((k) => checkName(k.key))];
  if (threats) {
    return { title: `${plural(threats, "dangerous file")} found`, bad: true, gaps,
      text: `Do not download or open this repository until you know what the file is.${scan.safety!.blocked ? " The other checks were not run." : ""}` };
  }
  const nothing = nothingChecked(scan);
  const [title, text] = nothing ? ["This repository could not be checked", nothing] : problems(scan, gaps.length ? " in what was checked" : "");
  return { title, text, bad: false, gaps };
}

/** The same without dangerous files: how many problems there are, and where. */
function problems(scan: Scan, limit: string): [string, string] {
  const c = scan.severities, sum = total(c), top = serious(c), unrated = c.unrated ?? 0;
  const from = areas(scan).filter(([, n]) => n).map(([k]) => inText(AREAS[k]?.name ?? k));
  const all = from.length === 1 ? `All ${number(sum)} problems are in ${from[0]}.` : `There are ${number(sum)} problems in total, in ${list(from)}.`;
  if (top) {
    const parts = list((["critical", "high"] as const).filter((s) => c[s]).map((s) => `${number(c[s]!)} ${s}`));
    return [`${plural(top, "serious problem")} to fix first`,
      `${parts}. ${sum === 1 ? `It is in ${from[0]}.` : all}${unrated ? ` ${number(unrated)} could not be rated.` : ""}`];
  }
  if (unrated) {
    const [it, are] = unrated === 1 ? ["it", "it is"] : ["them", "they are"];
    return [`${plural(unrated, "problem")} without a rating`, `Look at ${it} first: nobody has said yet how serious ${are}. ${sum === unrated ? "" : all}`];
  }
  if (sum) return [`No serious problems found${limit}`, `${sum === 1 ? "There is" : "There are"} ${plural(sum, "smaller problem")}, in ${list(from)}.`];
  return [`No problems found${limit}`, "This does not prove that the code has no mistakes."];
}

const RADIUS = 46;
const ROUND = 2 * Math.PI * RADIUS;

function Donut({ scan }: { scan: Scan }) {
  const counts: Counts = scan.severities, sum = total(counts);
  const parts = SEVERITIES.filter((s) => s !== "info" && counts[s]);
  const space = parts.length > 1 ? 2.5 : 0;
  const circle = { cx: 52.5, cy: 52.5, r: RADIUS };
  let at = 0;
  return (
    <div className="ring">
      <div className="donut">
        <svg viewBox="0 0 105 105" aria-hidden>
          <circle {...circle} style={{ stroke: "var(--none-2)" }} />
          {parts.map((s) => {
            const length = (counts[s]! / sum) * ROUND, start = at;
            at += length;
            return <circle key={s} {...circle} strokeDasharray={`${Math.max(1.5, length - space)} ${ROUND}`} strokeDashoffset={-start} style={{ stroke: `var(--${SEVERITY[s].tone})` }} />;
          })}
        </svg>
        <p><b>{number(sum)}</b>{sum === 1 ? "problem" : "problems"}</p>
      </div>
      <Legend scan={scan} counts={counts} />
    </div>
  );
}

function Where({ scan }: { scan: Scan }) {
  const rows = areas(scan), most = Math.max(1, ...rows.map(([, n]) => n));
  return (
    <section className="card" aria-labelledby="where">
      <div className="head"><h2 id="where">Where the problems are</h2></div>
      <ul className="where">
        {rows.map(([key, n]) => {
          const area = AREAS[key] ?? { name: key, icon: "code", tone: "" };
          // An area whose checks did not all run has no real zero.
          const gap = scan.checks.some((c) => c.category === key && GAPS[c.status]) || (key === "Security" && safetyGap(scan));
          const row = (
            <>
              <Tile icon={area.icon} tone={n ? area.tone : "none"} size="mini" />
              <p className={n ? "" : "soft"}>{area.name}<b className={gap ? "amber" : ""}>{gap ? (n ? `${number(n)}, not fully checked` : "Not fully checked") : number(n)}</b></p>
              <div className="track">{n > 0 && <i style={{ width: `${Math.max(2, (n / most) * 100)}%` }} />}</div>
            </>
          );
          return (
            <li key={key}>
              {n ? <Link to={{ scan: scan.id, category: key }} onGo={() => show("problems")}>{row}</Link> : <div className="r">{row}</div>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
