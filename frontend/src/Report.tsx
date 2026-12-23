import { useEffect, useState } from "react";
import { api, errorText, type Counts, type Scan, type Step } from "./api";
import { Checks } from "./Checks";
import { date, go, list, number, plural, withQuery, withYear } from "./lib";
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
  const { steps, count, covered, stepsError } = useSteps(scan);
  const done = scan.state === "completed";
  const nothing = done && !!nothingChecked(scan);
  const { title, text, bad, gaps } = summary(scan);
  const score = done && !bad && !nothing ? scan.score : null;
  const scored = hasTotal(score) ? score : null;
  const first = scored && advice(scored);

  async function remove() {
    try {
      await api(`/api/repositories/${scan.repository.id}`, { method: "DELETE" });
      go({});
    } catch (e) {
      setError(errorText(e));
    }
  }

  const buttons = (
    <div className="go">
      {scan.fixable && !bad && <Link to={withQuery({ fix: 1 })} className="btn main"><Icon name="wrench" />Fix the easy ones</Link>}
      {done && !bad && total(scan.severities) > 0 && (
        <button type="button" className={`btn ${scan.fixable ? "" : "main"}`} onClick={() => show("fix")}><Icon name="docs" />See what to fix</button>
      )}
      <button type="button" className={`btn ${done ? "" : "main"}`} disabled={sending} onClick={onScan}><Icon name="refresh" />Scan again</button>
      {done && !nothing && <button type="button" className="btn" title="Opens the print window. Choose “Save as PDF” there." onClick={() => window.print()}><Icon name="download" />Save as PDF</button>}
      <button type="button" className="btn plain" onClick={() => { setError(null); setRemoving(true); }}><Icon name="trash" />Delete</button>
    </div>
  );
  return (
    <div className="inner">
      {problem && <p role="alert" className="card error"><Icon name="warn" />{problem}</p>}
      <section className={`card hero ${bad ? "bad" : ""} ${done && !nothing ? "" : "ended"}`}>
        <div>
          <div className="who">
            <Tile icon={bad ? "alert" : nothing ? "warn" : "folder"} tone={bad ? "critical" : nothing ? "medium" : ""} size="big" />
            <div className="grow">
              <b className="any">{full}</b>
              <p className="soft small">
                {done ? "Scanned" : "Started"} {date(scan.finished_at ?? scan.created_at)}
                {scan.inventory && `, ${plural(scan.inventory.files, "file")}`}
                {scan.metadata?.visibility && scan.metadata.visibility !== "public" && ", private"}
                {scan.metadata?.archived && ", archived on GitHub"}
              </p>
            </div>
          </div>
          {scored && <p className="mark"><Pill tone={band(scored.total).tone} icon={band(scored.total).icon}>{band(scored.total).word}</Pill></p>}
          <h1 id="title" tabIndex={-1}>{first?.title ?? title}</h1>
          <p role={scan.state === "failed" ? "alert" : undefined} className="say">{first?.text ?? text}</p>
          {score && !scored && <p className="soft">{score.reason}</p>}
          {done && !bad && !nothing && !scan.score && <p className="soft">Scan again to get a score out of 100.</p>}
          {!done && <p className="soft">No results were saved.</p>}
          {done && (
            <p className="paper soft small any">
              Report by RepoDoctor on {withYear(scan.finished_at!)}{scan.commit && ` for commit ${scan.commit.slice(0, 7)}`}{scan.branch && ` of ${scan.branch}`}.
              It is a guide and can miss problems.
            </p>
          )}
          {buttons}
        </div>
        {scored ? <Ring scan={scan} score={scored} /> : done && !nothing && <Donut scan={scan} />}
      </section>

      {done && !bad && gaps.length > 0 && (
        <div className="gap">
          <Icon name="warn" />
          <p>
            <b>Not everything could be checked: {list(gaps.map(inText))}.</b> There may be problems we could not see.{" "}
            <button type="button" className="see" onClick={() => show(scan.checks.some((c) => GAPS[c.status]) ? "checks" : "safety")}>See why</button>
          </p>
        </div>
      )}

      {score && <Points scan={scan} score={score} />}
      {done && !bad && !score && (
        <div className="cols even">
          <Trend scan={scan} />
          <Where scan={scan} />
        </div>
      )}
      {done && (
        <>
          <div className={nothing ? "" : "cols"}>
            {!nothing && <Steps scan={scan} steps={steps} count={count} covered={covered} error={stepsError} />}
            <Safety scan={scan} />
          </div>
          {score && <Trend scan={scan} />}
          <Checks scan={scan} steps={steps} />
          <Problems scan={scan} />
          <Panel scan={scan} />
        </>
      )}
      {removing && (
        <RemoveDialog name={full} error={error} onRemove={() => void remove()} onClose={() => { setRemoving(false); setError(null); }} />
      )}
    </div>
  );
}

type StepList = { items: Step[]; total: number; filtered_total: number };

function useSteps(scan: Scan) {
  const [result, setResult] = useState<StepList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const done = scan.state === "completed";
  useEffect(() => {
    if (!done) return;
    let stale = false;
    api<StepList>(`/api/scans/${scan.id}/steps?limit=100`).then(
      (r) => { if (!stale) setResult(r); },
      (e) => { if (!stale) setError(errorText(e)); },
    );
    return () => { stale = true; };
  }, [scan.id, done]);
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
  const c = scan.severities, sum = total(c), top = serious(c), threats = scan.safety?.critical ?? 0;
  const gaps = [...(safetyGap(scan) ? ["Dangerous files"] : []), ...scan.checks.filter((k) => GAPS[k.status]).map((k) => checkName(k.key))];
  const limit = gaps.length ? " in what was checked" : "";
  const from = areas(scan).filter(([, n]) => n).map(([k]) => inText(AREAS[k]?.name ?? k));
  const parts = list([c.critical && `${number(c.critical)} critical`, c.high && `${number(c.high)} high`].filter((p): p is string => !!p));
  const all = from.length === 1 ? `All ${number(sum)} problems are in ${from[0]}.` : `There are ${number(sum)} problems in total, in ${list(from)}.`;
  const unrated = c.unrated ? ` ${number(c.unrated)} could not be rated.` : "";
  if (threats) {
    return { title: `${plural(threats, "dangerous file")} found`, bad: true, gaps,
      text: `Do not download or open this repository until you know what the file is.${scan.safety!.blocked ? " The other checks were not run." : ""}` };
  }
  const nothing = nothingChecked(scan);
  if (nothing) return { title: "This repository could not be checked", text: nothing, bad: false, gaps };
  if (top) return { title: `${plural(top, "serious problem")} to fix first`, text: `${parts}. ${top === 1 && sum === 1 ? `It is in ${from[0]}.` : all}${unrated}`, bad: false, gaps };
  if (c.unrated) return { title: `${plural(c.unrated, "problem")} without a rating`, text: `Look at ${c.unrated === 1 ? "it" : "them"} first: nobody has said yet how serious ${c.unrated === 1 ? "it is" : "they are"}. ${sum === c.unrated ? "" : all}`, bad: false, gaps };
  if (sum) return { title: `No serious problems found${limit}`, text: `${sum === 1 ? "There is" : "There are"} ${plural(sum, "smaller problem")}, in ${list(from)}.`, bad: false, gaps };
  return { title: `No problems found${limit}`, text: "This does not prove that the code has no mistakes.", bad: false, gaps };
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
