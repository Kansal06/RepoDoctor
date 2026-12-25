import { useEffect, useRef, useState } from "react";
import { api, errorText, type Past, type Scan } from "./api";
import { date, day, number, plural, time } from "./lib";
import { gsap, useMove } from "./motion";
import { serious, Tile, total } from "./ui";

/** What the graph shows: the score, or the number of problems and how many of them are serious. */
type View = "score" | "problems";

function axis(max: number) {
  const peak = Math.max(2, max);
  const steps = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000];
  const step = steps.find((s) => peak <= 5 * s) ?? Math.ceil(peak / 5);
  const intervals = Math.ceil(peak / step);
  return { top: intervals * step, ticks: Array.from({ length: intervals + 1 }, (_, i) => i * step) };
}

function point({ id, finished_at, severities, gaps, score }: Past) {
  return { id, at: finished_at, all: total(severities), serious: serious(severities), gap: gaps > 0, score };
}

type Point = ReturnType<typeof point>;

function comparison(last: Point, before: Point, view: View) {
  const score = view === "score", diff = score ? last.score! - before.score! : last.all - before.all;
  const change = diff === 0 ? `Same ${score ? "score" : "number"} as` : score
    ? `${plural(Math.abs(diff), "point")} ${diff < 0 ? "lower" : "higher"} than` : `${number(Math.abs(diff))} ${diff < 0 ? "fewer" : "more"} than`;
  return `${change} the scan before${last.gap || before.gap ? ", but not everything was checked" : ""}.`;
}

export function Trend({ scan }: { scan: Scan }) {
  return <History key={scan.id} id={scan.id} />;
}

function Note({ result, last, before, view }: { result: Point[] | string | null; last?: Point; before?: Point; view: View }) {
  if (typeof result === "string") return <p role="alert" className="error">{result}</p>;
  if (!result) return <p className="soft small">Loading…</p>;
  if (!last || !before) return <p className="soft small">This is the first scan.</p>;
  return <p className="soft small" style={last.gap || before.gap ? { color: "var(--medium-t)" } : undefined}>{comparison(last, before, view)}</p>;
}

function History({ id }: { id: number }) {
  const [result, setResult] = useState<Point[] | string | null>(null);
  const [wanted, setWanted] = useState<View>("score");
  useEffect(() => {
    let current = true;
    api<{ items: Past[] }>(`/api/scans/${id}/history`).then(
      ({ items }) => { if (current) setResult(items.map(point)); },
      (error) => { if (current) setResult(errorText(error)); },
    );
    return () => { current = false; };
  }, [id]);

  const points = Array.isArray(result) ? result : [], scored = points.filter((p) => typeof p.score === "number");
  const both = scored.length > 1, view = both ? wanted : "problems";
  const data = view === "score" ? scored : points;
  const last = data.at(-1), before = data.at(-2);
  return (
    <section className="card trend" style={{ minHeight: 342 }} aria-busy={result === null}>
      <div className="head"><div>
        <h2>{view === "score" ? "Score" : "Problems"} over time</h2>
        <Note result={result} last={last} before={before} view={view} />
      </div>
        {both && <div className="theme" role="group" aria-label="Show">
          {(["score", "problems"] as const).map((v) => (
            <button key={v} type="button" aria-pressed={v === view} onClick={() => setWanted(v)}>{v === "score" ? "Score" : "Problems"}</button>
          ))}
        </div>}
      </div>
      {Array.isArray(result) && (last && before ? <Graph key={view} data={data} last={last} view={view} /> :
        <div className="first">
          <Tile icon="pulse" size="big" />
          <p className="soft">Fix something and scan again. The line shows if it gets better.</p>
        </div>)}
    </section>
  );
}

function Graph({ data, last, view }: { data: Point[]; last: Point; view: View }) {
  const plot = useRef<HTMLDivElement>(null);
  useMove(plot, () => {
    gsap.timeline({ scrollTrigger: { trigger: plot.current, start: "top 85%", once: true } })
      .from(".draw", { clipPath: "inset(-10% 100% -10% 0)", duration: 1.1, ease: "power2.inOut", clearProps: "all" })
      .from(".area li > i", { scale: 0, duration: 0.45, stagger: 0.08, ease: "back.out(3)", clearProps: "scale" }, 0.15);
  });
  const score = view === "score", main = (d: Point) => (score ? d.score! : d.all);
  const { top, ticks } = axis(score ? 100 : Math.max(...data.map((d) => d.all)));
  const end = data.length - 1;
  const x = (i: number) => i / end * 100;
  const y = (v: number) => 100 - v / top * 100;
  const path = (value: (d: Point) => number) => data.map((d, i) => `${i ? "L" : "M"}${x(i)} ${y(value(d))}`).join("");
  const red = !score && data.some((d) => d.serious);
  const every = data.length > 6 ? Math.ceil(data.length / 5) : 1;
  // Escape hides the box over the graph until the next point.
  const [hidden, setHidden] = useState(false);
  useEffect(() => {
    const escape = (e: KeyboardEvent) => { if (e.key === "Escape") setHidden(true); };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, []);
  const oneDay = new Date(data[0]!.at).toDateString() === new Date(last.at).toDateString();
  return (
    <>
      <div className="keys">
        <span><i />{score ? "Score" : "All problems"} <b className="num">{number(main(last))}</b></span>
        {!score && <span><i className="s" />Serious <b className="num">{number(last.serious)}</b></span>}
        {data.some((d) => d.gap) && <span><i className="g" />Not fully checked</span>}
        {oneDay && <span className="soft small push">All on {day(last.at)}</span>}
      </div>
      <div className="plot" ref={plot}>
        <div className="ys" aria-hidden>
          {ticks.map((v) => <span key={v} style={{ top: `${y(v)}%` }}>{number(v)}</span>)}
        </div>
        <div className="area" style={{ containerType: "inline-size" }}>
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
            {ticks.map((v) => <path key={v} className="grid" d={`M0 ${y(v)}H100`} />)}
            <g className="draw"><path className="wash" d={`${path(main)}V100H0Z`} />
            <path className="all" d={path(main)} />
            {red && <path className="serious" d={path((d) => d.serious)} />}</g>
          </svg>
          <ol role="list" aria-label="Scans, oldest first" className={hidden ? "quiet" : ""}>
            {data.map((d, i) => (
              <li key={d.id} tabIndex={0} onFocus={() => setHidden(false)} onPointerEnter={() => setHidden(false)} className={`${i >= end / 2 ? "l" : ""} ${d.gap ? "g" : ""}`}
                style={{ left: `${x(i)}%`, width: `${100 / end}%` }}>
                <i style={{ top: `${y(main(d))}%` }} />
                {red && d.serious !== d.all && <i className="s" style={{ top: `${y(d.serious)}%` }} />}
                <span className="sr">
                  {date(d.at)}, {score && `${d.score} of 100 points, `}{plural(d.all, "problem")}, {number(d.serious)} serious.{d.gap && " Not everything was checked."}
                </span>
                <div className="tip" aria-hidden style={{ maxWidth: "calc(50cqw + 8px)", whiteSpace: "normal" }}>
                  <span className="soft small">{date(d.at)}</span>
                  {score && <span><b>{d.score}</b> of 100 points</span>}
                  <span><b>{number(d.all)}</b>{d.all === 1 ? " problem" : " problems"}</span>
                  <span><b>{number(d.serious)}</b> serious</span>
                  {d.gap && <span className="small">Not everything was checked</span>}
                </div>
              </li>
            ))}
          </ol>
        </div>
        <div className="xs" aria-hidden>
          {data.map((d, i) => (end - i) % every === 0 &&
            <span key={d.id} className={(end - i) / every % 2 ? "second" : ""} style={{ left: `${x(i)}%` }}>{oneDay ? time(d.at) : day(d.at)}</span>)}
        </div>
      </div>
    </>
  );
}
