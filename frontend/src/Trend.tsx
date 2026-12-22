import { useEffect, useState } from "react";
import { api, errorText, type Past, type Scan } from "./api";
import { date, day, number, plural, time } from "./lib";
import { serious, Tile, total } from "./ui";

function axis(max: number) {
  const peak = Math.max(2, max);
  const steps = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000];
  const step = steps.find((s) => peak <= 5 * s) ?? Math.ceil(peak / 5);
  const intervals = Math.ceil(peak / step);
  return { top: intervals * step, ticks: Array.from({ length: intervals + 1 }, (_, i) => i * step) };
}

function point({ id, finished_at, severities, gaps }: Past) {
  return { id, at: finished_at, all: total(severities), serious: serious(severities), gap: gaps > 0 };
}

type Point = ReturnType<typeof point>;

function comparison(last: Point, before: Point) {
  const diff = last.all - before.all;
  const change = diff === 0 ? "Same number as" : `${number(Math.abs(diff))} ${diff < 0 ? "fewer" : "more"} than`;
  return `${change} the scan before${last.gap || before.gap ? ", but not everything was checked" : ""}.`;
}

export function Trend({ scan }: { scan: Scan }) {
  return <History key={scan.id} id={scan.id} />;
}

function History({ id }: { id: number }) {
  const [result, setResult] = useState<Point[] | string | null>(null);
  useEffect(() => {
    let current = true;
    api<{ items: Past[] }>(`/api/scans/${id}/history`).then(
      ({ items }) => { if (current) setResult(items.map(point)); },
      (error) => { if (current) setResult(errorText(error)); },
    );
    return () => { current = false; };
  }, [id]);

  const data = Array.isArray(result) ? result : [];
  const last = data.at(-1), before = data.at(-2);
  const gap = before && (before.gap || last?.gap);
  return (
    <section className="card trend" style={{ minHeight: 342 }} aria-busy={result === null}>
      <div className="head"><div>
        <h2>Problems over time</h2>
        {typeof result === "string" ? <p role="alert" className="error">{result}</p> :
          <p className="soft small" style={gap ? { color: "var(--medium-t)" } : undefined}>
            {result === null ? "Loading…" : before && last ? comparison(last, before) : "This is the first scan."}
          </p>}
      </div></div>
      {Array.isArray(result) && (last && before ? <Graph data={data} last={last} /> :
        <div className="first">
          <Tile icon="pulse" size="big" />
          <p className="soft">Fix something and scan again. The line shows if it gets better.</p>
        </div>)}
    </section>
  );
}

function Graph({ data, last }: { data: Point[]; last: Point }) {
  const { top, ticks } = axis(Math.max(...data.map((d) => d.all)));
  const end = data.length - 1;
  const x = (i: number) => i / end * 100;
  const y = (v: number) => 100 - v / top * 100;
  const path = (key: "all" | "serious") => data.map((d, i) => `${i ? "L" : "M"}${x(i)} ${y(d[key])}`).join("");
  const red = data.some((d) => d.serious);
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
        <span><i />All problems <b className="num">{number(last.all)}</b></span>
        <span><i className="s" />Serious <b className="num">{number(last.serious)}</b></span>
        {data.some((d) => d.gap) && <span><i className="g" />Not fully checked</span>}
        {oneDay && <span className="soft small push">All on {day(last.at)}</span>}
      </div>
      <div className="plot">
        <div className="ys" aria-hidden>
          {ticks.map((v) => <span key={v} style={{ top: `${y(v)}%` }}>{number(v)}</span>)}
        </div>
        <div className="area" style={{ containerType: "inline-size" }}>
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
            {ticks.map((v) => <path key={v} className="grid" d={`M0 ${y(v)}H100`} />)}
            <path className="wash" d={`${path("all")}V100H0Z`} />
            <path className="all" d={path("all")} />
            {red && <path className="serious" d={path("serious")} />}
          </svg>
          <ol role="list" aria-label="Scans, oldest first" className={hidden ? "quiet" : ""}>
            {data.map((d, i) => (
              <li key={d.id} tabIndex={0} onFocus={() => setHidden(false)} onPointerEnter={() => setHidden(false)} className={`${i >= end / 2 ? "l" : ""} ${d.gap ? "g" : ""}`}
                style={{ left: `${x(i)}%`, width: `${100 / end}%` }}>
                <i style={{ top: `${y(d.all)}%` }} />
                {red && d.serious !== d.all && <i className="s" style={{ top: `${y(d.serious)}%` }} />}
                <span className="sr">
                  {date(d.at)}, {plural(d.all, "problem")}, {number(d.serious)} serious.{d.gap && " Not everything was checked."}
                </span>
                <div className="tip" aria-hidden style={{ maxWidth: "calc(50cqw + 8px)", whiteSpace: "normal" }}>
                  <span className="soft small">{date(d.at)}</span>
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
