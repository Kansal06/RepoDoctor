import type { Area, Counts, Scan, Score } from "./api";
import type { IconName } from "./icons";
import { useRef } from "react";
import { number, plural } from "./lib";
import { CountUp, gsap, useMove } from "./motion";
import { Icon, Link, Pill, SEVERITIES, SEVERITY, show, Tile, type Tone } from "./ui";

export const POINTS: Record<string, { name: string; icon: IconName; next: string; how: string }> = {
  security: { name: "Security", icon: "shield", next: "Look at the leaked passwords and suspicious files first.",
    how: "The worst problem decides the range: critical 0 to 39, high 40 to 59, medium 60 to 84, low 85 to 97. More problems lower it further." },
  code: { name: "Code quality", icon: "code", next: "Correct the likely mistakes in the code first.",
    how: "This is the share of files without a problem. A small problem counts one third." },
  tests: { name: "Testing", icon: "okay", next: "Add tests that run at every change.",
    how: "Each missing item costs points. RepoDoctor only looks for the tests. It does not run them." },
  docs: { name: "Documentation", icon: "docs", next: "Complete the README first.", how: "Each missing item costs points." },
  packages: { name: "Packages", icon: "package", next: "Update the packages with known security holes first.",
    how: "The worst problem decides the range: critical 0 to 39, high 40 to 59, medium 60 to 84, low 85 to 97. More problems lower it further." },
  upkeep: { name: "Maintainability", icon: "wrench", next: "Split the very long files and complicated functions.",
    how: "Lines after the first 500 of a file cost points. So does each very complicated function, but less in a large project." },
  setup: { name: "Project setup", icon: "folder", next: "Add what is missing in the project setup.", how: "Each missing item costs points." },
};

export function band(points: number): { word: string; tone: Tone; icon: IconName } {
  if (points >= 90) return { word: "Very good", tone: "good", icon: "check" };
  if (points >= 80) return { word: "Good", tone: "good", icon: "check" };
  if (points >= 50) return { word: "Needs work", tone: "medium", icon: "warn" };
  return { word: "Poor", tone: "critical", icon: "alert" };
}

/** The points in a list of repositories. The word stands next to it. */
export const Badge = ({ points }: { points: number }) => (
  <span className={`badge t-${band(points).tone}`}>{points}<span className="sr"> of 100 points</span></span>
);

type Total = Score & { total: number; focus: string; after: number };
export const hasTotal = (score: Score | null): score is Total => typeof score?.total === "number";

/** Lowest first. Then what was not checked, then what the project does not need. */
const order = (areas: Area[]) => [...areas].sort((a, b) => (a.points ?? (a.needed ? 101 : 102)) - (b.points ?? (b.needed ? 101 : 102)));

/** What to say at the top. Null when no area lost a point: then the number of problems says more. */
export function advice(score: Total): { title: string; text: string } | null {
  const lowest = order(score.areas)[0]!, focus = POINTS[score.focus]!;
  if (lowest.points === 100) return null;
  const same = score.areas.find((a) => a.key === score.focus)!.points === lowest.points;
  return {
    title: same ? `${focus.name} is the weakest area` : `Start with ${focus.name.toLowerCase()}`,
    text: focus.next + (score.after > score.total ? ` If you fix everything there, the score goes from ${score.total} to ${score.after}.` : ""),
  };
}

const ROUND = 2 * Math.PI * 46;

export function Ring({ scan, score }: { scan: Scan; score: Total }) {
  const counts: Counts = scan.severities, circle = { cx: 52.5, cy: 52.5, r: 46 };
  const gain = score.after - score.total, box = useRef<HTMLDivElement>(null);
  useMove(box, () => {
    gsap.timeline()
      .from(".mine", { strokeDasharray: `0 ${ROUND}`, duration: 1.3, ease: "power2.out" })
      .fromTo(".more", { opacity: 0 }, { opacity: 0.45, duration: 0.5, clearProps: "opacity" })
      .from(".gain", { y: 8, opacity: 0, duration: 0.4, ease: "back.out(2)", clearProps: "all" }, "<")
      .from(".legend li", { x: 14, opacity: 0, duration: 0.35, stagger: 0.06, clearProps: "all" }, 0.3);
  }, [scan.id]);
  return (
    <div className="ring" ref={box}>
      <div><div className="donut score">
        <svg viewBox="0 0 105 105" aria-hidden>
          <circle {...circle} style={{ stroke: "var(--none-2)" }} />
          {gain > 0 && <circle {...circle} className="more" strokeDasharray={`${(score.after / 100) * ROUND} ${ROUND}`} style={{ stroke: "var(--good)" }} />}
          <circle {...circle} className="mine" strokeLinecap="round" strokeDasharray={`${(score.total / 100) * ROUND} ${ROUND}`} style={{ stroke: `var(--${band(score.total).tone})` }} />
        </svg>
        <p><b><CountUp value={score.total} /></b>out of 100</p>
      </div>
      {gain > 0 && <p className="gain" title={`The score if you fix everything in ${POINTS[score.focus]!.name}`}><Icon name="arrow" />{score.after} possible</p>}</div>
      <Legend scan={scan} counts={counts} />
    </div>
  );
}

export function Legend({ scan, counts }: { scan: Scan; counts: Counts }) {
  return (
    <ul className="legend" aria-label="Problems by how serious they are">
      {SEVERITIES.filter((s) => s !== "info" && (s !== "unrated" || counts.unrated)).map((s) => {
        const row = <><i style={{ background: `var(--${SEVERITY[s].tone})` }} />{SEVERITY[s].label}<b>{number(counts[s] ?? 0)}</b></>;
        return (
          <li key={s}>
            {counts[s] ? <Link to={{ scan: scan.id, severity: s }} onGo={() => show("problems")}>{row}</Link> : <div className="soft">{row}</div>}
          </li>
        );
      })}
    </ul>
  );
}

export function Points({ scan, score }: { scan: Scan; score: Score }) {
  const list = useRef<HTMLUListElement>(null);
  useMove(list, () => {
    gsap.utils.toArray<HTMLElement>(".track i", list.current).forEach((bar, i) => {
      gsap.from(bar, { scaleX: 0, transformOrigin: "0 50%", duration: 0.9, delay: i * 0.04, ease: "power3.out", clearProps: "transform", scrollTrigger: { trigger: bar, start: "top 96%", once: true } });
    });
  }, [scan.id]);
  const areas = order(score.areas), counted = areas.filter((a) => a.points !== null).length;
  return (
    <section className="card" aria-labelledby="points">
      <div className="head"><div>
        <h2 id="points">Points for each area</h2>
        <p className="soft small">
          The weakest area is at the top. Select an area to see why it lost points.
          {counted < areas.length && ` ${counted} of ${areas.length} areas count for this project.`}
          {score.limited && " Something could not be checked, so the score cannot be more than 89."}
        </p>
      </div></div>
      <ul className="points" ref={list}>{areas.map((a, i) => <li key={a.key}><Row scan={scan} area={a} first={i === 0} /></li>)}</ul>
      <How />
    </section>
  );
}

function Row({ scan, area, first }: { scan: Scan; area: Area; first: boolean }) {
  const { name, icon, how } = POINTS[area.key]!, { points } = area;
  if (points === null) {
    return (
      <div className="r">
        <Tile icon={icon} tone={area.needed ? "medium" : "none"} />
        <span className={`name ${area.needed ? "" : "soft"}`}>{name}</span>
        <span className="n">{area.needed ? "Not checked" : "Not counted"}</span>
        <p className="text">{area.reason ?? "This was not checked."}</p>
      </div>
    );
  }
  const { tone } = band(points);
  const problems = area.category && scan.checks.some((c) => c.category === area.category && c.finding_count) ? area.category : null;
  return (
    <details open={first && points < 100}>
      <summary>
        <Tile icon={icon} tone={tone} />
        <span className="name">
          {name}<small>{area.weight}% weight</small>
          {first && points < 80 && <Pill tone={tone} icon="warn">Weakest</Pill>}
          {area.partial && <small className="amber">Not fully checked</small>}
        </span>
        <span className="n"><b>{points}</b><span>/100</span></span>
        <span className="track" aria-hidden><i style={{ width: `${Math.max(2, points)}%`, background: `var(--${tone})` }} /></span>
        <Icon name="right" className="chev" />
      </summary>
      <div className="why">
        <ul>
          {area.items.map((item) => (
            <li key={item.text} className={item.ok ? "good" : "lost"}>
              <Icon name={item.ok ? "check" : "minus"} className="s" />
              <div className="grow">
                {item.text}
                {item.paths.length > 0 && <ul className="mono any">{item.paths.map((p) => <li key={p}>{p}</li>)}</ul>}
              </div>
              {!item.ok && <b>{item.lost ? `−${plural(item.lost, "point")}` : "Less than 1 point"}</b>}
            </li>
          ))}
        </ul>
        <p className="soft small">{how}</p>
        {problems && <p><Link to={{ scan: scan.id, category: problems }} onGo={() => show("problems")}>See these problems</Link></p>}
      </div>
    </details>
  );
}

const How = () => (
  <details className="changed how">
    <summary><Icon name="right" className="s" />How the score works</summary>
    <ul className="scale" aria-label="Scale">
      {[0, 50, 80, 90].map((from, i, all) => {
        const { word, tone } = band(from), to = (all[i + 1] ?? 101) - 1;
        return <li key={from} style={{ flex: to - from + 6 }}><i style={{ background: `var(--${tone})` }} />{from} to {to}<br />{word}</li>;
      })}
    </ul>
    <ul>
      <li>70% of the score is the average of the areas, with the weights shown above.</li>
      <li>30% is the weaker one of Security and Packages, so a good README cannot hide a serious problem. With a critical, high or unrated problem there, the score is never more than 79.</li>
      <li>An area that the project does not need is left out. If something could not be checked, the score is never more than 89.</li>
      <li>If a dangerous file is found, there is no score, only the warning.</li>
      <li>Architecture and performance have no points, because nobody can measure them only by reading the files.</li>
      <li>The score is a guide. Even 100 does not prove that the project has no problems.</li>
    </ul>
  </details>
);
