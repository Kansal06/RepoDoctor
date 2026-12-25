import { useRef, useState } from "react";
import type { Scan, Step } from "./api";
import { number, plural, withQuery } from "./lib";
import { gsap, useMove } from "./motion";
import { describe } from "./Panel";
import { Icon, Link, Pill, SeverityPills, total } from "./ui";

const FIRST = 4, PRINTED = 20;

/** `printed`: only on paper, until all steps are shown. */
function Row({ step, n, printed }: { step: Step; n: number; printed: boolean }) {
  const { title, sub } = describe(step);
  return (
    <li className={printed ? "paper" : ""}>
      <Link to={withQuery({ step: step.key, finding: null })}>
        <span className="step">{n}</span>
        <div className="grow">
          <h3 className="any">{title}</h3>
          <p className="soft small any">{sub}</p>
          <SeverityPills counts={step.counts}>{step.fixable && <Pill tone="good" icon="wrench">Easy fix</Pill>}</SeverityPills>
        </div>
        <span className="btn"><span>How to fix</span><Icon name="right" /></span>
      </Link>
    </li>
  );
}

function summary(sum: number, steps: Step[] | null, count: number, covered: number) {
  const more = steps && covered < sum ? ` ${number(sum - covered)} more were too many to keep.` : "";
  if (!sum) return `No problems found in what was checked.${more}`;
  if (!steps) return "Loading";
  return `${plural(covered, "problem")} in ${plural(count, "step")}.${count > 1 ? " The most serious come first." : ""}${more}`;
}

/** `covered` is the number of problems in all steps. A check can find more than the server keeps. */
export function Steps({ scan, steps, count, covered, error }: {
  scan: Scan; steps: Step[] | null; count: number; covered: number; error: string | null;
}) {
  const [all, setAll] = useState(false);
  const sum = total(scan.severities), box = useRef<HTMLElement>(null);
  useMove(box, () => {
    if (steps?.length) gsap.from(".fix li:not(.paper)", { x: -18, opacity: 0, duration: 0.4, stagger: 0.06, ease: "power3.out", clearProps: "all", scrollTrigger: { trigger: box.current, start: "top 85%", once: true } });
  }, [!!steps?.length, all]);
  return (
    <section ref={box} className="card" id="fix" tabIndex={-1} aria-labelledby="fix-title">
      <div className="head">
        <div>
          <h2 id="fix-title">{sum ? "Fix these first" : "Nothing found to fix"}</h2>
          <p className="soft small">
            {summary(sum, steps, count, covered)}
          </p>
        </div>
      </div>
      {error && <p role="alert" className="error"><Icon name="warn" className="s" />{error}</p>}
      {!!steps?.length && <ol className="fix">
        {steps.slice(0, all ? undefined : PRINTED).map((step, i) => <Row key={step.key} step={step} n={i + 1} printed={!all && i >= FIRST} />)}
      </ol>}
      {!all && count > PRINTED && <p className="paper soft small">{plural(count - PRINTED, "more step")} in RepoDoctor.</p>}
      {steps && steps.length > FIRST && (
        <button type="button" className="btn wide" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer steps" : steps.length < count ? `Show the first ${steps.length} steps` : `Show all ${steps.length} steps`}
        </button>
      )}
    </section>
  );
}
