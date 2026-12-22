import { useState } from "react";
import type { Control, Safety as Result, SafetyStatus, Scan } from "./api";
import type { IconName } from "./icons";
import { number, plural } from "./lib";
import { Icon, Link, safetyGap, show, Tile, type Tone } from "./ui";

const SAFE: Record<SafetyStatus, [string, Tone, IconName]> = {
  threat: ["Dangerous file found", "critical", "alert"],
  suspicious: ["Suspicious files found", "high", "warn"],
  limit: ["Too large to check fully", "medium", "warn"],
  unverified: ["Not fully checked", "medium", "warn"],
  passed: ["No threats found", "good", "shield"],
  not_applicable: ["Not needed here", "none", "minus"],
};
const WORD: Record<SafetyStatus, string> = {
  threat: "Threat found",
  suspicious: "Suspicious",
  limit: "Limit reached",
  unverified: "Not checked",
  passed: "None found",
  not_applicable: "Not needed here",
};
const ORDER = Object.keys(WORD) as SafetyStatus[];
const LIMIT = "This says nothing about intent.";

/** A control that passed with a reason left something out, so it does not count as passed. */
const stateOf = (c: Control): SafetyStatus => (c.status === "passed" && c.reason ? "unverified" : c.status);

export function Safety({ scan }: { scan: Scan }) {
  const result = scan.safety;
  const status = result?.status === "passed" && safetyGap(scan) ? "unverified" : result?.status ?? "unverified";
  const [text, tone, icon] = SAFE[status];
  return (
    <section className="card" id="safety" tabIndex={-1} aria-labelledby="safety-title">
      <div className="row" style={{ gap: 13, marginBottom: 16 }}>
        <Tile icon={icon} tone={tone} />
        <div>
          <h2 id="safety-title">Repository safety</h2>
          <p data-testid="safety-status" className="small" style={{ color: `var(--${tone}-t)`, fontWeight: 600 }}>
            {result ? text : "Not checked"}
          </p>
        </div>
      </div>
      {result ? <Details key={scan.id} id={scan.id} result={result} /> :
        <p className="soft">This report is from before the safety check existed. Scan again to add it.</p>}
    </section>
  );
}

function Details({ id, result }: { id: number; result: Result }) {
  const [open, setOpen] = useState(false);
  const { controls, critical, suspicious, status } = result;
  function group(name: "bombs" | "malware") {
    const worst = ORDER.find((s) => controls.some((c) => c.group === name && stateOf(c) === s)) ?? "unverified";
    const gap = worst === "unverified" || worst === "limit";
    return <span style={gap ? { color: "var(--medium-t)" } : undefined}>{WORD[worst]}</span>;
  }
  const count = (n: number, label: string) => n > 0 ?
    <Link to={{ scan: id, check: "safety" }} onGo={() => show("problems")} aria-label={`${label}: ${number(n)}`}>{number(n)}</Link> : 0;
  return (
    <>
      <dl className="facts">
        <div><dt>File bombs</dt><dd className="num">{group("bombs")}</dd></div>
        <div><dt>Malware</dt><dd className="num">{group("malware")}</dd></div>
        <div><dt>Critical findings</dt><dd className="num">{count(critical, "Critical findings")}</dd></div>
        <div><dt>Suspicious files</dt><dd className="num">{count(suspicious, "Suspicious files")}</dd></div>
      </dl>
      {status === "limit" && <p className="small">RepoDoctor reached one of its limits. {LIMIT}</p>}
      {open && <ul className="list14">
        {controls.map((c) => {
          const state = stateOf(c), word = state === "passed" ? "Nothing found" : c.status === "passed" ? "Partly checked" : WORD[state];
          const icon = state === "threat" ? "stop" : state === "passed" ? "okay" : SAFE[state][2];
          const detail = [c.count > 0 && `${plural(c.count, "finding")}.`, c.reason, c.status === "limit" && LIMIT].filter(Boolean).join(" ");
          return (
            <li key={c.key}>
              <Icon name={icon} className="s" />
              <b className="any" style={{ fontWeight: 500 }}>{c.label}: <span className="soft">{word.toLowerCase()}</span></b>
              {detail && <p className="soft small any">{detail}</p>}
            </li>
          );
        })}
      </ul>}
      <button type="button" className="btn" style={{ width: "100%", marginTop: 14 }} aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide the checks" : `Show all ${plural(controls.length, "check")}`}
      </button>
    </>
  );
}
