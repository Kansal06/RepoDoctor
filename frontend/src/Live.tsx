import type { Check, Scan } from "./api";
import type { IconName } from "./icons";
import { clock, isActive, list, plural, number, useNow } from "./lib";
import { CHECKS, GAPS, Icon, inText, nothingChecked, Pill, safetyGap, Tile, total, type Tone } from "./ui";

const STAGES: Record<string, [title: string, about: string]> = {
  resolving: ["Connecting to GitHub", "Finding the latest version of the code."],
  fetching: ["Downloading the code", "Only the latest version, straight from GitHub."],
  safety: ["Looking for dangerous files", "Viruses, file bombs and hidden traps. This is usually the longest step."],
  inventory: ["Reading the files", "Finding out which checks this project needs."],
  checking: ["Checking the code", "Looking for mistakes, leaked passwords and old packages."],
  finalizing: ["Writing the report", "Almost there."],
};
const stageText = (scan: Scan) => STAGES[scan.stage ?? ""] ?? STAGES.resolving!;
const ORDER = Object.keys(STAGES);
const KEYS = ["gitleaks", "history", "osv", "ruff", "eslint", "pmd", "readme", "links"];

type State = "done" | "later" | "found" | "miss" | "off" | "now" | "wait";
type Outcome = [state: State, text: string];
type Node = { key: string; name: string; icon: IconName; state: State; text: string };

const LOOK: Record<State, [Tone, IconName]> = {
  done: ["good", "check"], later: ["", "docs"], found: ["high", "warn"], miss: ["medium", "help"],
  off: ["none", "minus"], now: ["", "loader"], wait: ["none", "clock"],
};

function checkOutcome(check: Check | undefined, over: boolean): Outcome {
  if (!check) return over ? ["miss", "Could not be checked"] : ["wait", "Waiting"];
  const count = check.finding_count ?? 0;
  switch (check.status) {
    case "running": return ["now", "Checking now"];
    case "pending": return ["wait", "Waiting"];
    case "not_applicable": return ["off", "Not needed here"];
    case "passed":
    case "findings": return count ? ["found", plural(count, "problem")] : ["done", "No problems"];
    case "partial": return ["miss", count ? `${plural(count, "problem")}, partly checked` : GAPS.partial!];
    default: return ["miss", "Could not be checked"];
  }
}

function safetyOutcome(scan: Scan): Outcome {
  if (scan.safety?.status === "threat") return ["found", "Dangerous file found"];
  if (scan.safety?.status === "suspicious") return ["found", "Suspicious files"];
  return scan.safety?.status === "passed" && !safetyGap(scan) ? ["done", "None found"] : ["miss", "Not fully checked"];
}

/** The things that happen, each with its state now. */
function nodesOf(scan: Scan): Node[] {
  const over = scan.state === "completed";
  const at = ORDER.indexOf(scan.stage ?? "");
  const stage = (from: number, to: number): Outcome =>
    over || at > to ? ["done", "Done"] : at >= from ? ["now", "Working"] : ["wait", "Waiting"];
  // The server sends the safety result with the report. Until then nobody may think it passed.
  const safety: Outcome = scan.safety || over ? safetyOutcome(scan) : at > 2 ? ["later", "Result at the end"] : stage(2, 2);
  const node = (key: string, name: string, icon: IconName, [state, text]: Outcome): Node => ({ key, name, icon, state, text });
  const extra = scan.checks.filter((c) => !KEYS.includes(c.key)).map((c) => c.key);
  return [
    node("download", "Download", "folder", stage(0, 1)),
    node("safety", CHECKS.safety!.name, CHECKS.safety!.icon, safety),
    ...[...KEYS, ...extra].map((key) => {
      const check = scan.checks.find((c) => c.key === key);
      return node(key, CHECKS[key]?.name ?? check!.label, CHECKS[key]?.icon ?? "code", checkOutcome(check, over));
    }),
  ];
}

/** Suspicious files can hide that the same check was also not complete. */
const missedOf = (scan: Scan, nodes: Node[]) =>
  nodes.filter((n) => n.state === "miss" || (n.key === "safety" && n.state === "found" && safetyGap(scan)));

function sentences(scan: Scan, nodes: Node[]): [title: string, about: string] {
  if (scan.state === "queued") return ["Waiting for another scan to finish", "This scan starts by itself after that."];
  if (scan.state !== "completed") {
    const [title, about] = stageText(scan);
    const active = nodes.filter((n) => n.state === "now").map((n) => n.name);
    return [scan.stage === "checking" && (active.length === 1 || active.length === 2) ? `Checking ${list(active.map(inText))}` : title, about];
  }
  const missed = missedOf(scan, nodes);
  const partly = missed.some((n) => n.text !== "Could not be checked");
  const about = missed.length
    ? `Everything else is done, but this could not be ${partly ? "fully checked" : "checked"}: ${list(missed.map((n) => inText(n.name)))}.`
    : "Every check finished.";
  if (scan.safety?.status === "threat") {
    return ["Dangerous file found", scan.safety.blocked
      ? "Do not download or open this repository until you know what the file is. The other checks were not run."
      : about];
  }
  const nothing = nothingChecked(scan);
  if (nothing) return ["This repository could not be checked", nothing];
  const sum = total(scan.severities);
  return [sum ? `${plural(sum, "problem")} found` : "No problems found in what was checked", about];
}

const Nodes = ({ nodes, side = "" }: { nodes: Node[]; side?: string }) => (
  <div className={`nodes ${side}`}>
    {nodes.map(({ key, name, icon, state, text }) => (
      <div key={key} className={`node ${state}`}>
        <Tile icon={icon} tone={LOOK[state][0]} size="mini" />
        <div className="grow"><h3>{name}</h3><p className="small">{text}</p></div>
        <Icon name={LOOK[state][1]} className={state === "now" ? "spin" : ""} />
      </div>
    ))}
  </div>
);

function line(i: number, count: number, left: boolean) {
  const y = ((i + 0.5) * 100) / count;
  return left ? `M0 ${y}C28 ${y} 22 50 50 50` : `M100 ${y}C72 ${y} 78 50 50 50`;
}

function Badge({ scan, offline }: { scan: Scan; offline: boolean }) {
  if (scan.state === "completed") return <Pill tone="low" icon="docs">Finished</Pill>;
  if (offline) return <Pill tone="medium" icon="warn">No connection</Pill>;
  if (scan.state === "queued") return <Pill tone="none" icon="clock">Waiting</Pill>;
  return <span className="pill t-low"><i className="beat" />Scanning live</span>;
}

export function Live({ scan, offline, error, onCancel, onOpen }: {
  scan: Scan;
  offline: boolean;
  error: string | null;
  onCancel: () => void;
  onOpen: () => void;
}) {
  const active = isActive(scan.state);
  const over = scan.state === "completed";
  const now = useNow(active && !offline);
  const nodes = nodesOf(scan);
  const [title, about] = sentences(scan, nodes);
  const half = Math.ceil(nodes.length / 2);
  const left = nodes.slice(0, half), right = nodes.slice(half);
  const sum = over ? total(scan.severities) : scan.checks.reduce((n, c) => n + (c.finding_count ?? 0), 0);
  return (
    <div className="inner">
      {/* Only the stage: the checks change too often to read them all out. */}
      <p role="status" className="sr">{scan.state === "running" ? stageText(scan)[0] : title}</p>
      {offline && (
        <div className="gap" role="alert"><Icon name="warn" /><p>Reconnecting. The last known state is shown.</p></div>
      )}
      {error && <p role="alert" className="error"><Icon name="warn" className="s" />{error}</p>}
      <section className={`card scan ${over ? "over" : ""}`}>
        <div className="scantop">
          <div className="grow">
            <Badge scan={scan} offline={offline} />
            <h1>{title}</h1>
            <p className="soft">{about}</p>
          </div>
          <div className="timer">
            {scan.started_at && (
              <b className="num" data-testid="elapsed">
                {clock((scan.finished_at ? Date.parse(scan.finished_at) : now) - Date.parse(scan.started_at))}
              </b>
            )}
            <span className="soft small">{scan.repository.owner}/{scan.repository.name}</span>
          </div>
        </div>
        <div className="stage">
          <Nodes nodes={left} />
          <div className="mid">
            <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="lines" aria-hidden>
              {left.map((n, i) => <path key={n.key} className={n.state} d={line(i, left.length, true)} />)}
              {right.map((n, i) => <path key={n.key} className={n.state} d={line(i, right.length, false)} />)}
            </svg>
            <div className="hub">
              <i className="r3" /><i className="r2" /><i className="sweep" />
              <div className="core"><Icon name={over ? "docs" : "folder"} /></div>
            </div>
            {/* At the end a bare 0 would hide what was not checked. The heading says it in full. */}
            {(over ? sum > 0 : scan.state === "running") && (
              <p className="tally"><b className="num">{number(sum)}</b>{sum === 1 ? " problem" : " problems"}{!over && " so far"}</p>
            )}
          </div>
          <Nodes nodes={right} side="right" />
        </div>
        <End scan={scan} nodes={nodes} onCancel={onCancel} onOpen={onOpen} />
      </section>
    </div>
  );
}

function End({ scan, nodes, onCancel, onOpen }: { scan: Scan; nodes: ReturnType<typeof nodesOf>; onCancel: () => void; onOpen: () => void }) {
  const active = isActive(scan.state), over = scan.state === "completed";
  const finished = nodes.filter((n) => n.state !== "now" && n.state !== "wait").length;
  const missed = missedOf(scan, nodes).length;
  const stopping = active && scan.cancel_requested;
  return (
    <div className="scanend">
      <div className="grow">
        <div className="pieces" aria-hidden>{nodes.map((n) => <i key={n.key} className={n.state} />)}</div>
        <p className="soft small num">
          {finished - missed} of {nodes.length} steps done{missed > 0 && `, ${missed} not fully`}
        </p>
      </div>
      {/* One element for both, so the focus stays when Cancel becomes "See the report". */}
      {(active || over) && (
        <button type="button" className={`btn ${over ? "main" : ""}`} disabled={stopping} onClick={over ? onOpen : onCancel}>
          {over ? <>See the report<Icon name="arrow" /></> : <><Icon name="close" />{stopping ? "Stopping" : "Cancel"}</>}
        </button>
      )}
    </div>
  );
}
