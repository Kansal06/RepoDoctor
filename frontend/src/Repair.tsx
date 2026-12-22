import { useCallback, useEffect, useState, type ReactNode } from "react";
import { api, errorText, type Repair, type RepairedFile, type RepairResult, type Scan, type Step } from "./api";
import type { IconName } from "./icons";
import { list, number, plural } from "./lib";
import { describe, Failed, Frame, Out, useLoad } from "./Panel";
import { CHECKS, checkName, Icon, inText, Tile } from "./ui";

const STAGES: [key: string, title: string, about: string, icon: IconName][] = [
  ["download", "Getting the code", "The same version that was scanned.", "folder"],
  ["check", "Checking it", "So nothing is changed that is fine.", "search"],
  ["repair", "Repairing the files", "In a copy. Your own files are not touched.", "wrench"],
  ["recheck", "Checking the changed files again", "Only a problem that is really gone counts.", "shield"],
];
const SHOWN = 6;

/** The Fix button: starts the repair, follows it, and shows every change. */
export function RepairPanel({ scan }: { scan: Scan }) {
  const path = `/api/scans/${scan.id}/fix`;
  const [repair, setRepair] = useState<Repair | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [asked, setAsked] = useState(0);
  const running = repair?.state === "running";

  useEffect(() => {
    let stale = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      let again = true;
      try {
        const next = await api<Repair>(path);
        if (stale) return;
        setRepair(next);
        setError(null);
        again = next.state === "running";
      } catch (e) {
        if (stale) return;
        setError(errorText(e));
      }
      if (again) timer = setTimeout(load, 700);
    }
    void load();
    return () => { stale = true; clearTimeout(timer); };
  }, [path, asked]);

  const start = useCallback(async () => {
    setError(null);
    try {
      setRepair(await api<Repair>(path, { method: "POST" }));
      setAsked((n) => n + 1);
    } catch (e) {
      setError(errorText(e));
    }
  }, [path]);

  if (!repair) return <Frame title="Loading">{error && <Failed text={error} />}</Frame>;
  if (repair.result) return <Done scan={scan} result={repair.result} />;
  if (running) return <Working stage={repair.stage} error={error} />;
  return <Intro scan={scan} failed={repair.error?.message ?? null} error={error} onStart={() => void start()} />;
}

function Intro({ scan, failed, error, onStart }: { scan: Scan; failed: string | null; error: string | null; onStart: () => void }) {
  const [sending, setSending] = useState(false);
  useEffect(() => setSending(false), [failed, error]);
  const answer = useLoad<{ items: Step[] }>(`/api/scans/${scan.id}/steps?limit=100`);
  const steps = answer?.data?.items.filter((s) => s.fixable);
  const button = (
    <button type="button" className="btn main" disabled={sending} onClick={() => { setSending(true); onStart(); }}>
      <Icon name="wrench" />{failed ? "Try again" : "Start fixing"}
    </button>
  );
  if (failed) return <Frame title="Nothing was fixed"><Failed text={failed} />{error && <Failed text={error} />}<div>{button}</div></Frame>;
  if (!scan.fixable) return <Frame title="Nothing to fix here" sub="No problem in this report has a repair that RepoDoctor can do by itself." />;
  return (
    <Frame title="Fix the easy problems" sub="RepoDoctor repairs what has one clear answer. You see every change before you use it.">
      {steps && steps.length > 0 && (
        <div>
          <h3>It will try these</h3>
          <ul className="try">
            {steps.slice(0, SHOWN).map((s) => (
              <li key={s.key}><Tile icon={CHECKS[s.check]?.icon ?? "code"} size="mini" /><span className="grow any">{describe(s).title}</span><span className="soft small">{plural(s.count, "problem")}</span></li>
            ))}
          </ul>
          {steps.length > SHOWN && <p className="soft small">and {steps.length - SHOWN} more</p>}
        </div>
      )}
      {answer?.error && <Failed text={answer.error} />}
      {error && <Failed text={error} />}
      <div className="row wrap">{button}</div>
      <p className="soft small lined"><Icon name="lock" className="s" /><span>It works on a copy on this computer and sends nothing to GitHub. To find new versions, it asks npm and PyPI for the packages by name.</span></p>
    </Frame>
  );
}

function Working({ stage, error }: { stage: string | null; error: string | null }) {
  const at = STAGES.findIndex(([key]) => key === stage);
  return (
    <Frame title="Fixing your project" sub="This can take a minute. You can close this panel, it goes on.">
      <ol className="work">
        {STAGES.map(([key, title, about, icon], i) => {
          const state = i < at ? "done" : i === at ? "now" : "wait";
          return (
            <li key={key} className={`node ${state}`} aria-current={state === "now" ? "step" : undefined}>
              <Tile icon={icon} tone={state === "done" ? "good" : state === "now" ? "" : "none"} size="mini" />
              <div className="grow"><h3>{title}</h3><p className="small">{about}</p></div>
              <Icon name={state === "done" ? "check" : state === "now" ? "loader" : "clock"} className={state === "now" ? "spin" : ""} />
              <span className="sr">{state === "done" ? "Done" : state === "now" ? "Working" : "Waiting"}</span>
            </li>
          );
        })}
      </ol>
      <p className="sr" role="status">{STAGES[at]?.[1]}</p>
      {error && <Failed text={error} />}
    </Frame>
  );
}

function Done({ scan, result }: { scan: Scan; result: RepairResult }) {
  const { files, left, notes, unchecked } = result;
  const fixed = Object.entries(result.fixed).filter(([, n]) => n);
  const sum = fixed.reduce((n, [, m]) => n + m, 0);
  const come = result.new.reduce((n, p) => n + p.count, 0);
  const open = left.reduce((n, p) => n + p.count, 0);
  const title = sum ? `${plural(sum, "problem")} fixed` : "Nothing could be fixed";
  const sub = sum
    ? `${list(fixed.map(([key, n]) => `${number(n)} in ${inText(checkName(key))}`))}. Checked again after the change.`
    : "The files stay as they are. Below you see why.";
  return (
    <Frame title={title} sub={sub}>
      {files.length > 0 && (
        <div className="do">
          <h3><Icon name="okay" className="s" />Get the fixed files</h3>
          <p className="get"><a className="btn main" href={`/api/scans/${scan.id}/fix/files`} download><Icon name="download" />Download {plural(files.length, "file")}</a></p>
          <ol className="todo">
            <li>Save your own work first. {scan.commit && <>The files were made for commit {scan.commit.slice(0, 7)}. If the project has changed since then, scan it again instead.</>}</li>
            <li>Copy the files from the ZIP into your project folder and replace the old ones.</li>
            <li>Run your project and its tests. RepoDoctor did not run it.</li>
            <li>Commit, push, and scan again.</li>
          </ol>
          {scan.branch && (
            <p className="small">
              No copy on this computer? Unpack the ZIP and drop what is in it on{" "}
              <Out url={`${scan.repository.url}/upload/${scan.branch.split("/").map(encodeURIComponent).join("/")}`} className="in">the upload page of GitHub</Out>
            </p>
          )}
        </div>
      )}
      {come > 0 && <Amber title={`${plural(come, "new problem")} came with the changes`}><Left items={result.new} /></Amber>}
      {unchecked.length > 0 && (
        <Amber title={`Not everything could be checked this time: ${list(unchecked.map((key) => inText(checkName(key))))}.`}>
          <p>There can be more problems than you see here.</p>
        </Amber>
      )}
      {notes.length > 0 && <ul className="notes">{notes.map((n) => <li key={n} className="lined"><Icon name="info" className="s" /><span>{n}</span></li>)}</ul>}
      {files.length > 0 && (
        <div>
          <h3>What changed</h3>
          {files.map((f) => <Changed key={f.path} file={f} open={files.length <= 5} />)}
        </div>
      )}
      {open > 0 && <div><h3>{plural(open, "problem")} still open</h3><Left items={left} /></div>}
    </Frame>
  );
}

const Amber = ({ title, children }: { title: string; children: ReactNode }) => (
  <div className="gap"><Icon name="warn" /><div className="grow"><b>{title}</b>{children}</div></div>
);

const Left = ({ items }: { items: RepairResult["left"] }) => (
  <ul className="left">
    {items.map((p, i) => (
      <li key={i}>
        <p className="any"><b>{p.what}</b>{p.count > 1 && <span className="soft"> ({plural(p.count, "problem")})</span>}</p>
        <p className="small any">{p.why}</p>
        {p.path && <p className="soft small any">{p.path}</p>}
      </li>
    ))}
  </ul>
);

function Changed({ file, open }: { file: RepairedFile; open: boolean }) {
  const count = (file.packages ?? file.changes)?.length ?? 0;
  return (
    <details className="changed" open={open}>
      <summary><Icon name="right" className="s" /><span className="grow any">{file.path}</span>{!file.hidden && <span className="soft small">{plural(count + file.more, file.packages ? "package" : "change")}</span>}</summary>
      {file.hidden && <p className="soft small">{file.hidden}</p>}
      {file.packages && (
        <ul>
          {file.packages.map((p) => (
            <li key={p.name} className="moved">
              <b className="any">{p.name}</b>
              <span>{p.from.join(", ") || "new"}</span><Icon name="arrow" className="s" /><span className="sr">changed to</span>
              <span className="to">{p.to.join(", ") || "removed"}</span>
            </li>
          ))}
        </ul>
      )}
      {file.changes?.map((c, i) => <Line key={i} {...c} />)}
      {file.more > 0 && <p className="soft small">{plural(file.more, "more change")} in the downloaded file.</p>}
    </details>
  );
}

const AROUND = 36;

/** Only the part of a line that is different, with a little text around it. */
export function part(a: string, b: string) {
  let start = 0, end = 0;
  const most = Math.min(a.length, b.length);
  while (start < most && a[start] === b[start]) start++;
  while (end < most - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const from = Math.max(0, start - AROUND);
  const cut = (text: string) => {
    const stop = text.length - end, to = Math.min(text.length, stop + AROUND);
    return [(from ? "…" : "") + text.slice(from, start), text.slice(start, stop), text.slice(stop, to) + (to < text.length ? "…" : "")] as const;
  };
  return [cut(a), cut(b)] as const;
}

function Line({ line, old, new: now }: { line: number; old: string | null; new: string | null }) {
  const [a, b] = part(old ?? "", now ?? "");
  const both = old !== null && now !== null;
  return (
    <div className="diff mono" role="group" aria-label={`Line ${line}`}>
      <span className="soft">{line}</span>
      <div className="grow">
        {both && old === now ? <p>{old}</p> : (
          <>
            {old !== null && <p className="del"><span className="sr">Before: </span>{both ? <>{a[0]}{a[1] && <del>{a[1]}</del>}{a[2]}</> : <del>{old}</del>}</p>}
            {now !== null && <p className="ins"><span className="sr">After: </span>{both ? <>{b[0]}{b[1] && <ins>{b[1]}</ins>}{b[2]}</> : <ins>{now}</ins>}</p>}
          </>
        )}
      </div>
    </div>
  );
}
