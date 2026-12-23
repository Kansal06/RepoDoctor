import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, type Repository, type Tool } from "./api";
import type { IconName } from "./icons";
import { Key } from "./Key";
import { number, plural } from "./lib";
import { Badge } from "./Score";
import { checkName, Icon, Link, listGap, listNothing, serious, SEVERITIES, SEVERITY, Tile, total, type Tone } from "./ui";

// Only catches what is clearly something else. The server decides the rest.
const ADDRESS = /^((https?:\/\/)?(www\.)?github\.com\/)?[a-z\d-]+\/[\w.-]+/i;
const INVALID = "Enter a GitHub repository URL, such as https://github.com/owner/project.";

const LOOKS_AT: [IconName, Tone, string, string][] = [
  ["shield", "violet", "Security", "Dangerous files, leaked passwords and keys"],
  ["package", "", "Packages", "Old packages with known security holes"],
  ["code", "good", "Code and docs", "Likely mistakes, README and broken links"],
];

const without = ({ tool, label, check }: Tool) =>
  tool === "Git" ? "Nothing can be scanned without it."
    : tool === "ClamAV" ? "Everything else works without it, but known malware is not fully checked."
    : `The check "${check ? checkName(check) : label}" cannot run.`;

export function Start({ repositories, problem, sending, onScan }: {
  repositories: Repository[] | null;
  problem: string | null;
  sending: boolean;
  onScan: (address: string) => void;
}) {
  const [address, setAddress] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [missing, setMissing] = useState<Tool[]>([]);
  const field = useRef<HTMLInputElement>(null);
  const message = invalid ? INVALID : problem;

  useEffect(() => {
    api<{ tools: Tool[] }>("/api/status").then((s) => setMissing(s.tools.filter((t) => !t.found)), () => {});
  }, []);
  // On arrival, and again when the server refuses the address.
  useEffect(() => field.current?.focus(), [problem]);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (sending) return;
    const text = address.trim();
    const wrong = !ADDRESS.test(text);
    setInvalid(wrong);
    if (wrong) field.current?.focus();
    else onScan(text);
  }

  const recent = repositories?.filter((r) => r.scan.state === "completed").slice(0, 4) ?? [];
  return (
    <div className="inner start">
      <div>
        <h1>Check a GitHub repository</h1>
        <p className="soft" style={{ marginTop: 8, fontSize: 17, lineHeight: "26px", maxWidth: "56ch" }}>
          Paste a link. RepoDoctor looks for problems and tells you, in simple words, what to fix first.
        </p>
      </div>
      <div className="card ask">
        <form onSubmit={submit} noValidate>
          <label htmlFor="url">GitHub repository URL</label>
          <div className="line">
            <div className="in">
              <Icon name="link" />
              <input
                ref={field}
                id="url"
                className="field"
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="https://github.com/owner/project"
                aria-invalid={!!message}
                aria-describedby={message ? "url-problem" : undefined}
              />
            </div>
            <button className="btn main" disabled={sending}>Scan repository</button>
          </div>
          {message && (
            <p id="url-problem" role="alert" className="error small" style={{ marginTop: 10 }}>
              <Icon name="warn" className="s" />{message}
            </p>
          )}
        </form>
        <p className="soft small row" style={{ marginTop: 14, alignItems: "flex-start" }}>
          <Icon name="lock" className="s" />
          <span>Everything runs on this computer. Only package names and versions are sent out: to osv.dev, and to npm and PyPI if you use the Fix button. Scan only repositories you own or trust.</span>
        </p>
        <Key />
      </div>
      {missing.length > 0 && (
        <div className="gap small">
          <Icon name="warn" />
          <ul className="any">{missing.map((t) => <li key={t.label}>{t.reason} {without(t)}</li>)}</ul>
        </div>
      )}
      <div className="three">
        {LOOKS_AT.map(([icon, tone, name, about]) => (
          <div key={name}><Tile icon={icon} tone={tone} /><div><h3>{name}</h3><p className="soft small">{about}</p></div></div>
        ))}
      </div>
      {recent.length > 0 && (
        <section aria-labelledby="recent">
          <div className="head"><h2 id="recent">Recent scans</h2></div>
          <div className="tiles">{recent.map((r) => <Recent key={r.id} repository={r} />)}</div>
        </section>
      )}
    </div>
  );
}

function Recent({ repository: { owner, name, scan } }: { repository: Repository }) {
  const counts = scan.severities ?? {};
  const sum = total(counts), bad = serious(counts);
  const gap = listGap(scan);
  return (
    <Link to={{ scan: scan.id }} className="card" title={`${owner}/${name}`}>
      {typeof scan.score === "number" ? <Badge points={scan.score} /> : <Tile icon="folder" />}
      <div className="grow">
        <h3 className="clip">{name}</h3>
        <p className="soft small">
          {listNothing(scan) ? "Could not be checked" : bad ? `${number(bad)} serious, ${number(sum)} in total` : sum ? plural(sum, "problem") + (counts.unrated ? "" : ", none serious") : "No problems found"}
          {gap && !listNothing(scan) && (sum ? ", not fully checked" : " in what was checked")}
        </p>
        {sum > 0 && (
          <div className="split" aria-hidden>
            {SEVERITIES.filter((s) => s !== "info" && counts[s]).map((s) => (
              <i key={s} style={{ flex: counts[s], background: `var(--${SEVERITY[s].tone})` }} />
            ))}
          </div>
        )}
      </div>
    </Link>
  );
}
