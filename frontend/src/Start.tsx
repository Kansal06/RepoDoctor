import { Fragment, useEffect, useRef, useState, type FormEvent, type PointerEvent } from "react";
import { api, type Repository, type Tool } from "./api";
import type { IconName } from "./icons";
import { Key } from "./Key";
import { number, plural } from "./lib";
import { gsap, useMove } from "./motion";
import { Net } from "./Net";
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

const EXAMPLE = "https://github.com/OWASP/NodeGoat";
/** owner/name, as soon as the text is a complete address. */
const nameIn = (text: string) => /^(?:(?:https?:\/\/)?(?:www\.)?github\.com\/)?([a-z\d-]+\/[\w.-]+?)(?:\.git)?\/?(?:\/tree\/.*)?$/i.exec(text.trim())?.[1];

/** The light on a card follows the pointer. */
function glow(event: PointerEvent<HTMLElement>) {
  const box = event.currentTarget.getBoundingClientRect();
  event.currentTarget.style.setProperty("--x", `${event.clientX - box.left}px`);
  event.currentTarget.style.setProperty("--y", `${event.clientY - box.top}px`);
}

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
  const page = useRef<HTMLDivElement>(null);
  const found = nameIn(address);

  useMove(page, () => {
    gsap.timeline({ defaults: { ease: "power3.out", clearProps: "all" } })
      .from(".word > span", { yPercent: 110, duration: 0.6, stagger: 0.07 })
      .from(".lead", { y: 12, opacity: 0, duration: 0.45 }, 0.25)
      .from(".three > div", { y: 26, opacity: 0, duration: 0.5, stagger: 0.09 }, 0.3);
  });
  useMove(page, () => {
    if (repositories?.length) gsap.from(".tiles > *", { y: 22, opacity: 0, duration: 0.45, stagger: 0.07, ease: "power3.out", clearProps: "all" });
  }, [!!repositories?.length]);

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
    <div className="inner start" ref={page}>
      <div className="card ask">
        <div className="scene" aria-hidden><Net /></div>
        <h1 aria-label="Check a GitHub repository">
          {"Check a GitHub repository".split(" ").map((w) => <Fragment key={w}><span className="word" aria-hidden><span>{w}</span></span>{" "}</Fragment>)}
        </h1>
        <p className="soft lead">Paste a link. RepoDoctor looks for problems and tells you, in simple words, what to fix first.</p>
        <form onSubmit={submit} noValidate>
          <label htmlFor="url">GitHub repository URL</label>
          <div className="line">
            <div className={`in ${found ? "ok" : ""}`}>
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
              <Icon name="check" className="tick" />
            </div>
            <button className="btn main shine" disabled={sending}>Scan repository<Icon name="arrow" /></button>
          </div>
          {message && (
            <p id="url-problem" role="alert" className="error small" style={{ marginTop: 10 }}>
              <Icon name="warn" className="s" />{message}
            </p>
          )}
        </form>
        <p className="hint small" aria-live="polite">
          {found ? <span key={found} className="pop">Ready to check <b className="any">{found}</b></span>
            : !address && <>New here? <button type="button" className="see" onClick={() => { setAddress(EXAMPLE); field.current?.focus(); }}>Try an example project</button></>}
        </p>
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
          <div key={name} className={`spot s-${tone || "low"}`} onPointerMove={glow}><Tile icon={icon} tone={tone} /><div><h3>{name}</h3><p className="soft small">{about}</p></div></div>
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
