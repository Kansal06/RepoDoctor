import { useEffect, useRef, useState } from "react";
import type { Finding, Findings, Scan, Severity } from "./api";
import { go, number, useQuery, withQuery, type Params } from "./lib";
import { place, useLoad, words } from "./Panel";
import { AREAS, checkName, Icon, Link, SEVERITIES, SEVERITY, SeverityPill, show, total } from "./ui";

const PAGE = 10;

export function Problems({ scan }: { scan: Scan }) {
  return Object.values(scan.severities).some(Boolean) ? <All key={scan.id} scan={scan} /> : null;
}

function All({ scan }: { scan: Scan }) {
  const query = useQuery();
  const severity = query.get("severity") ?? "";
  const check = query.get("check") ?? "";
  const category = check ? "" : query.get("category") ?? "";
  const asked = query.get("page") ?? "";
  const page = /^[1-9]\d{0,4}$/.test(asked) ? Number(asked) : 1;
  const [typed, setTyped] = useState("");
  const [q, setQ] = useState("");
  const section = useRef<HTMLElement>(null);

  // A short wait, so that typing sends one request and not ten.
  useEffect(() => {
    const timer = setTimeout(() => setQ(typed.trim()), 250);
    return () => clearTimeout(timer);
  }, [typed]);

  const filters = Object.entries({ severity, check, category, q }).filter(([, value]) => value);
  const path = `/api/scans/${scan.id}/findings?${new URLSearchParams([["limit", String(PAGE)], ["offset", String((page - 1) * PAGE)], ...filters])}`;
  const answer = useLoad<Findings>(path);
  const data = answer?.data;
  const count = data?.filtered_total ?? 0;
  const beyond = !!data && answer.path === path && data.items.length === 0 && count > 0;
  useEffect(() => { if (beyond) go(withQuery({ page: Math.ceil(count / PAGE) }), true); }, [beyond, count]);

  const set = (changes: Params) => go(withQuery({ page: null, ...changes }));
  function turn(to: number) {
    set({ page: to > 1 ? to : null });
    show("problems");
  }
  function search(text: string) {
    setTyped(text);
    if (asked) go(withQuery({ page: null }), true);
  }
  function clear() {
    setTyped("");
    setQ("");
    set({ severity: null, check: null, category: null });
    section.current?.focus({ preventScroll: true }); // this button is gone now
  }

  const counts = scan.severities;
  const chips: ["" | Severity, string, number][] = [
    ["", "All", Object.values(counts).reduce((sum, n) => sum + n, 0)],
    ...SEVERITIES.filter((s) => counts[s]).map((s): [Severity, string, number] => [s, SEVERITY[s].label, counts[s]!]),
  ];
  const areas = [...new Set([...(scan.safety ? ["Security"] : []), ...scan.checks.map((c) => c.category)])];
  const checks = [...(scan.safety ? ["safety"] : []), ...scan.checks.map((c) => c.key)];
  const narrowed = !!(check || category || typed);
  // The items on the screen may still be those of the page before.
  const from = Number(new URLSearchParams(answer?.path.split("?")[1]).get("offset"));

  return (
    <section ref={section} className="card" id="problems" tabIndex={-1} aria-labelledby="problems-title">
      <div className="head">
        <div>
          <h2 id="problems-title">{!counts.info ? "All problems" : total(counts) ? "All problems and notices" : "Notices"}</h2>
          <p className="soft small">Select one to see what it means and how to fix it.</p>
        </div>
        {(narrowed || severity) && <button type="button" className="btn plain" onClick={clear}><Icon name="close" />Clear</button>}
      </div>
      <div className="chips" role="group" aria-label="How serious">
        {chips.map(([key, label, n]) => (
          <button key={key} type="button" aria-pressed={severity === key} onClick={() => set({ severity: key })}>
            {key && <i style={{ background: `var(--${SEVERITY[key].tone})` }} />}{label}{!narrowed && <> <b>{number(n)}</b></>}
          </button>
        ))}
      </div>
      <div className="tools">
        <div className="search">
          <Icon name="search" />
          <input
            className="field"
            type="search"
            aria-label="Search problems"
            placeholder="Search by name, file or package"
            maxLength={200}
            value={typed}
            onChange={(e) => search(e.target.value)}
          />
        </div>
        <select
          className="field"
          aria-label="Where"
          value={check ? `check ${check}` : category && `category ${category}`}
          onChange={(e) => {
            const [, kind, value] = e.target.value.match(/^(\w+) (.+)$/) ?? [];
            set({ check: null, category: null, ...(kind && { [kind]: value }) });
          }}
        >
          <option value="">Everywhere</option>
          {areas.map((a) => <option key={a} value={`category ${a}`}>{AREAS[a]?.name ?? a}</option>)}
          <optgroup label="One check">
            {checks.map((c) => <option key={c} value={`check ${c}`}>{checkName(c)}</option>)}
          </optgroup>
        </select>
      </div>
      {data && data.stored_total < data.detected_total && (
        <p className="small">
          Showing {number(data.stored_total)} of {number(data.detected_total)} problems. Search covers these {number(data.stored_total)}.
        </p>
      )}
      <p role="status" className="sr">{data && filters.length > 0 && `${number(count)} found`}</p>
      {!answer && <p className="none soft">Loading</p>}
      {answer?.error && <p role="alert" className="none error"><Icon name="warn" className="s" />{answer.error}</p>}
      {data && count === 0 && <p className="none">Nothing matches. Try another word or select Clear.</p>}
      {data && data.items.length > 0 && (
        <ul className="items" aria-busy={answer.path !== path}>
          {data.items.map((f) => <Row key={f.id} finding={f} open={query.get("finding") === String(f.id)} />)}
        </ul>
      )}
      {data && data.items.length > 0 && count > PAGE && (
        <div className="pager">
          <button type="button" className="btn" disabled={page === 1} onClick={() => turn(page - 1)}>Previous</button>
          <span className="soft small num">{number(from + 1)} to {number(from + data.items.length)} of {number(count)}</span>
          <button type="button" className="btn" disabled={page * PAGE >= count} onClick={() => turn(page + 1)}>Next</button>
        </div>
      )}
    </section>
  );
}

function Row({ finding: f, open }: { finding: Finding; open: boolean }) {
  const [title, sub] = words(f);
  return (
    <li>
      <Link to={withQuery({ finding: f.id, step: null })} className={open ? "on" : ""}>
        <SeverityPill severity={f.severity} />
        <div className="main"><h3>{title}</h3><p className="soft small">{sub}</p></div>
        <span className="file">
          <Icon name="file" className="s" />
          <span className="clip" title={place(f)}>{place(f, f.path?.split("/").slice(-2).join("/"))}</span>
        </span>
        <Icon name="right" className="go" />
      </Link>
    </li>
  );
}
