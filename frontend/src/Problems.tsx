import { Fragment, useEffect, useRef, useState } from "react";
import { api, errorText, type Finding, type Group, type Groups, type Scan } from "./api";
import { go, number, plural, useQuery } from "./lib";
import { Chevron, SEVERITIES, SEVERITY, total } from "./ui";

const PAGE = 50;
const FILTERS = ["check", "category", "severity", "q"] as const;
type Filters = Record<(typeof FILTERS)[number], string>;
type Toggle = (key: string) => void;

export function Problems({ scan }: { scan: Scan }) {
  const query = useQuery();
  const filters = Object.fromEntries(FILTERS.map((f) => [f, query.get(f) ?? ""])) as Filters;
  const search = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
  const [groups, setGroups] = useState<Groups | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const heading = useRef<HTMLHeadingElement>(null);
  const all = total(scan.severities);
  const notices = scan.severities.info ?? 0; // limits that were reached: the verdict does not call them problems
  const shown = useRef(search);
  shown.current = search;

  useEffect(() => {
    let stale = false;
    // A short wait, so that typing in the search field sends one request and not ten.
    const timer = setTimeout(() => {
      api<Groups>(`/api/scans/${scan.id}/groups?limit=${PAGE}&${search}`).then(
        (g) => { if (!stale) { setGroups(g); setError(null); } },
        (e) => { if (!stale) setError(errorText(e)); },
      );
    }, 120);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [scan.id, search]);

  async function more() {
    try {
      const next = await api<Groups>(`/api/scans/${scan.id}/groups?limit=${PAGE}&offset=${groups!.items.length}&${search}`);
      // The filters may have changed while this request was on its way.
      if (shown.current === search) setGroups({ ...next, items: [...groups!.items, ...next.items] });
    } catch (e) {
      if (shown.current === search) setError(errorText(e));
    }
  }

  const toggle: Toggle = (key) => setOpen((old) => new Set(old.has(key) ? [...old].filter((k) => k !== key) : [...old, key]));
  const set = (key: keyof Filters, value: string) => go({ scan: scan.id, ...filters, [key]: value }, key === "q");
  const select = (key: "check" | "category" | "severity", label: string, every: string, options: [string, string][]) => (
    <select
      aria-label={label}
      value={filters[key]}
      onChange={(e) => set(key, e.target.value)}
      className="field text-sm"
    >
      <option value="">{every}</option>
      {options.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );

  if (all === 0) return null;
  const checks = [...(scan.safety ? [{ key: "safety", label: "Repository safety" }] : []), ...scan.checks];
  const categories = [...new Set(scan.checks.map((c) => c.category))];
  return (
    <section className="mt-5" aria-labelledby="problems">
      <div className="top-0 z-10 flex flex-wrap items-center gap-2 border-b border-control bg-page py-1.5 [@media(min-height:480px)]:sticky">
        <h2 id="problems" ref={heading} tabIndex={-1} className="mr-auto font-semibold">
          Problems <span className="font-normal text-muted">{search && groups ? `${number(groups.filtered_total)} of ${number(all)}` : number(all - notices) + (notices ? ` and ${plural(notices, "notice")}` : "")}</span>
        </h2>
        {open.size >= 2 && <button type="button" className="quiet px-1" onClick={() => setOpen(new Set())}>Close all</button>}
        {search && (
          <button type="button" className="quiet px-1" onClick={() => { go({ scan: scan.id }); heading.current?.focus(); }}>
            Clear filters
          </button>
        )}
        <div className="flex gap-2 max-lg:w-full max-sm:grid max-sm:grid-cols-2">
          <input
            type="search"
            aria-label="Search problems"
            placeholder="Search"
            value={filters.q}
            onChange={(e) => set("q", e.target.value.slice(0, 200))}
            className="field w-40 text-sm max-lg:w-auto max-lg:flex-1"
          />
          {select("check", "Check", "All checks", checks.map((c) => [c.key, c.label]))}
          {select("category", "Category", "All categories", categories.map((c) => [c, c]))}
          {select("severity", "Severity", "All severities", SEVERITIES.map((s) => [s, SEVERITY[s].label]))}
        </div>
      </div>
      {error && <p role="alert" className="py-3">{error}</p>}
      {groups && groups.stored_total < groups.detected_total && (
        <p className="border-b border-hairline py-2 text-sm">
          Showing {number(groups.stored_total)} of {number(groups.detected_total)} problems. Search covers
          these {number(groups.stored_total)}.
        </p>
      )}
      {groups && groups.items.length === 0 && <p className="py-4">No problems match these filters.</p>}
      <ul className="below-sticky bg-surface text-sm">
        {groups?.items.map((g) => (
          <GroupRow key={g.key} scan={scan.id} group={g} search={search} open={open} toggle={toggle} />
        ))}
      </ul>
      {groups && groups.items.length < groups.group_total && (
        <button type="button" className="quiet mt-2" onClick={() => void more()}>
          Show more kinds of problems
        </button>
      )}
    </section>
  );
}

function subject(group: Group): string | null {
  const d = group.details;
  return d.package ? [`${d.package} ${d.version ?? ""}`.trim(), d.advisories?.[0]].filter(Boolean).join(", ") : null;
}

function GroupRow(props: { scan: number; group: Group; search: string; open: ReadonlySet<string>; toggle: Toggle }) {
  const { group: g, open, toggle } = props;
  const isOpen = open.has(g.key);
  // The message names the package and the flaw. Without a secret check it is withheld and equals the title.
  const named = g.check === "osv" && g.message !== g.title;
  const about = named ? null : (subject(g) ?? (g.check === "readme" ? g.message : null));
  return (
    <li className="border-b border-hairline">
      <button
        type="button"
        aria-expanded={isOpen}
        onClick={() => toggle(g.key)}
        className="flex w-full items-center gap-x-3 px-3 py-1.5 text-left hover:bg-page max-sm:flex-wrap"
      >
        <span className={`w-18 shrink-0 font-semibold ${SEVERITY[g.severity].color}`}>{SEVERITY[g.severity].label}</span>{" "}
        <span className="min-w-0 flex-1 wrap-anywhere max-sm:order-last max-sm:basis-full">
          {named ? g.message : g.title}
          {about && <span className="text-muted">: {about}</span>}
        </span>{" "}
        <span className="shrink-0 text-muted max-sm:ml-auto">
          {plural(g.count, "place")}
          {g.count > 1 && g.files > 0 && `, ${plural(g.files, "file")}`}
        </span>
        <span className="text-action"><Chevron open={isOpen} /></span>
      </button>
      {isOpen && <OpenGroup {...props} />}
    </li>
  );
}

function OpenGroup({ scan, group: g, search, open, toggle }: Parameters<typeof GroupRow>[0]) {
  const [places, setPlaces] = useState<Finding[]>([]);
  const [count, setCount] = useState(g.count);
  const [error, setError] = useState<string | null>(null);
  const url = `/api/scans/${scan}/findings?group=${encodeURIComponent(g.key)}&limit=${PAGE}&${search}`;

  useEffect(() => {
    let stale = false;
    load(0).then((page) => { if (!stale && page) setPlaces(page); });
    return () => { stale = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url]);

  async function load(offset: number): Promise<Finding[] | null> {
    try {
      const page = await api<{ items: Finding[]; filtered_total: number }>(`${url}&offset=${offset}`);
      setCount(page.filtered_total);
      setError(null);
      return page.items;
    } catch (e) {
      setError(errorText(e));
      return null;
    }
  }

  async function more() {
    const page = await load(places.length);
    if (page) setPlaces((old) => [...old, ...page]);
  }

  const fixed = g.details.fixed_versions;
  return (
    <div className="px-3 pb-3 sm:pl-24">
      <dl className="max-w-[80ch] space-y-1">
        <div><dt className="inline font-semibold">Why it matters: </dt><dd className="inline">{g.why}</dd></div>
        <div>
          <dt className="inline font-semibold">What to do: </dt>
          <dd className="inline">
            {g.remediation}{" "}
            {g.help_url && (
              <a className="link whitespace-nowrap" href={g.help_url} target="_blank" rel="noreferrer">{g.check === "osv" ? "Read the advisory" : "About this rule"}</a>
            )}
          </dd>
        </div>
        {!!g.details.advisories?.length && (
          <div><dt className="inline font-semibold">Advisories: </dt><dd className="inline font-mono text-code wrap-anywhere">{g.details.advisories.join(", ")}</dd></div>
        )}
        {!!g.details.files && g.details.files.length > 1 && (
          <div><dt className="inline font-semibold">Files: </dt><dd className="inline font-mono text-code wrap-anywhere">{g.details.files.join(", ")}</dd></div>
        )}
        {!!fixed?.length && (
          <div><dt className="inline font-semibold">Fixed in: </dt><dd className="inline font-mono text-code wrap-anywhere">{fixed.join(", ")}</dd></div>
        )}
      </dl>
      {error && <p role="alert" className="mt-2">{error}</p>}
      <ul className="mt-2 border-t border-hairline">
        {places.map((f) => <Place key={f.id} finding={f} open={open.has(`f${f.id}`)} toggle={() => toggle(`f${f.id}`)} />)}
      </ul>
      {places.length > 0 && places.length < count && (
        <button type="button" className="quiet mt-1" onClick={() => void more()}>
          Show {Math.min(PAGE, count - places.length)} more
        </button>
      )}
    </div>
  );
}

function Place({ finding: f, open, toggle }: { finding: Finding; open: boolean; toggle: () => void }) {
  const { member } = f.details;
  const place = f.path ? f.path + (member ? ` > ${member}` : f.start_line ? `:${f.start_line}` : "") : "Whole repository";
  const found = f.detections[0];
  return (
    <li className="border-b border-hairline last:border-0">
      <button
        type="button"
        aria-expanded={open}
        aria-label={place}
        onClick={toggle}
        className="flex w-full items-center gap-2 py-1 text-left font-mono text-code text-action"
      >
        <Chevron open={open} />
        <span className="min-w-0 wrap-anywhere">{place.split(/(?<=\/)/).map((part, i) => <Fragment key={i}>{part}<wbr /></Fragment>)}</span>
      </button>
      {open && (
        <div className="pb-3 pl-6">
          {f.message !== f.title && <p className="max-w-[80ch] wrap-anywhere">{f.message}</p>}
          {f.excerpt && (
            // Focusable, so that keyboard users can scroll it sideways.
            <div
              data-testid="excerpt"
              role="region"
              aria-label={`Code at ${place}`}
              tabIndex={0}
              className="mt-2 overflow-x-auto rounded-xs border border-hairline bg-page py-1"
            >
              <table className="min-w-full font-mono text-code" role="presentation">
                <tbody>
                  {f.excerpt.map((line) => (
                    <tr key={line.n} className={line.f ? "bg-surface" : ""}>
                      <td className={`border-l-2 pr-3 pl-3 text-right text-muted select-none ${line.f ? "border-ink" : "border-transparent"}`}>{line.n}</td>
                      <td className="w-full pr-4 whitespace-pre">{line.t}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {!f.excerpt && f.excerpt_reason && <p className="mt-1">{f.excerpt_reason}</p>}
          <p className="mt-1.5 flex flex-wrap items-center gap-x-4 text-muted">
            {found && <span>{found.tool} <span className="font-mono text-code">{found.rule}</span></span>}
            <span>{f.confidence.charAt(0).toUpperCase() + f.confidence.slice(1)} confidence</span>
            {f.github_url && (
              <a className="link py-0.5" href={f.github_url} target="_blank" rel="noreferrer">View on GitHub</a>
            )}
          </p>
        </div>
      )}
    </li>
  );
}
