import { useEffect, useRef, useState } from "react";
import { api, errorText, type Counts, type Repository, type Tool } from "./api";
import { date, go, isActive, plural } from "./lib";
import { Gap, RemoveDialog, SEVERITIES, SEVERITY, total } from "./ui";

const FIRST = 8;

export function Start() {
  const [repositories, setRepositories] = useState<Repository[] | null>(null);
  const [missing, setMissing] = useState<Tool[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const [removing, setRemoving] = useState<Repository | null>(null);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    document.title = "RepoDoctor";
    api<{ items: Repository[] }>("/api/repositories").then((r) => setRepositories(r.items), (e) => setError(errorText(e)));
    api<{ tools: Tool[] }>("/api/status").then((s) => setMissing(s.tools.filter((t) => !t.found)), () => {});
  }, []);

  async function remove(repository: Repository) {
    try {
      await api(`/api/repositories/${repository.id}`, { method: "DELETE" });
      setRepositories((list) => list?.filter((r) => r.id !== repository.id) ?? null);
      setRemoving(null);
      heading.current?.focus();
    } catch (e) {
      setRemoveError(errorText(e));
    }
  }

  const shown = all ? repositories : repositories?.slice(0, FIRST);
  return (
    <div className="pt-10">
      <h1 className="text-verdict">Scan a repository</h1>
      <p className="mt-2 max-w-[64ch]">
        RepoDoctor reads one commit of a public GitHub repository and reports what was checked, what could not be
        checked, and what was found.
      </p>
      <p className="mt-3 max-w-[64ch] text-sm text-muted">
        Scan only repositories you own or trust. Code is downloaded from GitHub and checked on this computer. Package
        names and versions are sent to osv.dev.
      </p>

      {missing.length > 0 && (
        <section className="mt-8" aria-labelledby="missing">
          <h2 id="missing" className="font-semibold">Missing tools</h2>
          <ul className="mt-1 text-sm">
            {missing.map((t) => (
              <li key={t.label} className="border-t border-hairline py-1.5">
                {t.reason}{" "}
                {t.tool === "Git" ? "Nothing can be scanned without it."
                  : t.tool === "ClamAV" ? "Everything else works without it, but known malware is not fully verified."
                  : `The ${t.label} check cannot run.`}
              </li>
            ))}
          </ul>
        </section>
      )}

      {error && <p role="alert" className="mt-8">{error}</p>}

      {repositories && repositories.length > 0 && (
        <section className="mt-10">
          <h2 id="recent" ref={heading} tabIndex={-1} className="font-semibold">Recent repositories</h2>
          <table aria-labelledby="recent" className="mt-2 w-full text-sm max-sm:block">
            <thead className="max-sm:sr-only">
              <tr className="border-b border-control text-left text-muted">
                <th className="w-2/5 py-1.5 font-normal">Repository</th>
                <th className="py-1.5 font-normal">Latest result</th>
                <th className="py-1.5 font-normal">Scanned</th>
                <th className="py-1.5"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="max-sm:block">
              {shown!.map((r) => {
                const name = `${r.owner}/${r.name}`;
                return (
                  <tr key={r.id} className="border-b border-hairline max-sm:grid max-sm:grid-cols-[1fr_auto] max-sm:gap-x-3 max-sm:py-2">
                    <th scope="row" className="py-1.5 pr-4 text-left font-normal wrap-anywhere max-sm:py-0">
                      <a
                        href={`/?scan=${r.scan.id}`}
                        className="link inline-block py-0.5 text-base"
                        onClick={(e) => {
                          if (e.ctrlKey || e.metaKey || e.shiftKey) return;
                          e.preventDefault();
                          go({ scan: r.scan.id });
                        }}
                      >
                        {name}
                      </a>
                    </th>
                    <td className="py-1.5 pr-4 max-sm:col-start-1 max-sm:py-0"><Outcome scan={r.scan} /></td>
                    <td className="py-1.5 pr-4 whitespace-nowrap text-muted max-sm:col-start-1 max-sm:py-0">
                      {date(r.scan.finished_at ?? r.scan.created_at)}
                    </td>
                    <td className="py-0.5 text-right max-sm:col-start-2 max-sm:row-span-3 max-sm:row-start-1 max-sm:py-0">
                      <button
                        type="button"
                        className="quiet"
                        aria-label={`Remove ${name}`}
                        onClick={() => {
                          setRemoveError(null);
                          setRemoving(r);
                        }}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!all && repositories.length > FIRST && (
            <button type="button" className="quiet mt-2" onClick={() => setAll(true)}>Show more</button>
          )}
        </section>
      )}
      {removing && (
        <RemoveDialog
          name={`${removing.owner}/${removing.name}`}
          error={removeError}
          onRemove={() => void remove(removing)}
          onClose={() => setRemoving(null)}
        />
      )}
    </div>
  );
}

function Outcome({ scan }: { scan: Repository["scan"] }) {
  if (isActive(scan.state)) return <>Scanning now</>;
  if (scan.state === "failed") return <>No report: the scan failed</>;
  if (scan.state === "cancelled") return <>No report: the scan was cancelled</>;
  const counts: Counts = scan.severities ?? {};
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {total(counts) === (counts.info ?? 0) && <span>No problems found</span>}
      {SEVERITIES.filter((s) => counts[s]).map((s) => (
        <span key={s}>
          {counts[s]!.toLocaleString("en")} <span className={SEVERITY[s].color}>{SEVERITY[s].label.toLowerCase()}</span>
        </span>
      ))}
      {!!scan.gaps && <Gap>{plural(scan.gaps, "gap")}</Gap>}
    </span>
  );
}
