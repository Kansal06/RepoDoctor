import { useCallback, useEffect, useRef, useState, type FormEvent, type MouseEvent } from "react";
import { addressOf, api, ApiError, errorText, NOT_RESPONDING, startScan, type Scan } from "./api";
import { go, isActive, useQuery } from "./lib";
import { Report } from "./Report";
import { Start } from "./Start";
import { Alert } from "./ui";

export function App() {
  const id = useQuery().get("scan");
  const [address, setAddress] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const { scan, missing, offline, setScan } = useScan(id);

  useEffect(() => {
    setProblem(null);
    if (!id) {
      setAddress("");
      field.current?.focus();
    }
  }, [id]);

  // The address stays in the field, so a failed scan can be corrected and sent again.
  const known = scan ? addressOf(scan) : null;
  useEffect(() => {
    if (known) setAddress(known);
  }, [known, id]);

  const start = useCallback(async (url: string) => {
    setSending(true);
    setProblem(null);
    try {
      const next = await startScan(url);
      setScan(next);
      go({ scan: next.id });
    } catch (error) {
      setProblem(errorText(error));
    } finally {
      setSending(false);
    }
  }, [setScan]);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (address.trim()) void start(address.trim());
    else field.current?.focus();
  }

  function home(event: MouseEvent) {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    go({});
  }

  return (
    <>
      <header className="border-b border-hairline bg-surface">
        <div className="page-width flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5">
          <a href="/" onClick={home} className="font-semibold tracking-tight">
            RepoDoctor
          </a>
          <form onSubmit={submit} className="flex min-w-60 flex-1 gap-2">
            <input
              ref={field}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              aria-label="GitHub repository address"
              placeholder="https://github.com/owner/repository"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              className="field flex-1 font-mono text-sm"
            />
            <button
              disabled={sending}
              className="h-9 rounded-sm bg-action px-5 font-semibold text-on-action disabled:opacity-60"
            >
              Scan
            </button>
          </form>
        </div>
      </header>
      <main className="page-width pb-16">
        {(problem || offline) && (
          <div className="pt-4">
            <Alert>{problem ?? NOT_RESPONDING}</Alert>
          </div>
        )}
        {!id && <Start />}
        {id && missing && (
          <div className="pt-8">
            <h1 className="text-verdict">This scan does not exist</h1>
            <p className="mt-2">It may have been removed. Enter an address above to scan a repository.</p>
          </div>
        )}
        {id && !missing && !scan && !offline && <p className="pt-8 text-muted">Loading the report</p>}
        {scan && <Report key={scan.id} scan={scan} onScan={start} onChange={setScan} />}
      </main>
    </>
  );
}

/** The scan with this id, refreshed once a second while it is active. The last data stays when the server stops. */
function useScan(id: string | null) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [missing, setMissing] = useState(false);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    setMissing(false);
    setOffline(false);
    setScan((old) => (old && String(old.id) === id ? old : null));
    if (!id) return;
    let timer: ReturnType<typeof setTimeout>;
    let stopped = false;
    async function load() {
      let again = true;
      try {
        const next = await api<Scan>(`/api/scans/${encodeURIComponent(id!)}`);
        if (stopped) return;
        setScan(next);
        setOffline(false);
        again = isActive(next.state);
      } catch (error) {
        if (stopped) return;
        if (error instanceof ApiError && error.status < 500) {
          setMissing(true);
          again = false;
        } else setOffline(true);
      }
      if (again) timer = setTimeout(load, 1000);
    }
    void load();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id]);

  return { scan: scan && String(scan.id) === id ? scan : null, missing, offline, setScan };
}
