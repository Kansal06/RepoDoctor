import { useCallback, useEffect, useRef, useState } from "react";
import { addressOf, api, ApiError, errorText, NOT_RESPONDING, startScan, type Repository, type Scan } from "./api";
import { go, isActive, useQuery } from "./lib";
import { Cells } from "./Cells";
import { Live } from "./Live";
import { Sheen, SmoothScroll, toTop } from "./motion";
import { Report } from "./Report";
import { Side } from "./Side";
import { Start } from "./Start";
import { Icon, Link, show } from "./ui";

const inAddress = () => new URLSearchParams(window.location.search).get("scan");

export function App() {
  const id = useQuery().get("scan");
  const { scan, missing, offline, setScan, update } = useScan(id);
  const [repositories, setRepositories] = useState<Repository[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [started, setStarted] = useState(0);
  const busy = useRef(false);

  useEffect(() => setProblem(null), [id]);
  useEffect(() => {
    document.title = scan ? `${scan.repository.owner}/${scan.repository.name} - RepoDoctor` : "RepoDoctor";
  }, [scan]);

  // The list changes when a scan starts, ends or is deleted. A scan that nobody watches can end too.
  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      let again = true;
      try {
        const { items } = await api<{ items: Repository[] }>("/api/repositories");
        if (stopped) return;
        setRepositories(items);
        again = items.some((r) => isActive(r.scan.state));
      } catch {
        // The last list stays.
      }
      if (again && !stopped) timer = setTimeout(load, 5000);
    }
    void load();
    return () => { stopped = true; clearTimeout(timer); };
  }, [id, scan?.id, scan?.state, started]);

  const start = useCallback(async (address: string) => {
    if (busy.current) return; // a second click before React has disabled the button
    busy.current = true;
    setSending(true);
    setProblem(null);
    const from = inAddress();
    try {
      const next = await startScan(address);
      setStarted(next.id); // the list shows it, also to someone who has gone to another page
      if (inAddress() !== from) return;
      setScan(next);
      go({ scan: next.id });
      toTop();
    } catch (error) {
      if (inAddress() === from) setProblem(errorText(error));
    } finally {
      busy.current = false;
      setSending(false);
    }
  }, [setScan]);

  return (
    <>
      <Cells />
      <SmoothScroll />
      <Sheen />
      <Side repositories={repositories} current={id} />
      <main>
        {!id ? <Start repositories={repositories} problem={problem} sending={sending} onScan={(address) => void start(address)} />
          : missing ? (
            <div className="inner">
              <section className="card">
                <h1>This scan does not exist</h1>
                <p className="soft">It may have been deleted.</p>
                <p className="row wrap end"><Link to={{}} className="btn main"><Icon name="plus" />New scan</Link></p>
              </section>
            </div>
          ) : scan ? (
            <ScanPage key={scan.id} scan={scan} offline={offline} problem={problem} sending={sending}
              onChange={update} onScan={() => void start(addressOf(scan))} />
          ) : (
            <div className="inner">
              {offline ? <p role="alert" className="card error"><Icon name="warn" />{NOT_RESPONDING}</p> : <p className="soft">Loading the report</p>}
            </div>
          )}
      </main>
    </>
  );
}

function ScanPage(props: {
  scan: Scan; offline: boolean; problem: string | null; sending: boolean; onChange: (s: Scan) => void; onScan: () => void;
}) {
  const { scan } = props;
  // Someone who watched the scan sees how it ends, and opens the report when ready.
  const [watching, setWatching] = useState(isActive(scan.state));
  const [error, setError] = useState<string | null>(null);

  // Cancel is gone when the scan stops early, so the focus goes to the new heading.
  const stopped = watching && (scan.state === "cancelled" || scan.state === "failed");
  useEffect(() => { if (stopped) show("title"); }, [stopped]);

  async function cancel() {
    setError(null);
    try {
      props.onChange(await api<Scan>(`/api/scans/${scan.id}/cancel`, { method: "POST" }));
    } catch (e) {
      setError(errorText(e));
    }
  }

  if (isActive(scan.state) || (watching && scan.state === "completed")) {
    return <Live scan={scan} offline={props.offline} error={error} onCancel={() => void cancel()} onOpen={() => {
      setWatching(false);
      show("title");
      toTop();
    }} />;
  }
  return <Report scan={scan} problem={props.problem} sending={props.sending} onScan={props.onScan} />;
}

/** The scan with this id, refreshed once a second while it is active. The last data stays when the server stops. */
function useScan(id: string | null) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [missing, setMissing] = useState(false);
  const [offline, setOffline] = useState(false);

  // Answers can arrive late: after another scan was opened, or after this one has ended.
  const update = useCallback((next: Scan) => {
    if (String(next.id) !== inAddress()) return;
    setScan((old) => (old?.id === next.id && isActive(next.state) && !isActive(old.state) ? old : next));
  }, []);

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
        update(next);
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
  }, [id, update]);

  return { scan: scan && String(scan.id) === id ? scan : null, missing, offline, setScan, update };
}
