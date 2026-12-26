import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Repository } from "./api";
import type { IconName } from "./icons";
import { isActive, number, plural, setMotion, setTheme, useMotion, useTheme } from "./lib";
import { Badge, band } from "./Score";
import { Icon, Link, listGap, listNothing, serious, SEVERITY, Tile, total, worst, type Tone } from "./ui";

/** Icon, colour and words for the latest scan. A gap never gets the green tick. */
function look(scan: Repository["scan"]): [IconName, Tone, string] {
  const { state, severities } = scan;
  if (isActive(state)) return ["loader", "", state === "queued" ? "Waiting" : "Scanning now"];
  if (state === "failed") return ["warn", "medium", "Scan failed"];
  if (state === "cancelled") return ["minus", "none", "Scan cancelled"];
  if (listNothing(scan)) return ["help", "medium", "Could not be checked"];
  const gap = listGap(scan);
  if (typeof scan.score === "number") return ["check", "", band(scan.score).word + (gap ? ", not fully checked" : "")];
  const top = worst(severities), sum = total(severities), bad = serious(severities);
  if (!top) return gap ? ["help", "none", "Not fully checked"] : ["check", "good", "No problems found"];
  const text = bad ? `${number(bad)} serious of ${number(sum)}` : plural(sum, "problem");
  return [SEVERITY[top].icon, SEVERITY[top].tone, text + (gap ? ", not fully checked" : "")];
}

export function Side({ repositories, current }: { repositories: Repository[] | null; current: string | null }) {
  const [open, setOpen] = useState(false);
  const side = useRef<HTMLElement>(null);
  const menu = useRef<HTMLButtonElement>(null);
  const theme = useTheme(), motion = useMotion();

  function close() {
    setOpen(false);
    menu.current?.focus(); // does nothing on a wide screen, where the button is not shown
  }

  useEffect(() => {
    if (!open) return;
    side.current?.querySelector("a")?.focus();
    const escape = (event: KeyboardEvent) => event.key === "Escape" && close();
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [open]);

  // The glass behind the open repository slides to the next one.
  const list = useRef<HTMLUListElement>(null);
  useLayoutEffect(() => {
    const on = list.current?.querySelector<HTMLElement>("[aria-current]")?.parentElement, here = list.current?.querySelector<HTMLElement>(".here");
    if (!here) return;
    here.style.opacity = on ? "1" : "0";
    if (on) { here.style.transform = `translateY(${on.offsetTop}px)`; here.style.height = `${on.offsetHeight}px`; }
  }, [current, repositories]);

  const onGo = open ? close : undefined;
  return (
    <>
      <aside
        ref={side}
        id="side"
        className={`side ${open ? "open" : ""}`}
        aria-label="Repositories"
        // Tab past the end: the page behind the shade must not get the focus while the drawer covers it.
        onBlur={(e) => open && e.relatedTarget && !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}
      >
        <Link to={{}} onGo={onGo} className="brand">
          <Tile icon="pulse" />
          <span><b>RepoDoctor</b><small className="soft small">On this computer</small></span>
        </Link>
        <Link to={{}} onGo={onGo} className="btn main"><Icon name="plus" />New scan</Link>
        {!!repositories?.length && (
          <>
            <h2>Your repositories</h2>
            <ul className="repos" ref={list}>
              <li className="here" aria-hidden />
              {repositories.map((r) => {
                const [icon, tone, text] = look(r.scan);
                return (
                  <li key={r.id}>
                    <Link
                      to={{ scan: r.scan.id }}
                      onGo={onGo}
                      title={`${r.owner}/${r.name}`}
                      aria-current={String(r.scan.id) === current ? "page" : undefined}
                    >
                      {icon === "loader"
                        ? <span className="tile mini"><Icon name="loader" className="spin" /></span>
                        : r.scan.state === "completed" && typeof r.scan.score === "number" ? <Badge points={r.scan.score} />
                        : <Tile icon={icon} tone={tone} size="mini" />}
                      <span className="grow"><b className="clip">{r.name}</b><small>{text}</small></span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </>
        )}
        <button type="button" role="switch" aria-checked={motion === "full"} className="switch" onClick={() => setMotion(motion === "full" ? "less" : "full")}>
          <Icon name="pulse" className="s" />Animations<i />
        </button>
        <div className="theme" role="group" aria-label="Colours">
          <button type="button" aria-pressed={theme === "light"} onClick={() => setTheme("light")}><Icon name="sun" className="s" />Light</button>
          <button type="button" aria-pressed={theme === "dark"} onClick={() => setTheme("dark")}><Icon name="moon" className="s" />Dark</button>
        </div>
      </aside>
      <div className="shade" hidden={!open} onClick={close} />
      <div className="bar">
        <button
          ref={menu}
          type="button"
          className="btn sq plain"
          aria-label="Your repositories"
          aria-expanded={open}
          aria-controls="side"
          onClick={() => setOpen(true)}
        >
          <Icon name="menu" />
        </button>
        <Link to={{}} className="brand"><Tile icon="pulse" /><b>RepoDoctor</b></Link>
        <Link to={{}} className="btn main push"><Icon name="plus" />New scan</Link>
      </div>
    </>
  );
}
