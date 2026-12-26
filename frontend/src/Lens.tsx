import { useEffect, useRef, useState, type PointerEvent } from "react";
import { useMotion } from "./lib";
import { gsap } from "./motion";

/* An example, so that a visitor sees what a scan does. Each finding belongs to one line of the sheet. */
const SHEET = [
  "# shop/settings.py",
  "DEBUG = False",
  'AWS_KEY = "AKIA4XQ7RZ"',
  'REGION = "eu-west-1"',
  "",
  "// package.json",
  '"lodash": "4.17.15",',
  '"express": "5.2.1",',
  "",
  "<!-- README.md -->",
  "[Guide](docs/setup.md)",
  "Released under MIT",
];
const FOUND = [
  { area: "Security", about: "Dangerous files, leaked passwords and keys", line: 2, x: 136, tone: "critical", says: "A key is written in the code. Anyone who can read the project can use it." },
  { area: "Packages", about: "Old packages with known security holes", line: 6, x: 124, tone: "high", says: "This old version of lodash has known security holes. A newer one is safe." },
  { area: "Code and docs", about: "Likely mistakes, README and broken links", line: 10, x: 130, tone: "low", says: "This link leads nowhere. The file it points to does not exist." },
] as const;

const ROW = 24, TOP = 20, ZOOM = 1.3;
const yOf = (line: number) => TOP + (line + 0.5) * ROW;

const Sheet = ({ marks }: { marks?: boolean }) => (
  <>
    {SHEET.map((text, i) => {
      const found = marks && FOUND.find((f) => f.line === i);
      return <span key={i} className="sheetline"><i>{i + 1}</i>{found ? <mark className={`m-${found.tone}`}>{text}</mark> : text}</span>;
    })}
  </>
);

/** A magnifying glass over a sheet of code. The visitor moves it. Until then it visits each finding. */
export function Lens() {
  const sheet = useRef<HTMLDivElement>(null), glass = useRef<HTMLDivElement>(null), big = useRef<HTMLDivElement>(null);
  const at = useRef({ x: 0, y: 0, set: false });
  const [now, setNow] = useState(0);
  const [mine, setMine] = useState(false); // the visitor has taken over
  const motion = useMotion();

  function paint() {
    const { x, y } = at.current, half = glass.current!.offsetWidth / 2;
    glass.current!.style.transform = `translate3d(${x - half}px, ${y - half}px, 0)`;
    big.current!.style.transform = `translate3d(${half - x * ZOOM}px, ${half - y * ZOOM}px, 0) scale(${ZOOM})`;
  }

  function move(x: number, y: number, duration: number) {
    if (motion !== "full" || !at.current.set) {
      gsap.killTweensOf(at.current);
      Object.assign(at.current, { x, y, set: true });
      paint();
    } else gsap.to(at.current, { x, y, duration, ease: "power3.out", overwrite: true, onUpdate: paint });
  }

  const visit = (i: number) => {
    setNow(i);
    move(FOUND[i]!.x, yOf(FOUND[i]!.line), 1.1);
  };

  useEffect(() => {
    visit(now);
    const resize = new ResizeObserver(() => { at.current.set = false; visit(now); });
    resize.observe(sheet.current!);
    return () => { resize.disconnect(); gsap.killTweensOf(at.current); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [motion]);

  useEffect(() => {
    if (mine || motion !== "full") return;
    const timer = setTimeout(() => visit((now + 1) % FOUND.length), 4200);
    return () => clearTimeout(timer);
  }, [mine, motion, now]);

  function follow(event: PointerEvent) {
    const box = sheet.current!.getBoundingClientRect();
    const lift = event.pointerType === "touch" && event.type === "pointermove" ? 64 : 0; // a finger must not cover the glass
    const y = Math.max(60, Math.min(box.height - 60, event.clientY - box.top - lift));
    setMine(true);
    move(Math.max(40, Math.min(box.width - 60, event.clientX - box.left)), y, 0.35);
    const near = FOUND.findIndex((f) => Math.abs(yOf(f.line) - y) < ROW * 2);
    if (near >= 0) setNow(near);
  }

  return (
    <div className="specimen">
      <div className="sheet mono" ref={sheet} onPointerMove={follow} onPointerDown={follow} aria-hidden>
        <Sheet />
        <div className="lens" ref={glass}><div className="zoomed" ref={big}><Sheet marks /></div></div>
      </div>
      <p className="says" key={now}><i style={{ background: `var(--${FOUND[now]!.tone})` }} />{FOUND[now]!.says}</p>
      <ul className="areas" aria-label="What RepoDoctor looks at">
        {FOUND.map((f, i) => (
          <li key={f.area}>
            <button type="button" aria-pressed={i === now} onClick={() => { setMine(true); visit(i); }}><b>{f.area}</b><span>{f.about}</span></button>
          </li>
        ))}
      </ul>
    </div>
  );
}
