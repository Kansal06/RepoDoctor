import { useEffect, useRef } from "react";
import { useMotion } from "./lib";
import { gsap } from "./motion";

const LEFT = 20, RIGHT = 88, BOTTOM = 250, HIGH = 214; // the inside of the glass, and the height of 100 points
const yOf = (points: number) => BOTTOM - (points / 100) * HIGH;

/** The score as liquid in a test tube. It moves when the pointer passes and comes to rest. */
export function Tube({ points, after, tone }: { points: number; after: number; tone: string }) {
  const svg = useRef<SVGSVGElement>(null), front = useRef<SVGPathElement>(null), back = useRef<SVGPathElement>(null), shine = useRef<SVGPathElement>(null);
  const motion = useMotion();

  useEffect(() => {
    // `tilt` swings like water in a glass, `wave` is the ripple on it.
    const s = { level: points, tilt: 0, speed: 0, wave: 0, time: 0 };
    let frame = 0, last = 0, x = 0;

    function paint() {
      const top = (dx: number, lag: number) => {
        const u = (dx - LEFT) / (RIGHT - LEFT) - 0.5;
        return yOf(s.level) + s.tilt * u * 2 * (1 - lag * 1.7) + Math.sin(u * 9 + s.time * 7 + lag * 2) * s.wave;
      };
      const line = (lag: number) => Array.from({ length: 13 }, (_, i) => { const px = LEFT + ((RIGHT - LEFT) * i) / 12; return `${px.toFixed(1)} ${top(px, lag).toFixed(2)}`; }).join("L");
      const body = `L${RIGHT} ${BOTTOM + 8}L${LEFT} ${BOTTOM + 8}Z`;
      front.current!.setAttribute("d", `M${line(0)}${body}`);
      back.current!.setAttribute("d", `M${line(1)}${body}`);
      shine.current!.setAttribute("d", `M${line(0)}`);
    }

    function loop(time: number) {
      const dt = Math.min(0.032, (time - last) / 1000 || 0.016);
      last = time;
      s.time += dt;
      s.speed += (-120 * s.tilt - 3.4 * s.speed) * dt;
      s.tilt = Math.max(-15, Math.min(15, s.tilt + s.speed * dt));
      s.wave *= Math.exp(-1.5 * dt);
      paint();
      frame = Math.abs(s.tilt) + Math.abs(s.speed) * 0.1 + s.wave > 0.06 || filling?.isActive() ? requestAnimationFrame(loop) : 0;
    }
    const wake = () => { if (!frame) { last = performance.now(); frame = requestAnimationFrame(loop); } };

    let filling: gsap.core.Tween | undefined;
    if (motion !== "full") { paint(); return; }
    s.level = 0;
    s.wave = 3.4;
    filling = gsap.to(s, { level: points, duration: 1.7, ease: "power2.out" });
    paint();
    wake();

    const el = svg.current!, area: HTMLElement = el.closest<HTMLElement>(".hero") ?? el.parentElement!;
    const push = (e: PointerEvent) => {
      const by = x ? e.clientX - x : 0;
      x = e.clientX;
      s.speed += Math.max(-34, Math.min(34, by * 1.5));
      s.wave = Math.min(2.6, s.wave + Math.abs(by) * 0.02);
      wake();
    };
    const knock = () => { s.speed += 170; s.wave = 3.6; wake(); };
    const leave = () => { x = 0; };
    area.addEventListener("pointermove", push);
    area.addEventListener("pointerleave", leave);
    el.addEventListener("pointerdown", knock);
    return () => {
      cancelAnimationFrame(frame);
      filling?.kill();
      area.removeEventListener("pointermove", push);
      area.removeEventListener("pointerleave", leave);
      el.removeEventListener("pointerdown", knock);
    };
  }, [points, motion]);

  const glass = "M20 14V216A34 34 0 0 0 88 216V14";
  return (
    <svg ref={svg} viewBox="0 0 128 262" className="tube" aria-hidden>
      <defs><clipPath id="tube"><path d={`${glass}Z`} /></clipPath></defs>
      <path d={`${glass}Z`} className="t-in" />
      <g clipPath="url(#tube)" style={{ color: `var(--${tone})` }}>
        <path ref={back} fill="currentColor" opacity=".45" />
        <path ref={front} fill="currentColor" opacity=".88" />
        <path ref={shine} className="t-top" />
        <rect x="70" y="0" width="18" height="262" className="t-dark" />
      </g>
      {after > points && <path d={`M22 ${yOf(after)}H86`} className="t-goal" />}
      <path d={glass} className="t-glass" /><path d="M12 13H96" className="t-lip" />
      <path d="M31 30V206" className="t-light" />
      {[0, 25, 50, 75, 100].map((n) => <g key={n}><path d={`M92 ${yOf(n)}H98`} className="t-mark" /><text x="103" y={yOf(n) + 4}>{n}</text></g>)}
    </svg>
  );
}
