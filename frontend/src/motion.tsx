import { useGSAP } from "@gsap/react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import Lenis from "lenis";
import { useEffect, useImperativeHandle, useRef, type Ref, type RefObject } from "react";
import { moving, useMotion } from "./lib";
import "lenis/dist/lenis.css";

gsap.registerPlugin(useGSAP, ScrollTrigger);
gsap.config({ nullTargetWarn: false }); // some parts, such as "possible" points, are not in every report
export { gsap };

/** Runs a GSAP animation inside `scope`. With less motion nothing runs, so the page must be complete without it. */
export function useMove(scope: RefObject<HTMLElement | null>, run: () => void | (() => void), deps: unknown[] = []) {
  const motion = useMotion();
  useGSAP(() => (motion === "full" ? run() : undefined), { scope, dependencies: [motion, ...deps], revertOnUpdate: true });
}

let lenis: Lenis | null = null;

/** Smooth scrolling for the page. Dialogs and the menu keep their own scrolling. */
export function SmoothScroll() {
  const motion = useMotion();
  useEffect(() => {
    if (motion !== "full") return;
    // The app has its own switch, which starts with what the computer says.
    const mine = new Lenis({ autoRaf: true, allowNestedScroll: true, respectReducedMotion: false });
    mine.on("scroll", ScrollTrigger.update);
    lenis = mine;
    // Paper shows everything, also what has not been scrolled to.
    const print = () => ScrollTrigger.getAll().forEach((t) => t.animation?.progress(1));
    const back = () => mine.reset();
    window.addEventListener("beforeprint", print);
    window.addEventListener("popstate", back);
    return () => {
      window.removeEventListener("beforeprint", print);
      window.removeEventListener("popstate", back);
      mine.destroy();
      lenis = null;
    };
  }, [motion]);
  return null;
}

/** The light on the edge of a glass card follows the pointer. */
export function Sheen() {
  const motion = useMotion();
  useEffect(() => {
    if (motion !== "full") return;
    let frame = 0;
    const move = (event: PointerEvent) => {
      const card = (event.target as Element).closest?.<HTMLElement>(".card, .side");
      if (!card || frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const box = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${event.clientX - box.left}px`);
        card.style.setProperty("--my", `${event.clientY - box.top}px`);
      });
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => { window.removeEventListener("pointermove", move); cancelAnimationFrame(frame); };
  }, [motion]);
  return null;
}

export const toTop = () => (lenis ? lenis.scrollTo(0, { immediate: true, force: true }) : window.scrollTo(0, 0));
export function scrollToPart(target: HTMLElement) {
  gsap.getTweensOf(target).forEach((t) => t.progress(1)); // a part that is still coming up is not at its place
  if (lenis) lenis.scrollTo(target, { duration: 0.9 });
  else target.scrollIntoView();
}

/** Each part of the page comes up once when it is reached. */
export function useReveal(scope: RefObject<HTMLElement | null>, parts: string, deps: unknown[] = []) {
  useMove(scope, () => {
    gsap.utils.toArray<HTMLElement>(parts, scope.current).forEach((part) => {
      gsap.from(part, { y: 26, opacity: 0, duration: 0.55, ease: "power3.out", clearProps: "all", scrollTrigger: { trigger: part, start: "top 94%", once: true } });
    });
  }, deps);
}

/* One heartbeat, as on a hospital monitor. `t` goes from 0 to 1. */
const bump = (t: number, at: number, width: number) => Math.exp(-(((t - at) / width) ** 2));
const beatAt = (t: number) => 0.13 * bump(t, 0.18, 0.045) - 0.16 * bump(t, 0.355, 0.02) + bump(t, 0.4, 0.022)
  - 0.32 * bump(t, 0.448, 0.022) + 0.24 * bump(t, 0.66, 0.065);

const SPEED = 210, LENGTH = 0.62, GAP = 46; // pixels a second, seconds, pixels
export type PulseHandle = { beat: (tone?: string, strength?: number) => void };

/**
 * A line that a pen draws from left to right, again and again.
 * `rate` is the number of beats a minute. 0: only when beat() is called.
 */
export function Pulse({ ref, tone = "--brand", rate = 0, base = 0.7, height = 0.55, className = "" }: {
  ref?: Ref<PulseHandle>; tone?: string; rate?: number; base?: number; height?: number; className?: string;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const motion = useMotion();
  const waiting = useRef<{ tone: string; strength: number }[]>([]);
  const now = useRef({ tone, rate });
  now.current = { tone, rate };
  useImperativeHandle(ref, () => ({
    beat: (t = now.current.tone, strength = 1) => { if (waiting.current.length < 3) waiting.current.push({ tone: t, strength }); },
  }), []);

  useEffect(() => {
    const el = canvas.current!, ink = el.getContext("2d");
    if (!ink) return;
    let width = 0, tall = 0, pen = 0, last = 0, clock = 0, frame = 0, seen = true;
    let points: { y: number; tone: string }[] = [];
    let beat: { at: number; tone: string; strength: number } | null = null;
    const colours = new Map<string, string>();
    const colour = (name: string) => colours.get(name) ?? colours.set(name, getComputedStyle(el).getPropertyValue(name).trim() || "#5b93f5").get(name)!;

    function step(seconds: number) {
      clock += seconds;
      const { rate, tone } = now.current;
      if (!beat) {
        const next = waiting.current.shift() ?? (rate && clock > 60 / rate ? { tone, strength: 1 } : null);
        if (next) { beat = { at: 0, ...next }; clock = 0; }
      }
      let y = 0, t = tone;
      if (beat) {
        y = beatAt(beat.at) * beat.strength;
        t = beat.tone;
        beat.at += seconds / LENGTH;
        if (beat.at >= 1) beat = null;
      }
      points[Math.floor(pen) % width] = { y, tone: t };
      pen = (pen + 1) % width;
    }

    function draw(still: boolean) {
      ink!.clearRect(0, 0, width, tall);
      ink!.lineJoin = "round"; // round ends would overlap and show as dots
      const zero = tall * base, high = tall * height, at = Math.floor(pen);
      const run = 7; // short pieces, so that the line can fade and change colour
      for (let x = 0; x < width - 1; x += run) {
        const behind = (at - x + width) % width;
        if (!still && behind > width - GAP) continue;
        const strength = still ? 0.75 : (1 - behind / width) ** 0.8;
        ink!.beginPath();
        for (let i = x; i <= Math.min(x + run, width - 1); i++) {
          const y = zero - (points[i]?.y ?? 0) * high;
          if (i === x) ink!.moveTo(i, y); else ink!.lineTo(i, y);
        }
        ink!.strokeStyle = colour(points[x]?.tone ?? now.current.tone);
        ink!.globalAlpha = strength * 0.2; ink!.lineWidth = 8; ink!.stroke();
        ink!.globalAlpha = strength; ink!.lineWidth = 2.2; ink!.stroke();
      }
      if (still) return;
      const y = zero - (points[(at - 1 + width) % width]?.y ?? 0) * high;
      ink!.fillStyle = colour(points[(at - 1 + width) % width]?.tone ?? now.current.tone);
      ink!.globalAlpha = 0.25; ink!.beginPath(); ink!.arc(at, y, 9, 0, 7); ink!.fill();
      ink!.globalAlpha = 1; ink!.beginPath(); ink!.arc(at, y, 3.6, 0, 7); ink!.fill();
    }

    function size() {
      const box = el.getBoundingClientRect(), ratio = Math.min(2, window.devicePixelRatio || 1);
      if (!box.width || !box.height) return;
      width = Math.round(box.width); tall = Math.round(box.height);
      el.width = width * ratio; el.height = tall * ratio;
      ink!.setTransform(ratio, 0, 0, ratio, 0, 0);
      points = []; pen = 0; beat = null;
      // Without motion a finished line is shown. With motion it starts half drawn, so the first picture is not empty.
      const ready = motion === "full" ? Math.floor(width * 0.55) : width - 1;
      for (let i = 0; i < ready; i++) step(1 / SPEED);
      draw(motion !== "full");
    }

    function loop(time: number) {
      frame = requestAnimationFrame(loop);
      const passed = Math.min(0.05, (time - last) / 1000);
      last = time;
      if (!width || !seen) return;
      for (let i = Math.max(1, Math.round(passed * SPEED)); i > 0; i--) step(1 / SPEED);
      draw(false);
    }

    const resize = new ResizeObserver(size);
    resize.observe(el);
    const look = new IntersectionObserver(([entry]) => { seen = entry!.isIntersecting; });
    look.observe(el);
    if (motion === "full") frame = requestAnimationFrame(loop);
    return () => { cancelAnimationFrame(frame); resize.disconnect(); look.disconnect(); };
  }, [motion, base, height, tone]);

  return <canvas ref={canvas} className={`pulse ${className}`} aria-hidden />;
}

/** Counts up to `value` once. The number itself is always in the page for screen readers. */
export function CountUp({ value, from = 0, duration = 1.3 }: { value: number; from?: number; duration?: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  const before = useRef(from);
  useGSAP(() => {
    const el = ref.current!, start = before.current;
    before.current = value;
    if (!moving() || start === value) { el.textContent = value.toLocaleString("en"); return; }
    const n = { v: start };
    gsap.to(n, { v: value, duration, ease: "power2.out", onUpdate: () => { el.textContent = Math.round(n.v).toLocaleString("en"); } });
    return () => { el.textContent = value.toLocaleString("en"); };
  }, { dependencies: [value] });
  return <><span ref={ref} aria-hidden>{value.toLocaleString("en")}</span><span className="sr">{value.toLocaleString("en")}</span></>;
}
