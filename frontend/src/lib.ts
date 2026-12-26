import { useEffect, useState, useSyncExternalStore } from "react";

export const isActive = (state: string) => state === "queued" || state === "running";

export const number = (n: number) => n.toLocaleString("en");
export const plural = (n: number, one: string, many = `${one}s`) => `${number(n)} ${n === 1 ? one : many}`;
/** "a, b and c" */
export const list = (words: string[]) => (words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);

const format = (options: Intl.DateTimeFormatOptions) => {
  const f = new Intl.DateTimeFormat("en-GB", options);
  return (iso: string) => f.format(new Date(iso));
};
export const day = format({ day: "numeric", month: "short" });
export const time = format({ hour: "2-digit", minute: "2-digit" });
export const withYear = format({ day: "numeric", month: "short", year: "numeric" });
/** The year only when it is not this one. */
export const date = (iso: string) =>
  `${new Date(iso).getFullYear() === new Date().getFullYear() ? day(iso) : withYear(iso)}, ${time(iso)}`;

export function duration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (ms < 1000) return "under 1 s";
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

/** 0:07 */
export function clock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

// The address is the only state that survives a refresh: ?scan=, the filters and the open panel.
const listeners = new Set<() => void>();
function subscribe(listener: () => void) {
  listeners.add(listener);
  window.addEventListener("popstate", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("popstate", listener);
  };
}

export function useQuery(): URLSearchParams {
  const search = useSyncExternalStore(subscribe, () => window.location.search);
  return new URLSearchParams(search);
}

export type Params = Record<string, string | number | null | undefined>;

export function href(params: Params): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== null && value !== undefined && value !== "") query.set(key, String(value));
  return query.size ? `/?${query}` : "/";
}

export function go(params: Params, replace = false) {
  if (replace) window.history.replaceState(null, "", href(params));
  else window.history.pushState({ from: href(withQuery({})) }, "", href(params));
  for (const listener of listeners) listener();
}

/** Back to this address: one step in the history if it was the page before, so that no address is there twice. */
export function goBack(params: Params) {
  if (window.history.state?.from === href(params)) window.history.back();
  else go(params, true);
}

/** The address now, with some parts changed. null removes one. */
export function withQuery(changes: Params): Params {
  return { ...Object.fromEntries(new URLSearchParams(window.location.search)), ...changes };
}

/** The current time, refreshed every second while `on`. */
export function useNow(on: boolean): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!on) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [on]);
  return now;
}

// Colours: what the computer uses, until the user chooses.
export type Theme = "light" | "dark";
const system = window.matchMedia("(prefers-color-scheme: dark)");
const stored = () => {
  const value = localStorage.getItem("theme");
  return value === "light" || value === "dark" ? value : null;
};
const paint = () => {
  document.documentElement.dataset.theme = stored() ?? (system.matches ? "dark" : "light");
  for (const listener of listeners) listener();
};

/** Without a graphics card the processor draws everything. Blurred glass and moving pictures are too slow for it. */
function noGraphicsCard() {
  const gl = document.createElement("canvas").getContext("webgl");
  if (!gl) return true;
  const info = gl.getExtension("WEBGL_debug_renderer_info");
  const name = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  gl.getExtension("WEBGL_lose_context")?.loseContext();
  return /swiftshader|basic render|llvmpipe|software/i.test(name);
}
export const slow = noGraphicsCard();

// Animations: what suits the computer, until the user chooses.
export type Motion = "full" | "less";
const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
const paintMotion = () => {
  const value = localStorage.getItem("motion");
  document.documentElement.dataset.motion = value === "full" || value === "less" ? value : calm.matches || slow ? "less" : "full";
  for (const listener of listeners) listener();
};
export const moving = () => document.documentElement.dataset.motion === "full";
export const useMotion = () => useSyncExternalStore(subscribe, () => document.documentElement.dataset.motion as Motion);
export function setMotion(motion: Motion) {
  localStorage.setItem("motion", motion);
  paintMotion();
}

export function startTheme() {
  if (slow) document.documentElement.dataset.glass = "plain";
  paint();
  paintMotion();
  calm.addEventListener("change", paintMotion);
  system.addEventListener("change", paint);
}

export function setTheme(theme: Theme) {
  localStorage.setItem("theme", theme);
  if (moving() && document.startViewTransition) document.startViewTransition(paint);
  else paint();
}

export const useTheme = () => useSyncExternalStore(subscribe, () => document.documentElement.dataset.theme as Theme);
