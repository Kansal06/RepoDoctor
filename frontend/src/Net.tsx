import { useEffect, useRef } from "react";
import { useMotion } from "./lib";

/** The moving network behind the start page. Loaded only when it is shown. */
export function Net() {
  const ref = useRef<HTMLDivElement>(null);
  const motion = useMotion();
  useEffect(() => {
    if (motion !== "full") return;
    let effect: VantaEffect | undefined;
    let cancelled = false;
    async function start() {
      const THREE = await import("three");
      const file = (await import("vanta/dist/vanta.net.min")).default;
      const NET = "default" in file ? file.default : file; // Vite wraps this old file format once more
      if (cancelled || !ref.current) return;
      effect = NET({ el: ref.current, THREE, color: 0x4f7dff, backgroundColor: 0, points: 9, maxDistance: 23, spacing: 17, minHeight: 100 });
    }
    start().catch((e) => console.warn("The moving background is not available", e));
    return () => {
      cancelled = true;
      const renderer = effect?.renderer; // destroy() clears it
      effect?.destroy();
      renderer?.dispose();
      renderer?.forceContextLoss();
    };
  }, [motion]);
  return <div ref={ref} className="net" aria-hidden />;
}
