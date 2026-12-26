import { useEffect, useRef } from "react";
import { slow, useMotion, useTheme } from "./lib";

// The cell and the liquid around it, in the colours of index.css.
const COLOURS = { light: [0x000000, 0xff7d55], dark: [0x0c1613, 0x2a6f5c] } as const;

/** Living cells under a microscope, behind the whole page. With less motion they stand still. Without WebGL the page colour stays. */
export function Cells() {
  const ref = useRef<HTMLDivElement>(null);
  const motion = useMotion(), theme = useTheme();
  useEffect(() => {
    let effect: VantaEffect | undefined;
    let cancelled = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    const draw = () => {
      if (!effect || document.hidden) return;
      effect.animationLoop();
      cancelAnimationFrame(effect.req);
    };
    const redraw = () => requestAnimationFrame(draw); // after Vanta's own resize
    async function start() {
      const THREE = await import("three");
      const file = (await import("vanta/dist/vanta.cells.min")).default;
      const CELLS = "default" in file ? file.default : file; // Vite wraps this old file format once more
      if (cancelled || !ref.current) return;
      const [color1, color2] = COLOURS[theme];
      effect = CELLS({ el: ref.current, THREE, color1, color2, size: 1.1, speed: 0.7, scale: 3, scaleMobile: 4, mouseControls: false, touchControls: false });
      if (motion !== "full") {
        cancelAnimationFrame(effect.req); // one picture
        window.addEventListener("resize", redraw); // a new size, such as a turned phone, clears it
      } else if (slow || matchMedia("(pointer: coarse)").matches) {
        cancelAnimationFrame(effect.req);
        timer = setInterval(draw, 50); // slow cells look the same at 20 pictures a second, and a phone or a slow computer stays cool
      }
    }
    start().catch((e) => console.warn("The moving background is not available", e));
    return () => {
      cancelled = true;
      clearInterval(timer);
      window.removeEventListener("resize", redraw);
      const renderer = effect?.renderer; // destroy() clears it
      effect?.destroy();
      renderer?.dispose();
      renderer?.forceContextLoss();
    };
  }, [motion, theme]);
  return <div ref={ref} className="cells" aria-hidden />;
}
