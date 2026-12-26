import { useMemo } from "react";

/** Each check is a cell in the dish. It takes the colour of its result. */
export function Dish({ states }: { states: { key: string; state: string }[] }) {
  // As the seeds of a sunflower, so any number of checks fits without touching.
  const places = useMemo(() => states.map((_, i) => {
    const far = 35 * Math.sqrt((i + 0.6) / states.length), turn = i * 2.39996;
    return [50 + far * Math.cos(turn), 50 + far * Math.sin(turn)] as const;
  }), [states.length]);
  const size = 23 / Math.sqrt(states.length);
  return (
    <svg viewBox="0 0 100 100" className="dish core" aria-hidden>
      {states.map(({ key, state }, i) => (
        <g key={key} className={`cell ${state}`} style={{ transformOrigin: `${places[i]![0]}px ${places[i]![1]}px`, animationDelay: `${-i * 0.37}s` }}>
          <circle cx={places[i]![0]} cy={places[i]![1]} r={size} className="wall" />
          <circle cx={places[i]![0] + size * 0.16} cy={places[i]![1] - size * 0.1} r={size * 0.36} className="seed" />
        </g>
      ))}
    </svg>
  );
}
