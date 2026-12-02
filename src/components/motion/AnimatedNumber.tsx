import { useEffect, useState } from "react";
import { animate, useReducedMotion } from "motion/react";
/** Counts up once on mount (rendered only after data has loaded). Static when reduced motion is requested. */
export function AnimatedNumber({ value, duration = 0.7 }: { value: number; duration?: number }) {
  const reduce = useReducedMotion(); const [n, setN] = useState(reduce ? value : 0);
  useEffect(() => {
    if (reduce) { setN(value); return; }
    const c = animate(0, value, { duration, onUpdate: (v) => setN(Math.round(v)) }); return () => c.stop();
  }, [value, reduce, duration]);
  return <span>{n}</span>;
}
