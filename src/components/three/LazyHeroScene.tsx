import { Component, lazy, Suspense, useMemo, type ReactNode } from "react";
import { useReducedMotion } from "motion/react";
import { SceneFallback } from "./SceneFallback";

const HeroScene = lazy(() => import("./HeroScene"));
function hasWebGL() { try { const c = document.createElement("canvas"); return !!(c.getContext("webgl2") || c.getContext("webgl")); } catch { return false; } }
class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() { return this.state.failed ? <SceneFallback /> : this.props.children; }
}
/** Three.js is only fetched when this renders (landing page). Falls back to a static illustration. */
export function LazyHeroScene() {
  const reduced = !!useReducedMotion(); const isTestEnv = typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent);
  const webgl = useMemo(() => !isTestEnv && hasWebGL(), [isTestEnv]);
  if (!webgl) return <SceneFallback />;
  return <Boundary><Suspense fallback={<SceneFallback />}><HeroScene reduced={reduced} /></Suspense></Boundary>;
}
