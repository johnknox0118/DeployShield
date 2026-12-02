import { useEffect, useRef, useState } from "react";
import { Canvas } from "@react-three/fiber";
import { ShieldModel } from "./ShieldModel";
import { PipelineNodes } from "./PipelineNodes";

/** One Canvas, minimal geometry, dpr capped. Renders continuously only while on-screen and motion is allowed. */
export default function HeroScene({ reduced }: { reduced: boolean }) {
  const wrap = useRef<HTMLDivElement>(null); const [visible, setVisible] = useState(true);
  useEffect(() => { const el = wrap.current; if (!el) return; const io = new IntersectionObserver(([e]) => setVisible(e.isIntersecting)); io.observe(el); return () => io.disconnect(); }, []);
  const animate = !reduced && visible;
  return (
    <div ref={wrap} className="h-full min-h-[320px] w-full">
      <Canvas dpr={[1, 1.5]} frameloop={animate ? "always" : "demand"} camera={{ position: [0, 0, 7.6], fov: 42 }} gl={{ antialias: true, powerPreference: "low-power" }}>
        <ambientLight intensity={0.7} /><directionalLight position={[3, 4, 5]} intensity={1.4} /><pointLight position={[-3, -1, 2]} intensity={6} color="#22d3c5" />
        <ShieldModel animate={animate} /><PipelineNodes />
      </Canvas>
    </div>
  );
}
