import { useMemo } from "react";
import * as THREE from "three";
import { Html } from "@react-three/drei";

const STAGES = ["CODE", "BUILD", "SCAN", "CORRELATE", "POLICY", "DEPLOY"];
// Left column feeds the shield (CODE → BUILD → SCAN); right column is its output (CORRELATE → POLICY → DEPLOY).
const POS: [number, number, number][] = [[-2.7, 1.15, 0], [-2.7, 0, 0], [-2.7, -1.15, 0], [2.7, 1.15, 0], [2.7, 0, 0], [2.7, -1.15, 0]];
const IN = new THREE.Vector3(-1.2, -0.6, 0), OUT = new THREE.Vector3(1.2, -0.6, 0);
/** Six small glowing blocks beside the shield, joined by thin lines. Nodes never overlap the shield. */
export function PipelineNodes() {
  const pts = useMemo(() => POS.map((p) => new THREE.Vector3(...p)), []);
  const line = useMemo(() => new THREE.BufferGeometry().setFromPoints([pts[0], pts[1], pts[1], pts[2], pts[2], IN, OUT, pts[3], pts[3], pts[4], pts[4], pts[5]]), [pts]);
  return (
    <group>
      <lineSegments geometry={line}><lineBasicMaterial color="#38bdf8" transparent opacity={0.4} /></lineSegments>
      {pts.map((p, i) => (
        <group key={STAGES[i]} position={p}>
          <mesh><boxGeometry args={[0.3, 0.3, 0.3]} /><meshStandardMaterial color="#0b1b2b" emissive={i === STAGES.length - 1 ? "#22c55e" : "#22d3c5"} emissiveIntensity={0.55} /></mesh>
          <Html center zIndexRange={[0, 0]} position={[0, -0.38, 0]} style={{ pointerEvents: "none" }}><span style={{ font: "600 10px system-ui, sans-serif", color: "#9fb2c4", letterSpacing: ".05em", whiteSpace: "nowrap" }}>{STAGES[i]}</span></Html>
        </group>
      ))}
    </group>
  );
}
