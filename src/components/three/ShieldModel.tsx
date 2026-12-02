import { useMemo, useRef } from "react";
import * as THREE from "three";
import { useFrame } from "@react-three/fiber";

/** Original shield from simple extruded geometry + emissive edge lines. No external assets. */
export function ShieldModel({ animate }: { animate: boolean }) {
  const group = useRef<THREE.Group>(null);
  const { geo, edges } = useMemo(() => {
    const s = new THREE.Shape();
    s.moveTo(0, 1.35); s.lineTo(1.05, 0.95); s.lineTo(1.05, 0.05); s.bezierCurveTo(1.05, -0.75, 0.55, -1.2, 0, -1.5);
    s.bezierCurveTo(-0.55, -1.2, -1.05, -0.75, -1.05, 0.05); s.lineTo(-1.05, 0.95); s.closePath();
    const g = new THREE.ExtrudeGeometry(s, { depth: 0.3, bevelEnabled: true, bevelSize: 0.06, bevelThickness: 0.06, bevelSegments: 2, curveSegments: 12 });
    g.center(); return { geo: g, edges: new THREE.EdgesGeometry(g, 35) };
  }, []);
  useFrame((st) => {
    if (!group.current || !animate) return;
    const t = st.clock.elapsedTime;
    group.current.position.y = Math.sin(t * 0.8) * 0.08;
    group.current.rotation.y += ((st.pointer.x * 0.35) - group.current.rotation.y) * 0.05;
    group.current.rotation.x += ((-st.pointer.y * 0.2) - group.current.rotation.x) * 0.05;
  });
  return (
    <group ref={group}>
      <mesh geometry={geo}><meshStandardMaterial color="#0b2a3a" metalness={0.5} roughness={0.35} emissive="#0e7f78" emissiveIntensity={0.35} /></mesh>
      <lineSegments geometry={edges}><lineBasicMaterial color="#22d3c5" /></lineSegments>
      <mesh position={[0, 0, 0.27]} scale={0.55}><torusGeometry args={[0.8, 0.06, 8, 40]} /><meshStandardMaterial color="#38bdf8" emissive="#38bdf8" emissiveIntensity={0.6} /></mesh>
    </group>
  );
}
