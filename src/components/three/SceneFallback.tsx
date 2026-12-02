/** Static CSS/SVG illustration: used when WebGL is unavailable, reduced motion is on, or the 3D chunk fails. */
export function SceneFallback() {
  const nodes = ["CODE", "BUILD", "SCAN", "CORRELATE", "POLICY", "DEPLOY"];
  return (
    <div className="relative grid h-full min-h-[320px] w-full place-items-center" role="img" aria-label="Illustration: a shield between a CI pipeline (code, build, scan, correlate, policy, deploy) and a pass, warn or block decision">
      <svg viewBox="0 0 400 320" className="h-full w-full max-w-[520px]">
        <defs><linearGradient id="sh" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="rgb(var(--brand))" stopOpacity=".55" /><stop offset="1" stopColor="rgb(var(--info))" stopOpacity=".18" /></linearGradient></defs>
        <path d="M200 40 L290 74 V160 C290 214 252 252 200 276 C148 252 110 214 110 160 V74 Z" fill="url(#sh)" stroke="rgb(var(--brand))" strokeWidth="2" />
        <path d="M200 70 L262 94 V160 C262 198 236 226 200 244 C164 226 138 198 138 160 V94 Z" fill="none" stroke="rgb(var(--text-primary))" strokeOpacity=".25" />
        <path d="M172 158 l20 20 l38 -42" fill="none" stroke="rgb(var(--brand))" strokeWidth="6" strokeLinecap="round" strokeLinejoin="round" />
        {nodes.map((n, i) => { const a = (-90 + i * 60) * (Math.PI / 180); const x = 200 + Math.cos(a) * 150, y = 160 + Math.sin(a) * 120; return <g key={n}><line x1="200" y1="160" x2={x} y2={y} stroke="rgb(var(--border))" /><rect x={x - 28} y={y - 11} width="56" height="22" rx="6" fill="rgb(var(--bg-surface))" stroke="rgb(var(--border))" /><text x={x} y={y + 4} textAnchor="middle" fontSize="9" fill="rgb(var(--text-secondary))">{n}</text></g>; })}
      </svg>
    </div>
  );
}
