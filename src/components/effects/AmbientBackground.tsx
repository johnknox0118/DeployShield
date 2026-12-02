/** CSS-only ambient lighting + faint grid + noise. No canvas; sits behind content. */
export function AmbientBackground() {
  const mask = "radial-gradient(ellipse at 50% 0%, #000 20%, transparent 75%)";
  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      <div className="absolute inset-0" style={{ background: "radial-gradient(60% 50% at 15% 0%, rgb(var(--brand) / .10), transparent 70%), radial-gradient(50% 45% at 95% 10%, rgb(var(--info) / .09), transparent 70%), radial-gradient(40% 40% at 70% 100%, rgb(139 92 246 / .07), transparent 70%)" }} />
      <div className="absolute inset-0 opacity-[.35]" style={{ backgroundImage: "linear-gradient(rgb(var(--border) / .35) 1px, transparent 1px), linear-gradient(90deg, rgb(var(--border) / .35) 1px, transparent 1px)", backgroundSize: "56px 56px", maskImage: mask, WebkitMaskImage: mask }} />
      <div className="absolute inset-0 opacity-[.04] mix-blend-overlay" style={{ backgroundImage: "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120'%3E%3Cfilter id='n'%3E%3CfeTurbulence baseFrequency='.9' numOctaves='2'/%3E%3C/filter%3E%3Crect width='120' height='120' filter='url(%23n)'/%3E%3C/svg%3E\")" }} />
    </div>
  );
}
