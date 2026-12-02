import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { motion } from "motion/react";
import { Boxes, Database, GitBranch, KeyRound, Layers, Menu, Network, PackageSearch, Shield, ShieldCheck, TrendingUp, Wrench, X } from "lucide-react";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { api } from "@/services/adapters";
import { useAuth } from "@/app/providers";
import { AmbientBackground } from "@/components/effects";
import { LazyHeroScene } from "@/components/three/LazyHeroScene";
import { Stagger, StaggerItem } from "@/components/motion";

export function DemoButton({ label = "Enter Demo Workspace", variant = "btn-primary" }: { label?: string; variant?: string }) {
  const nav = useNavigate(); const { setUser } = useAuth();
  if (!isDemoMode()) return null; // demo login exists only with the mock adapter
  return <button className={`btn ${variant}`} onClick={async () => { setUser(await api.auth.demoLogin("Security Analyst")); nav("/app/dashboard"); }}>{label}</button>;
}

function Shell({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const links: [string, string][] = [["Product", "/features"], ["Platform", "/#platform"], ["Research", "/#research"], ["Architecture", "/docs"], ["Docs", "/docs"], ["About", "/about"]];
  return (
    <div className="relative min-h-full overflow-x-hidden">
      <AmbientBackground />
      <header className="glass-strong sticky top-0 z-30 border-b border-line">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <Link to="/" className="flex items-center gap-2 font-semibold"><Shield className="text-brand" aria-hidden />DeployShield</Link>
          <nav aria-label="Public" className="hidden items-center gap-5 text-[13px] text-muted lg:flex">{links.map(([t, to]) => <a key={t} href={to} className="hover:text-fg">{t}</a>)}</nav>
          <div className="hidden items-center gap-2 lg:flex"><Link className="btn" to="/login">Sign In</Link><DemoButton /></div>
          <button className="btn px-2 lg:hidden" aria-label={open ? "Close menu" : "Open menu"} aria-expanded={open} onClick={() => setOpen(!open)}>{open ? <X size={16} /> : <Menu size={16} />}</button>
        </div>
        {open && <div className="space-y-2 border-t border-line p-4 lg:hidden"><nav aria-label="Public mobile" className="grid gap-2">{links.map(([t, to]) => <a key={t} href={to} onClick={() => setOpen(false)}>{t}</a>)}</nav><div className="flex gap-2"><Link className="btn" to="/login">Sign In</Link><DemoButton /></div></div>}
      </header>
      <main className="relative z-10 mx-auto max-w-6xl px-4 py-8 md:py-12">{children}</main>
      <footer className="relative z-10 border-t border-line p-6 text-center text-[12px] text-muted">
        Research project.{isDemoMode() ? " Frontend demonstration: all security data shown is mock data; no scanner or backend is connected." : ""}
        <div className="mt-2 flex justify-center gap-4"><Link to="/docs">Documentation</Link><Link to="/docs">Architecture</Link><Link to="/about">About</Link></div>
      </footer>
    </div>
  );
}

const SCOPE = [[Boxes, "Container security"], [PackageSearch, "Dependency security"], [KeyRound, "Secret detection"], [Network, "Risk correlation"], [ShieldCheck, "Policy gates"], [TrendingUp, "Security regression"]] as const;
const FLOW = ["Code", "Scan", "Normalize", "Correlate", "Calculate Risk", "Recommend Fix", "Policy Gate", "Deploy"];
const CAPS = [[Boxes, "Container security", "Dockerfile and image configuration checks."], [PackageSearch, "SBOM", "Component inventory with license and vulnerability counts."], [TrendingUp, "Contextual risk", "Severity adjusted by exposure, privilege and sensitivity."], [Network, "Security graph", "Relationships from internet exposure to findings."], [Wrench, "Remediation", "Prioritized fixes with what-if simulation."], [ShieldCheck, "Policy gate", "Explainable pass, warn or block decisions."]] as const;
const RESEARCH = ["Context-aware risk scoring", "Graph-based risk correlation", "What-if remediation", "Explainable security gate", "Security regression detection"];

export function Landing() {
  return (
    <Shell>
      <section className="grid items-center gap-6 lg:grid-cols-2">
        <Stagger>
          <StaggerItem><span className="inline-flex rounded-full border border-brand/40 bg-brand/10 px-3 py-1 text-[12px] text-brand">DevSecOps Security Platform</span></StaggerItem>
          <StaggerItem><h1 className="mt-4 text-[34px] font-semibold leading-tight md:text-[44px]">Prevent insecure software before it reaches production.</h1></StaggerItem>
          <StaggerItem><p className="mt-4 max-w-xl text-[16px] text-muted">DeployShield analyzes application dependencies, container configurations and deployment policies, correlates security findings and provides explainable deployment risk decisions.</p></StaggerItem>
          <StaggerItem><div className="mt-6 flex flex-wrap gap-2"><DemoButton label="Explore Demo" /><Link className="btn" to="/docs">View Architecture</Link></div></StaggerItem>
          <StaggerItem>{isDemoMode() && <p role="note" className="mt-4 inline-block rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-[12px] text-info">Frontend demonstration — mock data unless a backend is connected. No scanner is connected in this build.</p>}</StaggerItem>
        </Stagger>
        <div className="glass relative h-[340px] overflow-hidden rounded-2xl md:h-[420px]" aria-label="DeployShield pipeline illustration"><LazyHeroScene /></div>
      </section>

      <section className="mt-10" aria-label="Scope"><ul className="grid grid-cols-2 gap-2 md:grid-cols-3 lg:grid-cols-6">{SCOPE.map(([I, t]) => <li key={t} className="glass flex items-center gap-2 rounded-xl px-3 py-2 text-[12px]"><I size={15} className="text-brand" aria-hidden />{t}</li>)}</ul>
        <p className="mt-2 text-[12px] text-muted">Capabilities are shown as product scope.{isDemoMode() ? " In this build they run on mock data only." : ""}</p></section>

      <section className="mt-14" aria-labelledby="problem"><h2 id="problem" className="text-[24px] font-semibold">The problem</h2>
        <div className="mt-4 grid gap-3 md:grid-cols-2"><div className="glass rounded-ds p-5"><h3 className="font-medium">Isolated findings</h3><p className="mt-1 text-muted">Traditional scanners often produce many independent findings, leaving teams to guess which ones matter for a given deployment.</p></div>
          <div className="glass rounded-ds border-brand/30 p-5"><h3 className="font-medium">Research objective</h3><p className="mt-1 text-muted">Transform findings into contextual, explainable deployment risk decisions.</p></div></div></section>

      <section className="mt-14" aria-labelledby="flow"><h2 id="flow" className="text-[24px] font-semibold">How it works</h2>
        <ol className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">{FLOW.map((s, i) => <motion.li key={s} initial={{ opacity: 0, y: 10 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ delay: i * 0.04, duration: 0.3 }} className="glass flex items-center gap-3 rounded-xl p-3"><span className="grid h-7 w-7 place-items-center rounded-full border border-brand/40 text-[12px] text-brand">{i + 1}</span>{s}</motion.li>)}</ol></section>

      <section id="platform" className="mt-14" aria-labelledby="caps"><h2 id="caps" className="text-[24px] font-semibold">Platform capabilities</h2>
        <div className="mt-4 grid gap-3 md:grid-cols-2 lg:grid-cols-3">{CAPS.map(([I, t, d]) => <div key={t} className="glass glass-hover rounded-ds p-4"><I className="text-brand" aria-hidden /><h3 className="mt-2 font-medium">{t}</h3><p className="text-[13px] text-muted">{d}</p></div>)}</div></section>

      <section id="research" className="mt-14" aria-labelledby="res"><h2 id="res" className="text-[24px] font-semibold">Research contribution</h2>
        <ul className="mt-4 flex flex-wrap gap-2">{RESEARCH.map((r) => <li key={r} className="glass flex items-center gap-2 rounded-full px-3 py-1.5 text-[13px]">{r}<span className="rounded bg-warning/15 px-1.5 text-[10px] text-warning">proposed</span></li>)}</ul></section>

      <section className="mt-14" aria-labelledby="arch"><h2 id="arch" className="text-[24px] font-semibold">Architecture preview</h2>
        <div className="mt-4 grid gap-2 sm:grid-cols-5">{[[Layers, "Frontend", modeText("React demo (this build)", "React frontend")], [Network, "Spring Boot backend", modeText("Not connected", "Backend service")], [GitBranch, "Scanner adapters", modeText("Not connected", "Backend service")], [Database, "PostgreSQL", modeText("Not connected", "Backend service")], [ShieldCheck, "Security engines", modeText("Not connected", "Backend service")]].map(([I, t, s]) => { const Icon = I as typeof Layers; return <div key={t as string} className="glass rounded-xl p-3 text-center"><Icon className="mx-auto text-brand" aria-hidden /><div className="mt-1 text-[13px] font-medium">{t as string}</div><div className="text-[11px] text-muted">{s as string}</div></div>; })}</div></section>

      <section className="glass mt-14 rounded-2xl p-8 text-center"><h2 className="text-[24px] font-semibold">See the workflow end to end</h2><p className="mt-2 text-muted">Explore the project → scan → findings → graph → remediation → policy gate path with mock data.</p><div className="mt-4 flex justify-center gap-2"><DemoButton label="Explore Demo" /><Link className="btn" to="/docs">View Architecture</Link></div></section>
    </Shell>
  );
}

export const FeaturesPage = () => <Shell><h1 className="mb-4 text-[28px] font-semibold">Product</h1><div className="grid gap-3 md:grid-cols-2">{["Project-first workspace", "Scan wizard with mock event stream", "Findings with contextual score", "Security graph (Cytoscape.js)", "SBOM and dependency explorer", "What-if remediation simulator", "Policy gate with blocking explanation", "Version history and regressions"].map((f) => <div className="glass rounded-ds p-4" key={f}>{f}</div>)}</div><p className="mt-4 text-muted">DeployShield does not claim to detect every vulnerability or guarantee a secure deployment.</p></Shell>;

export const DocsPage = () => (
  <Shell><h1 className="mb-4 text-[28px] font-semibold">Architecture and security model</h1>
    <div className="space-y-3">
      <section className="glass-strong rounded-ds p-5"><h2 className="font-medium">Architecture</h2><p className="mt-1 text-muted">The React frontend talks only to a <code className="mono">DeployShieldApi</code> interface. <b>MockDeployShieldApi</b> powers demo mode; <b>SpringDeployShieldApi</b> will call the Java Spring Boot backend at <code className="mono">/api/v1/*</code>, including SSE scan events.</p></section>
      <section className="glass-strong rounded-ds p-5"><h2 className="font-medium">Data provenance: demo vs real</h2><p className="mt-1 text-muted">Every finding, score, SBOM component and graph relationship in this build is fictional mock data. No file is scanned and no deployment is blocked. Real results will appear only after the backend and scanner workers exist.</p></section>
      <section className="glass-strong rounded-ds p-5"><h2 className="font-medium">Security model</h2><p className="mt-1 text-muted">Role checks in the UI are UX only; the backend must enforce authorization. Scanner output is rendered as escaped text, never as HTML. Uploaded files are never executed.</p></section>
      <section className="glass-strong rounded-ds p-5"><h2 className="font-medium">Methodology (proposed)</h2><p className="mt-1 text-muted">Normalize scanner output, correlate findings with exposure and privilege context, compute an explainable contextual score, simulate remediation, then evaluate environment-specific policy gates. Scores in the demo are illustrative.</p></section>
    </div></Shell>
);
export const AboutPage = () => <Shell><h1 className="mb-4 text-[28px] font-semibold">About</h1><p className="text-muted">DeployShield — Context-Aware Container Security and Automated Deployment Risk Prevention Platform for DevSecOps Environments. A final-year research project.</p></Shell>;
