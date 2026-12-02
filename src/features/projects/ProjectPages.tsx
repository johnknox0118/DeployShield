import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { useAuth, useProject } from "@/app/providers";
import { useProjects } from "@/hooks/useApi";
import { Card, ResponsiveData, DemoBanner, EmptyState, FormField, GateBadge, PageHeader, QueryState, RiskScore, RadioCard, SearchInput, SelectField } from "@/components/ui";
import type { Environment, Project } from "@/types";

export function ProjectsPage() {
  const q = useProjects(); const { can } = useAuth(); const [view, setView] = useState<"grid" | "table">("grid");
  const [search, setSearch] = useState(""); const [env, setEnv] = useState("All"); const [gate, setGate] = useState("All");
  return (
    <>
      <PageHeader title="Projects" actions={<>
        <button className="btn" onClick={() => setView(view === "grid" ? "table" : "grid")} aria-label={`Switch to ${view === "grid" ? "table" : "grid"} view`}>{view === "grid" ? "Table view" : "Grid view"}</button>
        {can("project:create") && <Link className="btn btn-primary" to="/app/projects/new">New project</Link>}</>} />
      <DemoBanner>Demo mode — no backend scanner connected.</DemoBanner>
      <div className="mb-3 flex flex-wrap items-end gap-2"><SearchInput label="Search projects" value={search} onChange={setSearch} />
        <div className="w-40"><SelectField id="env" label="Environment" value={env} onChange={setEnv} options={["All", "Development", "Testing", "Production"]} /></div>
        <div className="w-32"><SelectField id="gate" label="Gate" value={gate} onChange={setGate} options={["All", "PASS", "WARN", "FAIL"]} /></div></div>
      <QueryState q={q} isEmpty={(d) => d.length === 0} empty={<EmptyState title="No projects yet" hint={modeText("Create a project to start a demo scan.", "Create a project to start a scan.")} />}>{(all) => {
        const rows = all.filter((p) => p.name.includes(search) && (env === "All" || p.environment === env) && (gate === "All" || p.gate === gate));
        if (!rows.length) return <EmptyState title="No projects match these filters" />;
        return view === "grid" ? <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{rows.map((p) => <ProjectCard key={p.id} p={p} />)}</div> :
          <ResponsiveData caption="Projects" rows={rows} rowKey={(p) => p.id} cardTitle={(p) => <Link className="text-brand" to={`/app/projects/${p.id}/overview`}>{p.name}</Link>} columns={[
            { key: "n", header: "Name", sort: (p) => p.name, render: (p) => <Link className="text-brand" to={`/app/projects/${p.id}/overview`}>{p.name}</Link> },
            { key: "e", header: "Environment", render: (p) => p.environment }, { key: "r", header: "Type", render: (p) => p.repoType },
            { key: "l", header: "Latest scan", render: (p) => p.latestScan ?? "—" }, { key: "k", header: "Risk", sort: (p) => p.riskScore, render: (p) => <RiskScore value={p.riskScore} /> },
            { key: "c", header: "Critical", render: (p) => p.critical }, { key: "g", header: "Gate", render: (p) => <GateBadge result={p.gate} /> }, { key: "u", header: "Updated", render: (p) => p.updatedAt }]} />;
      }}</QueryState>
    </>
  );
}
function ProjectCard({ p }: { p: Project }) {
  return <Card className="glass-hover"><div className="flex items-start justify-between"><Link to={`/app/projects/${p.id}/overview`} className="font-medium text-brand">{p.name}</Link><GateBadge result={p.gate} /></div>
    <div className="mt-1 text-[12px] text-muted">{p.environment} · {p.repoType} · {p.technology}</div>
    <dl className="mt-3 grid grid-cols-4 gap-2 text-center text-[12px]"><div><dt className="text-muted">Risk</dt><dd><RiskScore value={p.riskScore} /></dd></div><div><dt className="text-muted">Crit</dt><dd className="text-sev-critical">◆ {p.critical}</dd></div><div><dt className="text-muted">High</dt><dd className="text-sev-high">▲ {p.high}</dd></div><div><dt className="text-muted">Med</dt><dd className="text-sev-medium">● {p.medium}</dd></div></dl>
    <div className="mt-3 text-[12px] text-muted">Last scan {p.latestScan ?? "—"} · updated {p.updatedAt}</div></Card>;
}

const schema = z.object({ name: z.string().min(2, "Name is required").max(60), technology: z.string().min(1, "Technology is required"), environment: z.enum(["Development", "Testing", "Production"]) });
const TARGETS = [{ id: "ZIP", title: "Upload ZIP", ok: true }, { id: "GIT", title: "Git repository", ok: true }, { id: "LOCAL", title: "Local folder", ok: false }, { id: "CONTAINER", title: "Container image", ok: false }] as const;
const repoSchema = z.string().trim().url("Enter a valid URL").refine((u) => /^https:\/\//i.test(u), "Use an https:// repository URL");
export function NewProjectPage() {
  const nav = useNavigate(); const qc = useQueryClient(); const [tab, setTab] = useState<"ZIP" | "GIT">("ZIP"); const [file, setFile] = useState<File>(); const [repo, setRepo] = useState(""); const [err, setErr] = useState<string>();
  const { register, handleSubmit, formState: { errors } } = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { environment: "Development" } });
  const m = useMutation({
    mutationFn: async (v: z.infer<typeof schema>) => {
      if (tab === "GIT") { const r = repoSchema.safeParse(repo); if (!r.success) throw new Error(r.error.issues[0].message); }
      const p = await api.projects.create({ ...v, repoType: tab === "ZIP" ? "ZIP" : "Git" });
      if (tab === "ZIP" && file) await api.projects.uploadZip(p.id, file);
      if (tab === "GIT") await api.projects.connectRepository(p.id, repo.trim());
      return p;
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["projects"] }); nav("/app/projects"); }, onError: (e) => setErr((e as Error).message),
  });
  return (
    <>
      <PageHeader title="New project" />
      <DemoBanner>Demo mode: project metadata is stored only in frontend state. No security scanner or backend is currently connected.</DemoBanner>
      <div role="radiogroup" aria-label="Source type" className="mb-4 grid max-w-xl gap-2 sm:grid-cols-2">{TARGETS.map((t) => <RadioCard key={t.id} title={t.title} disabled={!t.ok} hint={t.ok ? undefined : "Coming after backend support"} selected={tab === t.id} onSelect={() => t.ok && setTab(t.id as "ZIP" | "GIT")} />)}</div>
      <form className="card max-w-xl space-y-3 p-4" onSubmit={handleSubmit((v) => { setErr(undefined); m.mutate(v); })} noValidate>
        <FormField id="name" label="Project name" error={errors.name?.message}><input id="name" className="input" aria-describedby={errors.name ? "name-err" : undefined} {...register("name")} /></FormField>
        <FormField id="technology" label="Technology" error={errors.technology?.message}><input id="technology" className="input" {...register("technology")} /></FormField>
        <FormField id="environment" label="Environment"><select id="environment" className="input" {...register("environment")}>{(["Development", "Testing", "Production"] as Environment[]).map((e) => <option key={e}>{e}</option>)}</select></FormField>
        {tab === "ZIP" ? <FormField id="zip" label="ZIP file (optional now)" hint={isDemoMode() ? "Demo: only name, size and type are read. The file is never opened or analyzed." : "Uploaded to the backend after the project is created."}><input id="zip" type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0])} />{file && <p className="mono mt-1 text-muted">{file.name} · {(file.size / 1024).toFixed(1)} KB</p>}</FormField>
          : <FormField id="repo" label="Repository URL" hint="https:// URL of the repository"><input id="repo" className="input" inputMode="url" placeholder="https://github.com/org/repo" value={repo} onChange={(e) => setRepo(e.target.value)} /></FormField>}
        {err && <p role="alert" className="text-[12px] text-danger">{err}</p>}
        <button className="btn btn-primary" disabled={m.isPending}>{modeText("Create demo project", "Create project")}</button>
      </form>
    </>
  );
}
export function ProjectOverviewPage() {
  const { projectId, projects } = useProject(); const p = projects.find((x) => x.id === projectId);
  if (!p) return <EmptyState title="Project not found" />;
  const links = ["scans", "findings", "graph", "sbom", "dependencies", "remediation", "policies", "history", "settings"];
  return <><PageHeader title={p.name} subtitle={`${p.environment} · ${p.technology}`} actions={<GateBadge result={p.gate} />} /><DemoBanner>DEMO DATA — mock project summary.</DemoBanner>
    <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">{links.map((l) => <Link key={l} className="btn capitalize" to={`/app/projects/${p.id}/${l}`}>{l}</Link>)}</div></>;
}
