import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { isDemoMode, modeText } from "@/lib/demo/mode";
import { useAuth, useProject } from "@/app/providers";
import { useProjects } from "@/hooks/useApi";
import { Card, Drawer, Modal, ResponsiveData, DemoBanner, EmptyState, FormField, GateBadge, PageHeader, QueryState, RiskScore, RadioCard, SearchInput, SelectField, Spinner, StatusBadge } from "@/components/ui";
import type { Environment, Project, ProjectSource, SourceFileCategory } from "@/types";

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
      <QueryState q={q} isEmpty={(d) => d.length === 0} empty={<EmptyState title="No projects yet" hint={modeText("Create a project to start a demo scan.", "Create a project to start adding sources.")} />}>{(all) => {
        const rows = all.filter((p) => p.name.toLowerCase().includes(search.toLowerCase()) && (env === "All" || p.environment === env) && (gate === "All" || p.gate === gate));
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
    {p.description && <p className="mt-1 line-clamp-2 text-[12px] text-muted">{p.description}</p>}
    <dl className="mt-3 grid grid-cols-4 gap-2 text-center text-[12px]"><div><dt className="text-muted">Risk</dt><dd><RiskScore value={p.riskScore} /></dd></div><div><dt className="text-muted">Crit</dt><dd className="text-sev-critical">◆ {p.critical}</dd></div><div><dt className="text-muted">High</dt><dd className="text-sev-high">▲ {p.high}</dd></div><div><dt className="text-muted">Med</dt><dd className="text-sev-medium">● {p.medium}</dd></div></dl>
    <div className="mt-3 text-[12px] text-muted">Last scan {p.latestScan ?? "—"} · updated {p.updatedAt}</div></Card>;
}

const schema = z.object({
  name: z.string().min(2, "Name is required").max(80),
  description: z.string().max(500, "Description must be at most 500 characters").optional(),
  technology: z.string().min(1, "Technology is required").max(80),
  environment: z.enum(["Development", "Testing", "Production"]),
});
const TARGETS = [{ id: "ZIP", title: "Upload ZIP", ok: true }, { id: "GIT", title: "Git repository", ok: true }, { id: "LOCAL", title: "Local folder", ok: false }, { id: "CONTAINER", title: "Container image", ok: false }] as const;
const repoSchema = z.string().trim().url("Enter a valid URL").refine((u) => /^https:\/\//i.test(u), "Use an https:// repository URL");

export function NewProjectPage() {
  const nav = useNavigate(); const qc = useQueryClient(); const { user } = useAuth();
  const [tab, setTab] = useState<"ZIP" | "GIT">("ZIP"); const [file, setFile] = useState<File>(); const [repo, setRepo] = useState(""); const [err, setErr] = useState<string>();
  const { register, handleSubmit, formState: { errors } } = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema), defaultValues: { environment: "Development" } });
  const m = useMutation({
    mutationFn: async (v: z.infer<typeof schema>) => {
      if (tab === "GIT") { const r = repoSchema.safeParse(repo); if (!r.success) throw new Error(r.error.issues[0].message); }
      const p = await api.projects.create({ ...v, description: v.description?.trim() || undefined, repoType: tab === "ZIP" ? "ZIP" : "Git" });
      if (tab === "ZIP" && file) await api.projects.uploadZip(p.id, file);
      if (tab === "GIT") await api.projects.connectRepository(p.id, repo.trim());
      return p;
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["projects", user?.id ?? "anon"] }); nav("/app/projects"); }, onError: (e) => setErr((e as Error).message),
  });
  return (
    <>
      <PageHeader title="New project" />
      <DemoBanner>Demo mode: project metadata is stored only in frontend state. No security scanner or backend is currently connected.</DemoBanner>
      <div role="radiogroup" aria-label="Source type" className="mb-4 grid max-w-xl gap-2 sm:grid-cols-2">{TARGETS.map((t) => <RadioCard key={t.id} title={t.title} disabled={!t.ok} hint={t.ok ? undefined : "Coming after backend support"} selected={tab === t.id} onSelect={() => t.ok && setTab(t.id as "ZIP" | "GIT")} />)}</div>
      <form className="card max-w-xl space-y-3 p-4" onSubmit={handleSubmit((v) => { setErr(undefined); m.mutate(v); })} noValidate>
        <FormField id="name" label="Project name" error={errors.name?.message}><input id="name" className="input" aria-describedby={errors.name ? "name-err" : undefined} {...register("name")} /></FormField>
        <FormField id="description" label="Description (optional)" error={errors.description?.message}><textarea id="description" rows={2} className="input" {...register("description")} /></FormField>
        <FormField id="technology" label="Technology" error={errors.technology?.message}><input id="technology" className="input" {...register("technology")} /></FormField>
        <FormField id="environment" label="Environment"><select id="environment" className="input" {...register("environment")}>{(["Development", "Testing", "Production"] as Environment[]).map((e) => <option key={e}>{e}</option>)}</select></FormField>
        {tab === "ZIP" ? <FormField id="zip" label="ZIP file (optional now)" hint={isDemoMode() ? "Demo: only name, size and type are read. The file is never opened or analyzed." : "Uploaded to the backend after the project is created."}><input id="zip" type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0])} />{file && <p className="mono mt-1 text-muted">{file.name} · {(file.size / 1024).toFixed(1)} KB</p>}</FormField>
          : <FormField id="repo" label="Repository URL" hint="https:// URL of the repository"><input id="repo" className="input" inputMode="url" placeholder="https://github.com/org/repo" value={repo} onChange={(e) => setRepo(e.target.value)} /></FormField>}
        {err && <p role="alert" className="text-[12px] text-danger">{err}</p>}
        <button className="btn btn-primary" disabled={m.isPending}>{m.isPending && <Spinner />}{modeText("Create demo project", "Create project")}</button>
      </form>
    </>
  );
}

const CATEGORIES: ("All" | SourceFileCategory)[] = ["All", "CONTAINER", "DEPENDENCY", "CI_CD", "IAC", "ENV_CONFIG", "SBOM", "OTHER"];

export function ProjectOverviewPage() {
  const nav = useNavigate(); const qc = useQueryClient(); const { can, user } = useAuth();
  const { projectId, projects } = useProject();
  const projectQ = useQuery({ queryKey: ["project", projectId], queryFn: () => api.projects.get(projectId), enabled: !!projectId });
  const sourcesQ = useQuery({ queryKey: ["project-sources", projectId], queryFn: () => api.projects.sources(projectId), enabled: !!projectId });

  const p = projectQ.data ?? projects.find((x) => x.id === projectId);

  const [editOpen, setEditOpen] = useState(false);
  const [editForm, setEditForm] = useState<{ name: string; description: string; technology: string; environment: Environment; status: Project["status"] }>({ name: "", description: "", technology: "", environment: "Development", status: "Active" });
  const [editErr, setEditErr] = useState<string>();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteErr, setDeleteErr] = useState<string>();

  const [zipFile, setZipFile] = useState<File>();
  const [repoUrl, setRepoUrl] = useState("");
  const [srcErr, setSrcErr] = useState<string>();
  const [srcMsg, setSrcMsg] = useState<string>();
  const [selectedSource, setSelectedSource] = useState<ProjectSource>();
  const [catFilter, setCatFilter] = useState<"All" | SourceFileCategory>("All");

  const filesQ = useQuery({
    queryKey: ["source-files", projectId, selectedSource?.id, catFilter],
    queryFn: () => api.projects.sourceFiles(projectId, selectedSource!.id, catFilter === "All" ? undefined : catFilter),
    enabled: !!projectId && !!selectedSource,
  });

  const refreshProject = () => {
    qc.invalidateQueries({ queryKey: ["projects", user?.id ?? "anon"] });
    qc.invalidateQueries({ queryKey: ["project", projectId] });
    qc.invalidateQueries({ queryKey: ["project-sources", projectId] });
  };

  const updateMut = useMutation({
    mutationFn: () => api.projects.update(projectId, {
      name: editForm.name.trim(),
      description: editForm.description.trim(),
      technology: editForm.technology.trim(),
      environment: editForm.environment,
      status: editForm.status,
    }),
    onSuccess: () => { setEditErr(undefined); setEditOpen(false); refreshProject(); },
    onError: (e) => setEditErr((e as Error).message),
  });

  const deleteMut = useMutation({
    mutationFn: () => api.projects.remove(projectId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["projects", user?.id ?? "anon"] }); setConfirmDelete(false); nav("/app/projects"); },
    onError: (e) => setDeleteErr((e as Error).message),
  });

  const uploadMut = useMutation({
    mutationFn: () => {
      if (!zipFile) throw new Error("Choose a .zip file first.");
      return api.projects.uploadZip(projectId, zipFile);
    },
    onSuccess: (res) => { setSrcErr(undefined); setSrcMsg(res.message ?? "ZIP source uploaded."); setZipFile(undefined); refreshProject(); },
    onError: (e) => { setSrcMsg(undefined); setSrcErr((e as Error).message); },
  });

  const gitMut = useMutation({
    mutationFn: () => {
      const parsed = repoSchema.safeParse(repoUrl);
      if (!parsed.success) throw new Error(parsed.error.issues[0].message);
      return api.projects.connectRepository(projectId, parsed.data);
    },
    onSuccess: (res) => { setSrcErr(undefined); setSrcMsg(res.message ?? "Repository imported."); setRepoUrl(""); refreshProject(); },
    onError: (e) => { setSrcMsg(undefined); setSrcErr((e as Error).message); },
  });

  const deleteSourceMut = useMutation({
    mutationFn: (sourceId: string) => api.projects.deleteSource(projectId, sourceId),
    onSuccess: (_data, sourceId) => {
      if (selectedSource?.id === sourceId) setSelectedSource(undefined);
      setSrcErr(undefined);
      refreshProject();
    },
    onError: (e) => setSrcErr((e as Error).message),
  });

  if (!p) return <EmptyState title="Project not found" />;
  const links = ["scans", "findings", "graph", "sbom", "dependencies", "remediation", "policies", "history", "settings"];

  return (
    <div className="space-y-4">
      <PageHeader
        title={p.name}
        subtitle={`${p.environment} · ${p.technology} · ${p.status}`}
        actions={<>
          <GateBadge result={p.gate} />
          {can("project:create") && (
            <button className="btn" onClick={() => {
              setEditErr(undefined);
              setEditForm({ name: p.name, description: p.description ?? "", technology: p.technology, environment: p.environment, status: p.status });
              setEditOpen(true);
            }}>Edit project</button>
          )}
          {can("finding:manage") && (
            <button className="btn btn-danger" onClick={() => { setDeleteErr(undefined); setConfirmDelete(true); }}>Delete project</button>
          )}
        </>}
      />
      <DemoBanner>DEMO DATA — mock project summary.</DemoBanner>
      {p.description && <Card><p className="text-[13px] text-muted">{p.description}</p></Card>}
      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">{links.map((l) => <Link key={l} className="btn capitalize" to={`/app/projects/${p.id}/${l}`}>{l}</Link>)}</div>

      {can("project:create") && (
        <div className="grid gap-3 lg:grid-cols-2">
          <Card className="space-y-2">
            <h2 className="font-medium">Upload ZIP source</h2>
            <FormField id="proj-zip" label="ZIP archive (.zip)" hint={modeText("Demo: file contents are not read.", "Validated and extracted safely outside public paths.")}>
              <input id="proj-zip" type="file" accept=".zip,application/zip" onChange={(e) => setZipFile(e.target.files?.[0])} />
            </FormField>
            <button className="btn btn-primary" disabled={uploadMut.isPending || !zipFile} onClick={() => { setSrcErr(undefined); uploadMut.mutate(); }}>
              {uploadMut.isPending && <Spinner />}Upload ZIP
            </button>
          </Card>
          <Card className="space-y-2">
            <h2 className="font-medium">Import public HTTPS Git repository</h2>
            <FormField id="proj-git" label="Repository URL" hint="Public https://github.com/org/repo or https://gitlab.com/org/repo">
              <input id="proj-git" className="input" inputMode="url" placeholder="https://github.com/org/repo" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} />
            </FormField>
            <button className="btn btn-primary" disabled={gitMut.isPending || !repoUrl.trim()} onClick={() => { setSrcErr(undefined); gitMut.mutate(); }}>
              {gitMut.isPending && <Spinner />}Import repository
            </button>
          </Card>
        </div>
      )}

      {srcErr && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 p-3 text-[13px] text-danger">{srcErr}</div>}
      {srcMsg && <div role="status" className="rounded-lg border border-success/40 bg-success/10 p-3 text-[13px] text-success">{srcMsg}</div>}

      <Card>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-medium">Attached sources</h2>
          <Link className="btn" to="/app/scans/new">Open Scan Wizard</Link>
        </div>
        <QueryState q={sourcesQ} isEmpty={(s) => !s.length} empty={<EmptyState title="No sources attached yet" hint="Upload a ZIP archive or import a public HTTPS Git repository above." />}>
          {(sources) => (
            <ul className="divide-y divide-line">
              {sources.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-line px-1.5 py-0.5 text-[11px]">{s.type}</span>
                      <span className="mono truncate font-medium">{s.label}</span>
                      <StatusBadge status={s.lifecycleState ?? s.status} />
                    </div>
                    <div className="text-[12px] text-muted">
                      {s.fileCount !== undefined ? `${s.fileCount} files` : ""}
                      {s.sizeBytes !== undefined ? ` · ${(s.sizeBytes / 1024).toFixed(1)} KB` : ""}
                      {s.commitSha ? ` · commit ${s.commitSha.slice(0, 8)}` : ""}
                      {s.sha256Digest ? ` · sha256 ${s.sha256Digest.slice(0, 12)}…` : ""}
                    </div>
                    {s.failureReason && <p className="text-[12px] text-danger">{s.failureReason}</p>}
                  </div>
                  <div className="flex items-center gap-2">
                    <button className="btn" onClick={() => { setCatFilter("All"); setSelectedSource(s); }}>View files</button>
                    {can("project:create") && (
                      <button className="btn btn-danger" disabled={deleteSourceMut.isPending} onClick={() => deleteSourceMut.mutate(s.id)}>Delete</button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </QueryState>
      </Card>

      <Modal open={editOpen} onClose={() => setEditOpen(false)} title="Edit project">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); updateMut.mutate(); }}>
          <FormField id="ep-name" label="Project name"><input id="ep-name" className="input" value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} required /></FormField>
          <FormField id="ep-desc" label="Description"><textarea id="ep-desc" rows={2} className="input" value={editForm.description} onChange={(e) => setEditForm({ ...editForm, description: e.target.value })} /></FormField>
          <FormField id="ep-tech" label="Technology"><input id="ep-tech" className="input" value={editForm.technology} onChange={(e) => setEditForm({ ...editForm, technology: e.target.value })} required /></FormField>
          <SelectField id="ep-env" label="Environment" value={editForm.environment} onChange={(v) => setEditForm({ ...editForm, environment: v as Environment })} options={["Development", "Testing", "Production"]} />
          <SelectField id="ep-status" label="Status" value={editForm.status} onChange={(v) => setEditForm({ ...editForm, status: v as Project["status"] })} options={["Active", "Archived"]} />
          {editErr && <p role="alert" className="text-[12px] text-danger">{editErr}</p>}
          <button className="btn btn-primary" disabled={updateMut.isPending}>{updateMut.isPending && <Spinner />}Save changes</button>
        </form>
      </Modal>

      <Modal open={confirmDelete} onClose={() => setConfirmDelete(false)} title="Delete project">
        <div className="space-y-3">
          <p className="text-[13px] text-muted">Delete <strong className="text-fg">{p.name}</strong> and all attached source artifacts? This action cannot be undone.</p>
          {deleteErr && <p role="alert" className="text-[12px] text-danger">{deleteErr}</p>}
          <div className="flex justify-end gap-2">
            <button className="btn" onClick={() => setConfirmDelete(false)}>Cancel</button>
            <button className="btn btn-danger" disabled={deleteMut.isPending} onClick={() => deleteMut.mutate()}>{deleteMut.isPending && <Spinner />}Confirm delete</button>
          </div>
        </div>
      </Modal>

      <Drawer open={!!selectedSource} onClose={() => setSelectedSource(undefined)} title={selectedSource ? `Source files: ${selectedSource.label}` : ""}>
        {selectedSource && (
          <div className="space-y-3">
            <div className="w-48">
              <SelectField id="sf-cat" label="Category" value={catFilter} onChange={(v) => setCatFilter(v as "All" | SourceFileCategory)} options={CATEGORIES} />
            </div>
            <QueryState q={filesQ} isEmpty={(rows) => !rows.length} empty={<EmptyState title="No inventoried files" hint={modeText("File inventory requires backend mode.", "No files matched the selected category.")} />}>
              {(rows) => (
                <ResponsiveData
                  caption="Source file inventory"
                  rows={rows}
                  rowKey={(r) => r.id}
                  cardTitle={(r) => <span className="mono">{r.relativePath}</span>}
                  columns={[
                    { key: "p", header: "Path", sort: (r) => r.relativePath, render: (r) => <span className="mono">{r.relativePath}</span> },
                    { key: "c", header: "Category", render: (r) => r.category },
                    { key: "s", header: "Size", render: (r) => `${r.sizeBytes} B` },
                    { key: "h", header: "SHA-256", render: (r) => <span className="mono">{r.sha256Digest.slice(0, 12)}…</span> },
                  ]}
                />
              )}
            </QueryState>
          </div>
        )}
      </Drawer>
    </div>
  );
}
