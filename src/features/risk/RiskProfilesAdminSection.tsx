import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/services/adapters";
import { Card, QueryState } from "@/components/ui";
import type { RiskProfile } from "@/types";
import { isDemoMode } from "@/lib/demo/mode";

const DEFAULT_WEIGHTS: Record<string, number> = {
  VULNERABILITY_SEVERITY: 0.25,
  EPSS_PROBABILITY: 0.15,
  KEV_EVIDENCE: 0.15,
  DEPLOYMENT_EXPOSURE: 0.15,
  CONTAINER_PRIVILEGE: 0.10,
  DEPENDENCY_CONTEXT: 0.05,
  ASSET_CRITICALITY: 0.10,
  SECURITY_CONTROL_WEAKNESS: 0.05,
};

export function RiskProfilesAdminSection() {
  const qc = useQueryClient();
  const demo = isDemoMode();

  const [profileKey, setProfileKey] = useState("exploit-first-org");
  const [name, setName] = useState("Exploit-Focused Org Profile");
  const [description, setDescription] = useState("Custom organization scoring weights emphasizing KEV/EPSS & public exposure.");
  const [weights, setWeights] = useState<Record<string, number>>({ ...DEFAULT_WEIGHTS });
  const [minCoverage, setMinCoverage] = useState(30);
  const [changeNote, setChangeNote] = useState("Initial custom organization risk profile");
  const [msg, setMsg] = useState<string>();
  const [err, setErr] = useState<string>();

  const profilesQ = useQuery({
    queryKey: ["risk-profiles"],
    queryFn: () => (api.risk.profiles ? api.risk.profiles() : Promise.resolve([])),
    enabled: !demo,
  });

  const createMut = useMutation({
    mutationFn: () => {
      if (!api.admin.createRiskProfile) throw new Error("Risk profile creation unavailable");
      return api.admin.createRiskProfile({
        profileKey,
        name,
        description,
        weights,
        thresholds: { CRITICAL: 80, HIGH: 60, MEDIUM: 40, LOW: 20, MINIMAL: 0 },
        minEvidenceCoverage: minCoverage,
        changeNote,
      });
    },
    onSuccess: (p) => {
      setErr(undefined);
      setMsg(`Saved risk profile "${p.name}" (active version ${p.activeVersionLabel ?? "1.0.0"}).`);
      qc.invalidateQueries({ queryKey: ["risk-profiles"] });
    },
    onError: (e) => setErr((e as Error).message),
  });

  const activateMut = useMutation({
    mutationFn: (id: string) => {
      if (!api.admin.activateRiskProfile) throw new Error("Activation unavailable");
      return api.admin.activateRiskProfile(id);
    },
    onSuccess: (p) => {
      setErr(undefined);
      setMsg(`Activated risk profile "${p.name}". Trigger reassessment on projects to apply.`);
      qc.invalidateQueries({ queryKey: ["risk-profiles"] });
    },
    onError: (e) => setErr((e as Error).message),
  });

  if (demo) {
    return (
      <Card>
        <p className="text-[13px] text-muted">
          Risk profile management requires backend persistence mode. In demo mode, default research baseline weights are shown illustratively.
        </p>
      </Card>
    );
  }

  const weightSum = Object.values(weights).reduce((acc, v) => acc + (Number.isFinite(v) ? v : 0), 0);

  return (
    <div className="space-y-4">
      {msg && (
        <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-[13px] text-success">
          {msg}
        </div>
      )}
      {err && (
        <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-[13px] text-danger">
          {err}
        </div>
      )}

      <QueryState q={profilesQ} isEmpty={(rows) => rows.length === 0}>
        {(rows: RiskProfile[]) => (
          <div className="grid gap-3 lg:grid-cols-2">
            {rows.map((p) => {
              const latestVer = p.versions?.[0];
              const isActive = Boolean(latestVer?.active);
              return (
                <Card key={p.id} className="space-y-2">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <h2 className="font-medium">{p.name}</h2>
                      <div className="mono text-[11px] text-muted">
                        {p.profileKey} · v{p.activeVersionLabel ?? latestVer?.versionLabel ?? "1.0.0"}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {p.systemBaseline && <span className="inline-flex rounded-md border border-info/40 bg-info/10 px-2 py-0.5 text-[11px] text-info">Immutable Baseline</span>}
                      {isActive && <span className="inline-flex rounded-md border border-success/40 bg-success/10 px-2 py-0.5 text-[11px] text-success">Active</span>}
                    </div>
                  </div>
                  {p.description && <p className="text-[12px] text-muted">{p.description}</p>}
                  {latestVer && (
                    <div className="grid grid-cols-2 gap-1.5 rounded border border-line bg-elevated/40 p-2 text-[11px]">
                      {Object.entries(latestVer.weights).map(([k, v]) => (
                        <div key={k} className="flex justify-between gap-2">
                          <span className="truncate text-muted">{k}</span>
                          <strong className="mono">{Number(v).toFixed(2)}</strong>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-[11px] text-muted">
                      Min coverage: {latestVer?.minEvidenceCoverage ?? 30}% · Versions: {p.versions?.length ?? 1}
                    </span>
                    <button
                      type="button"
                      className="btn px-2 py-1 text-[12px]"
                      disabled={activateMut.isPending}
                      onClick={() => activateMut.mutate(p.id)}
                    >
                      Activate Profile
                    </button>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </QueryState>

      <Card className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-medium">Create / Version Custom Organization Risk Profile</h2>
            <p className="text-[12px] text-muted">Baseline research profile default-research-v1 cannot be overwritten.</p>
          </div>
          <span className={`mono text-[12px] ${Math.abs(weightSum - 1) <= 0.005 ? "text-success" : "text-danger"}`}>
            Weight Sum: {weightSum.toFixed(2)} (target: 1.00)
          </span>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="prof-key" className="mb-1 block text-[12px] text-muted">Profile Key</label>
            <input id="prof-key" className="input w-full" value={profileKey} onChange={(e) => setProfileKey(e.target.value)} />
          </div>
          <div>
            <label htmlFor="prof-name" className="mb-1 block text-[12px] text-muted">Profile Name</label>
            <input id="prof-name" className="input w-full" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
        </div>
        <div>
          <label htmlFor="prof-desc" className="mb-1 block text-[12px] text-muted">Description</label>
          <input id="prof-desc" className="input w-full" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {Object.keys(DEFAULT_WEIGHTS).map((k) => (
            <div key={k}>
              <label htmlFor={`w-${k}`} className="mb-1 block truncate text-[11px] text-muted">{k}</label>
              <input
                id={`w-${k}`}
                type="number"
                step="0.05"
                min="0"
                max="1"
                className="input mono w-full"
                value={weights[k] ?? 0}
                onChange={(e) => setWeights((prev) => ({ ...prev, [k]: Number(e.target.value) }))}
              />
            </div>
          ))}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="prof-cov" className="mb-1 block text-[12px] text-muted">Minimum Evidence Coverage (%)</label>
            <input
              id="prof-cov"
              type="number"
              min="0"
              max="100"
              className="input mono w-full"
              value={minCoverage}
              onChange={(e) => setMinCoverage(Number(e.target.value))}
            />
          </div>
          <div>
            <label htmlFor="prof-note" className="mb-1 block text-[12px] text-muted">Version Change Note</label>
            <input id="prof-note" className="input w-full" value={changeNote} onChange={(e) => setChangeNote(e.target.value)} />
          </div>
        </div>

        <button
          type="button"
          className="btn-primary"
          disabled={createMut.isPending || Math.abs(weightSum - 1) > 0.005}
          onClick={() => createMut.mutate()}
        >
          {createMut.isPending ? "Saving Version…" : "Save Custom Profile Version"}
        </button>
      </Card>
    </div>
  );
}
