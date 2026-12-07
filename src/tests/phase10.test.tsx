import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ArtifactsPage } from "@/features/artifacts/ArtifactsPages";
import { ClustersPage, AdmissionsPage } from "@/features/clusters/ClustersAndAdmissionsPages";

vi.mock("@/lib/demo/mode", () => ({
  isDemoMode: () => false,
  modeText: (_d: string, b: string) => b,
}));

vi.mock("@/app/providers", () => ({
  useAuth: () => ({ user: { id: "u1", name: "Admin", email: "admin@example.com", role: "ADMINISTRATOR" }, can: () => true, mode: "backend" }),
  useProject: () => ({ projectId: "proj-1", setProjectId: () => {}, projects: [{ id: "proj-1", name: "Payments" }] }),
  useTheme: () => ({ theme: "dark", setTheme: () => {} }),
}));

vi.mock("@/services/adapters", () => ({
  api: {
    mode: "backend",
    artifacts: {
      listAll: async () => [{
        id: "art-1", projectId: "proj-1", registryHost: "localhost:5050", repositoryName: "demo/app",
        requestedRef: "localhost:5050/demo/app@sha256:" + "a".repeat(64),
        manifestDigest: "sha256:" + "a".repeat(64), digestVerificationStatus: "VERIFIED",
        multiPlatformIndex: false, createdByEmail: "admin@example.com", createdAt: "2026-12-07T00:00:00Z", updatedAt: "2026-12-07T00:00:00Z",
      }],
      listRegistries: async () => [],
      listTrustPolicies: async () => [],
    },
    kubernetes: {
      listClusters: async () => [{
        id: "cl-1", name: "Kind Prod", clusterIdentifier: "kind-prod", environment: "PRODUCTION",
        enforcementMode: "ENFORCE", protectUnregisteredNamespaces: true, excludedNamespacesJson: "[\"kube-system\"]",
        webhookTokenPrefix: "dsk8s_abc", status: "ACTIVE", failPolicy: "Fail", createdByEmail: "admin@example.com", createdAt: "2026-12-07T00:00:00Z",
      }],
      listAdmissions: async () => [{
        id: "adm-1", clusterId: "cl-1", admissionUid: "uid-1", operation: "CREATE", resourceKind: "Pod",
        namespaceName: "prod", resourceName: "evil-pod", dryRun: false, allowed: false,
        enforcementMode: "ENFORCE", decisionOutcome: "DENIED", latencyMs: 12,
        imagesInspectedJson: "[\"nginx:latest\"]", denialReasonsJson: "[\"Mutable image tags are denied\"]",
        evaluatedAt: "2026-12-07T00:00:00Z",
      }],
    },
  },
}));

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Phase 10 Artifacts & Kubernetes Admission UI", () => {
  it("renders verified container artifact rows in backend mode", async () => {
    wrap(<ArtifactsPage />);
    expect((await screen.findAllByText("demo/app")).length).toBeGreaterThan(0);
    expect((await screen.findAllByText("VERIFIED")).length).toBeGreaterThan(0);
  });

  it("renders registered cluster enforcement mode and admission denials", async () => {
    wrap(<ClustersPage />);
    expect((await screen.findAllByText(/Kind Prod/)).length).toBeGreaterThan(0);
    expect((await screen.findAllByText("ENFORCE")).length).toBeGreaterThan(0);

    wrap(<AdmissionsPage />);
    expect((await screen.findAllByText("DENIED")).length).toBeGreaterThan(0);
    expect((await screen.findAllByText(/Mutable image tags are denied/)).length).toBeGreaterThan(0);
  });
});
