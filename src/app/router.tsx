import { Navigate, createBrowserRouter, useParams } from "react-router-dom";
import { AppShell } from "@/components/layout/AppShell";
import { useProject } from "@/app/providers";
import { useEffect } from "react";
import { Landing, FeaturesPage, DocsPage, AboutPage } from "@/features/public/PublicPages";
import { LoginPage, RegisterPage, ForgotPage } from "@/features/auth/AuthPages";
import { DashboardPage } from "@/features/dashboard/DashboardPage";
import { ProjectsPage, NewProjectPage, ProjectOverviewPage } from "@/features/projects/ProjectPages";
import { ScanWizardPage, ScanProgressPage, ScansListPage } from "@/features/scans/ScanPages";
import { FindingsPage, FindingDetailPage } from "@/features/findings/FindingsPage";
import { GraphPage } from "@/features/graph/GraphPage";
import { SbomPage, DependenciesPage } from "@/features/sbom/SbomPages";
import { RemediationPage } from "@/features/remediation/RemediationPage";
import { PoliciesPage, PolicyGatePage } from "@/features/policies/PolicyPages";
import { HistoryPage } from "@/features/reports/HistoryPage";
import { CicdPage, ReportsPage, ReportDetailPage, NotificationsPage, SettingsPage, AdminPage, AuditPage } from "@/features/settings/MiscPages";
import { RiskPage } from "@/features/risk/RiskPage";
import { ArtifactsPage, ArtifactDetailPage, RegistriesAndTrustPage } from "@/features/artifacts/ArtifactsPages";
import { ClustersPage, AdmissionsPage } from "@/features/clusters/ClustersAndAdmissionsPages";

/** Sync :projectId route param into the global project selection, then render the same global pages. */
function ProjectScope({ page: Page }: { page: React.ComponentType }) {
  const { projectId } = useParams(); const { setProjectId } = useProject();
  useEffect(() => { if (projectId) setProjectId(projectId); }, [projectId, setProjectId]);
  return <Page />;
}
const scoped = (path: string, page: React.ComponentType) => ({ path, element: <ProjectScope page={page} /> });

export const router = createBrowserRouter([
  { path: "/", element: <Landing /> }, { path: "/features", element: <FeaturesPage /> }, { path: "/docs", element: <DocsPage /> }, { path: "/about", element: <AboutPage /> },
  { path: "/login", element: <LoginPage /> }, { path: "/register", element: <RegisterPage /> }, { path: "/forgot-password", element: <ForgotPage /> },
  {
    path: "/app", element: <AppShell />,
    children: [
      { index: true, element: <Navigate to="dashboard" replace /> },
      { path: "dashboard", element: <DashboardPage /> },
      { path: "projects", element: <ProjectsPage /> }, { path: "projects/new", element: <NewProjectPage /> },
      { path: "projects/:projectId", children: [
        { index: true, element: <Navigate to="overview" replace /> },
        scoped("overview", ProjectOverviewPage), scoped("scans", ScansListPage), scoped("findings", FindingsPage), scoped("risk", RiskPage), scoped("graph", GraphPage),
        scoped("sbom", SbomPage), scoped("dependencies", DependenciesPage), scoped("remediation", RemediationPage),
        scoped("policies", PoliciesPage), scoped("history", HistoryPage), scoped("settings", SettingsPage),
      ] },
      { path: "scans", element: <ScansListPage /> }, { path: "scans/new", element: <ScanWizardPage /> }, { path: "scans/:scanId", element: <ScanProgressPage /> },
      { path: "findings", element: <FindingsPage /> }, { path: "findings/:findingId", element: <FindingDetailPage /> },
      { path: "graph", element: <GraphPage /> }, { path: "risk", element: <RiskPage /> },
      { path: "remediation", element: <RemediationPage /> }, { path: "policies", element: <PoliciesPage /> }, { path: "policy-gates", element: <PolicyGatePage /> },
      { path: "sbom", element: <SbomPage /> }, { path: "dependencies", element: <DependenciesPage /> },
      { path: "artifacts", element: <ArtifactsPage /> }, { path: "artifacts/:artifactId", element: <ArtifactDetailPage /> },
      { path: "registries", element: <RegistriesAndTrustPage /> },
      { path: "clusters", element: <ClustersPage /> }, { path: "admissions", element: <AdmissionsPage /> },
      { path: "integrations", element: <CicdPage /> }, { path: "cicd", element: <CicdPage /> },
      { path: "reports", element: <ReportsPage /> }, { path: "reports/:reportId", element: <ReportDetailPage /> },
      { path: "notifications", element: <NotificationsPage /> }, { path: "history", element: <HistoryPage /> },
      { path: "audit", element: <Navigate to="/app/history" replace /> }, { path: "settings", element: <SettingsPage /> },
    ],
  },
  { path: "/admin", element: <AppShell />, children: [
    { index: true, element: <Navigate to="users" replace /> },
    { path: "users", element: <AdminPage section="users" /> }, { path: "roles", element: <AdminPage section="roles" /> },
    { path: "scanner-health", element: <AdminPage section="scanner-health" /> }, { path: "risk-profiles", element: <AdminPage section="risk-profiles" /> }, { path: "system", element: <AdminPage section="system" /> }, { path: "audit", element: <AuditPage /> },
  ] },
  { path: "*", element: <Navigate to="/" replace /> },
]);
