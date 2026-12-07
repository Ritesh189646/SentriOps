import { useCallback } from "react";
import { BrowserRouter, Route, Routes, useLocation } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "./api/client";
import { Layout } from "./components/Layout";
import { usePolling } from "./hooks/usePolling";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { IncidentDetailPage } from "./pages/IncidentDetailPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { PrivacyPolicyPage, TermsPage } from "./pages/LegalPages";
import { ObservabilityPage } from "./pages/ObservabilityPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ServiceTestingPage } from "./pages/ServiceTestingPage";
import { StatusPage } from "./pages/StatusPage";

function resolveTitle(pathname: string): string {
  if (pathname === "/") return "Operational Overview";
  if (pathname.startsWith("/incidents/")) return "Incident Investigation and Remediation";
  if (pathname === "/incidents") return "Incident Explorer";
  if (pathname === "/approvals") return "Human Approval Queue";
  if (pathname === "/observability") return "Agent Activity and Audit Ledger";
  if (pathname === "/status") return "System and Integration Status";
  if (pathname === "/service-testing") return "Service Testing";
  if (pathname === "/privacy") return "Privacy Policy";
  if (pathname === "/terms") return "Terms and Conditions";
  return "SentriOps";
}

export function AppShell() {
  const location = useLocation();
  const pollMs = getPollIntervalMs();

  const shellFetcher = useCallback(async () => {
    const [healthRes, pendingRes] = await Promise.allSettled([
      apiClient.getHealth(),
      apiClient.listPendingApprovals(),
    ]);
    return {
      healthStatus: healthRes.status === "fulfilled" ? healthRes.value.status : "Unavailable",
      pendingCount: pendingRes.status === "fulfilled" ? pendingRes.value.count : 0,
    };
  }, []);

  const { data } = usePolling(shellFetcher, pollMs);

  return (
    <Layout
      title={resolveTitle(location.pathname)}
      backendHealthStatus={data?.healthStatus}
      pendingApprovalCount={data?.pendingCount ?? 0}
    >
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="/approvals" element={<ApprovalsPage />} />
        <Route path="/observability" element={<ObservabilityPage />} />
        <Route path="/status" element={<StatusPage />} />
        <Route path="/service-testing" element={<ServiceTestingPage />} />
        <Route path="/privacy" element={<PrivacyPolicyPage />} />
        <Route path="/terms" element={<TermsPage />} />
      </Routes>
    </Layout>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AppShell />
    </BrowserRouter>
  );
}

export default App;
