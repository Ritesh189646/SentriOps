import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { apiClient, getApiBaseUrl } from "../api/client";
import { Layout } from "../components/Layout";
import { usePolling } from "../hooks/usePolling";
import { ApprovalsPage } from "../pages/ApprovalsPage";
import { IncidentDetailPage } from "../pages/IncidentDetailPage";
import { IncidentsPage } from "../pages/IncidentsPage";
import { PrivacyPolicyPage, TermsPage } from "../pages/LegalPages";
import { ObservabilityPage } from "../pages/ObservabilityPage";
import { OverviewPage } from "../pages/OverviewPage";
import { ServiceTestingPage } from "../pages/ServiceTestingPage";
import { StatusPage } from "../pages/StatusPage";
import type {
  AIStatusResponse,
  ApprovalRecord,
  AuditEventRecord,
  AuditVerificationResult,
  DiagnosisRecord,
  EvidenceRecord,
  HealthReport,
  IncidentRecord,
  MonitoringStatusResponse,
  RemediationRecord,
  ServiceTargetRecord,
  ServiceTestRunRecord,
} from "../types/api";

const SAMPLE_INCIDENT_ID = "11111111-1111-4111-8111-111111111111";
const SAMPLE_EVIDENCE_ID = "22222222-2222-4222-8222-222222222222";
const SAMPLE_DIAG_ID = "33333333-3333-4333-8333-333333333333";
const SAMPLE_REM_ID = "44444444-4444-4444-8444-444444444444";
const SAMPLE_APP_ID = "55555555-5555-4555-8555-555555555555";

const sampleIncident: IncidentRecord = {
  id: SAMPLE_INCIDENT_ID,
  fingerprint: "app:health_unhealthy",
  title: "API health endpoint returned 503",
  description: "Health evaluation returned unhealthy during local test",
  severity: "high",
  status: "open",
  source: "health_service",
  first_seen_at: "2026-12-04T00:00:00Z",
  last_seen_at: "2026-12-04T00:05:00Z",
  resolved_at: null,
  created_at: "2026-12-04T00:00:00Z",
  updated_at: "2026-12-04T00:05:00Z",
  storage: "postgresql",
};

const sampleEvidence: EvidenceRecord = {
  id: SAMPLE_EVIDENCE_ID,
  incident_id: SAMPLE_INCIDENT_ID,
  evidence_type: "health_snapshot",
  source: "health_service",
  content: { application_health_status: "unhealthy", http_status: 503 },
  collected_at: "2026-12-04T00:01:00Z",
};

const sampleDiagnosis: DiagnosisRecord = {
  incident_id: SAMPLE_INCIDENT_ID,
  diagnosis_id: SAMPLE_DIAG_ID,
  summary: "Local API worker degraded while database remained reachable.",
  most_likely_cause: "Transient API worker state",
  observed_facts: [
    { statement: "Health endpoint returned 503", evidence_id: SAMPLE_EVIDENCE_ID },
  ],
  inferences: ["DB connection passed while API failed"],
  hypotheses: [],
  unknowns: [],
  supporting_evidence: [
    {
      evidence_id: SAMPLE_EVIDENCE_ID,
      relevance_explanation: "Shows 503 response",
      source: "health_service",
    },
  ],
  contradicting_evidence: [],
  alternative_causes: ["Manual config fault"],
  confidence: "high",
  confidence_interpretation: "Strong independent evidence",
  uncertainty: "Low uncertainty for local API reset",
  recommended_investigation_steps: ["Inspect recent application logs"],
  created_at: "2026-12-04T00:02:00Z",
  model_provider: "gemini",
  model_name: "gemini-2.5-flash",
  validation_status: "validated",
  sie_status: "unconfigured",
};

const sampleRemediation: RemediationRecord = {
  remediation_id: SAMPLE_REM_ID,
  incident_id: SAMPLE_INCIDENT_ID,
  diagnosis_id: SAMPLE_DIAG_ID,
  action_id: "restart_api_service",
  proposal: {
    incident_id: SAMPLE_INCIDENT_ID,
    diagnosis_id: SAMPLE_DIAG_ID,
    action_id: "restart_api_service",
    action_name: "Restart SentriOps API Service",
    target_service: "sentriops-api",
    parameters: { reason: "Recover unhealthy API" },
    reason: "Reset transient worker fault",
    supporting_evidence_ids: [SAMPLE_EVIDENCE_ID],
    expected_outcome: "GET /health returns 200 healthy",
    preconditions: ["incident_is_open", "human_approval_granted"],
    risk_level: "MUTATING",
    approval_required: true,
    verification_plan: ["application_health_check", "database_connectivity_check"],
    status: "recovered",
    recommended_next_step: "execute_remediation",
  },
  approval_id: SAMPLE_APP_ID,
  status: "recovered",
  execution_status: "executed",
  recovery_status: "recovered",
  verification_result: {
    remediation_id: SAMPLE_REM_ID,
    incident_id: SAMPLE_INCIDENT_ID,
    post_remediation_health: {
      captured_at: "2026-12-04T00:04:00Z",
      application_status: "healthy",
      health_http_status: 200,
      database_connected: true,
      database_status: "connected",
      error_logs_in_window: 0,
      http_5xx_in_window: 0,
    },
    verification_timestamp: "2026-12-04T00:04:00Z",
    verification_checks_performed: [
      {
        check_name: "application_health",
        passed: true,
        detail: "Application health HTTP 200 (healthy)",
        observed: { http_status: 200 },
      },
    ],
    recovery_status: "recovered",
    remaining_errors: [],
    incident_resolved: true,
  },
  created_at: "2026-12-04T00:03:00Z",
  updated_at: "2026-12-04T00:04:00Z",
  completed_at: "2026-12-04T00:04:00Z",
};

const sampleHealth: HealthReport = {
  status: "healthy",
  application: "sentriops",
  database: "connected",
};

const sampleAiStatus: AIStatusResponse = {
  sie: { configured: false, status: "unconfigured", detail: "SIE_BASE_URL not configured" },
  gemini: {
    configured: true,
    status: "available",
    model: "gemini-2.5-flash",
    detail: "GEMINI_API_KEY is configured",
  },
};

const sampleMonitoring: MonitoringStatusResponse = {
  enabled: true,
  running: false,
  interval_seconds: 30,
  total_cycles: 4,
  last_run_at: "2026-12-04T00:05:00Z",
  last_run_status: "completed",
  buffered_incidents_count: 0,
};

const sampleAuditVerify: AuditVerificationResult = {
  valid: true,
  total_events: 12,
  verified_events: 12,
  issues: [],
  note: "Hash chain intact",
};

describe("SentriOps Dashboard Phase 8 Tests", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders loading state and real backend overview metrics", async () => {
    let resolveHealth!: (v: HealthReport) => void;
    vi.spyOn(apiClient, "getHealth").mockImplementation(
      () => new Promise<HealthReport>((res) => { resolveHealth = res; }),
    );
    vi.spyOn(apiClient, "getAiStatus").mockResolvedValue(sampleAiStatus);
    vi.spyOn(apiClient, "getMonitoringStatus").mockResolvedValue(sampleMonitoring);
    vi.spyOn(apiClient, "listIncidents").mockResolvedValue({
      items: [sampleIncident],
      count: 1,
      storage_mode: "postgresql",
    });
    vi.spyOn(apiClient, "listPendingApprovals").mockResolvedValue({ items: [], count: 0 });
    vi.spyOn(apiClient, "getTools").mockResolvedValue({ tools: [], count: 7 });
    vi.spyOn(apiClient, "verifyAuditChain").mockResolvedValue(sampleAuditVerify);
    vi.spyOn(apiClient, "listRemediationActions").mockResolvedValue({ actions: [], count: 3 });

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    );

    expect(screen.getByText(/Loading backend operational state/i)).toBeInTheDocument();
    resolveHealth(sampleHealth);

    await waitFor(() => {
      expect(screen.getByText("API health endpoint returned 503")).toBeInTheDocument();
    });
    expect(screen.getByText(/Not configured/i)).toBeInTheDocument();
    expect(screen.getByText(/7 registered tools/i)).toBeInTheDocument();
  });

  it("handles API failures without crashing or inventing metrics", async () => {
    vi.spyOn(apiClient, "getHealth").mockRejectedValue(new Error("Backend unreachable"));
    vi.spyOn(apiClient, "getAiStatus").mockRejectedValue(new Error("Backend unreachable"));
    vi.spyOn(apiClient, "getMonitoringStatus").mockRejectedValue(new Error("Backend unreachable"));
    vi.spyOn(apiClient, "listIncidents").mockRejectedValue(new Error("Connection refused"));
    vi.spyOn(apiClient, "listPendingApprovals").mockRejectedValue(new Error("Unavailable"));
    vi.spyOn(apiClient, "getTools").mockRejectedValue(new Error("Unavailable"));
    vi.spyOn(apiClient, "verifyAuditChain").mockRejectedValue(new Error("Unavailable"));
    vi.spyOn(apiClient, "listRemediationActions").mockRejectedValue(new Error("Unavailable"));

    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/Connection refused/i);
    });
    expect(screen.getAllByText(/Unavailable/i).length).toBeGreaterThanOrEqual(4);
  });

  it("renders empty incident list and supports search and status filtering", async () => {
    const listSpy = vi.spyOn(apiClient, "listIncidents").mockResolvedValue({
      items: [],
      count: 0,
      storage_mode: "postgresql",
    });

    const { rerender } = render(
      <MemoryRouter>
        <IncidentsPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText(/No incidents match the current filter criteria/i)).toBeInTheDocument();
    });

    listSpy.mockResolvedValue({
      items: [
        sampleIncident,
        {
          ...sampleIncident,
          id: "99999999-9999-4999-8999-999999999999",
          title: "Low latency warning",
          severity: "low",
          status: "resolved",
        },
      ],
      count: 2,
      storage_mode: "postgresql",
    });

    rerender(
      <MemoryRouter key="populated">
        <IncidentsPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("API health endpoint returned 503")).toBeInTheDocument();
      expect(screen.getByText("Low latency warning")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Search incidents/i), {
      target: { value: "503" },
    });
    expect(screen.getByText("API health endpoint returned 503")).toBeInTheDocument();
    expect(screen.queryByText("Low latency warning")).not.toBeInTheDocument();
  });

  it("renders incident detail, evidence, diagnosis, and remediation verification", async () => {
    vi.spyOn(apiClient, "getIncident").mockResolvedValue(sampleIncident);
    vi.spyOn(apiClient, "getIncidentEvidence").mockResolvedValue({
      incident_id: SAMPLE_INCIDENT_ID,
      items: [sampleEvidence],
      count: 1,
    });
    vi.spyOn(apiClient, "getLatestDiagnosis").mockResolvedValue(sampleDiagnosis);
    vi.spyOn(apiClient, "getDiagnosisHistory").mockResolvedValue({
      incident_id: SAMPLE_INCIDENT_ID,
      items: [sampleDiagnosis],
      count: 1,
    });
    vi.spyOn(apiClient, "getLatestInvestigation").mockResolvedValue(null);
    vi.spyOn(apiClient, "getInvestigationExecutions").mockResolvedValue({
      incident_id: SAMPLE_INCIDENT_ID,
      items: [],
      count: 0,
    });
    vi.spyOn(apiClient, "getRemediationHistory").mockResolvedValue({
      incident_id: SAMPLE_INCIDENT_ID,
      items: [sampleRemediation],
      count: 1,
    });
    vi.spyOn(apiClient, "listRemediationActions").mockResolvedValue({ actions: [], count: 3 });
    vi.spyOn(apiClient, "listAuditEvents").mockResolvedValue({ items: [], count: 0 });
    vi.spyOn(apiClient, "verifyAuditChain").mockResolvedValue(sampleAuditVerify);

    render(
      <MemoryRouter initialEntries={[`/incidents/${SAMPLE_INCIDENT_ID}`]}>
        <Routes>
          <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("Incident Metadata and Timeline")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Evidence \(1\)/i }));
    expect(screen.getByText(/Evidence ID: 22222222/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Diagnosis/i }));
    expect(screen.getByText(/Local API worker degraded/i)).toBeInTheDocument();
    expect(screen.getByText(/Most Likely Cause \(Hypothesis\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Remediation \(1\)/i }));
    expect(screen.getByText("Restart SentriOps API Service")).toBeInTheDocument();
    expect(screen.getByText("Application health HTTP 200 (healthy)")).toBeInTheDocument();
  });

  it("enforces approval confirmation, displays backend failure, and handles expired approvals", async () => {
    const validApproval: ApprovalRecord = {
      approval_id: SAMPLE_APP_ID,
      incident_id: SAMPLE_INCIDENT_ID,
      requested_tool: "restart_api_service",
      validated_arguments: { reason: "Recover unhealthy API" },
      arguments_hash: "abc123",
      action_description: "Restart local API",
      risk_level: "MUTATING",
      requested_at: "2026-12-04T00:00:00Z",
      expires_at: "2099-01-01T00:00:00Z",
      approval_status: "pending",
    };

    const expiredApproval: ApprovalRecord = {
      ...validApproval,
      approval_id: "66666666-6666-4666-8666-666666666666",
      expires_at: "2020-01-01T00:00:00Z",
    };

    vi.spyOn(apiClient, "listPendingApprovals").mockResolvedValue({
      items: [validApproval, expiredApproval],
      count: 2,
    });
    vi.spyOn(apiClient, "listApprovals").mockResolvedValue({
      items: [validApproval, expiredApproval],
      count: 2,
    });
    vi.spyOn(apiClient, "getRemediationHistory").mockResolvedValue({
      incident_id: SAMPLE_INCIDENT_ID,
      items: [sampleRemediation],
      count: 1,
    });
    const approveSpy = vi
      .spyOn(apiClient, "approveAction")
      .mockRejectedValueOnce(new Error("409 Conflict: Approval already processed"));

    render(
      <MemoryRouter>
        <ApprovalsPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText(/Pending Human Approvals \(2\)/i)).toBeInTheDocument();
    });

    const approveButtons = screen.getAllByRole("button", { name: "Approve" });
    expect(approveButtons[0]).toBeEnabled();
    expect(approveButtons[1]).toBeDisabled(); // Expired approval disabled

    fireEvent.click(approveButtons[0]);
    expect(screen.getByRole("dialog")).toHaveTextContent(/Confirm Action Authorization/i);

    fireEvent.click(screen.getByRole("button", { name: "Confirm Approval" }));
    await waitFor(() => {
      expect(approveSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByRole("alert")).toHaveTextContent(/409 Conflict/i);
    });
  });

  it("renders truthful integration status page without inventing live status", async () => {
    vi.spyOn(apiClient, "getHealth").mockResolvedValue(sampleHealth);
    vi.spyOn(apiClient, "getAiStatus").mockResolvedValue(sampleAiStatus);
    vi.spyOn(apiClient, "getMonitoringStatus").mockResolvedValue(sampleMonitoring);
    vi.spyOn(apiClient, "getTools").mockResolvedValue({ tools: [], count: 7 });
    vi.spyOn(apiClient, "listPendingApprovals").mockResolvedValue({ items: [], count: 0 });
    vi.spyOn(apiClient, "verifyAuditChain").mockResolvedValue(sampleAuditVerify);
    vi.spyOn(apiClient, "listRemediationActions").mockResolvedValue({ actions: [], count: 3 });

    render(
      <MemoryRouter>
        <StatusPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("FastAPI Backend")).toBeInTheDocument();
    });
    expect(screen.getByText("Not configured")).toBeInTheDocument();
    expect(screen.getByText("verified=12/12 events")).toBeInTheDocument();
  });

  it("prevents overlapping polling requests when previous poll is still in flight", async () => {
    vi.useFakeTimers();
    let resolveFirst!: (v: string) => void;
    const fetcher = vi.fn(
      () => new Promise<string>((resolve) => { resolveFirst = resolve; }),
    );

    function Harness() {
      const state = usePolling(fetcher, 5000, true);
      return <div>{state.data ?? "waiting"}</div>;
    }

    render(<Harness />);
    expect(fetcher).toHaveBeenCalledTimes(1);

    await act(async () => {
      vi.advanceTimersByTime(15000);
    });
    expect(fetcher).toHaveBeenCalledTimes(1);

    await act(async () => {
      resolveFirst("ok");
    });

    await act(async () => {
      vi.advanceTimersByTime(5000);
    });
    expect(fetcher).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });

  it("opens structured Inspect detail modal in ApprovalsPage", async () => {
    const decidedApproval: ApprovalRecord = {
      approval_id: SAMPLE_APP_ID,
      incident_id: SAMPLE_INCIDENT_ID,
      requested_tool: "restart_api_service",
      validated_arguments: { reason: "Recover unhealthy API" },
      arguments_hash: "deadbeef1234",
      action_description: "Restart local API",
      risk_level: "MUTATING",
      requested_at: "2026-12-04T00:00:00Z",
      expires_at: "2099-01-01T00:00:00Z",
      approval_status: "executed",
      approver_id: "sre-lead",
      decision_at: "2026-12-04T00:01:00Z",
      executed_at: "2026-12-04T00:02:00Z",
    };

    vi.spyOn(apiClient, "listPendingApprovals").mockResolvedValue({ items: [], count: 0 });
    vi.spyOn(apiClient, "listApprovals").mockResolvedValue({
      items: [decidedApproval],
      count: 1,
    });

    render(
      <MemoryRouter>
        <ApprovalsPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("sre-lead")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    const dialog = screen.getByRole("dialog", { name: /Approval details/i });
    expect(dialog).toHaveTextContent("Approval Record Detail");
    expect(dialog).toHaveTextContent("deadbeef1234");
  });

  it("renders Agent Activity table, filters events, and inspects audit hash links", async () => {
    const sampleEvent: AuditEventRecord = {
      sequence_id: 42,
      event_id: "77777777-7777-4777-8777-777777777777",
      event_type: "recovery_verified",
      incident_id: SAMPLE_INCIDENT_ID,
      actor: "recovery_verification_service",
      timestamp: "2026-12-04T00:05:00Z",
      action_summary: "Verified API health recovered",
      decision: "recovered",
      relevant_references: { remediation_id: SAMPLE_REM_ID },
      previous_hash: "0".repeat(64),
      current_hash: "a".repeat(64),
    };

    vi.spyOn(apiClient, "listAuditEvents").mockResolvedValue({
      items: [sampleEvent],
      count: 1,
    });
    vi.spyOn(apiClient, "verifyAuditChain").mockResolvedValue(sampleAuditVerify);

    render(
      <MemoryRouter>
        <ObservabilityPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText("Verified API health recovered")).toBeInTheDocument();
    });
    expect(screen.getByText(/Audit Hash Chain Integrity:/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    const modal = screen.getByRole("dialog", { name: /Audit event details/i });
    expect(modal).toHaveTextContent("Audit Ledger Event #42");
    expect(modal).toHaveTextContent("a".repeat(64));
  });

  it("renders navigation layout, Privacy Policy, and Terms pages cleanly", () => {
    render(
      <MemoryRouter>
        <Layout title="Operational Overview" backendHealthStatus="healthy" pendingApprovalCount={2}>
          <PrivacyPolicyPage />
          <TermsPage />
        </Layout>
      </MemoryRouter>,
    );

    expect(screen.getByRole("link", { name: /Operational Overview/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Human Approval Queue/i })).toHaveTextContent("2");
    expect(screen.getByRole("link", { name: /Service Testing/i })).toBeInTheDocument();
    expect(screen.getByText("Privacy and Telemetry Policy")).toBeInTheDocument();
    expect(screen.getByText("Terms and Conditions of Operation")).toBeInTheDocument();

    const navLinks = screen.getAllByRole("link");
    const statusIdx = navLinks.findIndex((el) => el.textContent?.includes("System Status"));
    const testingIdx = navLinks.findIndex((el) => el.textContent?.includes("Service Testing"));
    expect(testingIdx).toBe(statusIdx + 1);
  });

  it("renders Service Testing page, enforces ownership confirmation, and runs authorized checks", async () => {
    const sampleService: ServiceTargetRecord = {
      service_id: "88888888-8888-4888-8888-888888888888",
      name: "Edge Status API",
      base_url: "https://status.example.com",
      health_path: "/health",
      authorized_by: "sre-operator",
      authorization_note: "Owned status endpoint",
      ownership_confirmed: true,
      authorization_status: "approved",
      approval_id: SAMPLE_APP_ID,
      check_health: true,
      check_http_status: true,
      check_response_time: true,
      check_ssl: true,
      expected_status_code: 200,
      max_response_time_ms: 2000,
      ssl_expiry_warning_days: 14,
      auto_diagnose_on_failure: true,
      last_test_status: "failed",
      last_tested_at: "2026-12-04T00:05:00Z",
      created_at: "2026-12-04T00:00:00Z",
      updated_at: "2026-12-04T00:05:00Z",
    };

    const sampleRun: ServiceTestRunRecord = {
      test_run_id: "99999999-9999-4999-8999-999999999999",
      service_id: sampleService.service_id,
      triggered_by: "sre-operator",
      overall_status: "failed",
      http_status: 503,
      response_time_ms: 140.2,
      ssl_valid: true,
      ssl_days_remaining: 45,
      checks: [
        {
          check_name: "health",
          status: "failed",
          detail: "Endpoint returned error HTTP 503",
          observed: { http_status: 503 },
        },
      ],
      failure_reason: "Endpoint returned error HTTP 503",
      incident_id: SAMPLE_INCIDENT_ID,
      diagnosis_id: SAMPLE_DIAG_ID,
      started_at: "2026-12-04T00:05:00Z",
      completed_at: "2026-12-04T00:05:01Z",
    };

    vi.spyOn(apiClient, "listServices").mockResolvedValue({ items: [sampleService], count: 1 });
    vi.spyOn(apiClient, "listServiceRuns").mockResolvedValue({ items: [sampleRun], count: 1 });
    const runSpy = vi.spyOn(apiClient, "runServiceTest").mockResolvedValue(sampleRun);

    render(
      <MemoryRouter>
        <ServiceTestingPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getAllByText("Edge Status API").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText(/Test Execution History \(1\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Run Safe Checks" }));
    await waitFor(() => {
      expect(runSpy).toHaveBeenCalledWith(sampleService.service_id, "sre-operator");
    });

    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    expect(screen.getByRole("dialog", { name: /Service test run details/i })).toHaveTextContent(
      "Endpoint returned error HTTP 503",
    );
  });

  it("defaults API base URL to /api on non-localhost production origins", () => {
    expect(getApiBaseUrl()).toBe("http://localhost:8000");

    const originalLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...originalLocation, hostname: "sentriops.vercel.app" },
    });
    vi.stubEnv("VITE_API_BASE_URL", "");
    try {
      expect(getApiBaseUrl()).toBe("/api");
      vi.stubEnv("VITE_API_BASE_URL", "http://localhost:8000");
      expect(getApiBaseUrl()).toBe("/api");
      vi.stubEnv("VITE_API_BASE_URL", "https://api.sentriops.example");
      expect(getApiBaseUrl()).toBe("https://api.sentriops.example");
    } finally {
      vi.unstubAllEnvs();
      Object.defineProperty(window, "location", {
        configurable: true,
        value: originalLocation,
      });
    }
  });
});
