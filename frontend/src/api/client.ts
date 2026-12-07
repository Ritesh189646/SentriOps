import type {
  AIStatusResponse,
  ApprovalListResponse,
  ApprovalRecord,
  ApprovalStatus,
  AuditListResponse,
  AuditVerificationResult,
  DiagnosisHistoryResponse,
  DiagnosisRecord,
  HealthReport,
  IncidentEvidenceListResponse,
  IncidentListResponse,
  IncidentRecord,
  IncidentStatus,
  InvestigationRecord,
  MonitoringCycleSummary,
  MonitoringStatusResponse,
  RegisterServicePayload,
  RemediationActionListResponse,
  RemediationHistoryResponse,
  RemediationRecord,
  ServiceTargetListResponse,
  ServiceTargetRecord,
  ServiceTestRunListResponse,
  ServiceTestRunRecord,
  ToolExecutionHistoryResponse,
  ToolListResponse,
} from "../types/api";

export class ApiClientError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly isTimeout: boolean;
  readonly isNetworkError: boolean;

  constructor(
    message: string,
    options: {
      status?: number;
      detail?: string;
      isTimeout?: boolean;
      isNetworkError?: boolean;
    } = {},
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = options.status ?? 0;
    this.detail = options.detail ?? message;
    this.isTimeout = options.isTimeout ?? false;
    this.isNetworkError = options.isNetworkError ?? false;
  }
}

const LOCAL_API_URL_PATTERN = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/.*)?$/i;

export function getApiBaseUrl(): string {
  const configured = ((import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "").trim();
  const browserHost =
    typeof window !== "undefined" ? window.location.hostname.toLowerCase() : "";
  const isHostedOrigin =
    Boolean(browserHost) && browserHost !== "localhost" && browserHost !== "127.0.0.1";

  if (configured) {
    if (isHostedOrigin && LOCAL_API_URL_PATTERN.test(configured)) {
      return "/api";
    }
    return configured.replace(/\/+$/, "");
  }
  if (isHostedOrigin) {
    return "/api";
  }
  return "http://localhost:8000";
}

export function getConfiguredDomain(): string {
  const domain = import.meta.env.VITE_APP_DOMAIN as string | undefined;
  if (domain && domain.trim()) {
    return domain.trim();
  }
  if (typeof window !== "undefined" && window.location.hostname) {
    return window.location.hostname;
  }
  return "ops.sentriops.local";
}

export function getPollIntervalMs(): number {
  const raw = Number(import.meta.env.VITE_POLL_INTERVAL_MS ?? 15000);
  return Number.isFinite(raw) && raw >= 3000 ? raw : 15000;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  timeoutMs?: number;
  allowStatuses?: number[];
}

export class SentriOpsApiClient {
  private readonly baseUrl: string;
  private readonly defaultTimeoutMs: number;

  constructor(baseUrl: string = getApiBaseUrl(), defaultTimeoutMs: number = 15000) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.defaultTimeoutMs = defaultTimeoutMs;
  }

  private async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const controller = new AbortController();
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);

    try {
      const headers: Record<string, string> = {};
      let serializedBody: string | undefined;
      if (options.body !== undefined) {
        headers["Content-Type"] = "application/json";
        serializedBody = JSON.stringify(options.body);
      }

      const response = await fetch(`${this.baseUrl}${path}`, {
        method: options.method ?? "GET",
        headers,
        body: serializedBody,
        signal: controller.signal,
      });

      const text = await response.text();
      let parsed: unknown = null;
      if (text.trim()) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = { detail: text };
        }
      }

      const allowed = options.allowStatuses ?? [];
      if (!response.ok && !allowed.includes(response.status)) {
        const detail =
          typeof parsed === "object" &&
          parsed !== null &&
          "detail" in parsed &&
          typeof (parsed as { detail: unknown }).detail === "string"
            ? (parsed as { detail: string }).detail
            : `Request failed with HTTP ${response.status}`;
        throw new ApiClientError(detail, { status: response.status, detail });
      }

      return parsed as T;
    } catch (err) {
      if (err instanceof ApiClientError) {
        throw err;
      }
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new ApiClientError(`Request to ${path} timed out after ${timeoutMs}ms`, {
          isTimeout: true,
        });
      }
      const message = err instanceof Error ? err.message : "Network request failed";
      throw new ApiClientError(`Backend unavailable (${message})`, {
        isNetworkError: true,
        detail: message,
      });
    } finally {
      window.clearTimeout(timer);
    }
  }

  getHealth(): Promise<HealthReport> {
    // /health returns 503 with valid HealthReport JSON when DB or API is degraded
    return this.request<HealthReport>("/health", { allowStatuses: [503] });
  }

  getAiStatus(): Promise<AIStatusResponse> {
    return this.request<AIStatusResponse>("/ai/status");
  }

  getMonitoringStatus(): Promise<MonitoringStatusResponse> {
    return this.request<MonitoringStatusResponse>("/monitoring/status");
  }

  runMonitoringCycle(): Promise<MonitoringCycleSummary> {
    return this.request<MonitoringCycleSummary>("/monitoring/run", {
      method: "POST",
      timeoutMs: 30000,
    });
  }

  listIncidents(params?: {
    status?: IncidentStatus;
    limit?: number;
    offset?: number;
  }): Promise<IncidentListResponse> {
    const query = new URLSearchParams();
    if (params?.status) query.set("status", params.status);
    if (params?.limit) query.set("limit", String(params.limit));
    if (params?.offset !== undefined) query.set("offset", String(params.offset));
    const qs = query.toString();
    return this.request<IncidentListResponse>(`/incidents${qs ? `?${qs}` : ""}`);
  }

  getIncident(incidentId: string): Promise<IncidentRecord> {
    return this.request<IncidentRecord>(`/incidents/${incidentId}`);
  }

  getIncidentEvidence(incidentId: string): Promise<IncidentEvidenceListResponse> {
    return this.request<IncidentEvidenceListResponse>(`/incidents/${incidentId}/evidence`);
  }

  async getLatestDiagnosis(incidentId: string): Promise<DiagnosisRecord | null> {
    try {
      return await this.request<DiagnosisRecord>(`/diagnosis/${incidentId}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  getDiagnosisHistory(incidentId: string): Promise<DiagnosisHistoryResponse> {
    return this.request<DiagnosisHistoryResponse>(`/diagnosis/${incidentId}/history`);
  }

  createDiagnosis(incidentId: string): Promise<DiagnosisRecord> {
    return this.request<DiagnosisRecord>(`/diagnosis/${incidentId}`, {
      method: "POST",
      timeoutMs: 45000,
    });
  }

  getTools(): Promise<ToolListResponse> {
    return this.request<ToolListResponse>("/tools");
  }

  async getLatestInvestigation(incidentId: string): Promise<InvestigationRecord | null> {
    try {
      return await this.request<InvestigationRecord>(`/investigation/${incidentId}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  getInvestigationExecutions(incidentId: string): Promise<ToolExecutionHistoryResponse> {
    return this.request<ToolExecutionHistoryResponse>(
      `/investigation/${incidentId}/executions`,
    );
  }

  runInvestigation(incidentId: string): Promise<InvestigationRecord> {
    return this.request<InvestigationRecord>(`/investigation/${incidentId}/run`, {
      method: "POST",
      timeoutMs: 60000,
    });
  }

  listPendingApprovals(incidentId?: string): Promise<ApprovalListResponse> {
    const qs = incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : "";
    return this.request<ApprovalListResponse>(`/approvals/pending${qs}`);
  }

  listApprovals(params?: {
    status?: ApprovalStatus;
    incidentId?: string;
    limit?: number;
  }): Promise<ApprovalListResponse> {
    const query = new URLSearchParams();
    if (params?.status) query.set("status", params.status);
    if (params?.incidentId) query.set("incident_id", params.incidentId);
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString();
    return this.request<ApprovalListResponse>(`/approvals${qs ? `?${qs}` : ""}`);
  }

  getApproval(approvalId: string): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>(`/approvals/${approvalId}`);
  }

  approveAction(approvalId: string, approverId: string, note?: string): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>(`/approvals/${approvalId}/approve`, {
      method: "POST",
      body: { approver_id: approverId, note: note || null },
      timeoutMs: 30000,
    });
  }

  rejectAction(approvalId: string, approverId: string, reason: string): Promise<ApprovalRecord> {
    return this.request<ApprovalRecord>(`/approvals/${approvalId}/reject`, {
      method: "POST",
      body: { approver_id: approverId, reason },
    });
  }

  listAuditEvents(params?: {
    incidentId?: string;
    eventType?: string;
    limit?: number;
  }): Promise<AuditListResponse> {
    const query = new URLSearchParams();
    if (params?.incidentId) query.set("incident_id", params.incidentId);
    if (params?.eventType) query.set("event_type", params.eventType);
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString();
    return this.request<AuditListResponse>(`/audit${qs ? `?${qs}` : ""}`);
  }

  verifyAuditChain(): Promise<AuditVerificationResult> {
    return this.request<AuditVerificationResult>("/audit/verify");
  }

  listRemediationActions(): Promise<RemediationActionListResponse> {
    return this.request<RemediationActionListResponse>("/remediation/actions");
  }

  getRemediationHistory(incidentId: string): Promise<RemediationHistoryResponse> {
    return this.request<RemediationHistoryResponse>(`/remediation/incident/${incidentId}`);
  }

  getRemediation(remediationId: string): Promise<RemediationRecord> {
    return this.request<RemediationRecord>(`/remediation/item/${remediationId}`);
  }

  proposeRemediation(
    incidentId: string,
    payload: {
      action_id?: string;
      parameters?: Record<string, unknown>;
      reason?: string;
      use_llm?: boolean;
    } = {},
  ): Promise<RemediationRecord> {
    return this.request<RemediationRecord>(`/remediation/${incidentId}/propose`, {
      method: "POST",
      body: payload,
      timeoutMs: 45000,
    });
  }

  executeRemediation(remediationId: string, actor: string = "dashboard-operator"): Promise<RemediationRecord> {
    return this.request<RemediationRecord>(`/remediation/${remediationId}/execute`, {
      method: "POST",
      body: { actor, run_verification: true },
      timeoutMs: 45000,
    });
  }

  verifyRemediation(remediationId: string): Promise<RemediationRecord> {
    return this.request<RemediationRecord>(`/remediation/${remediationId}/verify`, {
      method: "POST",
      timeoutMs: 30000,
    });
  }

  listServices(limit: number = 100): Promise<ServiceTargetListResponse> {
    return this.request<ServiceTargetListResponse>(`/service-testing/services?limit=${limit}`);
  }

  registerService(payload: RegisterServicePayload): Promise<ServiceTargetRecord> {
    return this.request<ServiceTargetRecord>("/service-testing/services", {
      method: "POST",
      body: payload,
      timeoutMs: 20000,
    });
  }

  revokeService(serviceId: string, reason: string = "Revoked via console"): Promise<ServiceTargetRecord> {
    return this.request<ServiceTargetRecord>(`/service-testing/services/${serviceId}/revoke`, {
      method: "POST",
      body: { revoked_by: "sre-operator", reason },
    });
  }

  runServiceTest(serviceId: string, triggeredBy: string = "sre-operator"): Promise<ServiceTestRunRecord> {
    return this.request<ServiceTestRunRecord>(`/service-testing/services/${serviceId}/run`, {
      method: "POST",
      body: { triggered_by: triggeredBy },
      timeoutMs: 45000,
    });
  }

  listServiceRuns(serviceId?: string, limit: number = 50): Promise<ServiceTestRunListResponse> {
    const path = serviceId
      ? `/service-testing/services/${serviceId}/runs?limit=${limit}`
      : `/service-testing/runs?limit=${limit}`;
    return this.request<ServiceTestRunListResponse>(path);
  }
}

export const apiClient = new SentriOpsApiClient();
