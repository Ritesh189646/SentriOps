import { useCallback } from "react";
import { apiClient, getPollIntervalMs } from "../api/client";
import { RefreshIcon, ServerIcon } from "../components/Icons";
import { StatusBadge, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type {
  AIStatusResponse,
  ApprovalListResponse,
  AuditVerificationResult,
  HealthReport,
  MonitoringStatusResponse,
  RemediationActionListResponse,
  ToolListResponse,
} from "../types/api";

interface SystemStatusBundle {
  health: HealthReport | null;
  healthErr: string | null;
  ai: AIStatusResponse | null;
  aiErr: string | null;
  monitoring: MonitoringStatusResponse | null;
  monitoringErr: string | null;
  tools: ToolListResponse | null;
  toolsErr: string | null;
  approvals: ApprovalListResponse | null;
  approvalsErr: string | null;
  audit: AuditVerificationResult | null;
  auditErr: string | null;
  remediation: RemediationActionListResponse | null;
  remediationErr: string | null;
}

async function fetchSystemStatus(): Promise<SystemStatusBundle> {
  const [health, ai, monitoring, tools, approvals, audit, remediation] =
    await Promise.allSettled([
      apiClient.getHealth(),
      apiClient.getAiStatus(),
      apiClient.getMonitoringStatus(),
      apiClient.getTools(),
      apiClient.listPendingApprovals(),
      apiClient.verifyAuditChain(),
      apiClient.listRemediationActions(),
    ]);

  return {
    health: health.status === "fulfilled" ? health.value : null,
    healthErr: health.status === "rejected" ? health.reason?.message ?? "Unavailable" : null,
    ai: ai.status === "fulfilled" ? ai.value : null,
    aiErr: ai.status === "rejected" ? ai.reason?.message ?? "Unavailable" : null,
    monitoring: monitoring.status === "fulfilled" ? monitoring.value : null,
    monitoringErr:
      monitoring.status === "rejected" ? monitoring.reason?.message ?? "Unavailable" : null,
    tools: tools.status === "fulfilled" ? tools.value : null,
    toolsErr: tools.status === "rejected" ? tools.reason?.message ?? "Unavailable" : null,
    approvals: approvals.status === "fulfilled" ? approvals.value : null,
    approvalsErr:
      approvals.status === "rejected" ? approvals.reason?.message ?? "Unavailable" : null,
    audit: audit.status === "fulfilled" ? audit.value : null,
    auditErr: audit.status === "rejected" ? audit.reason?.message ?? "Unavailable" : null,
    remediation: remediation.status === "fulfilled" ? remediation.value : null,
    remediationErr:
      remediation.status === "rejected" ? remediation.reason?.message ?? "Unavailable" : null,
  };
}

function mapAiSummaryStatus(status?: string): string {
  if (!status) return "Unavailable";
  if (status === "available") return "Healthy";
  if (status === "unconfigured") return "Not configured";
  if (status === "unavailable") return "Unavailable";
  return status;
}

export function StatusPage() {
  const fetcher = useCallback(() => fetchSystemStatus(), []);
  const { data, loading, lastUpdatedAt, refresh } = usePolling(fetcher, getPollIntervalMs());

  if (loading && !data) {
    return <div className="card">Checking subsystem availability...</div>;
  }

  const rows = [
    {
      name: "FastAPI Backend",
      status: data?.health
        ? data.health.status === "healthy"
          ? "Healthy"
          : "Degraded"
        : "Unavailable",
      source: "GET /health",
      detail: data?.health
        ? `application=${data.health.application} (${data.health.detail ?? "responding 200 OK"})`
        : data?.healthErr ?? "Unreachable",
      limitation: "Direct HTTP health endpoint check.",
    },
    {
      name: "PostgreSQL Database",
      status: data?.health
        ? data.health.database === "connected"
          ? "Healthy"
          : "Unavailable"
        : "Unavailable",
      source: "GET /health",
      detail: data?.health ? `database=${data.health.database}` : data?.healthErr ?? "Unreachable",
      limitation: "Live SELECT 1 connectivity probe via health endpoint.",
    },
    {
      name: "SIE (Superlinked Inference Engine)",
      status: mapAiSummaryStatus(data?.ai?.sie.status),
      source: "GET /ai/status",
      detail: data?.ai?.sie.detail ?? data?.aiErr ?? "Unavailable",
      limitation:
        "Reports configuration and server probe status without performing paid encoding calls.",
    },
    {
      name: "Google Gemini Integration",
      status: mapAiSummaryStatus(data?.ai?.gemini.status),
      source: "GET /ai/status",
      detail: data?.ai
        ? `${data.ai.gemini.detail ?? ""} (model=${data.ai.gemini.model ?? "N/A"})`
        : data?.aiErr ?? "Unavailable",
      limitation:
        "Backend /ai/status checks API key configuration only; live generation is verified during POST /diagnosis/{id}.",
    },
    {
      name: "MCP Tool Registry",
      status: data?.tools ? "Healthy" : "Unavailable",
      source: "GET /tools",
      detail: data?.tools
        ? `${data.tools.count} allowlisted MCP tools registered`
        : data?.toolsErr ?? "Unavailable",
      limitation:
        "Verifies server-side registry endpoint; stdio subprocess invocation occurs during investigation runs.",
    },
    {
      name: "Monitoring Service",
      status: data?.monitoring
        ? data.monitoring.enabled
          ? "Healthy"
          : "Degraded"
        : "Unavailable",
      source: "GET /monitoring/status",
      detail: data?.monitoring
        ? `enabled=${data.monitoring.enabled}, cycles=${data.monitoring.total_cycles}, last_run=${formatTimestamp(data.monitoring.last_run_at)}`
        : data?.monitoringErr ?? "Unavailable",
      limitation: "Live monitoring state reported directly by backend loop.",
    },
    {
      name: "Safety Policy and Approval Gate",
      status: data?.approvals ? "Healthy" : "Unavailable",
      source: "GET /approvals/pending",
      detail: data?.approvals
        ? `Pending approval requests: ${data.approvals.count}`
        : data?.approvalsErr ?? "Unavailable",
      limitation: "Server-side policy enforcement cannot be bypassed from browser.",
    },
    {
      name: "Audit Ledger Integrity",
      status: data?.audit
        ? data.audit.valid
          ? "Healthy"
          : "Degraded"
        : "Unavailable",
      source: "GET /audit/verify",
      detail: data?.audit
        ? `verified=${data.audit.verified_events}/${data.audit.total_events} events`
        : data?.auditErr ?? "Unavailable",
      limitation: data?.audit?.note ?? "Hash chain tamper verification.",
    },
    {
      name: "Remediation Verification Registry",
      status: data?.remediation ? "Healthy" : "Unavailable",
      source: "GET /remediation/actions",
      detail: data?.remediation
        ? `${data.remediation.count} predefined actions registered`
        : data?.remediationErr ?? "Unavailable",
      limitation:
        "Shows registry readiness; per-incident verification runs during POST /remediation/{id}/execute or /verify.",
    },
  ];

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title-row">
            <ServerIcon size={16} />
            <h2 className="card-title">System and Integration Status</h2>
          </div>
          <div className="subtext">
            Last checked: <span className="mono">{formatTimestamp(lastUpdatedAt)}</span>
          </div>
        </div>
        <button type="button" className="btn" onClick={() => void refresh()}>
          <RefreshIcon size={14} />
          <span>Re-check All</span>
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Component</th>
              <th>Status</th>
              <th>Source Endpoint</th>
              <th>Observed Detail</th>
              <th>Verification Scope / Limitation</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.name}>
                <td><strong>{row.name}</strong></td>
                <td><StatusBadge value={row.status} /></td>
                <td className="mono">{row.source}</td>
                <td>{row.detail}</td>
                <td className="muted">{row.limitation}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
