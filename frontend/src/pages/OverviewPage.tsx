import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import {
  ActivityIcon,
  AlertIcon,
  CheckCircleIcon,
  DatabaseIcon,
  PlayIcon,
  RefreshIcon,
  ServerIcon,
  ShieldIcon,
} from "../components/Icons";
import { StatusBadge, formatRelativeTime, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type {
  AIStatusResponse,
  ApprovalListResponse,
  AuditVerificationResult,
  HealthReport,
  IncidentListResponse,
  MonitoringStatusResponse,
  RemediationActionListResponse,
  ToolListResponse,
} from "../types/api";

interface OverviewBundle {
  health: HealthReport | null;
  healthError: string | null;
  aiStatus: AIStatusResponse | null;
  aiError: string | null;
  monitoring: MonitoringStatusResponse | null;
  monitoringError: string | null;
  incidents: IncidentListResponse | null;
  incidentsError: string | null;
  pendingApprovals: ApprovalListResponse | null;
  tools: ToolListResponse | null;
  auditVerify: AuditVerificationResult | null;
  remediationActions: RemediationActionListResponse | null;
}

async function fetchOverviewBundle(): Promise<OverviewBundle> {
  const [
    healthRes,
    aiRes,
    monRes,
    incRes,
    appRes,
    toolsRes,
    auditRes,
    remRes,
  ] = await Promise.allSettled([
    apiClient.getHealth(),
    apiClient.getAiStatus(),
    apiClient.getMonitoringStatus(),
    apiClient.listIncidents({ limit: 200 }),
    apiClient.listPendingApprovals(),
    apiClient.getTools(),
    apiClient.verifyAuditChain(),
    apiClient.listRemediationActions(),
  ]);

  return {
    health: healthRes.status === "fulfilled" ? healthRes.value : null,
    healthError:
      healthRes.status === "rejected" ? healthRes.reason?.message ?? "Unavailable" : null,
    aiStatus: aiRes.status === "fulfilled" ? aiRes.value : null,
    aiError: aiRes.status === "rejected" ? aiRes.reason?.message ?? "Unavailable" : null,
    monitoring: monRes.status === "fulfilled" ? monRes.value : null,
    monitoringError:
      monRes.status === "rejected" ? monRes.reason?.message ?? "Unavailable" : null,
    incidents: incRes.status === "fulfilled" ? incRes.value : null,
    incidentsError:
      incRes.status === "rejected" ? incRes.reason?.message ?? "Unavailable" : null,
    pendingApprovals: appRes.status === "fulfilled" ? appRes.value : null,
    tools: toolsRes.status === "fulfilled" ? toolsRes.value : null,
    auditVerify: auditRes.status === "fulfilled" ? auditRes.value : null,
    remediationActions: remRes.status === "fulfilled" ? remRes.value : null,
  };
}

export function OverviewPage() {
  const [triggeringMonitor, setTriggeringMonitor] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const fetcher = useCallback(() => fetchOverviewBundle(), []);
  const { data, loading, lastUpdatedAt, refresh } = usePolling(
    fetcher,
    getPollIntervalMs(),
  );

  const handleRunMonitoring = async () => {
    setTriggeringMonitor(true);
    setActionMessage(null);
    setActionError(null);
    try {
      const summary = await apiClient.runMonitoringCycle();
      setActionMessage(
        `Monitoring cycle ${summary.cycle_id} completed (created=${summary.incidents_created}, updated=${summary.incidents_updated}, resolved=${summary.incidents_resolved}).`,
      );
      await refresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to run monitoring cycle");
    } finally {
      setTriggeringMonitor(false);
    }
  };

  if (loading && !data) {
    return <div className="card">Loading backend operational state...</div>;
  }

  const incidentItems = data?.incidents?.items ?? [];
  const totalCount = incidentItems.length;
  const openCount = incidentItems.filter((i) => i.status === "open").length;
  const resolvedCount = incidentItems.filter((i) => i.status === "resolved").length;

  const bySeverity = {
    critical: incidentItems.filter((i) => i.severity === "critical").length,
    high: incidentItems.filter((i) => i.severity === "high").length,
    medium: incidentItems.filter((i) => i.severity === "medium").length,
    low: incidentItems.filter((i) => i.severity === "low").length,
  };

  const recentIncidents = incidentItems.slice(0, 6);

  return (
    <div>
      {data?.incidentsError && (
        <div className="alert alert-error" role="alert">
          <span>Backend incident endpoint unavailable: {data.incidentsError}</span>
        </div>
      )}
      {actionMessage && (
        <div className="alert alert-ok" role="status">
          <span>{actionMessage}</span>
        </div>
      )}
      {actionError && (
        <div className="alert alert-error" role="alert">
          <span>{actionError}</span>
        </div>
      )}

      <div className="card-header" style={{ marginBottom: 14 }}>
        <div className="subtext">
          Last synced: <span className="mono">{formatTimestamp(lastUpdatedAt)}</span>
          {lastUpdatedAt ? ` (${formatRelativeTime(lastUpdatedAt)})` : ""}
        </div>
        <div className="row-actions">
          <button className="btn" onClick={() => void refresh()} type="button">
            <RefreshIcon size={14} />
            <span>Refresh</span>
          </button>
          <button
            className="btn btn-primary"
            onClick={() => void handleRunMonitoring()}
            disabled={triggeringMonitor}
            type="button"
          >
            <PlayIcon size={14} />
            <span>{triggeringMonitor ? "Running Cycle..." : "Run Monitoring Cycle"}</span>
          </button>
        </div>
      </div>

      <section className="grid-metrics" aria-label="Incident and system summary">
        <div className="metric-card">
          <div className="metric-card-top">
            <div className="metric-label">Total Incidents</div>
            <span className="metric-icon" aria-hidden="true">
              <ActivityIcon size={16} />
            </span>
          </div>
          <div className="metric-value">
            {data?.incidents ? totalCount : "Unavailable"}
          </div>
          <div className="metric-sub">
            Storage: <span className="mono">{data?.incidents?.storage_mode ?? "Unavailable"}</span>
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <div className="metric-label">Active Incidents</div>
            <span className="metric-icon" aria-hidden="true">
              <AlertIcon size={16} />
            </span>
          </div>
          <div className="metric-value">
            {data?.incidents ? openCount : "Unavailable"}
          </div>
          <div className="metric-sub">Open incidents requiring attention</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <div className="metric-label">Resolved Incidents</div>
            <span className="metric-icon" aria-hidden="true">
              <CheckCircleIcon size={16} />
            </span>
          </div>
          <div className="metric-value">
            {data?.incidents ? resolvedCount : "Unavailable"}
          </div>
          <div className="metric-sub">Confirmed recovered by backend</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <div className="metric-label">Pending Approvals</div>
            <span className="metric-icon" aria-hidden="true">
              <ShieldIcon size={16} />
            </span>
          </div>
          <div className="metric-value">
            {data?.pendingApprovals ? data.pendingApprovals.count : "Unavailable"}
          </div>
          <div className="metric-sub">
            <Link to="/approvals">Open approval queue</Link>
          </div>
        </div>
      </section>

      <section className="grid-2col">
        <div className="card">
          <div className="card-header">
            <div className="card-title-row">
              <DatabaseIcon size={16} />
              <h2 className="card-title">Health and Monitoring</h2>
            </div>
            <StatusBadge value={data?.health?.status ?? "Unavailable"} />
          </div>
          <div className="kv-grid">
            <div className="kv-label">Backend Health</div>
            <div>
              {data?.health ? (
                <StatusBadge value={data.health.status} />
              ) : (
                <span className="muted">Unavailable ({data?.healthError})</span>
              )}
            </div>
            <div className="kv-label">Database Connectivity</div>
            <div>
              {data?.health ? (
                <StatusBadge value={data.health.database} />
              ) : (
                <span className="muted">Unavailable</span>
              )}
            </div>
            <div className="kv-label">Monitoring Loop</div>
            <div>
              {data?.monitoring ? (
                <span>
                  {data.monitoring.enabled ? "Enabled" : "Disabled"} |{" "}
                  {data.monitoring.running ? "Cycle Active" : "Idle"} (every{" "}
                  {data.monitoring.interval_seconds}s)
                </span>
              ) : (
                <span className="muted">Unavailable ({data?.monitoringError})</span>
              )}
            </div>
            <div className="kv-label">Last Monitoring Run</div>
            <div className="mono">
              {data?.monitoring?.last_run_at
                ? `${formatTimestamp(data.monitoring.last_run_at)} (${data.monitoring.last_run_status ?? "unknown"})`
                : "No cycles recorded yet"}
            </div>
            <div className="kv-label">Total Cycles</div>
            <div className="mono">{data?.monitoring?.total_cycles ?? "Unavailable"}</div>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title-row">
              <ServerIcon size={16} />
              <h2 className="card-title">Agent Integrations and Severity</h2>
            </div>
            <Link to="/status">Full status view</Link>
          </div>
          <div className="kv-grid" style={{ marginBottom: 14 }}>
            <div className="kv-label">Gemini Diagnosis</div>
            <div>
              {data?.aiStatus ? (
                <span>
                  <StatusBadge value={data.aiStatus.gemini.status} />{" "}
                  <span className="mono muted">{data.aiStatus.gemini.model ?? ""}</span>
                </span>
              ) : (
                <span className="muted">Unavailable</span>
              )}
            </div>
            <div className="kv-label">SIE Retrieval</div>
            <div>
              {data?.aiStatus ? (
                <StatusBadge
                  value={
                    data.aiStatus.sie.status === "unconfigured"
                      ? "Not configured"
                      : data.aiStatus.sie.status
                  }
                />
              ) : (
                <span className="muted">Unavailable</span>
              )}
            </div>
            <div className="kv-label">MCP Allowlisted Tools</div>
            <div className="mono">
              {data?.tools ? `${data.tools.count} registered tools` : "Unavailable"}
            </div>
            <div className="kv-label">Remediation Registry</div>
            <div className="mono">
              {data?.remediationActions
                ? `${data.remediationActions.count} allowlisted actions`
                : "Unavailable"}
            </div>
            <div className="kv-label">Audit Hash Chain</div>
            <div>
              {data?.auditVerify ? (
                <span>
                  <StatusBadge value={data.auditVerify.valid ? "valid" : "invalid"} />{" "}
                  <span className="mono muted">
                    ({data.auditVerify.verified_events}/{data.auditVerify.total_events} events)
                  </span>
                </span>
              ) : (
                <span className="muted">Unavailable</span>
              )}
            </div>
          </div>

          <div className="metric-label">Incidents by Severity</div>
          {data?.incidents && totalCount > 0 && (
            <div className="severity-bar" aria-label="Severity distribution bar">
              {bySeverity.critical > 0 && (
                <div
                  className="severity-seg-critical"
                  style={{ width: `${(bySeverity.critical / totalCount) * 100}%` }}
                />
              )}
              {bySeverity.high > 0 && (
                <div
                  className="severity-seg-high"
                  style={{ width: `${(bySeverity.high / totalCount) * 100}%` }}
                />
              )}
              {bySeverity.medium > 0 && (
                <div
                  className="severity-seg-medium"
                  style={{ width: `${(bySeverity.medium / totalCount) * 100}%` }}
                />
              )}
              {bySeverity.low > 0 && (
                <div
                  className="severity-seg-low"
                  style={{ width: `${(bySeverity.low / totalCount) * 100}%` }}
                />
              )}
            </div>
          )}
          <div className="row-actions" style={{ marginTop: 8 }}>
            <span className="badge badge-danger">critical: {data?.incidents ? bySeverity.critical : "Unavailable"}</span>
            <span className="badge badge-danger">high: {data?.incidents ? bySeverity.high : "Unavailable"}</span>
            <span className="badge badge-warn">medium: {data?.incidents ? bySeverity.medium : "Unavailable"}</span>
            <span className="badge badge-ok">low: {data?.incidents ? bySeverity.low : "Unavailable"}</span>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <div className="card-title-row">
            <AlertIcon size={16} />
            <h2 className="card-title">Recent Incidents</h2>
          </div>
          <Link to="/incidents">View all incidents</Link>
        </div>
        {recentIncidents.length === 0 ? (
          <div className="empty-state">No incidents recorded in backend storage.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Last Seen</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentIncidents.map((inc) => (
                  <tr key={inc.id}>
                    <td>
                      <Link to={`/incidents/${inc.id}`}>
                        <strong>{inc.title}</strong>
                      </Link>
                      <div className="mono muted">{inc.id}</div>
                    </td>
                    <td>
                      <StatusBadge value={inc.severity} />
                    </td>
                    <td>
                      <StatusBadge value={inc.status} />
                    </td>
                    <td className="mono">{inc.source}</td>
                    <td>
                      <div className="mono">{formatTimestamp(inc.last_seen_at)}</div>
                      <div className="subtext">{formatRelativeTime(inc.last_seen_at)}</div>
                    </td>
                    <td>
                      <Link to={`/incidents/${inc.id}`} className="btn btn-sm">
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
