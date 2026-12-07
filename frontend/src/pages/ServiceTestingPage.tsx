import { useCallback, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import {
  CloseIcon,
  EyeIcon,
  GlobeIcon,
  LockIcon,
  PlayIcon,
  RefreshIcon,
  ShieldIcon,
  XCircleIcon,
} from "../components/Icons";
import { StatusBadge, formatRelativeTime, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type {
  ServiceTargetRecord,
  ServiceTestRunRecord,
} from "../types/api";

interface ServiceTestingBundle {
  services: ServiceTargetRecord[];
  runs: ServiceTestRunRecord[];
}

async function fetchServiceTestingBundle(selectedServiceId?: string): Promise<ServiceTestingBundle> {
  const [svcRes, runsRes] = await Promise.all([
    apiClient.listServices(100),
    apiClient.listServiceRuns(selectedServiceId || undefined, 50),
  ]);
  return {
    services: svcRes.items,
    runs: runsRes.items,
  };
}

export function ServiceTestingPage() {
  const [selectedServiceFilter, setSelectedServiceFilter] = useState<string>("");
  const fetcher = useCallback(
    () => fetchServiceTestingBundle(selectedServiceFilter || undefined),
    [selectedServiceFilter],
  );
  const { data, loading, error, lastUpdatedAt, refresh } = usePolling(
    fetcher,
    getPollIntervalMs(),
  );

  // Registration form state
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [healthPath, setHealthPath] = useState("/health");
  const [authorizedBy, setAuthorizedBy] = useState("sre-operator");
  const [authorizationNote, setAuthorizationNote] = useState("");
  const [ownershipConfirmed, setOwnershipConfirmed] = useState(false);
  const [checkHealth, setCheckHealth] = useState(true);
  const [checkHttpStatus, setCheckHttpStatus] = useState(true);
  const [checkResponseTime, setCheckResponseTime] = useState(true);
  const [checkSsl, setCheckSsl] = useState(true);
  const [expectedStatusCode, setExpectedStatusCode] = useState(200);
  const [maxResponseTimeMs, setMaxResponseTimeMs] = useState(2000);
  const [sslExpiryWarningDays, setSslExpiryWarningDays] = useState(14);
  const [autoDiagnose, setAutoDiagnose] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [busyServiceId, setBusyServiceId] = useState<string | null>(null);
  const [inspectRun, setInspectRun] = useState<ServiceTestRunRecord | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; text: string } | null>(
    null,
  );

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setFeedback(null);

    if (!ownershipConfirmed) {
      setFeedback({
        kind: "error",
        text: "You must explicitly confirm ownership or written authorization before registering a target.",
      });
      return;
    }

    setSubmitting(true);
    try {
      const created = await apiClient.registerService({
        name: name.trim(),
        base_url: baseUrl.trim(),
        health_path: healthPath.trim() || "/",
        authorized_by: authorizedBy.trim() || "sre-operator",
        authorization_note: authorizationNote.trim(),
        ownership_confirmed: ownershipConfirmed,
        check_health: checkHealth,
        check_http_status: checkHttpStatus,
        check_response_time: checkResponseTime,
        check_ssl: checkSsl,
        expected_status_code: expectedStatusCode,
        max_response_time_ms: maxResponseTimeMs,
        ssl_expiry_warning_days: sslExpiryWarningDays,
        auto_diagnose_on_failure: autoDiagnose,
      });
      setFeedback({
        kind: "ok",
        text: `Registered '${created.name}' (${created.service_id}) with status 'pending_approval'. Authorize it in the Human Approval Queue before running checks.`,
      });
      setName("");
      setBaseUrl("");
      setAuthorizationNote("");
      setOwnershipConfirmed(false);
      await refresh();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Service registration failed",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunTest = async (svc: ServiceTargetRecord) => {
    if (busyServiceId) return;
    setBusyServiceId(svc.service_id);
    setFeedback(null);
    try {
      const run = await apiClient.runServiceTest(svc.service_id, "sre-operator");
      setFeedback({
        kind: run.overall_status === "passed" ? "ok" : "error",
        text:
          run.overall_status === "passed"
            ? `Safe checks passed for '${svc.name}' (HTTP ${run.http_status ?? "N/A"}, ${run.response_time_ms ?? "N/A"}ms).`
            : `Safe checks reported '${run.overall_status}' for '${svc.name}': ${run.failure_reason ?? "Check details below"}${run.incident_id ? ` | Incident: ${run.incident_id}` : ""}`,
      });
      await refresh();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Failed to run service check",
      });
    } finally {
      setBusyServiceId(null);
    }
  };

  const handleRevoke = async (svc: ServiceTargetRecord) => {
    if (busyServiceId) return;
    setBusyServiceId(svc.service_id);
    setFeedback(null);
    try {
      await apiClient.revokeService(svc.service_id);
      setFeedback({
        kind: "ok",
        text: `Revoked testing authorization for '${svc.name}'.`,
      });
      await refresh();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Failed to revoke service authorization",
      });
    } finally {
      setBusyServiceId(null);
    }
  };

  if (loading && !data) {
    return <div className="card">Loading Service Testing targets and history...</div>;
  }

  const services = data?.services ?? [];
  const runs = data?.runs ?? [];
  const serviceNameById = new Map(services.map((s) => [s.service_id, s.name]));

  return (
    <div>
      <div className="alert alert-info">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
          <LockIcon size={15} />
          <span>
            <strong>Authorization &amp; Safety Policy:</strong> Only non-destructive read-only HTTP
            health, status, latency, and SSL certificate checks are permitted. New targets require
            explicit approval in the{" "}
            <Link to="/approvals">Human Approval Queue</Link> before checks can run. SSRF and
            metadata IPs are blocked server-side.
          </span>
        </span>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <span>Unable to load Service Testing data: {error}</span>
        </div>
      )}

      {feedback && (
        <div
          className={`alert ${feedback.kind === "ok" ? "alert-ok" : "alert-error"}`}
          role="alert"
        >
          <span>{feedback.text}</span>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <div className="card-title-row">
            <ShieldIcon size={16} />
            <h2 className="card-title">Register Authorized Website or API Endpoint</h2>
          </div>
          <span className="subtext">
            Last synced: <span className="mono">{formatTimestamp(lastUpdatedAt)}</span>
          </span>
        </div>

        <form onSubmit={(e) => void handleRegister(e)}>
          <div className="grid-2col" style={{ marginBottom: 12 }}>
            <div>
              <label htmlFor="svc-name" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Service Name
              </label>
              <input
                id="svc-name"
                className="input"
                style={{ width: "100%" }}
                required
                placeholder="e.g. Public Status API"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>

            <div>
              <label htmlFor="svc-url" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Base URL (http:// or https:// origin only)
              </label>
              <input
                id="svc-url"
                className="input mono"
                style={{ width: "100%" }}
                required
                placeholder="https://api.example.com"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </div>

            <div>
              <label htmlFor="svc-path" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Health Path
              </label>
              <input
                id="svc-path"
                className="input mono"
                style={{ width: "100%" }}
                required
                value={healthPath}
                onChange={(e) => setHealthPath(e.target.value)}
              />
            </div>

            <div>
              <label htmlFor="svc-author" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Authorized By
              </label>
              <input
                id="svc-author"
                className="input"
                style={{ width: "100%" }}
                required
                value={authorizedBy}
                onChange={(e) => setAuthorizedBy(e.target.value)}
              />
            </div>
          </div>

          <div style={{ marginBottom: 12 }}>
            <label htmlFor="svc-note" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
              Written Authorization Note
            </label>
            <textarea
              id="svc-note"
              className="textarea"
              required
              placeholder="Document ownership or written authorization scope for audit records..."
              value={authorizationNote}
              onChange={(e) => setAuthorizationNote(e.target.value)}
            />
          </div>

          <div className="grid-3col" style={{ marginBottom: 12 }}>
            <div>
              <label htmlFor="svc-expected-status" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Expected HTTP Status
              </label>
              <input
                id="svc-expected-status"
                type="number"
                min={100}
                max={599}
                className="input mono"
                style={{ width: "100%" }}
                value={expectedStatusCode}
                onChange={(e) => setExpectedStatusCode(Number(e.target.value))}
              />
            </div>
            <div>
              <label htmlFor="svc-max-ms" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Max Response Time (ms)
              </label>
              <input
                id="svc-max-ms"
                type="number"
                min={50}
                max={30000}
                className="input mono"
                style={{ width: "100%" }}
                value={maxResponseTimeMs}
                onChange={(e) => setMaxResponseTimeMs(Number(e.target.value))}
              />
            </div>
            <div>
              <label htmlFor="svc-ssl-days" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                SSL Expiry Warning (days)
              </label>
              <input
                id="svc-ssl-days"
                type="number"
                min={1}
                max={365}
                className="input mono"
                style={{ width: "100%" }}
                value={sslExpiryWarningDays}
                onChange={(e) => setSslExpiryWarningDays(Number(e.target.value))}
              />
            </div>
          </div>

          <div className="filter-bar" style={{ marginBottom: 14 }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={checkHealth}
                onChange={(e) => setCheckHealth(e.target.checked)}
              />
              <span>Health Check</span>
            </label>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={checkHttpStatus}
                onChange={(e) => setCheckHttpStatus(e.target.checked)}
              />
              <span>HTTP Status</span>
            </label>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={checkResponseTime}
                onChange={(e) => setCheckResponseTime(e.target.checked)}
              />
              <span>Response Time</span>
            </label>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={checkSsl}
                onChange={(e) => setCheckSsl(e.target.checked)}
              />
              <span>SSL Certificate</span>
            </label>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={autoDiagnose}
                onChange={(e) => setAutoDiagnose(e.target.checked)}
              />
              <span>Auto-Diagnose Failures (Gemini + SIE)</span>
            </label>
          </div>

          <div className="card-header" style={{ marginBottom: 0 }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 500 }}>
              <input
                id="svc-ownership-confirm"
                type="checkbox"
                checked={ownershipConfirmed}
                onChange={(e) => setOwnershipConfirmed(e.target.checked)}
              />
              <span>I confirm I own or hold written authorization to test this target.</span>
            </label>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              <ShieldIcon size={14} />
              <span>{submitting ? "Registering..." : "Register Target for Approval"}</span>
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title-row">
            <GlobeIcon size={16} />
            <h2 className="card-title">Registered Service Targets ({services.length})</h2>
          </div>
          <button type="button" className="btn" onClick={() => void refresh()}>
            <RefreshIcon size={14} />
            <span>Refresh</span>
          </button>
        </div>

        {services.length === 0 ? (
          <div className="empty-state">
            No service targets registered yet. Register an authorized website or API above.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Endpoint</th>
                  <th>Authorization</th>
                  <th>Last Test Status</th>
                  <th>Last Tested</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {services.map((svc) => {
                  const isApproved = svc.authorization_status === "approved";
                  const isBusy = busyServiceId === svc.service_id;
                  return (
                    <tr key={svc.service_id}>
                      <td>
                        <strong>{svc.name}</strong>
                        <div className="subtext mono">{svc.authorized_by}</div>
                      </td>
                      <td className="mono">
                        {svc.base_url}
                        {svc.health_path}
                      </td>
                      <td>
                        <StatusBadge value={svc.authorization_status} />
                        {svc.authorization_status === "pending_approval" && (
                          <div className="subtext" style={{ marginTop: 4 }}>
                            <Link to="/approvals">Review in Approval Queue</Link>
                          </div>
                        )}
                      </td>
                      <td>
                        {svc.last_test_status ? (
                          <StatusBadge value={svc.last_test_status} />
                        ) : (
                          <span className="muted">Not run</span>
                        )}
                      </td>
                      <td>
                        <div className="mono">{formatTimestamp(svc.last_tested_at)}</div>
                        {svc.last_tested_at && (
                          <div className="subtext">{formatRelativeTime(svc.last_tested_at)}</div>
                        )}
                      </td>
                      <td>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={!isApproved || isBusy}
                            onClick={() => void handleRunTest(svc)}
                          >
                            <PlayIcon size={13} />
                            <span>{isBusy ? "Running..." : "Run Safe Checks"}</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              setSelectedServiceFilter((prev) =>
                                prev === svc.service_id ? "" : svc.service_id,
                              )
                            }
                          >
                            <span>
                              {selectedServiceFilter === svc.service_id ? "Show All" : "History"}
                            </span>
                          </button>
                          {svc.authorization_status !== "revoked" && (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={isBusy}
                              onClick={() => void handleRevoke(svc)}
                            >
                              <XCircleIcon size={13} />
                              <span>Revoke</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title-row">
            <EyeIcon size={16} />
            <h2 className="card-title">
              Test Execution History ({runs.length})
              {selectedServiceFilter
                ? ` for ${serviceNameById.get(selectedServiceFilter) ?? selectedServiceFilter}`
                : ""}
            </h2>
          </div>
          {selectedServiceFilter && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setSelectedServiceFilter("")}
            >
              Show All Services
            </button>
          )}
        </div>

        {runs.length === 0 ? (
          <div className="empty-state">No safe service checks executed yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Started</th>
                  <th>Service</th>
                  <th>Status</th>
                  <th>HTTP</th>
                  <th>Latency</th>
                  <th>SSL</th>
                  <th>Failure / Incident</th>
                  <th>Checks</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.test_run_id}>
                    <td>
                      <div className="mono">{formatTimestamp(run.started_at)}</div>
                      <div className="subtext">{formatRelativeTime(run.started_at)}</div>
                    </td>
                    <td>
                      <strong>{serviceNameById.get(run.service_id) ?? run.service_id}</strong>
                      <div className="subtext mono">{run.triggered_by}</div>
                    </td>
                    <td><StatusBadge value={run.overall_status} /></td>
                    <td className="mono">{run.http_status ?? "N/A"}</td>
                    <td className="mono">
                      {run.response_time_ms !== null && run.response_time_ms !== undefined
                        ? `${run.response_time_ms}ms`
                        : "N/A"}
                    </td>
                    <td className="mono">
                      {run.ssl_valid === null || run.ssl_valid === undefined
                        ? "N/A"
                        : run.ssl_valid
                          ? `valid (${run.ssl_days_remaining ?? "?"}d)`
                          : "invalid"}
                    </td>
                    <td>
                      {run.failure_reason && <div>{run.failure_reason}</div>}
                      {run.incident_id ? (
                        <div className="mono">
                          <Link to={`/incidents/${run.incident_id}`}>
                            Incident {run.incident_id.slice(0, 8)}...
                          </Link>
                          {run.diagnosis_id && (
                            <span className="subtext"> | Diagnosis ready</span>
                          )}
                        </div>
                      ) : (
                        <span className="muted">None</span>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setInspectRun(run)}
                      >
                        <EyeIcon size={13} />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {inspectRun && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Service test run details">
          <div className="modal-panel">
            <div className="card-header">
              <div className="card-title-row">
                <GlobeIcon size={16} />
                <h3 className="card-title">Service Test Run Detail</h3>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setInspectRun(null)}>
                <CloseIcon size={14} />
                <span>Close</span>
              </button>
            </div>
            <div className="kv-grid" style={{ marginBottom: 12 }}>
              <div className="kv-label">Test Run ID</div>
              <div className="mono">{inspectRun.test_run_id}</div>
              <div className="kv-label">Overall Status</div>
              <div><StatusBadge value={inspectRun.overall_status} /></div>
              <div className="kv-label">Started At</div>
              <div className="mono">{formatTimestamp(inspectRun.started_at)}</div>
              <div className="kv-label">Completed At</div>
              <div className="mono">{formatTimestamp(inspectRun.completed_at)}</div>
              {inspectRun.incident_id && (
                <>
                  <div className="kv-label">Linked Incident</div>
                  <div className="mono">
                    <Link to={`/incidents/${inspectRun.incident_id}`} onClick={() => setInspectRun(null)}>
                      {inspectRun.incident_id}
                    </Link>
                  </div>
                </>
              )}
              {inspectRun.diagnosis_id && (
                <>
                  <div className="kv-label">Diagnosis ID</div>
                  <div className="mono">{inspectRun.diagnosis_id}</div>
                </>
              )}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Check</th>
                    <th>Status</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {inspectRun.checks.map((chk) => (
                    <tr key={chk.check_name}>
                      <td className="mono">{chk.check_name}</td>
                      <td><StatusBadge value={chk.status} /></td>
                      <td>{chk.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
