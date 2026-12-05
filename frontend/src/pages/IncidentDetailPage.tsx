import { useCallback, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import { StatusBadge, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type {
  AuditEventRecord,
  AuditVerificationResult,
  DiagnosisRecord,
  EvidenceRecord,
  IncidentRecord,
  InvestigationRecord,
  RemediationActionDefinition,
  RemediationRecord,
  ToolExecutionRecord,
} from "../types/api";

type DetailTab =
  | "overview"
  | "evidence"
  | "diagnosis"
  | "investigation"
  | "remediation"
  | "audit";

interface IncidentDetailBundle {
  incident: IncidentRecord;
  evidence: EvidenceRecord[];
  diagnosis: DiagnosisRecord | null;
  diagnosisHistory: DiagnosisRecord[];
  investigation: InvestigationRecord | null;
  executions: ToolExecutionRecord[];
  remediations: RemediationRecord[];
  remediationActions: RemediationActionDefinition[];
  auditEvents: AuditEventRecord[];
  auditVerify: AuditVerificationResult | null;
}

async function fetchIncidentDetail(incidentId: string): Promise<IncidentDetailBundle> {
  const incident = await apiClient.getIncident(incidentId);
  const [
    evRes,
    diagRes,
    diagHistRes,
    invRes,
    execRes,
    remRes,
    remActionsRes,
    auditRes,
    auditVerifyRes,
  ] = await Promise.allSettled([
    apiClient.getIncidentEvidence(incidentId),
    apiClient.getLatestDiagnosis(incidentId),
    apiClient.getDiagnosisHistory(incidentId),
    apiClient.getLatestInvestigation(incidentId),
    apiClient.getInvestigationExecutions(incidentId),
    apiClient.getRemediationHistory(incidentId),
    apiClient.listRemediationActions(),
    apiClient.listAuditEvents({ incidentId, limit: 100 }),
    apiClient.verifyAuditChain(),
  ]);

  return {
    incident,
    evidence: evRes.status === "fulfilled" ? evRes.value.items : [],
    diagnosis: diagRes.status === "fulfilled" ? diagRes.value : null,
    diagnosisHistory: diagHistRes.status === "fulfilled" ? diagHistRes.value.items : [],
    investigation: invRes.status === "fulfilled" ? invRes.value : null,
    executions: execRes.status === "fulfilled" ? execRes.value.items : [],
    remediations: remRes.status === "fulfilled" ? remRes.value.items : [],
    remediationActions:
      remActionsRes.status === "fulfilled" ? remActionsRes.value.actions : [],
    auditEvents: auditRes.status === "fulfilled" ? auditRes.value.items : [],
    auditVerify: auditVerifyRes.status === "fulfilled" ? auditVerifyRes.value : null,
  };
}

export function IncidentDetailPage() {
  const { incidentId = "" } = useParams<{ incidentId: string }>();
  const [activeTab, setActiveTab] = useState<DetailTab>("overview");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [selectedRemAction, setSelectedRemAction] = useState<string>("");
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; text: string } | null>(
    null,
  );

  const fetcher = useCallback(() => fetchIncidentDetail(incidentId), [incidentId]);
  const { data, loading, error, refresh } = usePolling(fetcher, getPollIntervalMs());

  const runAction = async (label: string, fn: () => Promise<void>) => {
    setBusyAction(label);
    setFeedback(null);
    try {
      await fn();
      await refresh();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : `${label} failed`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !data) {
    return <div className="card">Loading incident detail...</div>;
  }

  if (error || !data) {
    return (
      <div className="card">
        <div className="alert alert-error" role="alert">
          Unable to load incident {incidentId}: {error ?? "Unknown error"}
        </div>
        <Link to="/incidents" className="btn">
          Back to Incidents
        </Link>
      </div>
    );
  }

  const { incident, evidence, diagnosis, investigation, executions, remediations, auditEvents } =
    data;

  return (
    <div>
      <div className="card">
        <div className="card-header">
          <div>
            <div className="muted" style={{ marginBottom: 4 }}>
              <Link to="/incidents">Incidents</Link> / <span className="mono">{incident.id}</span>
            </div>
            <h2 className="card-title" style={{ fontSize: 17 }}>
              {incident.title}
            </h2>
          </div>
          <div className="row-actions">
            <StatusBadge value={incident.severity} />
            <StatusBadge value={incident.status} />
            <button className="btn" onClick={() => void refresh()} type="button">
              Refresh
            </button>
          </div>
        </div>
        <p style={{ margin: 0, color: "var(--text-secondary)" }}>{incident.description}</p>
      </div>

      {feedback && (
        <div
          className={`alert ${feedback.kind === "ok" ? "alert-ok" : "alert-error"}`}
          role="alert"
        >
          {feedback.text}
        </div>
      )}

      <div className="tabs" role="tablist" aria-label="Incident sections">
        {(
          [
            ["overview", "Overview"],
            ["evidence", `Evidence (${evidence.length})`],
            ["diagnosis", "Diagnosis"],
            ["investigation", `Investigation (${executions.length})`],
            ["remediation", `Remediation (${remediations.length})`],
            ["audit", `Audit (${auditEvents.length})`],
          ] as [DetailTab, string][]
        ).map(([tabKey, label]) => (
          <button
            key={tabKey}
            type="button"
            role="tab"
            aria-selected={activeTab === tabKey}
            className={`tab-btn${activeTab === tabKey ? " active" : ""}`}
            onClick={() => setActiveTab(tabKey)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === "overview" && (
        <div className="card">
          <h3 className="card-title" style={{ marginBottom: 12 }}>
            Incident Metadata and Timeline
          </h3>
          <div className="kv-grid">
            <div className="kv-label">Incident ID</div>
            <div className="mono">{incident.id}</div>
            <div className="kv-label">Fingerprint</div>
            <div className="mono">{incident.fingerprint}</div>
            <div className="kv-label">Status</div>
            <div><StatusBadge value={incident.status} /></div>
            <div className="kv-label">Severity</div>
            <div><StatusBadge value={incident.severity} /></div>
            <div className="kv-label">Source</div>
            <div className="mono">{incident.source}</div>
            <div className="kv-label">Storage Backend</div>
            <div className="mono">{incident.storage}</div>
            <div className="kv-label">First Detected</div>
            <div className="mono">{formatTimestamp(incident.first_seen_at)}</div>
            <div className="kv-label">Last Seen</div>
            <div className="mono">{formatTimestamp(incident.last_seen_at)}</div>
            <div className="kv-label">Resolved At</div>
            <div className="mono">{formatTimestamp(incident.resolved_at)}</div>
            <div className="kv-label">Updated At</div>
            <div className="mono">{formatTimestamp(incident.updated_at)}</div>
          </div>
        </div>
      )}

      {activeTab === "evidence" && (
        <div className="card">
          <h3 className="card-title" style={{ marginBottom: 12 }}>
            Collected Evidence ({evidence.length})
          </h3>
          {evidence.length === 0 ? (
            <div className="empty-state">No evidence items recorded for this incident.</div>
          ) : (
            evidence.map((ev) => (
              <div key={ev.id} className="card" style={{ backgroundColor: "var(--bg-subtle)" }}>
                <div className="card-header">
                  <div>
                    <strong>{ev.evidence_type}</strong>{" "}
                    <span className="mono muted">({ev.source})</span>
                  </div>
                  <span className="mono muted">{formatTimestamp(ev.collected_at)}</span>
                </div>
                <div className="mono muted" style={{ marginBottom: 6 }}>
                  Evidence ID: {ev.id}
                </div>
                <pre className="code-block">{JSON.stringify(ev.content, null, 2)}</pre>
              </div>
            ))
          )}
        </div>
      )}

      {activeTab === "diagnosis" && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Evidence-Grounded Diagnosis</h3>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyAction !== null || evidence.length === 0}
              onClick={() =>
                void runAction("diagnosis", async () => {
                  const rec = await apiClient.createDiagnosis(incident.id);
                  setFeedback({
                    kind: "ok",
                    text: `Generated diagnosis ${rec.diagnosis_id} (${rec.confidence} confidence).`,
                  });
                })
              }
            >
              {busyAction === "diagnosis" ? "Generating..." : "Run Diagnosis"}
            </button>
          </div>

          {!diagnosis ? (
            <div className="empty-state">
              No validated diagnosis stored yet. Use "Run Diagnosis" when evidence is present.
            </div>
          ) : (
            <div>
              <div className="kv-grid" style={{ marginBottom: 14 }}>
                <div className="kv-label">Diagnosis ID</div>
                <div className="mono">{diagnosis.diagnosis_id}</div>
                <div className="kv-label">Confidence</div>
                <div>
                  <StatusBadge value={diagnosis.confidence} />{" "}
                  <span className="muted">{diagnosis.confidence_interpretation}</span>
                </div>
                <div className="kv-label">Model</div>
                <div className="mono">
                  {diagnosis.model_provider} / {diagnosis.model_name} (SIE: {diagnosis.sie_status})
                </div>
                <div className="kv-label">Validation</div>
                <div><StatusBadge value={diagnosis.validation_status} /></div>
              </div>

              <div className="card" style={{ backgroundColor: "var(--bg-subtle)" }}>
                <strong>Summary</strong>
                <p style={{ margin: "6px 0 10px 0" }}>{diagnosis.summary}</p>
                <strong>Most Likely Cause (Hypothesis)</strong>
                <p style={{ margin: "6px 0 10px 0" }}>{diagnosis.most_likely_cause}</p>
                <strong>Explicit Uncertainty</strong>
                <p style={{ margin: "6px 0 0 0" }}>{diagnosis.uncertainty}</p>
              </div>

              <div className="grid-2col">
                <div className="card">
                  <h4 className="card-title" style={{ marginBottom: 8 }}>
                    Supporting Evidence ({diagnosis.supporting_evidence.length})
                  </h4>
                  {diagnosis.supporting_evidence.length === 0 ? (
                    <div className="muted">None cited</div>
                  ) : (
                    <ul>
                      {diagnosis.supporting_evidence.map((ref) => (
                        <li key={ref.evidence_id}>
                          <span className="mono">{ref.evidence_id}</span> ({ref.source}):{" "}
                          {ref.relevance_explanation}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="card">
                  <h4 className="card-title" style={{ marginBottom: 8 }}>
                    Contradicting Evidence ({diagnosis.contradicting_evidence.length})
                  </h4>
                  {diagnosis.contradicting_evidence.length === 0 ? (
                    <div className="muted">No contradicting evidence noted</div>
                  ) : (
                    <ul>
                      {diagnosis.contradicting_evidence.map((ref) => (
                        <li key={ref.evidence_id}>
                          <span className="mono">{ref.evidence_id}</span> ({ref.source}):{" "}
                          {ref.relevance_explanation}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="grid-2col">
                <div className="card">
                  <h4 className="card-title" style={{ marginBottom: 8 }}>
                    Alternative Causes
                  </h4>
                  {diagnosis.alternative_causes.length === 0 ? (
                    <div className="muted">None listed</div>
                  ) : (
                    <ul>
                      {diagnosis.alternative_causes.map((cause, idx) => (
                        <li key={idx}>{cause}</li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="card">
                  <h4 className="card-title" style={{ marginBottom: 8 }}>
                    Recommended Investigation Steps
                  </h4>
                  {diagnosis.recommended_investigation_steps.length === 0 ? (
                    <div className="muted">None listed</div>
                  ) : (
                    <ul>
                      {diagnosis.recommended_investigation_steps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === "investigation" && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">MCP Investigation and Tool Calls</h3>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyAction !== null || !diagnosis}
              onClick={() =>
                void runAction("investigation", async () => {
                  const rec = await apiClient.runInvestigation(incident.id);
                  setFeedback({
                    kind: "ok",
                    text: `Investigation ${rec.investigation_id} finished (${rec.status}).`,
                  });
                })
              }
            >
              {busyAction === "investigation" ? "Running Tools..." : "Run Investigation"}
            </button>
          </div>

          {investigation && (
            <div className="kv-grid" style={{ marginBottom: 14 }}>
              <div className="kv-label">Investigation ID</div>
              <div className="mono">{investigation.investigation_id}</div>
              <div className="kv-label">Session Status</div>
              <div><StatusBadge value={investigation.status} /></div>
              <div className="kv-label">Iterations Used</div>
              <div className="mono">{investigation.iterations_used}</div>
              <div className="kv-label">Summary</div>
              <div>{investigation.final_summary ?? "N/A"}</div>
            </div>
          )}

          {executions.length === 0 ? (
            <div className="empty-state">No MCP tool executions recorded for this incident.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Tool Name</th>
                    <th>Status</th>
                    <th>Timestamp</th>
                    <th>Result / Error</th>
                  </tr>
                </thead>
                <tbody>
                  {executions.map((ex) => (
                    <tr key={ex.execution_id}>
                      <td className="mono">{ex.tool_name}</td>
                      <td><StatusBadge value={ex.execution_status} /></td>
                      <td className="mono">{formatTimestamp(ex.started_at)}</td>
                      <td>
                        {ex.error_message ? (
                          <span className="muted">{ex.error_message}</span>
                        ) : (
                          <pre className="code-block">
                            {JSON.stringify(ex.result_summary ?? {}, null, 2)}
                          </pre>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {activeTab === "remediation" && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Controlled Remediation and Recovery Verification</h3>
            <div className="row-actions">
              <select
                aria-label="Select remediation action"
                className="select"
                value={selectedRemAction}
                onChange={(e) => setSelectedRemAction(e.target.value)}
              >
                <option value="">Auto-plan from diagnosis</option>
                {data.remediationActions.map((act) => (
                  <option key={act.action_id} value={act.action_id}>
                    {act.action_id} ({act.risk_level})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyAction !== null || !diagnosis || incident.status === "resolved"}
                onClick={() =>
                  void runAction("propose", async () => {
                    const rec = await apiClient.proposeRemediation(incident.id, {
                      action_id: selectedRemAction || undefined,
                    });
                    setFeedback({
                      kind: "ok",
                      text: `Created remediation ${rec.remediation_id} (${rec.status}).`,
                    });
                  })
                }
              >
                {busyAction === "propose" ? "Proposing..." : "Propose Remediation"}
              </button>
            </div>
          </div>

          {remediations.length === 0 ? (
            <div className="empty-state">No remediation proposals recorded for this incident.</div>
          ) : (
            remediations.map((rem) => (
              <div key={rem.remediation_id} className="card" style={{ backgroundColor: "var(--bg-subtle)" }}>
                <div className="card-header">
                  <div>
                    <strong>{rem.proposal.action_name}</strong>{" "}
                    <span className="mono muted">({rem.action_id})</span>
                  </div>
                  <div className="row-actions">
                    <StatusBadge value={rem.proposal.risk_level} />
                    <StatusBadge value={rem.status} />
                    {rem.recovery_status && <StatusBadge value={rem.recovery_status} />}
                  </div>
                </div>

                <div className="kv-grid" style={{ marginBottom: 10 }}>
                  <div className="kv-label">Remediation ID</div>
                  <div className="mono">{rem.remediation_id}</div>
                  <div className="kv-label">Target Service</div>
                  <div className="mono">{rem.proposal.target_service}</div>
                  <div className="kv-label">Expected Outcome</div>
                  <div>{rem.proposal.expected_outcome}</div>
                  <div className="kv-label">Reason</div>
                  <div>{rem.proposal.reason}</div>
                  <div className="kv-label">Approval Reference</div>
                  <div>
                    {rem.approval_id ? (
                      <span>
                        <span className="mono">{rem.approval_id}</span>{" "}
                        {rem.status === "awaiting_approval" && (
                          <Link to="/approvals">(Review in Approvals Console)</Link>
                        )}
                      </span>
                    ) : (
                      "Not required (read-only)"
                    )}
                  </div>
                  <div className="kv-label">Execution Status</div>
                  <div><StatusBadge value={rem.execution_status} /></div>
                </div>

                <div className="row-actions" style={{ marginBottom: 10 }}>
                  {rem.execution_status === "not_started" &&
                    rem.status !== "awaiting_approval" &&
                    rem.status !== "rejected" && (
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runAction(`exec-${rem.remediation_id}`, async () => {
                            const updated = await apiClient.executeRemediation(
                              rem.remediation_id,
                            );
                            setFeedback({
                              kind: "ok",
                              text: `Remediation executed (${updated.execution_status}); verification: ${updated.recovery_status ?? "none"}.`,
                            });
                          })
                        }
                      >
                        Execute Authorized Remediation
                      </button>
                    )}

                  {rem.execution_status !== "not_started" &&
                    rem.execution_status !== "rejected" && (
                      <button
                        type="button"
                        className="btn"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runAction(`verify-${rem.remediation_id}`, async () => {
                            const verified = await apiClient.verifyRemediation(
                              rem.remediation_id,
                            );
                            setFeedback({
                              kind: "ok",
                              text: `Verification completed: ${verified.recovery_status}`,
                            });
                          })
                        }
                      >
                        Run Independent Verification
                      </button>
                    )}
                </div>

                {rem.verification_result && (
                  <div className="card" style={{ marginBottom: 0 }}>
                    <div className="card-header">
                      <strong>Independent Recovery Checks</strong>
                      <span className="mono muted">
                        Verified at {formatTimestamp(rem.verification_result.verification_timestamp)}
                      </span>
                    </div>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Check</th>
                            <th>Result</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rem.verification_result.verification_checks_performed.map((chk) => (
                            <tr key={chk.check_name}>
                              <td className="mono">{chk.check_name}</td>
                              <td>
                                <StatusBadge value={chk.passed ? "healthy" : "failed"} />
                              </td>
                              <td>{chk.detail}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {rem.verification_result.remaining_errors.length > 0 && (
                      <div className="alert alert-warn" style={{ marginTop: 10, marginBottom: 0 }}>
                        Remaining errors: {rem.verification_result.remaining_errors.join(" | ")}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {activeTab === "audit" && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Incident Audit Trail</h3>
            {data.auditVerify && (
              <div className="row-actions">
                <span>Ledger Integrity:</span>
                <StatusBadge value={data.auditVerify.valid ? "valid" : "invalid"} />
                <span className="mono muted">
                  ({data.auditVerify.verified_events}/{data.auditVerify.total_events})
                </span>
              </div>
            )}
          </div>
          {auditEvents.length === 0 ? (
            <div className="empty-state">No audit events recorded for this incident.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Event Type</th>
                    <th>Actor</th>
                    <th>Decision</th>
                    <th>Summary</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {auditEvents.map((ev) => (
                    <tr key={ev.event_id}>
                      <td className="mono">{ev.sequence_id}</td>
                      <td className="mono">{ev.event_type}</td>
                      <td className="mono">{ev.actor}</td>
                      <td><StatusBadge value={ev.decision} /></td>
                      <td>{ev.action_summary}</td>
                      <td className="mono">{formatTimestamp(ev.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
