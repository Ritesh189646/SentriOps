import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import {
  CheckCircleIcon,
  ClockIcon,
  CloseIcon,
  EyeIcon,
  RefreshIcon,
  ShieldIcon,
  XCircleIcon,
} from "../components/Icons";
import { StatusBadge, formatRelativeTime, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type { ApprovalRecord, RemediationRecord } from "../types/api";

interface ApprovalsBundle {
  pending: ApprovalRecord[];
  history: ApprovalRecord[];
  remediationByApprovalId: Record<string, RemediationRecord>;
}

async function fetchApprovalsBundle(): Promise<ApprovalsBundle> {
  const [pendingRes, allRes] = await Promise.all([
    apiClient.listPendingApprovals(),
    apiClient.listApprovals({ limit: 50 }),
  ]);

  const incidentIds = Array.from(
    new Set(
      pendingRes.items
        .map((item) => item.incident_id)
        .filter((id): id is string => Boolean(id)),
    ),
  );
  const remediationResults = await Promise.allSettled(
    incidentIds.map((id) => apiClient.getRemediationHistory(id)),
  );

  const remediationByApprovalId: Record<string, RemediationRecord> = {};
  for (const res of remediationResults) {
    if (res.status === "fulfilled") {
      for (const rem of res.value.items) {
        if (rem.approval_id) {
          remediationByApprovalId[rem.approval_id] = rem;
        }
      }
    }
  }

  return {
    pending: pendingRes.items,
    history: allRes.items,
    remediationByApprovalId,
  };
}

function isExpired(iso: string): boolean {
  const t = new Date(iso).getTime();
  return !Number.isNaN(t) && Date.now() >= t;
}

export function ApprovalsPage() {
  const fetcher = useCallback(() => fetchApprovalsBundle(), []);
  const { data, loading, error, lastUpdatedAt, refresh } = usePolling(
    fetcher,
    getPollIntervalMs(),
  );

  const [detailTarget, setDetailTarget] = useState<ApprovalRecord | null>(null);
  const [confirmMode, setConfirmMode] = useState<"approve" | "reject" | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<ApprovalRecord | null>(null);
  const [approverId, setApproverId] = useState("sre-operator");
  const [rejectReason, setRejectReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; text: string } | null>(
    null,
  );

  const openConfirm = (mode: "approve" | "reject", record: ApprovalRecord) => {
    setFeedback(null);
    setConfirmMode(mode);
    setConfirmTarget(record);
    setRejectReason("");
  };

  const closeConfirm = () => {
    if (submitting) return;
    setConfirmMode(null);
    setConfirmTarget(null);
  };

  const handleConfirmSubmit = async () => {
    if (!confirmTarget || !confirmMode || submitting) return;
    if (isExpired(confirmTarget.expires_at)) {
      setFeedback({
        kind: "error",
        text: `Approval ${confirmTarget.approval_id} has expired and cannot be decided.`,
      });
      closeConfirm();
      await refresh();
      return;
    }
    if (confirmMode === "reject" && !rejectReason.trim()) {
      setFeedback({ kind: "error", text: "A rejection reason is required." });
      return;
    }

    setSubmitting(true);
    setFeedback(null);
    try {
      const updated =
        confirmMode === "approve"
          ? await apiClient.approveAction(
              confirmTarget.approval_id,
              approverId.trim() || "sre-operator",
            )
          : await apiClient.rejectAction(
              confirmTarget.approval_id,
              approverId.trim() || "sre-operator",
              rejectReason.trim(),
            );

      setFeedback({
        kind: "ok",
        text:
          updated.approval_status === "approved"
            ? `Approval ${updated.approval_id} recorded as 'approved'. Proceed to Incident Remediation tab to execute.`
            : `Approval ${updated.approval_id} updated to status '${updated.approval_status}'.`,
      });
      setConfirmMode(null);
      setConfirmTarget(null);
      await refresh();
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : "Approval action failed",
      });
      await refresh();
    } finally {
      setSubmitting(false);
    }
  };

  if (loading && !data) {
    return <div className="card">Loading approval queue...</div>;
  }

  const pending = data?.pending ?? [];
  const history = data?.history ?? [];
  const remMap = data?.remediationByApprovalId ?? {};

  return (
    <div>
      {error && (
        <div className="alert alert-error" role="alert">
          <span>Unable to load approval queue: {error}</span>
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
          <div>
            <div className="card-title-row">
              <ShieldIcon size={16} />
              <h2 className="card-title">Pending Human Approvals ({pending.length})</h2>
            </div>
            <div className="subtext">
              Last synced: <span className="mono">{formatTimestamp(lastUpdatedAt)}</span>
            </div>
          </div>
          <button className="btn" onClick={() => void refresh()} type="button">
            <RefreshIcon size={14} />
            <span>Refresh</span>
          </button>
        </div>

        {pending.length === 0 ? (
          <div className="empty-state">No pending approval requests awaiting decision.</div>
        ) : (
          pending.map((item) => {
            const linkedRem = remMap[item.approval_id];
            const expired = isExpired(item.expires_at);
            return (
              <div
                key={item.approval_id}
                className="card"
                style={{ backgroundColor: "var(--bg-subtle)" }}
              >
                <div className="card-header">
                  <div>
                    <strong className="mono">{item.requested_tool}</strong>{" "}
                    <span className="muted">| Approval {item.approval_id}</span>
                  </div>
                  <div className="row-actions">
                    <StatusBadge value={item.risk_level} />
                    <StatusBadge value={expired ? "expired" : item.approval_status} />
                  </div>
                </div>

                <div className="kv-grid" style={{ marginBottom: 12 }}>
                  <div className="kv-label">Target Reference</div>
                  <div className="mono">
                    {item.incident_id ? (
                      <Link to={`/incidents/${item.incident_id}`}>{item.incident_id}</Link>
                    ) : (
                      <Link to="/service-testing">Service Testing Target</Link>
                    )}
                  </div>
                  <div className="kv-label">Requested Action</div>
                  <div>{item.action_description}</div>
                  {linkedRem && (
                    <>
                      <div className="kv-label">Reason</div>
                      <div>{linkedRem.proposal.reason}</div>
                      <div className="kv-label">Expected Outcome</div>
                      <div>{linkedRem.proposal.expected_outcome}</div>
                    </>
                  )}
                  <div className="kv-label">Requested Time</div>
                  <div className="mono">
                    {formatTimestamp(item.requested_at)} ({formatRelativeTime(item.requested_at)})
                  </div>
                  <div className="kv-label">Expiration Time</div>
                  <div className="mono" style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <ClockIcon size={13} />
                    <span>{formatTimestamp(item.expires_at)}</span>
                    {expired && <span className="badge badge-danger">Expired</span>}
                  </div>
                  <div className="kv-label">Validated Arguments</div>
                  <div>
                    <pre className="code-block">
                      {JSON.stringify(item.validated_arguments, null, 2)}
                    </pre>
                  </div>
                </div>

                <div className="row-actions">
                  <button
                    type="button"
                    className="btn btn-success"
                    disabled={expired || submitting}
                    onClick={() => openConfirm("approve", item)}
                  >
                    <CheckCircleIcon size={14} />
                    <span>Approve</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={expired || submitting}
                    onClick={() => openConfirm("reject", item)}
                  >
                    <XCircleIcon size={14} />
                    <span>Reject</span>
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setDetailTarget(item)}
                  >
                    <EyeIcon size={14} />
                    <span>View Details</span>
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title-row">
            <ClockIcon size={16} />
            <h2 className="card-title">Recent Approval Decisions ({history.length})</h2>
          </div>
        </div>
        {history.length === 0 ? (
          <div className="empty-state">No approval records found.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Action / Tool</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Approver</th>
                  <th>Incident</th>
                  <th>Requested Time</th>
                  <th>Decision Time</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.approval_id}>
                    <td>
                      <div className="mono"><strong>{item.requested_tool}</strong></div>
                      <div className="subtext mono" title={item.approval_id}>
                        {item.approval_id.slice(0, 8)}...
                      </div>
                    </td>
                    <td><StatusBadge value={item.risk_level} /></td>
                    <td><StatusBadge value={item.approval_status} /></td>
                    <td className="mono">{item.approver_id ?? "Pending"}</td>
                    <td className="mono">
                      {item.incident_id ? (
                        <Link to={`/incidents/${item.incident_id}`} title={item.incident_id}>
                          {item.incident_id.slice(0, 8)}...
                        </Link>
                      ) : (
                        <Link to="/service-testing">Service Target</Link>
                      )}
                    </td>
                    <td>
                      <div className="mono">{formatTimestamp(item.requested_at)}</div>
                      <div className="subtext">{formatRelativeTime(item.requested_at)}</div>
                    </td>
                    <td>
                      <div className="mono">{formatTimestamp(item.decision_at)}</div>
                      {item.decision_at && (
                        <div className="subtext">{formatRelativeTime(item.decision_at)}</div>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setDetailTarget(item)}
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

      {confirmTarget && confirmMode && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Confirm approval decision">
          <div className="modal-panel">
            <div className="card-header">
              <h3 className="card-title">
                {confirmMode === "approve"
                  ? "Confirm Action Authorization"
                  : "Confirm Action Rejection"}
              </h3>
              <button
                type="button"
                className="btn btn-sm"
                disabled={submitting}
                onClick={closeConfirm}
                aria-label="Close confirmation"
              >
                <CloseIcon size={14} />
              </button>
            </div>
            <div className="alert alert-warn">
              <span>
                Risk level: <strong>{confirmTarget.risk_level}</strong>. Authorizing this action
                permits server-side execution of{" "}
                <code className="mono">{confirmTarget.requested_tool}</code> strictly with the
                exact arguments shown below.
              </span>
            </div>
            <div className="kv-grid" style={{ marginBottom: 12 }}>
              <div className="kv-label">Approval ID</div>
              <div className="mono">{confirmTarget.approval_id}</div>
              <div className="kv-label">Arguments Hash</div>
              <div className="mono">{confirmTarget.arguments_hash}</div>
            </div>
            <pre className="code-block" style={{ marginBottom: 12 }}>
              {JSON.stringify(confirmTarget.validated_arguments, null, 2)}
            </pre>

            <div style={{ marginBottom: 10 }}>
              <label htmlFor="approver-input" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                Operator ID
              </label>
              <input
                id="approver-input"
                className="input"
                value={approverId}
                onChange={(e) => setApproverId(e.target.value)}
              />
            </div>

            {confirmMode === "reject" && (
              <div style={{ marginBottom: 12 }}>
                <label htmlFor="reject-reason-input" className="kv-label" style={{ display: "block", marginBottom: 4 }}>
                  Rejection Reason (Required)
                </label>
                <textarea
                  id="reject-reason-input"
                  className="textarea"
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  placeholder="Specify why this action is rejected..."
                />
              </div>
            )}

            <div className="row-actions" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" disabled={submitting} onClick={closeConfirm}>
                Cancel
              </button>
              <button
                type="button"
                className={`btn ${confirmMode === "approve" ? "btn-success" : "btn-danger"}`}
                disabled={submitting}
                onClick={() => void handleConfirmSubmit()}
              >
                {submitting
                  ? "Submitting..."
                  : confirmMode === "approve"
                    ? "Confirm Approval"
                    : "Confirm Rejection"}
              </button>
            </div>
          </div>
        </div>
      )}

      {detailTarget && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Approval details">
          <div className="modal-panel">
            <div className="card-header">
              <div className="card-title-row">
                <ShieldIcon size={16} />
                <h3 className="card-title">Approval Record Detail</h3>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setDetailTarget(null)}>
                <CloseIcon size={14} />
                <span>Close</span>
              </button>
            </div>

            <div className="kv-grid" style={{ marginBottom: 14 }}>
              <div className="kv-label">Approval ID</div>
              <div className="mono">{detailTarget.approval_id}</div>
              <div className="kv-label">Requested Tool</div>
              <div className="mono"><strong>{detailTarget.requested_tool}</strong></div>
              <div className="kv-label">Approval Status</div>
              <div><StatusBadge value={detailTarget.approval_status} /></div>
              <div className="kv-label">Risk Level</div>
              <div><StatusBadge value={detailTarget.risk_level} /></div>
              <div className="kv-label">Approver</div>
              <div className="mono">{detailTarget.approver_id ?? "Pending"}</div>
              <div className="kv-label">Target Reference</div>
              <div className="mono">
                {detailTarget.incident_id ? (
                  <Link to={`/incidents/${detailTarget.incident_id}`} onClick={() => setDetailTarget(null)}>
                    {detailTarget.incident_id}
                  </Link>
                ) : (
                  <Link to="/service-testing" onClick={() => setDetailTarget(null)}>
                    Service Testing Target
                  </Link>
                )}
              </div>
              <div className="kv-label">Requested At</div>
              <div className="mono">{formatTimestamp(detailTarget.requested_at)}</div>
              <div className="kv-label">Expires At</div>
              <div className="mono">{formatTimestamp(detailTarget.expires_at)}</div>
              <div className="kv-label">Decision At</div>
              <div className="mono">{formatTimestamp(detailTarget.decision_at)}</div>
              <div className="kv-label">Executed At</div>
              <div className="mono">{formatTimestamp(detailTarget.executed_at)}</div>
              <div className="kv-label">Arguments Hash</div>
              <div className="mono" style={{ wordBreak: "break-all" }}>{detailTarget.arguments_hash}</div>
              <div className="kv-label">Description</div>
              <div>{detailTarget.action_description}</div>
              {detailTarget.rejection_reason && (
                <>
                  <div className="kv-label">Rejection Reason</div>
                  <div>{detailTarget.rejection_reason}</div>
                </>
              )}
            </div>

            <div style={{ marginBottom: 12 }}>
              <div className="kv-label">Validated Arguments</div>
              <pre className="code-block">
                {JSON.stringify(detailTarget.validated_arguments, null, 2)}
              </pre>
            </div>

            {detailTarget.execution_result && (
              <div style={{ marginBottom: 12 }}>
                <div className="kv-label">Execution Result</div>
                <pre className="code-block">
                  {JSON.stringify(detailTarget.execution_result, null, 2)}
                </pre>
              </div>
            )}

            <details>
              <summary className="subtext" style={{ cursor: "pointer" }}>
                Raw JSON Payload
              </summary>
              <pre className="code-block">{JSON.stringify(detailTarget, null, 2)}</pre>
            </details>
          </div>
        </div>
      )}
    </div>
  );
}
