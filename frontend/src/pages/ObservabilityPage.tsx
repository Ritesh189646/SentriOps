import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import { StatusBadge, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type { AuditListResponse, AuditVerificationResult } from "../types/api";

interface ObservabilityBundle {
  events: AuditListResponse;
  verification: AuditVerificationResult | null;
}

async function fetchObservability(): Promise<ObservabilityBundle> {
  const [events, verifyRes] = await Promise.all([
    apiClient.listAuditEvents({ limit: 150 }),
    apiClient.verifyAuditChain().catch(() => null),
  ]);
  return { events, verification: verifyRes };
}

export function ObservabilityPage() {
  const [pollingEnabled, setPollingEnabled] = useState(true);
  const [eventFilter, setEventFilter] = useState("all");
  const pollMs = getPollIntervalMs();

  const fetcher = useCallback(() => fetchObservability(), []);
  const { data, loading, error, lastUpdatedAt, refresh } = usePolling(
    fetcher,
    pollMs,
    pollingEnabled,
  );

  const eventTypes = useMemo(() => {
    const set = new Set((data?.events.items ?? []).map((item) => item.event_type));
    return Array.from(set).sort();
  }, [data?.events.items]);

  const filteredItems = useMemo(() => {
    const items = data?.events.items ?? [];
    if (eventFilter === "all") return items;
    return items.filter((item) => item.event_type === eventFilter);
  }, [data?.events.items, eventFilter]);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Agent Activity and Audit Stream</h2>
          <div className="muted" style={{ fontSize: 12 }}>
            Polling every {Math.round(pollMs / 1000)}s (overlapping requests prevented) | Last sync:{" "}
            <span className="mono">{formatTimestamp(lastUpdatedAt)}</span>
          </div>
        </div>
        <div className="row-actions">
          <button
            type="button"
            className="btn"
            onClick={() => setPollingEnabled((prev) => !prev)}
          >
            {pollingEnabled ? "Pause Polling" : "Resume Polling"}
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void refresh()}>
            Refresh Now
          </button>
        </div>
      </div>

      {data?.verification && (
        <div
          className={`alert ${data.verification.valid ? "alert-ok" : "alert-error"}`}
          style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
        >
          <span>
            Audit Hash Chain Integrity:{" "}
            <strong>{data.verification.valid ? "VALID" : "INVALID"}</strong> (
            {data.verification.verified_events}/{data.verification.total_events} verified events)
          </span>
          <StatusBadge value={data.verification.valid ? "valid" : "invalid"} />
        </div>
      )}

      <div className="filter-bar">
        <select
          aria-label="Filter audit events by type"
          className="select"
          value={eventFilter}
          onChange={(e) => setEventFilter(e.target.value)}
        >
          <option value="all">All Event Types ({data?.events.items.length ?? 0})</option>
          {eventTypes.map((et) => (
            <option key={et} value={et}>
              {et}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          Unable to load agent activity: {error}
        </div>
      )}

      {loading && !data ? (
        <div className="muted">Loading audit events...</div>
      ) : filteredItems.length === 0 ? (
        <div className="empty-state">No audit ledger events recorded yet.</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Timestamp</th>
                <th>Event Type</th>
                <th>Actor</th>
                <th>Decision</th>
                <th>Incident</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="mono">{ev.sequence_id}</td>
                  <td className="mono">{formatTimestamp(ev.timestamp)}</td>
                  <td className="mono">{ev.event_type}</td>
                  <td className="mono">{ev.actor}</td>
                  <td><StatusBadge value={ev.decision} /></td>
                  <td className="mono">
                    {ev.incident_id ? (
                      <Link to={`/incidents/${ev.incident_id}`}>
                        {ev.incident_id.slice(0, 8)}...
                      </Link>
                    ) : (
                      "N/A"
                    )}
                  </td>
                  <td>{ev.action_summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
