import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import {
  ActivityIcon,
  CloseIcon,
  EyeIcon,
  LockIcon,
  RefreshIcon,
  SearchIcon,
} from "../components/Icons";
import { StatusBadge, formatRelativeTime, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type { AuditEventRecord, AuditListResponse, AuditVerificationResult } from "../types/api";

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
  const [search, setSearch] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<AuditEventRecord | null>(null);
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
    const term = search.trim().toLowerCase();
    return items.filter((item) => {
      if (eventFilter !== "all" && item.event_type !== eventFilter) {
        return false;
      }
      if (term) {
        return (
          item.event_type.toLowerCase().includes(term) ||
          item.actor.toLowerCase().includes(term) ||
          item.action_summary.toLowerCase().includes(term) ||
          (item.incident_id ?? "").toLowerCase().includes(term)
        );
      }
      return true;
    });
  }, [data?.events.items, eventFilter, search]);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title-row">
            <ActivityIcon size={16} />
            <h2 className="card-title">Agent Activity and Audit Stream</h2>
          </div>
          <div className="subtext">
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
            <RefreshIcon size={14} />
            <span>Refresh Now</span>
          </button>
        </div>
      </div>

      {data?.verification && (
        <div className={`alert ${data.verification.valid ? "alert-ok" : "alert-error"}`}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <LockIcon size={15} />
            <span>
              Audit Hash Chain Integrity:{" "}
              <strong>{data.verification.valid ? "VALID" : "INVALID"}</strong> (
              {data.verification.verified_events}/{data.verification.total_events} verified events)
            </span>
          </span>
          <StatusBadge value={data.verification.valid ? "valid" : "invalid"} />
        </div>
      )}

      <div className="filter-bar">
        <div className="input-icon-wrap">
          <SearchIcon size={15} />
          <input
            aria-label="Search audit events"
            className="input"
            placeholder="Search actor, incident ID, or summary..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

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

        <span className="subtext mono">Showing {filteredItems.length} events</span>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <span>Unable to load agent activity: {error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="muted">Loading audit events...</div>
      ) : filteredItems.length === 0 ? (
        <div className="empty-state">No audit ledger events match the current filter.</div>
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
                <th>Incident ID</th>
                <th>Summary</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="mono">{ev.sequence_id}</td>
                  <td>
                    <div className="mono">{formatTimestamp(ev.timestamp)}</div>
                    <div className="subtext">{formatRelativeTime(ev.timestamp)}</div>
                  </td>
                  <td><StatusBadge value={ev.event_type} /></td>
                  <td className="mono">{ev.actor}</td>
                  <td><StatusBadge value={ev.decision} /></td>
                  <td className="mono">
                    {ev.incident_id ? (
                      <Link to={`/incidents/${ev.incident_id}`} title={ev.incident_id}>
                        {ev.incident_id.slice(0, 8)}...
                      </Link>
                    ) : (
                      <span className="muted">N/A</span>
                    )}
                  </td>
                  <td>{ev.action_summary}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setSelectedEvent(ev)}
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

      {selectedEvent && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Audit event details">
          <div className="modal-panel">
            <div className="card-header">
              <div className="card-title-row">
                <LockIcon size={16} />
                <h3 className="card-title">Audit Ledger Event #{selectedEvent.sequence_id}</h3>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setSelectedEvent(null)}>
                <CloseIcon size={14} />
                <span>Close</span>
              </button>
            </div>
            <div className="kv-grid" style={{ marginBottom: 12 }}>
              <div className="kv-label">Event ID</div>
              <div className="mono">{selectedEvent.event_id}</div>
              <div className="kv-label">Event Type</div>
              <div className="mono">{selectedEvent.event_type}</div>
              <div className="kv-label">Actor</div>
              <div className="mono">{selectedEvent.actor}</div>
              <div className="kv-label">Decision</div>
              <div><StatusBadge value={selectedEvent.decision} /></div>
              <div className="kv-label">Timestamp</div>
              <div className="mono">{formatTimestamp(selectedEvent.timestamp)}</div>
              <div className="kv-label">Incident ID</div>
              <div className="mono">{selectedEvent.incident_id ?? "N/A"}</div>
              <div className="kv-label">Summary</div>
              <div>{selectedEvent.action_summary}</div>
              <div className="kv-label">Previous Hash</div>
              <div className="mono" style={{ wordBreak: "break-all" }}>{selectedEvent.previous_hash}</div>
              <div className="kv-label">Current Hash</div>
              <div className="mono" style={{ wordBreak: "break-all" }}>{selectedEvent.current_hash}</div>
            </div>
            <div>
              <div className="kv-label">Relevant References</div>
              <pre className="code-block">
                {JSON.stringify(selectedEvent.relevant_references, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
