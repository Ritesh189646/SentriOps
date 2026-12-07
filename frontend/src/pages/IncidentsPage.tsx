import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { apiClient, getPollIntervalMs } from "../api/client";
import { AlertIcon, RefreshIcon, SearchIcon } from "../components/Icons";
import { StatusBadge, formatRelativeTime, formatTimestamp } from "../components/StatusBadge";
import { usePolling } from "../hooks/usePolling";
import type { IncidentSeverity, IncidentStatus } from "../types/api";

const PAGE_SIZE = 15;

export function IncidentsPage() {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | IncidentStatus>("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | IncidentSeverity>("all");
  const [sortOrder, setSortOrder] = useState<"newest" | "oldest">("newest");
  const [page, setPage] = useState(0);

  const fetcher = useCallback(
    () =>
      apiClient.listIncidents({
        status: statusFilter === "all" ? undefined : statusFilter,
        limit: 200,
        offset: 0,
      }),
    [statusFilter],
  );

  const { data, loading, error, refresh } = usePolling(fetcher, getPollIntervalMs());

  const filtered = useMemo(() => {
    const items = data?.items ?? [];
    const term = search.trim().toLowerCase();
    const list = items.filter((inc) => {
      if (severityFilter !== "all" && inc.severity !== severityFilter) {
        return false;
      }
      if (term) {
        return (
          inc.id.toLowerCase().includes(term) ||
          inc.title.toLowerCase().includes(term) ||
          inc.fingerprint.toLowerCase().includes(term)
        );
      }
      return true;
    });

    list.sort((a, b) => {
      const da = new Date(a.last_seen_at).getTime();
      const db = new Date(b.last_seen_at).getTime();
      return sortOrder === "newest" ? db - da : da - db;
    });
    return list;
  }, [data?.items, search, severityFilter, sortOrder]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages - 1);
  const pageItems = filtered.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title-row">
          <AlertIcon size={16} />
          <h2 className="card-title">Incident Explorer</h2>
        </div>
        <div className="row-actions">
          <span className="mono muted">
            Storage: {data?.storage_mode ?? "unknown"} | Matching: {filtered.length}
          </span>
          <button className="btn" onClick={() => void refresh()} type="button">
            <RefreshIcon size={14} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="filter-bar">
        <div className="input-icon-wrap">
          <SearchIcon size={15} />
          <input
            aria-label="Search incidents by ID or title"
            className="input"
            placeholder="Search incident ID or title..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
          />
        </div>

        <select
          aria-label="Filter by status"
          className="select"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as "all" | IncidentStatus);
            setPage(0);
          }}
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
        </select>

        <select
          aria-label="Filter by severity"
          className="select"
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value as "all" | IncidentSeverity);
            setPage(0);
          }}
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          aria-label="Sort by timestamp"
          className="select"
          value={sortOrder}
          onChange={(e) => setSortOrder(e.target.value as "newest" | "oldest")}
        >
          <option value="newest">Newest First</option>
          <option value="oldest">Oldest First</option>
        </select>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <span>Failed to load incidents: {error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="muted">Loading incidents...</div>
      ) : pageItems.length === 0 ? (
        <div className="empty-state">No incidents match the current filter criteria.</div>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Incident ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>First Detected</th>
                  <th>Last Updated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {pageItems.map((inc) => (
                  <tr key={inc.id}>
                    <td className="mono">
                      <Link to={`/incidents/${inc.id}`} title={inc.id}>
                        {inc.id.slice(0, 8)}...
                      </Link>
                    </td>
                    <td>
                      <Link to={`/incidents/${inc.id}`}>
                        <strong>{inc.title}</strong>
                      </Link>
                      <div className="mono muted">{inc.fingerprint}</div>
                    </td>
                    <td>
                      <StatusBadge value={inc.severity} />
                    </td>
                    <td>
                      <StatusBadge value={inc.status} />
                    </td>
                    <td className="mono">{inc.source}</td>
                    <td>
                      <div className="mono">{formatTimestamp(inc.first_seen_at)}</div>
                      <div className="subtext">{formatRelativeTime(inc.first_seen_at)}</div>
                    </td>
                    <td>
                      <div className="mono">{formatTimestamp(inc.updated_at)}</div>
                      <div className="subtext">{formatRelativeTime(inc.updated_at)}</div>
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

          <div className="card-header" style={{ marginTop: 14, marginBottom: 0 }}>
            <span className="muted">
              Page {safePage + 1} of {totalPages}
            </span>
            <div className="row-actions">
              <button
                className="btn btn-sm"
                disabled={safePage === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                type="button"
              >
                Previous
              </button>
              <button
                className="btn btn-sm"
                disabled={safePage >= totalPages - 1}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                type="button"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
