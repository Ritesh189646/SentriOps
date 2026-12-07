interface StatusBadgeProps {
  value: string;
}

const OK_VALUES = new Set([
  "healthy",
  "connected",
  "resolved",
  "available",
  "completed",
  "recovered",
  "executed",
  "approved",
  "validated",
  "allowed",
  "valid",
  "passed",
  "read_only",
  "low",
]);

const WARN_VALUES = new Set([
  "pending",
  "pending_approval",
  "awaiting_approval",
  "approval_required",
  "partially_recovered",
  "verification_pending",
  "pending_manual",
  "investigation_recommended",
  "unconfigured",
  "not_configured",
  "medium",
  "mutating",
  "executing",
  "in_progress",
  "skipped",
  "started",
  "degraded",
  "warning",
]);

const DANGER_VALUES = new Set([
  "open",
  "unhealthy",
  "disconnected",
  "unavailable",
  "failed",
  "rejected",
  "revoked",
  "expired",
  "blocked",
  "high_risk",
  "critical",
  "high",
  "not_recovered",
  "verification_failed",
  "execution_failed",
  "timed_out",
  "invalid",
]);

export function StatusBadge({ value }: StatusBadgeProps) {
  const normalized = value.toLowerCase();
  let variant = "badge";
  if (OK_VALUES.has(normalized)) {
    variant = "badge badge-ok";
  } else if (DANGER_VALUES.has(normalized)) {
    variant = "badge badge-danger";
  } else if (WARN_VALUES.has(normalized)) {
    variant = "badge badge-warn";
  } else if (
    normalized === "proposed" ||
    normalized === "low_risk" ||
    normalized === "recorded"
  ) {
    variant = "badge badge-info";
  }
  return <span className={variant}>{value}</span>;
}

export function formatTimestamp(iso?: string | null): string {
  if (!iso) return "N/A";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

export function formatRelativeTime(iso?: string | null): string {
  if (!iso) return "";
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return "";
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 0) {
    const ahead = Math.abs(diffSec);
    if (ahead < 60) return `in ${ahead}s`;
    if (ahead < 3600) return `in ${Math.round(ahead / 60)}m`;
    if (ahead < 86400) return `in ${Math.round(ahead / 3600)}h`;
    return `in ${Math.round(ahead / 86400)}d`;
  }
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  return `${Math.round(diffSec / 86400)}d ago`;
}
