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
  "read_only",
  "low",
]);

const WARN_VALUES = new Set([
  "pending",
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
]);

const DANGER_VALUES = new Set([
  "open",
  "unhealthy",
  "disconnected",
  "unavailable",
  "failed",
  "rejected",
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
  } else if (normalized === "proposed" || normalized === "low_risk") {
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
