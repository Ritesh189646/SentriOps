export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "resolved";

export interface HealthReport {
  status: string;
  application: string;
  database: string;
  detail?: string | null;
}

export interface ServiceHealthSummary {
  configured: boolean;
  status: "available" | "unavailable" | "unconfigured";
  model?: string | null;
  rerank_model?: string | null;
  base_url?: string | null;
  detail?: string | null;
}

export interface AIStatusResponse {
  sie: ServiceHealthSummary;
  gemini: ServiceHealthSummary;
}

export interface MonitoringCycleSummary {
  cycle_id: string;
  started_at: string;
  completed_at: string;
  status: "completed" | "completed_with_errors";
  signals: Record<string, unknown>;
  incidents_created: number;
  incidents_updated: number;
  incidents_resolved: number;
  evidence_collected: number;
  errors: string[];
}

export interface MonitoringStatusResponse {
  enabled: boolean;
  running: boolean;
  interval_seconds: number;
  total_cycles: number;
  last_run_at?: string | null;
  last_run_status?: string | null;
  buffered_incidents_count: number;
  last_run_summary?: MonitoringCycleSummary | null;
}

export interface IncidentRecord {
  id: string;
  fingerprint: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  source: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at?: string | null;
  created_at: string;
  updated_at: string;
  storage: "postgresql" | "local_buffer";
}

export interface IncidentListResponse {
  items: IncidentRecord[];
  count: number;
  storage_mode: string;
}

export interface EvidenceRecord {
  id: string;
  incident_id: string;
  evidence_type: string;
  source: string;
  content: Record<string, unknown>;
  collected_at: string;
}

export interface IncidentEvidenceListResponse {
  incident_id: string;
  items: EvidenceRecord[];
  count: number;
}

export interface ObservedFact {
  statement: string;
  evidence_id: string;
  source?: string;
}

export interface DiagnosisEvidenceReference {
  evidence_id: string;
  relevance_explanation: string;
  source: string;
}

export interface DiagnosisHypothesis {
  hypothesis: string;
  supporting_evidence_ids: string[];
  missing_information?: string | null;
}

export interface DiagnosisRecord {
  incident_id: string;
  diagnosis_id: string;
  summary: string;
  most_likely_cause: string;
  observed_facts: ObservedFact[];
  inferences: string[];
  hypotheses: DiagnosisHypothesis[];
  unknowns: string[];
  supporting_evidence: DiagnosisEvidenceReference[];
  contradicting_evidence: DiagnosisEvidenceReference[];
  alternative_causes: string[];
  confidence: "low" | "medium" | "high";
  confidence_interpretation: string;
  uncertainty: string;
  recommended_investigation_steps: string[];
  created_at: string;
  model_provider: string;
  model_name: string;
  validation_status: "validated" | "insufficient_evidence";
  sie_status: string;
}

export interface DiagnosisHistoryResponse {
  incident_id: string;
  items: DiagnosisRecord[];
  count: number;
}

export interface ToolDefinition {
  name: string;
  description: string;
  access_mode: "read_only" | "mutating";
  risk_level: "READ_ONLY" | "LOW_RISK" | "MUTATING" | "HIGH_RISK" | "BLOCKED";
  requires_approval: boolean;
  timeout_seconds: number;
  parameters_schema: Record<string, unknown>;
}

export interface ToolListResponse {
  tools: ToolDefinition[];
  count: number;
}

export interface ToolExecutionRecord {
  execution_id: string;
  investigation_id?: string | null;
  incident_id: string;
  tool_name: string;
  validated_arguments: Record<string, unknown>;
  execution_status:
    | "requested"
    | "rejected"
    | "executed"
    | "failed"
    | "timed_out"
    | "approval_required";
  started_at: string;
  completed_at: string;
  result_summary?: Record<string, unknown> | null;
  error_category?: string | null;
  error_message?: string | null;
  dry_run: boolean;
}

export interface InvestigationRecord {
  investigation_id: string;
  incident_id: string;
  diagnosis_id?: string | null;
  status: string;
  iterations_used: number;
  tools_executed: ToolExecutionRecord[];
  final_summary?: string | null;
  pending_approval_id?: string | null;
  created_at: string;
  completed_at?: string | null;
}

export interface ToolExecutionHistoryResponse {
  incident_id: string;
  items: ToolExecutionRecord[];
  count: number;
}

export type RiskLevel = "READ_ONLY" | "LOW_RISK" | "MUTATING" | "HIGH_RISK" | "BLOCKED";
export type ApprovalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "cancelled"
  | "executed"
  | "execution_failed";

export interface ApprovalRecord {
  approval_id: string;
  incident_id?: string | null;
  investigation_id?: string | null;
  requested_tool: string;
  validated_arguments: Record<string, unknown>;
  arguments_hash: string;
  action_description: string;
  risk_level: RiskLevel;
  requested_at: string;
  expires_at: string;
  approval_status: ApprovalStatus;
  approver_id?: string | null;
  decision_at?: string | null;
  rejection_reason?: string | null;
  execution_result?: Record<string, unknown> | null;
  executed_at?: string | null;
}

export interface ApprovalListResponse {
  items: ApprovalRecord[];
  count: number;
}

export interface AuditEventRecord {
  sequence_id: number;
  event_id: string;
  event_type: string;
  incident_id?: string | null;
  investigation_id?: string | null;
  actor: string;
  timestamp: string;
  action_summary: string;
  decision: string;
  relevant_references: Record<string, unknown>;
  previous_hash: string;
  current_hash: string;
}

export interface AuditListResponse {
  items: AuditEventRecord[];
  count: number;
}

export interface AuditVerificationResult {
  valid: boolean;
  total_events: number;
  verified_events: number;
  broken_at_sequence_id?: number | null;
  broken_event_id?: string | null;
  issues: string[];
  note: string;
}

export type RemediationStatus =
  | "proposed"
  | "awaiting_approval"
  | "approved"
  | "rejected"
  | "executing"
  | "executed"
  | "execution_failed"
  | "pending_manual"
  | "investigation_recommended"
  | "recovered"
  | "partially_recovered"
  | "not_recovered"
  | "verification_failed";

export type RecoveryStatus =
  | "recovered"
  | "partially_recovered"
  | "not_recovered"
  | "verification_failed"
  | "verification_pending";

export interface RemediationActionDefinition {
  action_id: string;
  name: string;
  description: string;
  target_service: string;
  risk_level: RiskLevel;
  required_parameters: Record<string, unknown>;
  preconditions: string[];
  approval_required: boolean;
  execution_timeout_seconds: number;
  verification_procedure: string[];
  failure_handling: string;
}

export interface RemediationActionListResponse {
  actions: RemediationActionDefinition[];
  count: number;
}

export interface RemediationProposal {
  incident_id: string;
  diagnosis_id?: string | null;
  action_id: string;
  action_name: string;
  target_service: string;
  parameters: Record<string, unknown>;
  reason: string;
  supporting_evidence_ids: string[];
  expected_outcome: string;
  preconditions: string[];
  risk_level: RiskLevel;
  approval_required: boolean;
  verification_plan: string[];
  status: RemediationStatus;
  recommended_next_step: string;
  model_provider?: string | null;
  model_name?: string | null;
}

export interface HealthSnapshot {
  captured_at: string;
  application_status: string;
  health_http_status: number;
  database_connected: boolean;
  database_status: string;
  error_logs_in_window: number;
  http_5xx_in_window: number;
  detail?: string | null;
}

export interface VerificationCheckItem {
  check_name: string;
  passed: boolean;
  detail: string;
  observed: Record<string, unknown>;
}

export interface RecoveryVerificationResult {
  remediation_id: string;
  incident_id: string;
  pre_remediation_health?: HealthSnapshot | null;
  action_execution_result?: Record<string, unknown> | null;
  post_remediation_health: HealthSnapshot;
  verification_timestamp: string;
  verification_checks_performed: VerificationCheckItem[];
  recovery_status: RecoveryStatus;
  remaining_errors: string[];
  incident_resolved: boolean;
  post_action_evidence_id?: string | null;
  recovery_evidence_id?: string | null;
}

export interface RemediationRecord {
  remediation_id: string;
  incident_id: string;
  diagnosis_id?: string | null;
  action_id: string;
  proposal: RemediationProposal;
  approval_id?: string | null;
  status: RemediationStatus;
  execution_status: string;
  execution_result?: Record<string, unknown> | null;
  pre_action_evidence?: Record<string, unknown> | null;
  post_action_evidence?: Record<string, unknown> | null;
  verification_result?: RecoveryVerificationResult | null;
  recovery_status?: RecoveryStatus | null;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface RemediationHistoryResponse {
  incident_id: string;
  items: RemediationRecord[];
  count: number;
}

export type ServiceAuthorizationStatus =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "revoked";

export type ServiceTestOverallStatus = "passed" | "degraded" | "failed";
export type CheckStatus = "passed" | "warning" | "failed" | "skipped";

export interface RegisterServicePayload {
  name: string;
  base_url: string;
  health_path: string;
  authorized_by: string;
  authorization_note: string;
  ownership_confirmed: boolean;
  check_health: boolean;
  check_http_status: boolean;
  check_response_time: boolean;
  check_ssl: boolean;
  expected_status_code: number;
  max_response_time_ms: number;
  ssl_expiry_warning_days: number;
  auto_diagnose_on_failure: boolean;
}

export interface ServiceCheckDetail {
  check_name: "health" | "http_status" | "response_time" | "ssl_certificate";
  status: CheckStatus;
  detail: string;
  observed: Record<string, unknown>;
}

export interface ServiceTargetRecord {
  service_id: string;
  name: string;
  base_url: string;
  health_path: string;
  authorized_by: string;
  authorization_note: string;
  ownership_confirmed: boolean;
  authorization_status: ServiceAuthorizationStatus;
  approval_id?: string | null;
  check_health: boolean;
  check_http_status: boolean;
  check_response_time: boolean;
  check_ssl: boolean;
  expected_status_code: number;
  max_response_time_ms: number;
  ssl_expiry_warning_days: number;
  auto_diagnose_on_failure: boolean;
  last_test_status?: ServiceTestOverallStatus | null;
  last_tested_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ServiceTargetListResponse {
  items: ServiceTargetRecord[];
  count: number;
}

export interface ServiceTestRunRecord {
  test_run_id: string;
  service_id: string;
  triggered_by: string;
  overall_status: ServiceTestOverallStatus;
  http_status?: number | null;
  response_time_ms?: number | null;
  ssl_valid?: boolean | null;
  ssl_days_remaining?: number | null;
  ssl_expires_at?: string | null;
  checks: ServiceCheckDetail[];
  failure_reason?: string | null;
  incident_id?: string | null;
  diagnosis_id?: string | null;
  started_at: string;
  completed_at: string;
}

export interface ServiceTestRunListResponse {
  service_id?: string | null;
  items: ServiceTestRunRecord[];
  count: number;
}
