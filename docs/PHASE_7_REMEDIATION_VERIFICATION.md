# SentriOps — Phase 7: Controlled Remediation & Recovery Verification

Phase 7 enables SentriOps to propose safe, predefined remediation actions from validated incident diagnoses, enforce Phase 6 human approval and safety policies, execute approved actions under tight guardrails, and verify recovery independently before marking an incident resolved.

## 1. Remediation Architecture

```text
Open Incident + Latest Validated Diagnosis
  │
  ▼  RemediationPlanner (Gemini over allowlist OR deterministic policy planner)
  ▼  RemediationValidator (Action registry + Pydantic args + PostgreSQL evidence IDs)
  ▼  SafetyPolicyService (READ_ONLY / MUTATING / HIGH_RISK / BLOCKED)
  │
  ├── BLOCKED / HIGH_RISK ──► Rejected Permanently (HTTP 403) + Audit Ledger
  ├── MUTATING            ──► Creates Phase 6 pending ApprovalRecord (awaiting_approval)
  │                              └── Human calls POST /approvals/{approval_id}/approve
  └── Approved / READ_ONLY──► POST /remediation/{remediation_id}/execute
                                 │
                                 ▼  Locks incident (no concurrent/duplicate runs)
                                 ▼  Verifies approval not expired & arguments_hash matches
                                 ▼  Captures pre-action health snapshot
                                 ▼  Executes exact action with timeout + secret redaction
                                 ▼  RecoveryVerificationService (independent checks)
                                      ├── recovered           ──► Resolve incident + save recovery evidence
                                      ├── partially_recovered ──► Keep incident OPEN
                                      └── not_recovered       ──► Keep incident OPEN
```

## 2. Predefined Remediation Action Registry

Managed strictly server-side by [RemediationRegistry](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/remediation_registry.py). Neither Gemini nor API callers can invent actions or specify arbitrary container names or shell commands.

| Action ID | Target Service | Risk Level | Approval Required | Timeout | Purpose |
| --- | --- | --- | --- | --- | --- |
| `restart_api_service` | `sentriops-api` | `MUTATING` | Yes | 20s | Controlled reset/restart of local development API service via `ControlledApiRestartAdapter` |
| `rerun_diagnostic` | `sentriops-api` | `READ_ONLY` | No | 15s | Run fixed diagnostic (`database_ping`, `migrations_status`, `pytest_health_check`) |
| `recheck_database_connectivity` | `sentriops-postgres` | `READ_ONLY` | No | 5s | Read-only PostgreSQL connectivity probe without restarting or altering DB |

## 3. Proposal Validation & Uncertainty Rule

[RemediationValidator](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/remediation_validator.py) enforces:
- Every `action_id` exists in `RemediationRegistry` and is not in `BLOCKED_TOOL_NAMES`.
- Parameters conform strictly to the action's Pydantic schema (`extra="forbid"` rejects `container_name` or extra shell fields).
- Every `supporting_evidence_ids` UUID exists in PostgreSQL `evidence` for that `incident_id`.
- When diagnosis confidence is `low` or `supporting_evidence` is missing, `RemediationPlanner` sets `status="investigation_recommended"` (`recommended_next_step="further_investigation"`) using read-only `rerun_diagnostic` instead of forcing a mutating action.

## 4. Phase 6 Approval Integration

Phase 7 reuses `approval_requests`, `ApprovalService`, and `SafetyPolicyService` directly:
- `MUTATING` proposals automatically create a Phase 6 `pending` `ApprovalRecord` linked to `remediations.approval_id`.
- Calling `POST /remediation/{remediation_id}/execute` while `pending`, `rejected`, or `expired` fails with HTTP `409 Conflict`.
- Calling `POST /approvals/{approval_id}/approve` transitions the linked remediation approval to `approved` after validating token, TTL expiry, and `arguments_hash`.
- Calling `POST /approvals/{approval_id}/reject` marks both the approval and the linked remediation as `rejected`.

## 5. Execution Safety Guardrails

- Non-blocking per-incident lock + PostgreSQL `execution_status = 'executing'` guard prevents concurrent or duplicate execution loops.
- Execution stops (`409 Conflict`) if the incident is already `resolved`, approval expired, or `arguments_hash` changed.
- Every action runs inside `asyncio.wait_for` with strict timeout and bounded, secret-sanitized JSON output.
- Failed or timed-out mutating actions are never automatically retried.

## 6. Independent Recovery Verification & Incident Resolution Rules

[RecoveryVerificationService](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/recovery_verification_service.py) runs four independent checks after execution:
1. `application_health` — HTTP status & health status via `evaluate_health`
2. `database_connectivity` — live PostgreSQL probe via `check_database_connection`
3. `incident_diagnostic` — read-only `database_ping` diagnostic
4. `incident_detection_signal` — re-evaluates the incident's own detection fingerprint and thresholds

Statuses: `recovered`, `partially_recovered`, `not_recovered`, `verification_failed`, `verification_pending`.

**Resolution Rule:** Returning exit success from a remediation command never resolves an incident on its own. Only `recovery_status == "recovered"` writes `recovery_verification` evidence and resolves the incident; `not_recovered` and `partially_recovered` keep the incident `open`.

## 7. Database Changes

Migration [006_create_remediations.sql](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/migrations/006_create_remediations.sql) creates `remediations` storing full non-overwriting history (`remediation_id`, `incident_id`, `diagnosis_id`, `action_id`, `proposal`, `approval_id`, `status`, `execution_status`, `execution_result`, `pre_action_evidence`, `post_action_evidence`, `verification_result`, `recovery_status`, timestamps).

## 8. API Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/remediation/actions` | `GET` | List registered remediation actions |
| `/remediation/{incident_id}/propose` | `POST` | Propose & validate remediation for a diagnosed incident |
| `/remediation/{remediation_id}/execute` | `POST` | Execute approved remediation & run recovery verification |
| `/remediation/{remediation_id}/verify` | `POST` | Run independent recovery verification pass |
| `/remediation/{incident_id}` | `GET` | List remediation history for an incident |
| `/remediation/{remediation_id}` | `GET` | Inspect a single remediation record |

## 9. Demonstration Instructions

```bash
# Rebuilds/restarts stack if needed, then runs Scenarios A, B, and C against http://localhost:8000
python scripts/demo_phase7_remediation.py
```

## 10. Known Limitations

- **Container Restart Boundary:** By design, the `api` container in `docker-compose.yml` has no Docker socket mounted. In default `REMEDIATION_API_RESTART_MODE=inprocess_reset`, Action A performs a controlled in-process API runtime reset and clears recoverable local development fault state (`container_restarted=false`) rather than restarting the Docker container from within itself. Host environments can optionally configure `REMEDIATION_API_RESTART_MODE=docker_compose` or `pending_manual`.
- **Development Fault Scope:** `DEV_FAULT_FILE` checks are restricted strictly to `APP_ENV` in `("development", "test")` and disabled in `production`.
