# SentriOps — Phase 6: Safety Policy, Human Approval & Audit Framework

Phase 6 ensures that no mutating or high-risk action can execute without explicit server-side policy clearance and human approval, while recording every important decision in a hash-linked PostgreSQL audit ledger.

## 1. Safety Policy Architecture

All MCP tool requests pass through [SafetyPolicyService](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/safety_policy_service.py) before execution:

```text
Tool Request
  │
  ▼  ToolSchemaValidator (allowlisted name + strict Pydantic arguments)
  ▼  SafetyPolicyService (risk level, blocked list, limits, approval check)
  ├── READ_ONLY / permitted LOW_RISK ──► MCP Execution ──► Result Validation ──► Audit
  ├── MUTATING (no valid approval)   ──► Create Pending Approval (no execution) ──► Audit
  ├── MUTATING (approved + hash OK)  ──► MCP Execution ──► Result Validation ──► Audit
  └── BLOCKED / HIGH_RISK            ──► Rejected Permanently (cannot be approved) ──► Audit
```

The model never sets or overrides its own permission level—risk classifications and allowlists come exclusively from server-side [ToolRegistry](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses in India/sentriops/backend/app/mcp/registry.py), `SafetyPolicyService`, and `.env` configuration.

## 2. Risk Classifications

| Classification | Default Behavior | Examples |
| --- | --- | --- |
| `READ_ONLY` | Executes automatically if allowlisted | `get_application_health`, `get_incident_details`, `get_incident_evidence`, `get_recent_application_logs`, `run_predefined_diagnostic` |
| `LOW_RISK` | Auto-allowed if `SAFETY_ALLOW_LOW_RISK_AUTO=true`, otherwise requires approval | Configurable low-impact checks |
| `MUTATING` | Always requires explicit human approval (`approval_required`) | `write_diagnostic_marker`, `propose_service_restart` |
| `HIGH_RISK` | Permanently blocked by default | Destructive argument patterns (`drop table`, `rm -rf`, `down -v`) |
| `BLOCKED` | Permanently blocked; cannot be approved | `execute_command`, `drop_database_tables`, `remove_docker_volumes`, unregistered tools |

## 3. Human Approval Lifecycle

1. When a `MUTATING` tool is requested without an approved `ApprovalRecord`, `ToolExecutionService` stops execution and creates a `pending` record in PostgreSQL `approval_requests`.
2. Each record computes `arguments_hash = SHA-256(canonical_json(validated_arguments))` and sets `expires_at = requested_at + APPROVAL_EXPIRY_MINUTES`.
3. Valid states: `pending`, `approved`, `rejected`, `expired`, `cancelled`, `executed`, `execution_failed`.
4. When a human calls `POST /approvals/{approval_id}/approve`, `ApprovalService` verifies:
   - Request is still `pending` and not expired (otherwise marks `expired` and returns `409`).
   - Tool is not `BLOCKED` or `HIGH_RISK` (`403`).
   - Re-validated arguments still match `arguments_hash` (`409` if tampered).
5. Only after all checks pass does `ToolExecutionService.execute_approved_tool` run the tool via MCP, updating the approval to `executed` or `execution_failed`.

## 4. Approval & Audit APIs

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/approvals/pending` | `GET` | List pending approval requests awaiting human decision |
| `/approvals` | `GET` | List approvals (optional `?status=...&incident_id=...`) |
| `/approvals/{approval_id}` | `GET` | Inspect a single approval request |
| `/approvals/{approval_id}/approve` | `POST` | Approve and execute a pending action (optional `X-Approval-Token` if `APPROVAL_ADMIN_TOKEN` is set) |
| `/approvals/{approval_id}/reject` | `POST` | Reject a pending action with a required `reason` |
| `/audit` | `GET` | List sanitized audit ledger entries (`?incident_id=...&event_type=...`) |
| `/audit/verify` | `GET` | Verify SHA-256 hash links and sequence continuity across `audit_ledger` |

## 5. Audit Ledger & Hash Integrity

- [AuditService](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses in India/sentriops/backend/app/services/audit_service.py) records sanitized events (`incident_detected`, `diagnosis_created`, `investigation_started`, `tool_requested`, `safety_policy_evaluated`, `tool_rejected_by_policy`, `approval_requested`, `approval_granted`, `approval_rejected`, `approval_expired`, `tool_executed`, `tool_execution_failed`).
- All secrets (`POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `SIE_API_KEY`, `APPROVAL_ADMIN_TOKEN`, DSNs, Bearer tokens) are redacted before writing.
- Each row in `audit_ledger` stores `previous_hash` (genesis `"0"*64`) and `current_hash = SHA-256(canonical_event_json + previous_hash)`, serialized under a PostgreSQL transaction advisory lock (`pg_advisory_xact_lock`).
- `GET /audit/verify` (and `AuditService.verify_chain()`) detects modified payloads, broken hash links, and deleted rows (sequence gaps).

## 6. Security Limitations

- **Local Development Authorization:** By default `APPROVAL_ADMIN_TOKEN` is empty for local development convenience, meaning approval endpoints are unauthenticated on `localhost`. Setting `APPROVAL_ADMIN_TOKEN` adds a shared-secret `X-Approval-Token` header check, which is still not a replacement for production user authentication (OAuth/OIDC + RBAC).
- **Database Hash Chain Scope:** A PostgreSQL hash chain provides reliable **tamper detection** against partial row edits or deletions, not absolute immutability against a database administrator with direct SQL access who rewrites the entire table.

## 7. Running the Three Safety Demonstrations

Inside the running stack:

```bash
# Scenario A (Allowed), Scenario B (Approval Required -> Approve -> Write Marker), Scenario C (Blocked)
docker-compose exec api python -c "import sys; sys.path.insert(0, '/app')"
python scripts/demo_phase6_safety.py

# Or inspect approvals and verify audit ledger via HTTP:
curl http://localhost:8000/approvals/pending
curl http://localhost:8000/audit/verify
```
