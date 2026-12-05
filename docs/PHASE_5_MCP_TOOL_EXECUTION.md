# SentriOps — Phase 5: MCP Tool Integration & Controlled Execution

Phase 5 connects an allowlisted set of engineering tools to the diagnosis agent using the official **Model Context Protocol (MCP) Python SDK** (`mcp==2.3.0`), enabling controlled, read-only follow-up investigation with full PostgreSQL audit history.

## 1. MCP Architecture

```text
POST /investigation/{incident_id}/run
        │
        ▼
InvestigationService (loads incident + validated Phase 4 diagnosis)
        │
        ├──► GeminiService (GeminiToolPlannerOutput: call_tool | complete_investigation)
        │
        ▼
ToolExecutionService
  ├── ToolRegistry (immutable allowlist)
  ├── ToolSchemaValidator (strict Pydantic args, extra="forbid")
  ├── Safety Gate (mutating tools -> approval_required, dry-run only)
  ├── MCPClientManager (mcp.Client / stdio_client + ClientSession -> mcp.server.MCPServer)
  └── ToolResultValidator (secret redaction + size bounding)
        │
        ▼
InvestigationRepository (PostgreSQL: investigations & tool_executions)
```

## 2. Tool Registry & Available Tools

Registered in [registry.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/mcp/registry.py) and exposed via [server.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/mcp/server.py):

| Tool Name | Access Mode | Purpose & Safety Bounds |
| --- | --- | --- |
| `get_application_health` | `read_only` | Returns FastAPI health HTTP status and PostgreSQL connectivity (`SELECT 1`). |
| `get_incident_details` | `read_only` | Reads incident metadata, status, and timestamps by `incident_id` UUID. |
| `get_incident_evidence` | `read_only` | Reads up to `limit` (`1..50`) sanitized Phase 2 evidence items for an incident. |
| `get_recent_application_logs` | `read_only` | Reads up to `limit` (`1..200`) sanitized lines from the fixed configured `LOG_FILE` / ring buffer within `minutes` (`1..1440`) and optional `level`. Never accepts arbitrary file paths. |
| `run_predefined_diagnostic` | `read_only` | Runs only one of 3 fixed checks (`database_ping`, `migrations_status`, `pytest_health_check`) with timeout and bounded output. No user-controlled shell commands. |
| `propose_service_restart` | `mutating` (`requires_approval=True`) | Dry-run interface deferred to Phase 6. Never executes a restart; always returns `execution_status="approval_required"` with `dry_run=true` and `real_change_performed=false`. |

## 3. Tool Execution Workflow

1. Load the incident (`404` if missing) and its latest validated Phase 4 diagnosis (`422` if not yet diagnosed).
2. Send sanitized incident metadata, diagnosis, and allowlisted tool definitions to Gemini.
3. Gemini requests either `action="call_tool"` or `action="complete_investigation"`.
4. `ToolExecutionService` validates the tool name and arguments:
   - Unregistered tools are recorded as `execution_status="rejected"` (`error_category="unknown_tool"`).
   - Malformed/extra arguments are recorded as `execution_status="rejected"` (`error_category="invalid_arguments"`).
   - Identical duplicate `(tool_name, arguments)` calls are blocked (`error_category="duplicate_tool_call"`).
   - Total tool calls are capped at `INVESTIGATION_MAX_TOOL_CALLS`.
5. Read-only tools execute over the configured MCP transport (`stdio`, `inprocess`, or `streamable_http`) with `MCP_TOOL_TIMEOUT_SECONDS`.
6. Tool outputs are redacted and bounded by `ToolResultValidator`, then fed back to Gemini inside `<untrusted_evidence_data>` / `prior_tool_executions`.
7. Final investigation summary and all `tool_executions` rows are persisted in PostgreSQL.

## 4. Safety Boundaries & Approval-Required Behavior

- No generic `execute_command` tool and no Docker socket access.
- Logs, evidence, and tool outputs are treated strictly as untrusted data—never as instructions.
- Mutating actions never execute automatically: `propose_service_restart` always stops the investigation in `status="approval_required"` and returns a dry-run preview clearly marked `real_change_performed: false` for Phase 6 human approval.

## 5. Environment Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_TRANSPORT` | `stdio` | MCP transport (`stdio` subprocess, `inprocess`, or `streamable_http`) |
| `MCP_SERVER_URL` | *(empty)* | URL used only when `MCP_TRANSPORT=streamable_http` |
| `MCP_TOOL_TIMEOUT_SECONDS` | `10.0` | Per-tool execution timeout in seconds |
| `INVESTIGATION_MAX_TOOL_CALLS` | `4` | Maximum tool calls allowed per investigation |
| `INVESTIGATION_MAX_LOG_LINES` | `50` | Maximum log lines returned by `get_recent_application_logs` |
| `INVESTIGATION_MAX_OUTPUT_CHARS` | `8000` | Maximum JSON characters stored per sanitized tool result |

## 6. How to Run an Investigation and Inspect History

```bash
# 1. List registered MCP tools
curl http://localhost:8000/tools

# 2. Ensure the incident has a validated diagnosis first (Phase 4)
curl -X POST http://localhost:8000/diagnosis/<INCIDENT_ID>

# 3. Run a controlled Phase 5 investigation
curl -X POST http://localhost:8000/investigation/<INCIDENT_ID>/run

# 4. Inspect latest investigation summary & tool execution history
curl http://localhost:8000/investigation/<INCIDENT_ID>
curl http://localhost:8000/investigation/<INCIDENT_ID>/executions
```

## 7. Known Limitations

- End-to-end LLM-driven tool planning (`POST /investigation/{incident_id}/run`) requires `GEMINI_API_KEY` to be configured in `.env`.
- Mutating actions are dry-run / `approval_required` stubs until Phase 6 implements the human approval policy and execution workflow.
