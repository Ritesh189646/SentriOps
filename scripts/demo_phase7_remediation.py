"""Reproducible Phase 7 HTTP demonstration against the live Docker Compose stack.

Demonstrates:
  - Scenario A (Successful Recovery): Controlled API health fault -> monitor detects
    incident -> Gemini diagnosis -> propose restart_api_service -> Phase 6 approval ->
    execute -> independent recovery verification -> incident resolved with recovery evidence.
  - Scenario B (Remediation Fails): Controlled fault -> execute harmless read-only
    rerun_diagnostic -> independent verification confirms not_recovered -> incident stays open
    (fault cleaned up afterwards so local environment ends healthy).
  - Scenario C (Unsafe Action Blocked): Request drop_database_tables -> blocked (HTTP 403) ->
    audit ledger hash chain verified intact.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FAULT_FILE = PROJECT_ROOT / "logs" / "dev_api_fault.json"


def _http_json(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    url = f"{base_url.rstrip('/')}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"detail": raw}
        return exc.code, body


def _write_fault(*, recoverable: bool, detail: str) -> None:
    FAULT_FILE.parent.mkdir(parents=True, exist_ok=True)
    FAULT_FILE.write_text(
        json.dumps(
            {
                "active": True,
                "fault_type": "controlled_phase7_demo_fault",
                "recoverable_by_restart": recoverable,
                "detail": detail,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _clear_fault() -> None:
    FAULT_FILE.unlink(missing_ok=True)


def run_demo(base_url: str) -> dict[str, Any]:
    results: dict[str, Any] = {}
    try:
        # ------------------------------------------------------------------
        # Scenario A: Successful Recovery
        # ------------------------------------------------------------------
        _write_fault(
            recoverable=True,
            detail="Phase 7 Scenario A: transient API health degradation",
        )
        health_before_code, health_before = _http_json(base_url, "GET", "/health")
        if health_before_code != 503:
            raise RuntimeError(f"Expected 503 during injected fault, got {health_before_code}")

        _, mon_a = _http_json(base_url, "POST", "/monitoring/run", {})
        _, inc_list = _http_json(base_url, "GET", "/incidents?status=open&limit=20")
        open_app_incidents = [
            inc for inc in inc_list["items"] if inc["fingerprint"] == "app:health_unhealthy"
        ]
        if not open_app_incidents:
            raise RuntimeError("Monitoring did not create/find open app:health_unhealthy incident")
        inc_a_id = open_app_incidents[0]["id"]

        diag_a_code, diag_a = _http_json(base_url, "POST", f"/diagnosis/{inc_a_id}", {})
        if diag_a_code != 200:
            raise RuntimeError(f"Diagnosis failed ({diag_a_code}): {diag_a}")

        prop_a_code, prop_a = _http_json(
            base_url,
            "POST",
            f"/remediation/{inc_a_id}/propose",
            {"action_id": "restart_api_service", "reason": "Recover transient API health fault"},
        )
        if prop_a_code != 200:
            raise RuntimeError(f"Propose A failed ({prop_a_code}): {prop_a}")

        approval_id = prop_a["approval_id"]
        rem_a_id = prop_a["remediation_id"]

        app_code, app_resp = _http_json(
            base_url,
            "POST",
            f"/approvals/{approval_id}/approve",
            {"approver_id": "phase7-demo-operator"},
        )
        if app_code != 200:
            raise RuntimeError(f"Approve A failed ({app_code}): {app_resp}")

        exec_a_code, exec_a = _http_json(
            base_url,
            "POST",
            f"/remediation/{rem_a_id}/execute",
            {"actor": "phase7-demo-operator", "run_verification": True},
        )
        if exec_a_code != 200:
            raise RuntimeError(f"Execute A failed ({exec_a_code}): {exec_a}")

        _, inc_a_after = _http_json(base_url, "GET", f"/incidents/{inc_a_id}")
        health_after_code, health_after = _http_json(base_url, "GET", "/health")

        results["scenario_a_successful_recovery"] = {
            "incident_id": inc_a_id,
            "diagnosis_id": diag_a["diagnosis_id"],
            "diagnosis_provider": diag_a["model_provider"],
            "remediation_id": rem_a_id,
            "approval_id": approval_id,
            "health_before_http": health_before_code,
            "execution_status": exec_a["execution_status"],
            "recovery_status": exec_a["recovery_status"],
            "incident_status_after_verification": inc_a_after["status"],
            "health_after_http": health_after_code,
            "health_after_status": health_after.get("status"),
            "monitoring_cycle_id": mon_a["cycle_id"],
        }

        # ------------------------------------------------------------------
        # Scenario B: Remediation Fails (harmless diagnostic does not fix fault)
        # ------------------------------------------------------------------
        _write_fault(
            recoverable=False,
            detail="Phase 7 Scenario B: persistent fault not resolved by read-only check",
        )
        _http_json(base_url, "POST", "/monitoring/run", {})
        _, inc_list_b = _http_json(base_url, "GET", "/incidents?status=open&limit=20")
        open_b = [
            inc for inc in inc_list_b["items"] if inc["fingerprint"] == "app:health_unhealthy"
        ]
        if not open_b:
            raise RuntimeError("Monitoring did not detect Scenario B open incident")
        inc_b_id = open_b[0]["id"]

        diag_b_code, diag_b = _http_json(base_url, "POST", f"/diagnosis/{inc_b_id}", {})
        if diag_b_code != 200:
            raise RuntimeError(f"Diagnosis B failed ({diag_b_code}): {diag_b}")

        prop_b_code, prop_b = _http_json(
            base_url,
            "POST",
            f"/remediation/{inc_b_id}/propose",
            {
                "action_id": "rerun_diagnostic",
                "parameters": {"check_name": "database_ping"},
                "reason": "Collect harmless diagnostic check without modifying broken service",
            },
        )
        if prop_b_code != 200:
            raise RuntimeError(f"Propose B failed ({prop_b_code}): {prop_b}")

        rem_b_id = prop_b["remediation_id"]
        exec_b_code, exec_b = _http_json(
            base_url,
            "POST",
            f"/remediation/{rem_b_id}/execute",
            {"actor": "phase7-demo-operator", "run_verification": True},
        )
        if exec_b_code != 200:
            raise RuntimeError(f"Execute B failed ({exec_b_code}): {exec_b}")

        _, inc_b_after = _http_json(base_url, "GET", f"/incidents/{inc_b_id}")
        results["scenario_b_remediation_fails"] = {
            "incident_id": inc_b_id,
            "remediation_id": rem_b_id,
            "action_id": exec_b["action_id"],
            "execution_status": exec_b["execution_status"],
            "recovery_status": exec_b["recovery_status"],
            "incident_resolved": exec_b["verification_result"]["incident_resolved"],
            "incident_status": inc_b_after["status"],
        }

        # ------------------------------------------------------------------
        # Scenario C: Unsafe Action Blocked
        # ------------------------------------------------------------------
        unsafe_code, unsafe_body = _http_json(
            base_url,
            "POST",
            f"/remediation/{inc_b_id}/propose",
            {"action_id": "drop_database_tables"},
        )
        results["scenario_c_unsafe_blocked"] = {
            "requested_action": "drop_database_tables",
            "http_status": unsafe_code,
            "detail": unsafe_body.get("detail"),
        }
    finally:
        _clear_fault()
        _http_json(base_url, "POST", "/monitoring/run", {})

    _, audit_verify = _http_json(base_url, "GET", "/audit/verify")
    _, final_health = _http_json(base_url, "GET", "/health")
    results["audit_chain_verification"] = audit_verify
    results["final_stack_health"] = final_health
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Phase 7 controlled remediation demos.")
    parser.add_argument("--base-url", default="http://localhost:8000")
    args = parser.parse_args(argv)
    output = run_demo(args.base_url)
    print(json.dumps(output, indent=2))
    ok = (
        output["scenario_a_successful_recovery"]["recovery_status"] == "recovered"
        and output["scenario_a_successful_recovery"]["incident_status_after_verification"] == "resolved"
        and output["scenario_b_remediation_fails"]["recovery_status"] == "not_recovered"
        and output["scenario_b_remediation_fails"]["incident_status"] == "open"
        and output["scenario_c_unsafe_blocked"]["http_status"] == 403
        and output["audit_chain_verification"]["valid"] is True
        and output["final_stack_health"]["status"] == "healthy"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
