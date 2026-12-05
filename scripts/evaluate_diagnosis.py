"""Reproducible Phase 4 diagnosis evaluation runner.

Modes:
  - baseline: Evaluates the diagnosis validator and evaluation rubric deterministically
              using real incident/evidence records from PostgreSQL and structured baseline
              outputs (does not require paid Gemini API calls).
  - live:     Calls the live DiagnosisService (Gemini + SIE) against existing PostgreSQL
              incidents when GEMINI_API_KEY is configured.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings  # noqa: E402
from app.models.ai import ObservedFact  # noqa: E402
from app.models.diagnosis import (  # noqa: E402
    DiagnosisEvidenceReference,
    DiagnosisHypothesis,
    GeminiDiagnosisPayload,
)
from app.repositories.incident_repository import get_incident_repository  # noqa: E402
from app.services.diagnosis_evaluation import (  # noqa: E402
    DEFAULT_EVALUATION_CASES,
    EvaluationSuiteReport,
    evaluate_diagnosis_against_case,
)
from app.services.diagnosis_service import get_diagnosis_service  # noqa: E402
from app.services.diagnosis_validator import DiagnosisValidator  # noqa: E402


def _build_baseline_payload(case_fingerprint: str, evidence) -> GeminiDiagnosisPayload:
    by_type = {ev.evidence_type: ev for ev in evidence}
    det = by_type.get("detection_summary") or evidence[0]

    if case_fingerprint == "postgres:connectivity_unavailable":
        second = by_type.get("health_snapshot") or det
        cause = "PostgreSQL database connectivity was unavailable during the incident window."
        alt = ["Transient Docker network DNS failure", "PostgreSQL container stopped or restarting"]
    elif case_fingerprint == "app:repeated_error_logs":
        second = by_type.get("application_logs") or det
        cause = "Repeated application ERROR logs triggered by downstream database connectivity failures."
        alt = ["Invalid database configuration", "Transient upstream dependency errors"]
    else:
        second = by_type.get("http_5xx_metrics") or det
        cause = "Elevated HTTP 5xx (503) responses caused by failing health dependency checks."
        alt = ["Application overload", "Downstream database unavailability"]

    return GeminiDiagnosisPayload(
        summary=f"Baseline structured check for {case_fingerprint}.",
        most_likely_cause=cause,
        observed_facts=[
            ObservedFact(statement="Detection rule triggered.", evidence_id=det.id),
            ObservedFact(statement="Corroborating telemetry recorded.", evidence_id=second.id),
        ],
        inferences=["Observed failures match the active incident fingerprint."],
        hypotheses=[
            DiagnosisHypothesis(
                hypothesis=cause,
                supporting_evidence_ids=[det.id, second.id],
                missing_information="Host-level container lifecycle events were not collected.",
            )
        ],
        unknowns=["Host container stop/restart initiator is not captured in app logs."],
        supporting_evidence=[
            DiagnosisEvidenceReference(
                evidence_id=det.id,
                relevance_explanation="Primary detection summary triggering the incident.",
                source=det.source,
            ),
            DiagnosisEvidenceReference(
                evidence_id=second.id,
                relevance_explanation="Corroborating health/log/metric snapshot.",
                source=second.source,
            ),
        ],
        contradicting_evidence=[],
        alternative_causes=alt,
        confidence="medium",
        uncertainty="Medium confidence; host-level Docker events were not inspected.",
        recommended_investigation_steps=[
            "Check PostgreSQL container status and logs.",
            "Verify .env database host, port, and credentials.",
        ],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 4 diagnosis evaluation.")
    parser.add_argument(
        "--mode",
        choices=["baseline", "live"],
        default="baseline",
        help="Evaluation mode: 'baseline' (no external API) or 'live' (calls Gemini/SIE).",
    )
    args = parser.parse_args()

    settings = get_settings()
    repo = get_incident_repository()
    incidents, mode = repo.list_incidents(settings, limit=50)
    if mode != "postgresql":
        print("Error: PostgreSQL is not reachable for evaluation.", file=sys.stderr)
        return 1

    by_fp = {}
    for inc in incidents:
        if inc.fingerprint in DEFAULT_EVALUATION_CASES and inc.fingerprint not in by_fp:
            by_fp[inc.fingerprint] = inc

    if not by_fp:
        print("No matching incidents found in PostgreSQL to evaluate.", file=sys.stderr)
        return 1

    validator = DiagnosisValidator()
    diagnosis_service = get_diagnosis_service()
    results = []

    for fp, inc in by_fp.items():
        case = DEFAULT_EVALUATION_CASES[fp]
        evidence = repo.list_evidence(settings, inc.id) or []
        if not evidence:
            continue

        if args.mode == "live":
            diag = diagnosis_service.diagnose_incident(settings, inc.id)
        else:
            payload = _build_baseline_payload(fp, evidence)
            diag, _ = validator.validate_and_build(
                settings,
                diagnosis_id=uuid4(),
                incident_id=inc.id,
                payload=payload,
                evidence_records=evidence,
                created_at=datetime.now(timezone.utc),
                sie_status="skipped",
            )

        results.append(
            evaluate_diagnosis_against_case(
                case=case,
                diagnosis=diag,
                actual_evidence=evidence,
            )
        )

    passed = sum(1 for r in results if r.passed_all_checks)
    report = {
        "mode": args.mode,
        "total_cases": len(results),
        "passed_cases": passed,
        "results": [r.model_dump(mode="json") for r in results],
    
    
    }
    print(json.dumps(report, indent=2))
    return 0 if passed == len(results) and results else 1


if __name__ == "__main__":
    raise SystemExit(main())
