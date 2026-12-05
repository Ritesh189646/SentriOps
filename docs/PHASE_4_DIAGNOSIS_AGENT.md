# SentriOps — Phase 4: Evidence-Grounded Incident Diagnosis Agent

Phase 4 adds a controlled, read-only diagnosis pipeline that turns collected Phase 2 evidence and Phase 3 SIE retrieval into a validated, explainable diagnosis stored with full history in PostgreSQL.

## 1. Diagnosis Pipeline

When `POST /diagnosis/{incident_id}` is called:

1. `DiagnosisService` loads the `IncidentRecord` from PostgreSQL (`404` if missing).
2. It loads all Phase 2 `EvidenceRecord` items for that incident (`422` if zero evidence exists).
3. It queries the existing `EvidenceIndexingService` (SIE) to retrieve the most relevant evidence items.
   - If `DIAGNOSIS_REQUIRE_SIE=false` (default) and SIE is unconfigured/unavailable, `sie_status` records `"unconfigured"`/`"unavailable"` and the pipeline continues using Phase 2 PostgreSQL evidence.
   - If `DIAGNOSIS_REQUIRE_SIE=true` and SIE is unavailable, the request fails cleanly with `503`.
4. `EvidenceContextBuilder` builds a bounded (`DIAGNOSIS_MAX_CONTEXT_CHARS`), sanitized prompt enclosing untrusted evidence inside `<untrusted_evidence_data>...</untrusted_evidence_data>`.
5. `GeminiService.generate_structured_output` calls Gemini with `response_schema=GeminiDiagnosisPayload`.
6. `DiagnosisValidator` checks structure, length limits, evidence reference existence in PostgreSQL, source integrity, and certainty rules (`502` if invalid).
7. `DiagnosisRepository.save_diagnosis` inserts a new row into `incident_diagnoses` (preserving all prior diagnoses).
8. The validated `DiagnosisRecord` is returned.

## 2. SIE Retrieval Role & Gemini Reasoning Role

- **SIE (Phase 3 reuse):** Orders and prioritizes relevant evidence records via semantic similarity (`SIEClient.encode`) and optional cross-encoder reranking (`SIEClient.score`), without inventing embeddings if SIE is offline.
- **Gemini (Phase 3 reuse):** Produces structured reasoning separating:
  - `observed_facts` (each tied to an `evidence_id`)
  - `inferences` (logical deductions from observed facts)
  - `hypotheses` (unconfirmed candidate explanations with missing information)
  - `unknowns` (explicit gaps)
  - `supporting_evidence`, `contradicting_evidence`, `alternative_causes`, `uncertainty`, and read-only `recommended_investigation_steps`.

## 3. Evidence Validation

`DiagnosisValidator` rejects any model output (`HTTP 502`, stored with `validation_status='rejected'`) if:
- Any `evidence_id` in `observed_facts`, `supporting_evidence`, `contradicting_evidence`, or `hypotheses` does not exist in PostgreSQL for that incident.
- `supporting_evidence` and `observed_facts` contain zero references when evidence exists.
- `summary`, `most_likely_cause`, or `uncertainty` is empty, or total JSON exceeds `DIAGNOSIS_MAX_RESPONSE_CHARS`.
- `confidence == "high"` is claimed with fewer than 2 independent supporting evidence items, alongside `"Insufficient evidence"`, or with contradicting evidence and no `alternative_causes`.

The validator also overwrites each reference's `source` field directly from PostgreSQL's `EvidenceRecord.source` so source names cannot be spoofed.

## 4. Confidence and Uncertainty

Confidence is strictly qualitative—never a calibrated probability:
- **`low`**: Weak, partial, or ambiguous evidence; significant uncertainty remains.
- **`medium`**: Multiple relevant observations support the leading hypothesis, though alternative causes remain.
- **`high`**: Multiple independent observations strongly and consistently support the conclusion.

When evidence is insufficient to pinpoint a root cause, the diagnosis explicitly sets `most_likely_cause` to `"Insufficient evidence to determine the root cause."`, `confidence` to `"low"`, and `validation_status` to `"insufficient_evidence"`.

## 5. Database Persistence

Migration `003_create_incident_diagnoses` adds `incident_diagnoses`:
- Stores `diagnosis_id` (PK), `incident_id` (FK -> `incidents.id`), `summary`, `structured_diagnosis` (`JSONB`), `evidence_references` (`JSONB`), `model_provider`, `model_name`, `validation_status`, `error_category`, `error_message`, and `created_at`.
- Every diagnosis creates a new row; prior diagnoses are never overwritten.
- Hidden chain-of-thought is never stored.

## 6. API Usage & Failure Handling

| Endpoint | Method | Description |
| --- | --- | --- |
| `/diagnosis/{incident_id}` | `POST` | Generate, validate, persist, and return a new diagnosis |
| `/diagnosis/{incident_id}` | `GET` | Retrieve the latest validated diagnosis |
| `/diagnosis/{incident_id}/history` | `GET` | Retrieve all preserved diagnoses newest first (`limit`, `offset`) |

Error codes:
- `404`: Incident not found (or no diagnosis generated yet on `GET`).
- `422`: No evidence available for the incident (`POST`).
- `502`: Gemini returned malformed JSON or failed `DiagnosisValidator` checks.
- `503`: `GEMINI_API_KEY` missing, Gemini API unavailable/timeout, required SIE unavailable, or PostgreSQL persistence failed.

## 7. Security Boundaries

- All logs, error strings, and evidence payloads are treated as **untrusted data** inside `<untrusted_evidence_data>` delimiters.
- Secrets (`POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `SIE_API_KEY`, DSN credentials, Bearer tokens) are redacted before building prompts, logging, or persisting diagnoses.
- The diagnosis agent has **no** shell execution, container restart, file modification, or remediation capabilities.

## 8. Evaluation Methodology

[diagnosis_evaluation.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/diagnosis_evaluation.py) and [evaluate_diagnosis.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/scripts/evaluate_diagnosis.py) define ground-truth rubric expectations for `postgres:connectivity_unavailable`, `app:repeated_error_logs`, and `app:http_5xx_spike`, checking:
1. Evidence reference validity against PostgreSQL
2. Coverage of must-not-ignore evidence types
3. Supporting evidence & root-cause alignment
4. Uncertainty & confidence consistency
5. Alternative causes considered
6. Actionable read-only investigation steps

Run baseline evaluation (no external API cost):
```bash
docker-compose exec api python -c "import sys; sys.path.insert(0, '/app')"
python scripts/evaluate_diagnosis.py --mode baseline
```
Run live evaluation (when `GEMINI_API_KEY` is configured in `.env`):
```bash
python scripts/evaluate_diagnosis.py --mode live
```
