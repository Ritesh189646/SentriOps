# SentriOps — Phase 3: SIE + Gemini Integration Foundation

Phase 3 connects **Superlinked Inference Engine (SIE)** and **Google Gemini** to the existing Phase 2 incident and evidence pipeline—strictly for **limited, evidence-grounded analysis** without autonomous actions or remediation.

## 1. Architecture Overview

```text
Phase 2 Evidence (PostgreSQL: evidence)
        │
        ▼  POST /ai/index-incident/{incident_id}
EvidenceIndexingService (sanitize secrets + SHA-256 hash)
        │
        ├──► SIEClient.encode()  ──► Store vectors in indexed_evidence
        │
        ▼  POST /ai/analyze-incident/{incident_id}
Semantic Retrieval (cosine similarity + optional SIEClient.score() reranking)
        │
        ▼
GeminiService (google-genai SDK, Pydantic structured output)
        │
        ▼  Verify every cited evidence_id exists
Persist audit record in PostgreSQL (incident_analyses)
```

## 2. SIE Architecture and Setup

SentriOps uses the official **`sie-sdk`** Python SDK (`SIEClient` and `Item`) in [sie_service.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/sie_service.py).

### Running an SIE Server Locally (Separate Container)

SIE is not bundled into the Phase 3 `docker-compose.yml` by default so the core stack starts cleanly even without GPU/model weights. To run SIE locally:

```bash
docker run -d --name sie-server -p 8080:8080 -v sie-hf-cache:/root/.cache/huggingface superlinked/sie-server
```

Wait until SIE reports ready, then set `SIE_BASE_URL` in `.env`:
- From the host: `SIE_BASE_URL=http://localhost:8080`
- From inside the `api` Docker container (on Windows/macOS Docker Desktop): `SIE_BASE_URL=http://host.docker.internal:8080`

### SIE Smoke-Test Commands

```bash
curl -i http://localhost:8080/healthz
curl -i http://localhost:8080/readyz
```

Once `SIE_BASE_URL` is set, run the optional SDK smoke test:

```bash
RUN_LIVE_SIE_SMOKE=1 pytest backend/tests/test_live_phase3_smoke.py -v
```

## 3. Gemini API Setup

SentriOps uses the official **`google-genai`** Python SDK (`from google import genai`) in [gemini_service.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/services/gemini_service.py):

1. Obtain an API key from Google AI Studio (`https://aistudio.google.com/`).
2. Add it to your local `.env` (never commit `.env` or hardcode keys):
   ```env
   GEMINI_API_KEY=your_api_key_here
   GEMINI_MODEL=gemini-2.5-flash
   ```
3. Run the optional Gemini smoke test (only when you intentionally want to make a live API call):
   ```bash
   RUN_LIVE_GEMINI_SMOKE=1 pytest backend/tests/test_live_phase3_smoke.py -v
   ```

## 4. Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `SIE_BASE_URL` | *(empty)* | Base URL of the SIE server (e.g. `http://localhost:8080`) |
| `SIE_API_KEY` | *(empty)* | Optional API key if using SIE Serverless |
| `SIE_EMBEDDING_MODEL` | `BAAI/bge-m3` | Embedding model passed to `SIEClient.encode` |
| `SIE_RERANK_MODEL` | `BAAI/bge-reranker-v2-m3` | Cross-encoder reranker passed to `SIEClient.score` (leave blank to skip reranking) |
| `SIE_TIMEOUT_SECONDS` | `15.0` | Timeout in seconds for SIE calls |
| `SIE_TOP_K` | `5` | Maximum retrieved evidence items returned to analysis |
| `GEMINI_API_KEY` | *(empty)* | Google Gemini API key (never logged or exposed) |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model ID |
| `GEMINI_TIMEOUT_SECONDS` | `30.0` | Request timeout (converted to milliseconds for `types.HttpOptions`) |
| `GEMINI_MAX_RETRIES` | `2` | Retries for transient `ServerError`/timeouts only (never retries 4xx client errors) |

## 5. How Evidence Is Indexed

1. `POST /ai/index-incident/{incident_id}` reads existing Phase 2 `evidence` rows without modifying or deleting them.
2. `prepare_evidence_text` recursively redacts secrets (`POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `SIE_API_KEY`, DSN passwords, Bearer tokens) and computes a SHA-256 `content_hash`.
3. Each record receives a deterministic identifier `idx-<evidence_id>`.
4. If `indexed_evidence` already has `status='indexed'` with the same `content_hash` and `embedding_model`, SIE is **not** called again (`skipped_unchanged`).
5. Otherwise, `SIEClient.encode(...)` embeds the prepared text and persists the vector (or records `status='failed'` and a sanitized `error_message` if SIE is unavailable).

## 6. How Semantic Retrieval Works

During `POST /ai/analyze-incident/{incident_id}`:
1. `EvidenceIndexingService.retrieve_relevant_evidence` embeds the incident query (`is_query=True`) via SIE.
2. It computes cosine similarity against all `'indexed'` vectors for that incident in `indexed_evidence`.
3. When `SIE_RERANK_MODEL` is configured, top candidates are reranked using `SIEClient.score(...)`. If reranking fails, it degrades gracefully to embedding similarity.
4. If SIE is unconfigured or unavailable, no fake embeddings are generated—`service_status.sie` reports `"unconfigured"` or `"unavailable"`, and analysis proceeds honestly using Phase 2 evidence directly (or fails if Gemini is also unconfigured).

## 7. How to Run Analysis and Verify Evidence References

1. Check AI readiness (no secrets returned):
   ```bash
   curl http://localhost:8000/ai/status
   ```
2. Index an incident's evidence:
   ```bash
   curl -X POST http://localhost:8000/ai/index-incident/<INCIDENT_ID>
   ```
3. Run limited analysis:
   ```bash
   curl -X POST http://localhost:8000/ai/analyze-incident/<INCIDENT_ID>
   ```
4. **How grounding is enforced:** Every `evidence_id` in `observed_facts` and `evidence_references` is validated against the incident's real Phase 2 `evidence` IDs before returning or persisting. Invented IDs or malformed JSON are rejected with HTTP `502` and logged as `invalid_evidence_reference` / `invalid_output` in `incident_analyses`.
5. **Audit persistence:** Validated results (and failures) are stored in PostgreSQL `incident_analyses` without hidden chain-of-thought.

## 8. API Errors and Troubleshooting

| HTTP Code | Meaning | Typical Cause |
| --- | --- | --- |
| `404 Not Found` | Incident missing | `incident_id` does not exist in `incidents` |
| `502 Bad Gateway` | Invalid model output | Gemini returned malformed JSON or cited a non-existent `evidence_id` |
| `503 Service Unavailable` | External AI unavailable | `GEMINI_API_KEY` missing, Gemini API error/timeout, or `SIE_BASE_URL` unreachable during indexing |

## 9. Live Verification Status

- **Verified live in this environment:** FastAPI `/ai/status`, `/ai/index-incident/{id}`, `/ai/analyze-incident/{id}` against PostgreSQL `002_create_ai_indexing_and_analysis` tables, plus full mocked unit & API tests (`sie-sdk` and `google-genai` SDK interfaces verified).
- **Pending live external credentials/servers (unless configured locally):**
  - Live `SIE_BASE_URL` server (`http://localhost:8080` was not running during implementation).
  - Live `GEMINI_API_KEY` generation (`GEMINI_API_KEY` was not set in the environment during implementation).
