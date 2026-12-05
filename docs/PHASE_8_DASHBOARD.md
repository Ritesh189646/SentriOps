# SentriOps - Phase 8: Dashboard & Agent Observability

Phase 8 adds a standalone React + Vite + TypeScript SRE engineering dashboard in [frontend/](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend) communicating strictly with the existing FastAPI backend over HTTP.

## 1. Frontend Architecture

- **Framework:** React 18, Vite 6, TypeScript 5, React Router 6
- **API Layer:** [client.ts](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/api/client.ts) (`SentriOpsApiClient`) with `AbortController` timeouts, structured HTTP error handling, and environment-configured `VITE_API_BASE_URL`
- **Polling:** [usePolling.ts](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/hooks/usePolling.ts) prevents overlapping concurrent requests via an in-flight ref guard
- **Design System:** Clean high-contrast engineering styling in [index.css](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/styles/index.css) with SVG status indicators, no fabricated telemetry, no client-side secrets, and explicit loading/empty/error states

## 2. Pages and Components Implemented

- [OverviewPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/OverviewPage.tsx): Real incident counts, severity breakdown, monitoring cycle controls (`POST /monitoring/run`), backend/DB health, integration readiness, and recent incidents.
- [IncidentsPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/IncidentsPage.tsx): Search by incident ID/title, filter by status and severity, sort newest/oldest, and paginate.
- [IncidentDetailPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/IncidentDetailPage.tsx): Six tabs for Overview, Evidence, Diagnosis (`POST /diagnosis/{id}`), Investigation (`POST /investigation/{id}/run`), Remediation & Recovery Verification (`POST /remediation/{id}/propose`, `/execute`, `/verify`), and Incident Audit Trail.
- [ApprovalsPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/ApprovalsPage.tsx): Human approval queue with explicit confirmation modal displaying risk level, exact arguments, arguments hash, expiration checks, duplicate submission lock, and Phase 6 `approve`/`reject` API integration.
- [ObservabilityPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/ObservabilityPage.tsx): Live-polling sanitized `audit_ledger` stream (`GET /audit`), event type filter, and SHA-256 chain integrity badge (`GET /audit/verify`).
- [StatusPage.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/StatusPage.tsx): Truthful live status matrix for FastAPI, PostgreSQL, SIE, Gemini, MCP, Monitoring, Safety Policy, Audit Ledger, and Remediation Registry, clearly noting verification scope.
- [LegalPages.tsx](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/src/pages/LegalPages.tsx): Privacy Policy (`/privacy`) and Terms and Conditions (`/terms`) operational notices.

## 3. Backend Dependency Added

- Added configurable `cors_allowed_origins` in [config.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/config.py) and mounted FastAPI `CORSMiddleware` in [main.py](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/backend/app/main.py) so browser clients on `http://localhost:5173` / `4173` can call `http://localhost:8000`.

## 4. Environment Configuration

Configured in [frontend/.env.example](file:///c:/Users/acerr/Desktop/desktop/Agentic%20Businesses%20in%20India/sentriops/frontend/.env.example):

```env
VITE_API_BASE_URL=http://localhost:8000
VITE_APP_DOMAIN=ops.sentriops.local
VITE_POLL_INTERVAL_MS=15000
```

## 5. Development, Build & Test Commands

```bash
cd frontend
npm install
npm run dev      # Starts Vite dev server at http://127.0.0.1:5173
npm test         # Runs Vitest unit tests (mocked API responses)
npm run build    # TypeScript check (tsc -b) + Vite production build (dist/)
```

## 6. Known Limitations

- **MCP & External AI Runtime Probes:** `GET /tools` verifies registry availability rather than executing a live MCP stdio call, and `GET /ai/status` verifies Gemini key configuration without triggering a paid LLM completion.
- **No Unauthenticated Shell/Mutation Bypass:** Mutating remediation execution (`POST /remediation/{id}/execute`) stays blocked server-side until approved via `POST /approvals/{id}/approve`.
- **No WebSocket Streaming:** Agent Activity relies on fixed-interval HTTP polling (`VITE_POLL_INTERVAL_MS`) because the backend exposes HTTP REST endpoints without a message broker.
