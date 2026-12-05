export function PrivacyPolicyPage() {
  return (
    <div className="card">
      <h2 className="card-title" style={{ marginBottom: 12 }}>
        Privacy and Telemetry Policy
      </h2>
      <p>
        SentriOps is a local engineering incident resolution console. Operational data
        displayed in this dashboard is queried strictly from your configured FastAPI backend and
        PostgreSQL database.
      </p>
      <ul>
        <li>
          <strong>No Credential Storage:</strong> Browser code never stores or receives Gemini API
          keys, SIE tokens, or PostgreSQL credentials.
        </li>
        <li>
          <strong>Backend Secret Redaction:</strong> Log snippets, evidence payloads, and audit
          records are sanitized by the backend prior to persistence and API delivery.
        </li>
        <li>
          <strong>Local Retention:</strong> Incident, diagnosis, approval, remediation, and audit
          records remain within your configured PostgreSQL volume.
        </li>
      </ul>
    </div>
  );
}

export function TermsPage() {
  return (
    <div className="card">
      <h2 className="card-title" style={{ marginBottom: 12 }}>
        Terms and Conditions of Operation
      </h2>
      <p>
        Use of SentriOps is governed by server-side safety policies and explicit human
        authorization requirements.
      </p>
      <ul>
        <li>
          <strong>Human Authorization Required:</strong> Mutating remediation actions cannot
          execute from the dashboard without explicit backend approval and argument hash
          validation.
        </li>
        <li>
          <strong>Independent Recovery Verification:</strong> Incident resolution occurs only after
          server-side verification checks confirm application and database health.
        </li>
        <li>
          <strong>Audit Traceability:</strong> All operator approval and remediation decisions are
          appended to the SHA-256 hash-linked audit ledger.
        </li>
      </ul>
    </div>
  );
}
