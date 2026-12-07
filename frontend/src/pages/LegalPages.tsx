import { getConfiguredDomain } from "../api/client";
import { LockIcon, ShieldIcon } from "../components/Icons";

export function PrivacyPolicyPage() {
  const domain = getConfiguredDomain();

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title-row">
          <LockIcon size={16} />
          <h2 className="card-title">Privacy and Telemetry Policy</h2>
        </div>
        <span className="mono subtext">{domain}</span>
      </div>
      <p>
        SentriOps is an engineering incident resolution and observability console running under{" "}
        <span className="mono">{domain}</span>. Operational data displayed in this console is
        queried strictly from your configured FastAPI backend and PostgreSQL database.
      </p>
      <ul>
        <li>
          <strong>Zero Browser Credentials:</strong> Browser code never stores, caches, or
          receives Gemini API keys, SIE credentials, or PostgreSQL connection passwords.
        </li>
        <li>
          <strong>Server-Side Secret Redaction:</strong> Application logs, evidence snapshots, and
          audit ledger entries are sanitized by the backend before persistence and API delivery.
        </li>
        <li>
          <strong>Controlled Retention:</strong> Incident metadata, evidence items, validated
          diagnoses, approval requests, remediation attempts, and audit records reside inside your
          configured PostgreSQL instance.
        </li>
      </ul>
    </div>
  );
}

export function TermsPage() {
  const domain = getConfiguredDomain();

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title-row">
          <ShieldIcon size={16} />
          <h2 className="card-title">Terms and Conditions of Operation</h2>
        </div>
        <span className="mono subtext">{domain}</span>
      </div>
      <p>
        Operation of SentriOps on <span className="mono">{domain}</span> is governed by
        server-enforced safety policies and mandatory human authorization controls.
      </p>
      <ul>
        <li>
          <strong>Explicit Human Authorization:</strong> Mutating remediation actions and tool calls
          cannot execute from the console without backend approval verification and matching
          argument hash validation.
        </li>
        <li>
          <strong>Independent Recovery Verification:</strong> Incidents transition to resolved only
          when backend health, database connectivity, diagnostic, and signal checks verify
          recovery.
        </li>
        <li>
          <strong>Audit Ledger Traceability:</strong> All operator approval, rejection, execution,
          and verification actions are recorded in the SHA-256 hash-linked PostgreSQL audit ledger.
        </li>
      </ul>
    </div>
  );
}
