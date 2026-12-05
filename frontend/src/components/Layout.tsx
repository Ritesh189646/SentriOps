import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { getConfiguredDomain } from "../api/client";
import {
  ActivityIcon,
  AlertIcon,
  PulseIcon,
  ServerIcon,
  ShieldIcon,
} from "./Icons";
import { StatusBadge } from "./StatusBadge";

interface LayoutProps {
  title: string;
  backendHealthStatus?: string | null;
  pendingApprovalCount?: number;
  children: ReactNode;
}

export function Layout({
  title,
  backendHealthStatus,
  pendingApprovalCount = 0,
  children,
}: LayoutProps) {
  const domain = getConfiguredDomain();

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand-block">
          <div className="brand-mark" aria-hidden="true">
            <PulseIcon />
          </div>
          <div>
            <div className="brand-title">SentriOps</div>
            <div className="brand-subtitle">SRE Agent Console</div>
          </div>
        </div>

        <nav className="nav-list">
          <NavLink
            to="/"
            end
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <PulseIcon />
            <span>Overview</span>
          </NavLink>
          <NavLink
            to="/incidents"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <AlertIcon />
            <span>Incidents</span>
          </NavLink>
          <NavLink
            to="/approvals"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ShieldIcon />
            <span>Approvals</span>
            {pendingApprovalCount > 0 && (
              <span className="nav-count" aria-label="Pending approvals count">
                {pendingApprovalCount}
              </span>
            )}
          </NavLink>
          <NavLink
            to="/observability"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ActivityIcon />
            <span>Agent Activity</span>
          </NavLink>
          <NavLink
            to="/status"
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ServerIcon />
            <span>System Status</span>
          </NavLink>
        </nav>

        <div className="sidebar-meta">
          <div>Domain: <span className="mono">{domain}</span></div>
          <div>Safety: Server-enforced</div>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <h1 className="topbar-title">{title}</h1>
          <div className="topbar-meta">
            <span>API Status:</span>
            <StatusBadge value={backendHealthStatus || "Unavailable"} />
          </div>
        </header>

        <main className="page-content">{children}</main>

        <footer className="site-footer">
          <span>SentriOps Operations Console | Host: <span className="mono">{domain}</span></span>
          <div className="footer-links">
            <NavLink to="/privacy">Privacy Policy</NavLink>
            <NavLink to="/terms">Terms and Conditions</NavLink>
          </div>
        </footer>
      </div>
    </div>
  );
}
