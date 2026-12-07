import { useState, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { getConfiguredDomain } from "../api/client";
import {
  ActivityIcon,
  AlertIcon,
  CloseIcon,
  GlobeIcon,
  LockIcon,
  MenuIcon,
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
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const closeMobile = () => setMobileMenuOpen(false);

  return (
    <div className="app-shell">
      <aside
        className={`sidebar${mobileMenuOpen ? " sidebar-open" : ""}`}
        aria-label="Primary navigation"
      >
        <div className="brand-block">
          <div className="brand-identity">
            <div className="brand-mark" aria-hidden="true">
              <PulseIcon size={17} strokeWidth={2} />
            </div>
            <div>
              <div className="brand-title">SentriOps</div>
              <div className="brand-subtitle">SRE Agent Console</div>
            </div>
          </div>
          <button
            type="button"
            className="mobile-close-btn"
            aria-label="Close navigation menu"
            onClick={closeMobile}
          >
            <CloseIcon size={16} />
          </button>
        </div>

        <div className="nav-section-label">Operations</div>
        <nav className="nav-list">
          <NavLink
            to="/"
            end
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <PulseIcon size={16} strokeWidth={1.8} />
            <span>Operational Overview</span>
          </NavLink>
          <NavLink
            to="/incidents"
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <AlertIcon size={16} strokeWidth={1.8} />
            <span>Incidents</span>
          </NavLink>
          <NavLink
            to="/approvals"
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ShieldIcon size={16} strokeWidth={1.8} />
            <span>Human Approval Queue</span>
            {pendingApprovalCount > 0 && (
              <span className="nav-count" aria-label="Pending approvals count">
                {pendingApprovalCount}
              </span>
            )}
          </NavLink>
          <NavLink
            to="/observability"
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ActivityIcon size={16} strokeWidth={1.8} />
            <span>Agent Activity</span>
          </NavLink>
          <NavLink
            to="/status"
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <ServerIcon size={16} strokeWidth={1.8} />
            <span>System Status</span>
          </NavLink>
          <NavLink
            to="/service-testing"
            onClick={closeMobile}
            className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
          >
            <GlobeIcon size={16} strokeWidth={1.8} />
            <span>Service Testing</span>
          </NavLink>
        </nav>

        <div className="sidebar-meta">
          <div className="sidebar-meta-row">
            <span>Host</span>
            <span className="mono">{domain}</span>
          </div>
          <div className="sidebar-meta-row">
            <span>Policy Gate</span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <LockIcon size={12} /> Server-enforced
            </span>
          </div>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Open navigation menu"
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((prev) => !prev)}
            >
              <MenuIcon size={18} />
            </button>
            <h1 className="topbar-title">{title}</h1>
          </div>
          <div className="topbar-meta">
            <span className="topbar-domain mono">{domain}</span>
            <span>API Status:</span>
            <StatusBadge value={backendHealthStatus || "Unavailable"} />
          </div>
        </header>

        <main className="page-content">{children}</main>

        <footer className="site-footer">
          <span>
            SentriOps Operations Console | Host: <span className="mono">{domain}</span>
          </span>
          <div className="footer-links">
            <NavLink to="/privacy">Privacy Policy</NavLink>
            <NavLink to="/terms">Terms and Conditions</NavLink>
          </div>
        </footer>
      </div>
    </div>
  );
}
