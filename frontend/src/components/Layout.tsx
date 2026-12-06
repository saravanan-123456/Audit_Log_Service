import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Archive,
  Download,
  EyeOff,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Scale,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import type { Role } from "../types/audit";

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  roles: Role[];
}

const NAV_ITEMS: NavItem[] = [
  {
    to: "/",
    label: "Dashboard",
    icon: LayoutDashboard,
    roles: ["AUDIT_WRITER", "AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/events",
    label: "Audit Events",
    icon: FileText,
    roles: ["AUDIT_WRITER", "AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/verify",
    label: "Chain Verification",
    icon: ShieldCheck,
    roles: ["AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/retention",
    label: "Retention Policy",
    icon: Archive,
    roles: ["AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/redaction",
    label: "Redaction",
    icon: EyeOff,
    roles: ["AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/export",
    label: "Bulk Export",
    icon: Download,
    roles: ["AUDIT_READER", "COMPLIANCE_ADMIN"],
  },
  {
    to: "/compliance",
    label: "Compliance Reports",
    icon: Scale,
    roles: ["COMPLIANCE_ADMIN"],
  },
];

export function Layout() {
  const { user, logout, hasRole } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const visibleItems = NAV_ITEMS.filter((item) => hasRole(...item.roles));

  return (
    <div className="flex min-h-screen bg-slate-50">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/50 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col bg-slate-900 text-slate-100 transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-sky-400">
              Integrity Ledger
            </p>
            <h1 className="text-base font-bold text-white">Audit Log Service</h1>
          </div>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {visibleItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-brand-600 text-white"
                      : "text-slate-300 hover:bg-slate-800 hover:text-white"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-400">
          <p className="font-medium text-slate-200">{user?.username}</p>
          <p className="mt-0.5 inline-block rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-sky-300">
            {user?.role}
          </p>
          <p className="mt-2 text-[11px] leading-snug text-slate-500">
            RBAC enforced server-side on every FastAPI endpoint.
          </p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-200 bg-white px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-50 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-xs font-medium text-slate-500">
              Tamper-Evident Cryptographic Audit Console
            </span>
          </div>

          <button
            type="button"
            onClick={logout}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
