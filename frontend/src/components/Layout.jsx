import React, { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  Bot,
  CheckSquare,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Scale,
  ScrollText,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import DemoBanner from "./DemoBanner";

export const NAV_ITEMS = [
  { to: "/", label: "Overview Dashboard", icon: LayoutDashboard, roles: ["admin", "analyst", "viewer"] },
  { to: "/detection", label: "Threat Detection", icon: ShieldAlert, roles: ["admin", "analyst", "viewer"] },
  { to: "/investigations", label: "AI Investigation", icon: Activity, roles: ["admin", "analyst", "viewer"] },
  { to: "/logs", label: "Security Logs", icon: ScrollText, roles: ["admin", "analyst", "viewer"] },
  { to: "/agents", label: "Agent Management", icon: Bot, roles: ["admin", "analyst"] },
  { to: "/ethics", label: "Ethical AI Control", icon: Scale, roles: ["admin", "analyst", "viewer"] },
  { to: "/approvals", label: "Human Approval Center", icon: CheckSquare, roles: ["admin", "analyst", "viewer"] },
  { to: "/reports", label: "Incident Reports", icon: FileText, roles: ["admin", "analyst", "viewer"] },
  { to: "/settings", label: "Settings", icon: SettingsIcon, roles: ["admin"] },
];

const ROLE_BADGE_STYLES = {
  admin: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  analyst: "bg-blue-500/15 text-blue-300 border-blue-500/40",
  viewer: "bg-slate-600/20 text-slate-300 border-slate-500/40",
};

export default function Layout({ children }) {
  const { user, demoMode, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const visibleNav = NAV_ITEMS.filter((item) => item.roles.includes(user?.role));

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen flex bg-[#070B14] text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0A101E] border-r border-slate-800 flex flex-col transition-transform md:static md:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider text-white">CYBERMIND</div>
              <div className="text-[11px] text-slate-400">Ethical SOC Platform</div>
            </div>
          </div>
          <button
            onClick={() => setMobileOpen(false)}
            className="md:hidden text-slate-400 hover:text-white"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-blue-600/20 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/40"
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs text-slate-500">
          Advisory-Only Mode • Human Approval Required
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-[#0A101E] border-b border-slate-800 px-4 md:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="md:hidden text-slate-300 hover:text-white"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-xs uppercase tracking-widest text-slate-400 hidden sm:inline">
              Autonomous Cybersecurity Intelligence
            </span>
          </div>

          <div className="flex items-center gap-3">
            <span
              className={`px-2.5 py-1 rounded-md text-xs font-semibold uppercase border ${
                ROLE_BADGE_STYLES[user?.role] || ROLE_BADGE_STYLES.viewer
              }`}
            >
              {user?.role || "viewer"}
            </span>
            <span className="text-sm text-slate-300 hidden sm:inline">{user?.username}</span>
            <button
              onClick={handleLogout}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Logout</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 space-y-5 overflow-y-auto">
          {demoMode && <DemoBanner />}
          {children}
        </main>
      </div>
    </div>
  );
}
