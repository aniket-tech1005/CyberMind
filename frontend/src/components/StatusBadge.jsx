import React from "react";

const STYLES = {
  completed: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  approved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  allow: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  running: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  idle: "bg-blue-500/15 text-blue-300 border-blue-500/30",
  pending: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  more_investigation_requested: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  rejected: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  deny: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  failed: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  disabled: "bg-slate-600/20 text-slate-400 border-slate-600/40",
};

export default function StatusBadge({ status = "idle" }) {
  const key = String(status).toLowerCase();
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${
        STYLES[key] || "bg-slate-500/15 text-slate-300 border-slate-500/30"
      }`}
    >
      {key.replaceAll("_", " ")}
    </span>
  );
}
