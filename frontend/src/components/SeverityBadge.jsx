import React from "react";

const STYLES = {
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

export default function SeverityBadge({ severity = "info" }) {
  const key = String(severity).toLowerCase();
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold uppercase border ${
        STYLES[key] || STYLES.info
      }`}
    >
      {key}
    </span>
  );
}
