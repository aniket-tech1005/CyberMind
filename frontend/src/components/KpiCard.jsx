import React from "react";

export default function KpiCard({ title, value, subtitle, icon: Icon, accent = "cyan" }) {
  const accentMap = {
    cyan: "text-cyan-400 bg-cyan-500/10 border-cyan-500/20",
    blue: "text-blue-400 bg-blue-500/10 border-blue-500/20",
    green: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    amber: "text-amber-400 bg-amber-500/10 border-amber-500/20",
    red: "text-rose-400 bg-rose-500/10 border-rose-500/20",
  };

  return (
    <div className="soc-card p-4 flex items-start justify-between gap-3">
      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 font-medium">{title}</p>
        <p className="text-2xl font-semibold text-slate-100 mt-1">{value}</p>
        {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-lg border ${accentMap[accent] || accentMap.cyan}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </div>
  );
}
