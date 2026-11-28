import React from "react";
import { useAuth } from "../context/AuthContext";
import KpiCard from "./KpiCard";

export default function SectionShell({ title, description }) {
  const { user } = useAuth();
  return (
    <div className="space-y-4">
      <div className="soc-card p-6">
        <h2 className="text-lg font-semibold text-white">{title}</h2>
        <p className="text-sm text-slate-400 mt-1">{description}</p>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <KpiCard title="Authenticated User" value={user?.username || "-"} accent="cyan" />
        <KpiCard title="Assigned Role" value={user?.role || "-"} accent="blue" />
        <KpiCard title="Execution Policy" value="Advisory Only" accent="green" />
      </div>
    </div>
  );
}
