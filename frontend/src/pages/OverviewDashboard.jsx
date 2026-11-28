import React, { useEffect, useState } from "react";
import { Activity, Bot, CheckSquare, FileWarning, ShieldAlert } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";
import { useToast } from "../context/ToastContext";
import KpiCard from "../components/KpiCard";
import LoadingState from "../components/LoadingState";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import DataTable from "../components/DataTable";

export default function OverviewDashboard() {
  const { addToast } = useToast();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    apiRequest("/api/dashboard/overview")
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => addToast(err.message, "error"))
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [addToast]);

  if (loading) return <LoadingState label="Loading SOC overview..." />;
  if (!data) return null;

  const { kpis, severity_chart, timeline, recent_incidents, agents } = data;

  const incidentCols = [
    { key: "title", label: "Incident" },
    { key: "severity", label: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
    { key: "approval_status", label: "Approval", render: (r) => <StatusBadge status={r.approval_status} /> },
    {
      key: "data_label",
      label: "Label",
      render: (r) => (
        <span className="text-xs px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
          {r.data_label}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-white">Overview Dashboard</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Real-time SOC telemetry, threat severity distribution, and multi-agent readiness.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <KpiCard title="Security Logs" value={kpis.total_logs} icon={Activity} accent="blue" />
        <KpiCard title="Detections" value={kpis.total_detections} icon={ShieldAlert} accent="cyan" />
        <KpiCard title="High / Critical" value={kpis.high_or_critical} icon={FileWarning} accent="red" />
        <KpiCard title="Pending Approvals" value={kpis.pending_approvals} icon={CheckSquare} accent="amber" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Detections by Severity</h2>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severity_chart}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="severity" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0D1322", borderColor: "#1E293B", color: "#F1F5F9" }}
                />
                <Bar dataKey="count" fill="#06B6D4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Detection Timeline (UTC)</h2>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="time" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0D1322", borderColor: "#1E293B", color: "#F1F5F9" }}
                />
                <Area type="monotone" dataKey="detections" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 space-y-2">
          <h2 className="text-sm font-semibold text-white">Recent Incidents</h2>
          <DataTable
            columns={incidentCols}
            rows={recent_incidents}
            emptyTitle="No incidents reported yet"
            emptySubtitle="Upload logs and run an AI Investigation to generate incident reports."
          />
        </div>

        <div className="soc-card p-4 space-y-3">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Agent Status</h2>
          </div>
          <div className="space-y-2">
            {agents.map((ag) => (
              <div
                key={ag.name}
                className="flex items-center justify-between px-3 py-2 rounded-lg bg-[#090E1A] border border-slate-800 text-xs"
              >
                <div>
                  <div className="font-medium text-slate-200">{ag.display_name}</div>
                  <div className="text-slate-500">Runs: {ag.workload || 0}</div>
                </div>
                <StatusBadge status={ag.enabled ? ag.status : "disabled"} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
