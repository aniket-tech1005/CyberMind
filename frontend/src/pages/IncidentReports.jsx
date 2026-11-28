import React, { useCallback, useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { apiRequest } from "../api/client";
import { useToast } from "../context/ToastContext";
import EmptyState from "../components/EmptyState";
import FindingCard from "../components/FindingCard";
import LoadingState from "../components/LoadingState";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";

export default function IncidentReports() {
  const { addToast } = useToast();
  const [reports, setReports] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);

  const loadReports = useCallback(async () => {
    try {
      const list = await apiRequest("/api/reports");
      setReports(list);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].report_id);
      }
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [selectedId, addToast]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  useEffect(() => {
    if (!selectedId) return;
    apiRequest(`/api/reports/${selectedId}`)
      .then(setDetail)
      .catch((err) => addToast(err.message, "error"));
  }, [selectedId, addToast]);

  const handleExportPdf = async () => {
    if (!selectedId) return;
    setDownloading(true);
    try {
      const blob = await apiRequest(`/api/reports/${selectedId}/pdf`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${selectedId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      addToast(`Exported ${selectedId}.pdf`, "success");
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setDownloading(false);
    }
  };

  if (loading) return <LoadingState label="Loading incident reports..." />;

  if (reports.length === 0) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-bold text-white">Incident Reports</h1>
        <EmptyState
          title="No incident reports available"
          subtitle="Run an AI Investigation to automatically generate a structured report."
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Incident Reports</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Structured incident briefings with threat intel provenance, agent trail, and PDF export.
          </p>
        </div>
        {detail && (
          <button
            onClick={handleExportPdf}
            disabled={downloading}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-semibold text-white"
          >
            <Download className="w-4 h-4" />
            <span>{downloading ? "Exporting..." : "Export PDF"}</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        <div className="soc-card p-3 space-y-2 max-h-[600px] overflow-y-auto">
          {reports.map((r) => (
            <button
              key={r.report_id}
              onClick={() => setSelectedId(r.report_id)}
              className={`w-full text-left p-3 rounded-lg border transition-colors ${
                selectedId === r.report_id
                  ? "bg-blue-600/15 border-cyan-500/40"
                  : "bg-[#090E1A] border-slate-800 hover:bg-slate-800/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="font-mono text-[11px] text-cyan-300">{r.report_id}</span>
                <SeverityBadge severity={r.severity} />
              </div>
              <div className="text-xs font-medium text-slate-200 line-clamp-2">{r.title}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-3 space-y-4">
          {detail && (
            <>
              <div className="soc-card p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <FileText className="w-5 h-5 text-cyan-400" />
                    <h2 className="text-base font-semibold text-white">{detail.title}</h2>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={detail.approval_status} />
                    <span className="text-xs px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                      {detail.data_label}
                    </span>
                  </div>
                </div>
                <div className="text-xs text-slate-400">
                  Investigation: <span className="font-mono text-slate-200">{detail.investigation_id}</span> •
                  Created by: <strong className="text-slate-200">{detail.created_by}</strong>
                </div>
              </div>

              <FindingCard finding={detail.finding} />

              <div className="soc-card p-4 space-y-2 text-xs">
                <h3 className="text-sm font-semibold text-white">Threat Intelligence Provenance</h3>
                <p className="text-slate-300">
                  <strong>Label:</strong> {detail.threat_intel?.provenance || "Unverified observation"} —{" "}
                  {detail.threat_intel?.message || "no intel available"}
                </p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
