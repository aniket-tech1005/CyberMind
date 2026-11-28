import React, { useCallback, useEffect, useState } from "react";
import { Search, Upload } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import DataTable from "../components/DataTable";
import FindingCard from "../components/FindingCard";
import LoadingState from "../components/LoadingState";
import Modal from "../components/Modal";
import SeverityBadge from "../components/SeverityBadge";

export default function ThreatDetection() {
  const { hasRole } = useAuth();
  const { addToast } = useToast();
  const canUpload = hasRole("admin", "analyst");

  const [detections, setDetections] = useState([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [file, setFile] = useState(null);

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [minRisk, setMinRisk] = useState("");
  const [selected, setSelected] = useState(null);

  const fetchDetections = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set("search", search.trim());
      if (severity) params.set("severity", severity);
      if (minRisk !== "") params.set("min_risk", minRisk);
      const res = await apiRequest(`/api/detections?${params.toString()}`);
      setDetections(res);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [search, severity, minRisk, addToast]);

  useEffect(() => {
    fetchDetections();
  }, [fetchDetections]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) return;
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await apiRequest("/api/logs/upload", {
        method: "POST",
        body: formData,
      });
      addToast(res.summary, "success");
      setFile(null);
      fetchDetections();
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setUploading(false);
    }
  };

  const columns = [
    { key: "event_type", label: "Event Type" },
    { key: "timestamp", label: "Timestamp", render: (r) => <span className="text-xs font-mono">{r.timestamp}</span> },
    { key: "severity", label: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
    {
      key: "risk_score",
      label: "Risk Score",
      render: (r) => <span className="font-semibold text-cyan-300">{r.risk_score}</span>,
    },
    { key: "evidence", label: "Evidence", render: (r) => <span className="text-xs text-slate-300">{r.evidence}</span> },
    {
      key: "explanation",
      label: "Explanation",
      render: (r) => (
        <div className="space-y-1">
          <div className="text-xs text-slate-300">{r.explanation}</div>
          <button
            onClick={() => setSelected(r)}
            className="text-xs text-cyan-400 hover:underline font-medium"
          >
            Inspect 6-part finding
          </button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white">Threat Detection</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Upload CSV/JSON logs for rule-based signature + Isolation Forest anomaly detection.
        </p>
      </div>

      {canUpload ? (
        <form onSubmit={handleUpload} className="soc-card p-4 flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".csv,.json"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:bg-slate-800 file:text-slate-200 hover:file:bg-slate-700"
          />
          <button
            type="submit"
            disabled={!file || uploading}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-semibold text-white"
          >
            <Upload className="w-4 h-4" />
            <span>{uploading ? "Analyzing..." : "Upload & Detect"}</span>
          </button>
        </form>
      ) : (
        <div className="soc-card p-3 text-xs text-slate-400">
          Viewer role: log upload is restricted to Analysts and Admins.
        </div>
      )}

      <div className="soc-card p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="relative md:col-span-2">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, username, rule hit, evidence..."
            className="soc-input w-full pl-9 pr-3 py-2 text-xs"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="soc-input px-3 py-2 text-xs"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={minRisk}
          onChange={(e) => setMinRisk(e.target.value)}
          className="soc-input px-3 py-2 text-xs"
        >
          <option value="">Any Risk Score</option>
          <option value="80">Risk &ge; 80</option>
          <option value="60">Risk &ge; 60</option>
          <option value="40">Risk &ge; 40</option>
        </select>
      </div>

      {loading ? <LoadingState label="Loading detections..." /> : <DataTable columns={columns} rows={detections} />}

      <Modal
        open={Boolean(selected)}
        title="Detection Finding Details"
        onClose={() => setSelected(null)}
      >
        {selected && <FindingCard finding={selected} />}
      </Modal>
    </div>
  );
}
