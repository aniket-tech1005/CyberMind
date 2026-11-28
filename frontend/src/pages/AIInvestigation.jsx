import React, { useCallback, useEffect, useState } from "react";
import { Play } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import AgentGraph from "../components/AgentGraph";
import FindingCard from "../components/FindingCard";
import LoadingState from "../components/LoadingState";
import StatusBadge from "../components/StatusBadge";

export default function AIInvestigation() {
  const { hasRole } = useAuth();
  const { addToast } = useToast();
  const canRun = hasRole("admin", "analyst");

  const [requestText, setRequestText] = useState(
    "Investigate recent brute-force and anomalous authentication activity"
  );
  const [submitting, setSubmitting] = useState(false);
  const [investigations, setInvestigations] = useState([]);
  const [activeId, setActiveId] = useState("");
  const [detail, setDetail] = useState(null);
  const [graph, setGraph] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadList = useCallback(async () => {
    try {
      const list = await apiRequest("/api/investigations");
      setInvestigations(list);
      if (!activeId && list.length > 0) {
        setActiveId(list[0].investigation_id);
      }
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [activeId, addToast]);

  const loadDetail = useCallback(async (id) => {
    if (!id) return;
    try {
      const [d, g] = await Promise.all([
        apiRequest(`/api/investigations/${id}`),
        apiRequest(`/api/investigations/${id}/graph`),
      ]);
      setDetail(d);
      setGraph(g);
    } catch (err) {
      addToast(err.message, "error");
    }
  }, [addToast]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    if (activeId) {
      loadDetail(activeId);
    }
  }, [activeId, loadDetail]);

  // Poll while investigation is running
  useEffect(() => {
    if (!detail || detail.status !== "running") return;
    const timer = setInterval(() => {
      loadDetail(detail.investigation_id);
    }, 1000);
    return () => clearInterval(timer);
  }, [detail, loadDetail]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!requestText.trim()) return;
    setSubmitting(true);
    try {
      const res = await apiRequest("/api/investigations", {
        method: "POST",
        body: JSON.stringify({ request: requestText.trim() }),
      });
      addToast("Multi-agent investigation started", "success");
      setActiveId(res.investigation_id);
      await loadList();
      await loadDetail(res.investigation_id);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingState label="Loading AI investigations..." />;

  const agentRecords = detail?.agent_records ? Object.values(detail.agent_records) : [];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white">AI Investigation</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          7-agent LangGraph investigation pipeline with PII masking, verification retries, and policy gating.
        </p>
      </div>

      {canRun && (
        <form onSubmit={handleSubmit} className="soc-card p-4 flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            required
            minLength={5}
            value={requestText}
            onChange={(e) => setRequestText(e.target.value)}
            placeholder="Describe the security investigation request..."
            className="soc-input flex-1 px-3 py-2 text-sm"
          />
          <button
            type="submit"
            disabled={submitting}
            className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-semibold text-white shrink-0"
          >
            <Play className="w-4 h-4" />
            <span>{submitting ? "Starting..." : "Run Investigation"}</span>
          </button>
        </form>
      )}

      {investigations.length > 0 && (
        <div className="flex items-center gap-3">
          <label className="text-xs text-slate-400">Select Investigation:</label>
          <select
            value={activeId}
            onChange={(e) => setActiveId(e.target.value)}
            className="soc-input px-3 py-1.5 text-xs"
          >
            {investigations.map((inv) => (
              <option key={inv.investigation_id} value={inv.investigation_id}>
                {inv.investigation_id} — {inv.status} ({inv.request.slice(0, 45)})
              </option>
            ))}
          </select>
          {detail && <StatusBadge status={detail.status} />}
        </div>
      )}

      {graph && <AgentGraph graph={graph} />}

      {detail?.plan?.length > 0 && (
        <div className="soc-card p-4 space-y-2">
          <h3 className="text-sm font-semibold text-white">Orchestrator Plan</h3>
          <ul className="space-y-1 text-xs text-slate-300">
            {detail.plan.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ul>
        </div>
      )}

      {detail?.finding?.what_happened && <FindingCard finding={detail.finding} />}

      {agentRecords.length > 0 && (
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-white">Per-Agent Output & History</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {agentRecords.map((rec) => (
              <div key={rec.name} className="soc-card p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-cyan-300">{rec.name}</span>
                  <StatusBadge status={rec.status} />
                </div>
                <p className="text-xs text-slate-400">{rec.description}</p>
                <p className="text-xs text-slate-200">
                  <strong>Task:</strong> {rec.assigned_task}
                </p>
                <pre className="text-[11px] bg-[#090E1A] border border-slate-800 rounded p-2.5 overflow-x-auto text-slate-300 max-h-40">
                  {JSON.stringify(rec.output, null, 2)}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
