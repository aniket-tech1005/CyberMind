import React, { useCallback, useEffect, useState } from "react";
import { Bot, Power } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import LoadingState from "../components/LoadingState";
import StatusBadge from "../components/StatusBadge";

export default function AgentManagement() {
  const { hasRole } = useAuth();
  const { addToast } = useToast();
  const isAdmin = hasRole("admin");

  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [toggling, setToggling] = useState("");

  const fetchAgents = useCallback(async () => {
    try {
      const res = await apiRequest("/api/agents");
      setAgents(res);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    fetchAgents();
  }, [fetchAgents]);

  const handleToggle = async (agent) => {
    setToggling(agent.name);
    try {
      await apiRequest(`/api/agents/${agent.name}/toggle`, {
        method: "POST",
        body: JSON.stringify({ enabled: !agent.enabled }),
      });
      addToast(
        `${agent.display_name} ${!agent.enabled ? "enabled" : "disabled"}`,
        "success"
      );
      await fetchAgents();
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setToggling("");
    }
  };

  if (loading) return <LoadingState label="Loading agent registry..." />;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white">Agent Management</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Monitor specialist agent status, workload, errors, permissions, and execution history.
          {!isAdmin && " (Enable/disable controls are restricted to Admins.)"}
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {agents.map((ag) => (
          <div key={ag.name} className="soc-card p-5 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/20">
                  <Bot className="w-4 h-4 text-cyan-400" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">{ag.display_name}</h3>
                  <p className="text-xs text-slate-400">{ag.description}</p>
                </div>
              </div>
              <StatusBadge status={ag.enabled ? ag.status : "disabled"} />
            </div>

            <div className="grid grid-cols-3 gap-2 text-xs">
              <div className="p-2.5 rounded bg-[#090E1A] border border-slate-800">
                <div className="text-slate-400">Workload</div>
                <div className="text-base font-semibold text-white">{ag.workload || 0}</div>
              </div>
              <div className="p-2.5 rounded bg-[#090E1A] border border-slate-800">
                <div className="text-slate-400">Errors</div>
                <div className="text-base font-semibold text-rose-300">{ag.errors || 0}</div>
              </div>
              <div className="p-2.5 rounded bg-[#090E1A] border border-slate-800 flex items-center justify-center">
                {isAdmin ? (
                  <button
                    onClick={() => handleToggle(ag)}
                    disabled={toggling === ag.name}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold border ${
                      ag.enabled
                        ? "bg-rose-500/15 text-rose-300 border-rose-500/40 hover:bg-rose-500/25"
                        : "bg-emerald-500/15 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25"
                    }`}
                  >
                    <Power className="w-3.5 h-3.5" />
                    <span>{ag.enabled ? "Disable" : "Enable"}</span>
                  </button>
                ) : (
                  <span className="text-[11px] text-slate-500">Admin only</span>
                )}
              </div>
            </div>

            <div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1">
                Allowed Permissions
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(ag.permissions || []).map((p) => (
                  <span
                    key={p}
                    className="px-2 py-0.5 rounded text-[11px] bg-blue-500/10 text-blue-300 border border-blue-500/20 font-mono"
                  >
                    {p}
                  </span>
                ))}
              </div>
            </div>

            {ag.history && ag.history.length > 0 && (
              <div>
                <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1">
                  Recent Execution History
                </div>
                <div className="space-y-1 max-h-28 overflow-y-auto">
                  {ag.history.slice(-3).reverse().map((h, i) => (
                    <div
                      key={i}
                      className="flex items-center justify-between text-[11px] px-2.5 py-1 rounded bg-[#090E1A] text-slate-300"
                    >
                      <span className="truncate max-w-[65%]">{h.task}</span>
                      <span className="text-slate-500">{h.duration_ms} ms</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
