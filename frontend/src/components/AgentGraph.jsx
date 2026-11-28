import React from "react";
import { ArrowRight, RotateCcw } from "lucide-react";
import StatusBadge from "./StatusBadge";

export default function AgentGraph({ graph }) {
  if (!graph || !graph.nodes) return null;

  const nodeMap = Object.fromEntries(graph.nodes.map((n) => [n.id, n]));

  const NodeBox = ({ id }) => {
    const node = nodeMap[id] || { id, label: id, status: "pending" };
    const borderClass =
      node.status === "completed"
        ? "border-emerald-500/50 bg-emerald-500/10"
        : node.status === "running"
        ? "border-cyan-400 bg-cyan-500/15 animate-pulse"
        : "border-slate-700 bg-[#090E1A]";

    return (
      <div className={`px-3 py-2.5 rounded-lg border text-center min-w-[140px] ${borderClass}`}>
        <div className="text-xs font-semibold text-white">{node.label}</div>
        <div className="mt-1">
          <StatusBadge status={node.status} />
        </div>
      </div>
    );
  };

  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white">LangGraph Multi-Agent Workflow</h3>
        <span className="text-xs text-slate-400">
          Verification Retries: <strong className="text-cyan-300">{graph.retry_count || 0} / 2</strong>
        </span>
      </div>

      <div className="overflow-x-auto pb-2">
        <div className="flex items-center gap-3 min-w-[780px] justify-between">
          <NodeBox id="orchestrator" />
          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />

          <div className="flex flex-col gap-2">
            <NodeBox id="threat_detection" />
            <NodeBox id="log_analysis" />
          </div>

          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
          <NodeBox id="threat_intelligence" />
          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />

          <div className="flex flex-col items-center gap-1.5">
            <div className="flex items-center gap-2">
              <NodeBox id="investigation" />
              <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
              <NodeBox id="verification" />
            </div>
            <div className="flex items-center gap-1 text-[11px] text-amber-400">
              <RotateCcw className="w-3 h-3" />
              <span>Loop back if weak evidence (max 2)</span>
            </div>
          </div>

          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
          <NodeBox id="ethics_policy" />
        </div>
      </div>
    </div>
  );
}
