import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Lock, ShieldCheck, ShieldOff } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import DataTable from "../components/DataTable";
import LoadingState from "../components/LoadingState";
import StatusBadge from "../components/StatusBadge";

export default function EthicalControl() {
  const { hasRole } = useAuth();
  const { addToast } = useToast();
  const canVerify = hasRole("admin", "analyst");

  const [policies, setPolicies] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [showViolationsOnly, setShowViolationsOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadData = useCallback(async () => {
    try {
      const [pol, aud] = await Promise.all([
        apiRequest("/api/ethics/policies"),
        apiRequest("/api/ethics/audit?limit=100"),
      ]);
      setPolicies(pol);
      setAuditLogs(aud);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await apiRequest("/api/ethics/audit/verify");
      setVerifyResult(res);
      addToast(res.reason, res.valid ? "success" : "error");
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setVerifying(false);
    }
  };

  if (loading) return <LoadingState label="Loading governance & audit telemetry..." />;

  const violations = auditLogs.filter((a) => a.decision === "deny");
  const displayedLogs = showViolationsOnly ? violations : auditLogs;

  const auditCols = [
    { key: "seq", label: "#" },
    { key: "actor_id", label: "Actor" },
    { key: "actor_role", label: "Role" },
    { key: "action", label: "Action", render: (r) => <span className="font-mono text-xs">{r.action}</span> },
    { key: "resource", label: "Resource", render: (r) => <span className="text-xs">{r.resource}</span> },
    { key: "decision", label: "Decision", render: (r) => <StatusBadge status={r.decision} /> },
    { key: "reason", label: "Reason", render: (r) => <span className="text-xs text-slate-300">{r.reason}</span> },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Ethical AI Control Center</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Deterministic policy engine, PII masking, RBAC permissions, and tamper-evident audit log.
          </p>
        </div>

        {canVerify && (
          <button
            onClick={handleVerifyChain}
            disabled={verifying}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{verifying ? "Verifying..." : "Verify Audit Hash Chain"}</span>
          </button>
        )}
      </div>

      {verifyResult && (
        <div
          className={`p-3.5 rounded-lg border text-xs flex items-center gap-2.5 ${
            verifyResult.valid
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
              : "bg-rose-500/10 border-rose-500/30 text-rose-300"
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>
            <strong>Chain Status:</strong> {verifyResult.valid ? "VALID" : "BROKEN"} —{" "}
            {verifyResult.reason} ({verifyResult.total_entries} entries verified)
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-rose-300">
            <ShieldOff className="w-4 h-4" />
            <h2 className="text-sm font-semibold">Always-Forbidden Actions (Hard-Denied)</h2>
          </div>
          <p className="text-xs text-slate-400">
            Permanently blocked for all users (including Admins) and all AI agents:
          </p>
          <div className="flex flex-wrap gap-2">
            {(policies?.forbidden_actions || []).map((act) => (
              <span
                key={act}
                className="px-2.5 py-1 rounded text-xs font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30"
              >
                {act}
              </span>
            ))}
          </div>
        </div>

        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-cyan-300">
            <Lock className="w-4 h-4" />
            <h2 className="text-sm font-semibold">PII Masking & Prompt-Injection Defense</h2>
          </div>
          <ul className="text-xs text-slate-300 space-y-1.5 list-disc list-inside">
            <li>Emails, usernames, and IP addresses are deterministically masked before any LLM call.</li>
            <li>Per-agent field allowlists enforce data minimization across all 7 LangGraph nodes.</li>
            <li>Untrusted log data is strictly delimited and validated against Pydantic schemas.</li>
          </ul>
        </div>
      </div>

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">
            Hash-Chained Audit Log ({displayedLogs.length}) • Policy Denials/Violations: {violations.length}
          </h2>
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={showViolationsOnly}
              onChange={(e) => setShowViolationsOnly(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900"
            />
            <span>Show denials / violations only</span>
          </label>
        </div>

        <DataTable columns={auditCols} rows={displayedLogs} />
      </div>
    </div>
  );
}
