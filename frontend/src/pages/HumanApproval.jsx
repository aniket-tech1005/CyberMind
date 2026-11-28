import React, { useCallback, useEffect, useState } from "react";
import { Check, HelpCircle, X } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import EmptyState from "../components/EmptyState";
import LoadingState from "../components/LoadingState";
import Modal from "../components/Modal";
import StatusBadge from "../components/StatusBadge";

export default function HumanApproval() {
  const { hasRole } = useAuth();
  const { addToast } = useToast();
  const canDecide = hasRole("admin", "analyst");

  const [items, setItems] = useState([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);

  const [modalOpen, setModalOpen] = useState(false);
  const [activeItem, setActiveItem] = useState(null);
  const [decisionType, setDecisionType] = useState("approve");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    try {
      const q = statusFilter ? `?status=${statusFilter}` : "";
      const res = await apiRequest(`/api/approvals${q}`);
      setItems(res);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [statusFilter, addToast]);

  useEffect(() => {
    loadApprovals();
  }, [loadApprovals]);

  const openDecisionModal = (item, decision) => {
    setActiveItem(item);
    setDecisionType(decision);
    setReason("");
    setModalOpen(true);
  };

  const submitDecision = async (e) => {
    e.preventDefault();
    if (!activeItem) return;
    setSubmitting(true);
    try {
      const res = await apiRequest(`/api/approvals/${activeItem.approval_id}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision: decisionType, reason }),
      });
      addToast(`Decision recorded: ${res.status}`, "success");
      setModalOpen(false);
      await loadApprovals();
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingState label="Loading approval queue..." />;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Human Approval Center</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Advisory-only platform: humans review recommendations and execute approved actions outside CyberMind.
          </p>
        </div>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="soc-input px-3 py-2 text-xs"
        >
          <option value="">All Statuses</option>
          <option value="pending">Pending</option>
          <option value="approved">Approved</option>
          <option value="rejected">Rejected</option>
          <option value="more_investigation_requested">More Investigation Requested</option>
        </select>
      </div>

      {!canDecide && (
        <div className="soc-card p-3 text-xs text-amber-300 border-amber-500/30 bg-amber-500/10">
          Viewer role: read-only access. Only Analysts and Admins can approve, reject, or request more investigation.
        </div>
      )}

      {items.length === 0 ? (
        <EmptyState
          title="No approval requests found"
          subtitle="Run an AI Investigation to queue findings for human review."
        />
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.approval_id} className="soc-card p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-cyan-300">{item.approval_id}</span>
                  <StatusBadge status={item.status} />
                  {item.data_label && (
                    <span className="text-[11px] px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                      {item.data_label}
                    </span>
                  )}
                </div>
                <span className="text-xs text-slate-400">
                  Confidence: <strong className="uppercase text-slate-200">{item.confidence_level}</strong>
                </span>
              </div>

              <p className="text-sm text-slate-200">{item.finding_summary}</p>

              <div className="p-3 rounded-lg bg-[#090E1A] border border-slate-800 text-xs space-y-1">
                <div className="text-slate-400 font-semibold uppercase">Recommended Next Steps</div>
                <ul className="list-disc list-inside text-slate-300 space-y-0.5">
                  {(item.recommended_next_steps || []).map((s, idx) => (
                    <li key={idx}>{s}</li>
                  ))}
                </ul>
              </div>

              {item.decided_by && (
                <div className="text-xs text-slate-400">
                  Decided by <strong className="text-slate-200">{item.decided_by}</strong>: {item.decision_reason}
                </div>
              )}

              {canDecide && item.status === "pending" && (
                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    onClick={() => openDecisionModal(item, "approve")}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
                  >
                    <Check className="w-3.5 h-3.5" />
                    <span>Approve</span>
                  </button>
                  <button
                    onClick={() => openDecisionModal(item, "reject")}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-semibold text-white"
                  >
                    <X className="w-3.5 h-3.5" />
                    <span>Reject</span>
                  </button>
                  <button
                    onClick={() => openDecisionModal(item, "request_more_investigation")}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-xs font-semibold text-white"
                  >
                    <HelpCircle className="w-3.5 h-3.5" />
                    <span>Request More Investigation</span>
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        title={`Confirm Decision: ${decisionType.replaceAll("_", " ").toUpperCase()}`}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={submitDecision} className="space-y-4">
          <p className="text-xs text-slate-400">
            Provide a clear justification (minimum 5 characters). This decision will be recorded in the hash-chained audit log.
          </p>
          <textarea
            required
            minLength={5}
            rows={3}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Enter justification reason..."
            className="soc-input w-full p-2.5 text-sm"
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white"
            >
              {submitting ? "Recording..." : "Submit Decision"}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
