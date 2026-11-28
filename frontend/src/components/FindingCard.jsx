import React from "react";
import { AlertCircle, CheckCircle2, Info, ShieldAlert } from "lucide-react";

export default function FindingCard({ finding }) {
  if (!finding || !finding.what_happened) return null;

  const evidenceList = finding.supporting_evidence || (finding.evidence ? [finding.evidence] : []);
  const steps = finding.recommended_next_steps || [];
  const confidence = finding.confidence_level || finding.confidence || "medium";

  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-cyan-400" />
          <h3 className="text-base font-semibold text-white">Structured Security Finding</h3>
        </div>
        <div className="flex items-center gap-2">
          {finding.data_label && (
            <span className="px-2 py-0.5 rounded text-xs font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
              {finding.data_label}
            </span>
          )}
          <span className="px-2.5 py-0.5 rounded text-xs font-semibold uppercase bg-blue-500/15 text-blue-300 border border-blue-500/30">
            Confidence: {confidence}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
        <div className="p-3.5 rounded-lg bg-[#090E1A] border border-slate-800">
          <p className="text-xs uppercase tracking-wider text-cyan-400 font-semibold mb-1">
            1. What Happened
          </p>
          <p className="text-slate-200">{finding.what_happened}</p>
        </div>

        <div className="p-3.5 rounded-lg bg-[#090E1A] border border-slate-800">
          <p className="text-xs uppercase tracking-wider text-cyan-400 font-semibold mb-1">
            2. Why It Is Suspicious
          </p>
          <p className="text-slate-200">{finding.why_suspicious}</p>
        </div>
      </div>

      <div className="p-3.5 rounded-lg bg-[#090E1A] border border-slate-800 text-sm">
        <p className="text-xs uppercase tracking-wider text-cyan-400 font-semibold mb-2">
          3. Supporting Evidence
        </p>
        <ul className="space-y-1.5 text-slate-300">
          {evidenceList.map((ev, i) => (
            <li key={i} className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{ev}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
        <div className="p-3.5 rounded-lg bg-[#090E1A] border border-slate-800">
          <p className="text-xs uppercase tracking-wider text-amber-400 font-semibold mb-1 flex items-center gap-1.5">
            <AlertCircle className="w-3.5 h-3.5" />
            4. Possible False-Positive Explanations
          </p>
          <p className="text-slate-300">{finding.possible_false_positives}</p>
        </div>

        <div className="p-3.5 rounded-lg bg-[#090E1A] border border-slate-800">
          <p className="text-xs uppercase tracking-wider text-emerald-400 font-semibold mb-1 flex items-center gap-1.5">
            <Info className="w-3.5 h-3.5" />
            5. Recommended Next Steps (Human Execution Outside Platform)
          </p>
          <ul className="list-disc list-inside space-y-1 text-slate-300">
            {steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
