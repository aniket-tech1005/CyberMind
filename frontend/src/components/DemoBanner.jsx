import React from "react";
import { ShieldAlert } from "lucide-react";

export default function DemoBanner({ label = "DEMO DATA", message }) {
  return (
    <div className="flex items-center gap-2.5 px-3.5 py-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs font-medium">
      <ShieldAlert className="w-4 h-4 shrink-0 text-amber-400" />
      <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 font-semibold tracking-wide">
        {label}
      </span>
      <span>
        {message ||
          "Running with deterministic synthetic responses / demo telemetry. Advisory-only platform."}
      </span>
    </div>
  );
}
