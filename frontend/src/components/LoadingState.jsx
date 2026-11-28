import React from "react";
import { Loader2 } from "lucide-react";

export default function LoadingState({ label = "Loading telemetry..." }) {
  return (
    <div className="soc-card p-8 flex items-center justify-center gap-2.5 text-slate-400 text-sm">
      <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
      <span>{label}</span>
    </div>
  );
}
