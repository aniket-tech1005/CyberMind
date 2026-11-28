import React from "react";
import { Inbox } from "lucide-react";

export default function EmptyState({ title = "No data available", subtitle = "Try adjusting filters or uploading logs." }) {
  return (
    <div className="soc-card p-8 flex flex-col items-center justify-center text-center">
      <Inbox className="w-8 h-8 text-slate-500 mb-2" />
      <p className="text-sm font-medium text-slate-300">{title}</p>
      <p className="text-xs text-slate-500 mt-1">{subtitle}</p>
    </div>
  );
}
