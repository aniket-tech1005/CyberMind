import React from "react";
import EmptyState from "./EmptyState";

export default function DataTable({ columns, rows, emptyTitle = "No records found", emptySubtitle }) {
  if (!rows || rows.length === 0) {
    return <EmptyState title={emptyTitle} subtitle={emptySubtitle} />;
  }

  return (
    <div className="overflow-x-auto soc-card">
      <table className="w-full text-left border-collapse text-sm">
        <thead>
          <tr className="border-b border-slate-800 bg-[#0A101E] text-xs uppercase tracking-wider text-slate-400">
            {columns.map((col) => (
              <th key={col.key} className="px-4 py-3 font-medium">
                {col.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70">
          {rows.map((row, idx) => (
            <tr key={row.id || row.log_id || row.detection_id || row.seq || idx} className="hover:bg-slate-800/30">
              {columns.map((col) => (
                <td key={col.key} className="px-4 py-3 text-slate-200 align-top">
                  {col.render ? col.render(row) : row[col.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
