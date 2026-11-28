import React, { useCallback, useEffect, useState } from "react";
import { Search } from "lucide-react";
import { apiRequest } from "../api/client";
import { useToast } from "../context/ToastContext";
import DataTable from "../components/DataTable";
import LoadingState from "../components/LoadingState";
import StatusBadge from "../components/StatusBadge";

export default function SecurityLogs() {
  const { addToast } = useToast();
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [eventType, setEventType] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set("search", search.trim());
      if (eventType) params.set("event_type", eventType);
      if (statusFilter) params.set("status", statusFilter);
      const res = await apiRequest(`/api/logs?${params.toString()}`);
      setLogs(res);
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setLoading(false);
    }
  }, [search, eventType, statusFilter, addToast]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const columns = [
    { key: "timestamp", label: "Timestamp", render: (r) => <span className="text-xs font-mono">{r.timestamp}</span> },
    { key: "event_type", label: "Event Type" },
    { key: "source_ip", label: "Source IP", render: (r) => <span className="font-mono text-xs">{r.source_ip}</span> },
    { key: "dest_port", label: "Port" },
    { key: "username", label: "Username" },
    { key: "status", label: "Status", render: (r) => <StatusBadge status={r.status} /> },
    { key: "geo_location", label: "Geo" },
    {
      key: "data_label",
      label: "Label",
      render: (r) => (
        <span className="text-[11px] px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
          {r.data_label}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white">Security Logs</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Normalized, schema-validated telemetry stored in MongoDB.
        </p>
      </div>

      <div className="soc-card p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="relative md:col-span-2">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, username, event type, notes..."
            className="soc-input w-full pl-9 pr-3 py-2 text-xs"
          />
        </div>
        <select
          value={eventType}
          onChange={(e) => setEventType(e.target.value)}
          className="soc-input px-3 py-2 text-xs"
        >
          <option value="">All Event Types</option>
          <option value="ssh_login">ssh_login</option>
          <option value="web_auth">web_auth</option>
          <option value="vpn_login">vpn_login</option>
          <option value="port_probe">port_probe</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="soc-input px-3 py-2 text-xs"
        >
          <option value="">All Statuses</option>
          <option value="success">success</option>
          <option value="failed">failed</option>
        </select>
      </div>

      {loading ? <LoadingState label="Loading security logs..." /> : <DataTable columns={columns} rows={logs} />}
    </div>
  );
}
