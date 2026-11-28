import React, { useEffect, useState } from "react";
import { Save, Shield } from "lucide-react";
import { apiRequest } from "../api/client";
import { useToast } from "../context/ToastContext";
import LoadingState from "../components/LoadingState";

export default function Settings() {
  const { addToast } = useToast();
  const [form, setForm] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    apiRequest("/api/settings")
      .then(setForm)
      .catch((err) => addToast(err.message, "error"))
      .finally(() => setLoading(false));
  }, [addToast]);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const updated = await apiRequest("/api/settings", {
        method: "POST",
        body: JSON.stringify({
          demo_mode: Boolean(form.demo_mode),
          rate_limit_per_minute: Number(form.rate_limit_per_minute),
          max_upload_mb: Number(form.max_upload_mb),
        }),
      });
      setForm(updated);
      addToast("Runtime settings updated and audited", "success");
    } catch (err) {
      addToast(err.message, "error");
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <LoadingState label="Loading system settings..." />;
  if (!form) return null;

  return (
    <div className="space-y-5 max-w-2xl">
      <div>
        <h1 className="text-xl font-bold text-white">Settings</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Admin runtime controls. API keys remain strictly in backend environment variables.
        </p>
      </div>

      <div className="soc-card p-5 space-y-3 text-xs">
        <div className="flex items-center gap-2 text-cyan-300 font-semibold">
          <Shield className="w-4 h-4" />
          <span>Environment Key Status (Read-Only)</span>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="p-3 rounded bg-[#090E1A] border border-slate-800">
            <div className="text-slate-400">GEMINI_API_KEY</div>
            <div className="text-sm font-semibold text-white mt-0.5">
              {form.gemini_key_configured ? "Configured" : "Not Set (DEMO_MODE)"}
            </div>
          </div>
          <div className="p-3 rounded bg-[#090E1A] border border-slate-800">
            <div className="text-slate-400">THREAT_INTEL_API_KEY</div>
            <div className="text-sm font-semibold text-white mt-0.5">
              {form.threat_intel_key_configured ? "Configured" : "Not Set (no intel available)"}
            </div>
          </div>
        </div>
      </div>

      <form onSubmit={handleSave} className="soc-card p-5 space-y-4 text-sm">
        <label className="flex items-center justify-between gap-3">
          <span className="text-slate-200">Force DEMO_MODE (synthetic deterministic AI)</span>
          <input
            type="checkbox"
            checked={Boolean(form.demo_mode)}
            onChange={(e) => setForm({ ...form, demo_mode: e.target.checked })}
            className="rounded border-slate-700 bg-slate-900"
          />
        </label>

        <div>
          <label className="block text-xs text-slate-400 mb-1">Rate Limit (requests / minute)</label>
          <input
            type="number"
            min={10}
            max={1000}
            value={form.rate_limit_per_minute}
            onChange={(e) => setForm({ ...form, rate_limit_per_minute: e.target.value })}
            className="soc-input w-full px-3 py-2 text-sm"
          />
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1">Max Log Upload Size (MB)</label>
          <input
            type="number"
            min={1}
            max={50}
            value={form.max_upload_mb}
            onChange={(e) => setForm({ ...form, max_upload_mb: e.target.value })}
            className="soc-input w-full px-3 py-2 text-sm"
          />
        </div>

        <button
          type="submit"
          disabled={saving}
          className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-semibold text-white"
        >
          <Save className="w-4 h-4" />
          <span>{saving ? "Saving..." : "Save Settings"}</span>
        </button>
      </form>
    </div>
  );
}
