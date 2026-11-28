import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import { ToastProvider } from "./context/ToastContext";
import ProtectedRoute from "./components/ProtectedRoute";
import Layout from "./components/Layout";
import SectionShell from "./components/SectionShell";
import AIInvestigation from "./pages/AIInvestigation";
import AgentManagement from "./pages/AgentManagement";
import EthicalControl from "./pages/EthicalControl";
import HumanApproval from "./pages/HumanApproval";
import IncidentReports from "./pages/IncidentReports";
import Login from "./pages/Login";
import OverviewDashboard from "./pages/OverviewDashboard";
import SecurityLogs from "./pages/SecurityLogs";
import Settings from "./pages/Settings";
import ThreatDetection from "./pages/ThreatDetection";

function WithLayout({ children }) {
  return <Layout>{children}</Layout>;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />

            <Route
              path="/"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <OverviewDashboard />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/detection"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <ThreatDetection />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/investigations"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <AIInvestigation />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/logs"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <SecurityLogs />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/agents"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst"]}>
                  <WithLayout>
                    <AgentManagement />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/ethics"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <EthicalControl />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/approvals"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <HumanApproval />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/reports"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst", "viewer"]}>
                  <WithLayout>
                    <IncidentReports />
                  </WithLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <ProtectedRoute allowedRoles={["admin"]}>
                  <WithLayout>
                    <Settings />
                  </WithLayout>
                </ProtectedRoute>
              }
            />

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}
