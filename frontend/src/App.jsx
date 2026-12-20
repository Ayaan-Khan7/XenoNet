// Chooses what to show based on auth status, then routes between pages.
import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { useAuth } from './context/AuthContext.jsx';
import { AppShell } from './components/layout/AppShell.jsx';
import { Loader } from './components/ui/Feedback.jsx';
import { LoginPage, SetupPage, OfflinePage } from './pages/AuthPages.jsx';
import Overview from './pages/Overview.jsx';
import Settings from './pages/Settings.jsx';
import Devices from './pages/Devices.jsx';
import NetworkMap from './pages/NetworkMap.jsx';
import ThreatDetection from './pages/ThreatDetection.jsx';
import Incidents from './pages/Incidents.jsx';
import IncidentDetail from './pages/IncidentDetail.jsx';
import Investigate from './pages/Investigate.jsx';
import Automation from './pages/Automation.jsx';
import InvestigationDetail from './pages/InvestigationDetail.jsx';
import Diagnostics from './pages/Diagnostics.jsx';
import ComingSoon from './pages/ComingSoon.jsx';
import { NAV_ITEMS } from './navigation.js';

// The chart library is large: load it only when the Live Monitoring page is opened.
const LiveMonitoring = lazy(() => import('./pages/LiveMonitoring.jsx'));
const Reports = lazy(() => import('./pages/Reports.jsx'));
const IncidentReport = lazy(() => import('./pages/IncidentReport.jsx'));

export default function App() {
  const { status, refresh } = useAuth();

  if (status === 'loading') return <Loader label="Starting XenoNet…" />;
  if (status === 'offline') return <OfflinePage onRetry={refresh} />;
  if (status === 'needs-setup') return <SetupPage />;
  if (status === 'signed-out') return <LoginPage />;

  return (
    <Routes>
      {/* print view: no app chrome */}
      <Route path="reports/incidents/:id" element={<Suspense fallback={<Loader />}><IncidentReport /></Suspense>} />
      <Route element={<AppShell />}>
        <Route index element={<Overview />} />
        <Route path="settings" element={<Settings />} />
        <Route path="live" element={<Suspense fallback={<Loader />}><LiveMonitoring /></Suspense>} />
        <Route path="map" element={<NetworkMap />} />
        <Route path="threats" element={<ThreatDetection />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="investigate" element={<Investigate />} />
        <Route path="investigate/:id" element={<InvestigationDetail />} />
        <Route path="automation" element={<Automation />} />
        <Route path="reports" element={<Suspense fallback={<Loader />}><Reports /></Suspense>} />
        <Route path="devices" element={<Devices />} />
        <Route path="diagnostics" element={<Diagnostics />} />
        {NAV_ITEMS.filter((i) => i.milestone).map((i) => (
          <Route key={i.path} path={i.path.slice(1)} element={<ComingSoon />} />
        ))}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
