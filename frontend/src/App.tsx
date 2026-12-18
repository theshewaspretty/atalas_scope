import { lazy, Suspense } from 'react'
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import Layout from './components/Layout'
import { Spinner } from './components/ui'
import Agents from './pages/Agents'
import Dashboard from './pages/Dashboard'
import Login from './pages/Login'
import Reports from './pages/Reports'
import ServerDetail from './pages/ServerDetail'
import Settings from './pages/Settings'
import TablePage from './pages/TablePage'
import VulnOps from './pages/VulnOps'
import { CveDetail, CvssPage, RemediationPage } from './pages/VulnViews'

// React Flow is only needed on the topology page; keep it out of the initial bundle.
const Topology = lazy(() => import('./pages/Topology'))

function Protected() {
  const { user, loading } = useAuth()
  const loc = useLocation()
  if (loading) return <Spinner label="세션 확인 중…" />
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname + loc.search }} />
  return <Outlet />
}

function NotFound() {
  return <div className="p-8 text-slate-400">페이지를 찾을 수 없습니다.</div>
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<Protected />}>
            <Route element={<Layout />}>
              <Route path="/" element={<Dashboard />} />
              <Route path="/tables/:tableId" element={<TablePage />} />
              <Route path="/servers/:id" element={<ServerDetail />} />
              <Route path="/topology" element={<Suspense fallback={<Spinner />}><Topology /></Suspense>} />
              <Route path="/vulns/cve/:cveId" element={<CveDetail />} />
              <Route path="/vulns/cvss" element={<CvssPage />} />
              <Route path="/vulns/remediation" element={<RemediationPage />} />
              <Route path="/vulns/ops" element={<VulnOps />} />
              <Route path="/agents" element={<Agents />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
