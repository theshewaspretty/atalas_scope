import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { type Role, useAuth } from '../auth'
import { api } from '../lib/api'
import { fmtNum } from '../lib/format'
import { Badge, ErrorBox, Field, Modal, useOutside } from './ui'

type Item = { label: string; to: string; role?: Role }
type Group = { title: string; items: Item[] }

const OPEN = 'f_status=open,in_progress&f_is_present=true'

export const MENU: Group[] = [
  { title: '', items: [{ label: 'Dashboard', to: '/' }] },
  {
    title: 'Asset Management',
    items: [
      { label: '전체 서버', to: '/tables/servers' },
      { label: 'Windows 서버', to: '/tables/servers?f_os_family=windows' },
      { label: 'Linux 서버', to: '/tables/servers?f_os_family=linux' },
      { label: 'OS 상세', to: '/tables/os_details' },
      { label: '하드웨어', to: '/tables/hardware' },
      { label: '디스크 · 파일시스템', to: '/tables/filesystems' },
      { label: '네트워크', to: '/tables/interfaces' },
      { label: '포트', to: '/tables/ports' },
      { label: '프로세스', to: '/tables/processes' },
      { label: '서비스', to: '/tables/services' },
      { label: '설치 소프트웨어', to: '/tables/software' },
      { label: '패키지', to: '/tables/packages' },
      { label: '계정 · 그룹', to: '/tables/accounts' },
      { label: 'Middleware', to: '/tables/middleware' },
      { label: 'Database', to: '/tables/databases' },
      { label: 'EOL(지원 종료) 관리', to: '/tables/eol' },
    ],
  },
  { title: 'Infrastructure Topology', items: [{ label: '통합 토폴로지', to: '/topology' }, { label: '서버 간 연결', to: '/tables/topology_links' }] },
  {
    title: 'Vulnerability Management',
    items: [
      { label: '전체 취약점', to: `/tables/findings?${OPEN}` },
      { label: 'CVE', to: '/tables/cves' },
      { label: 'CVSS 위험도별', to: '/vulns/cvss' },
      { label: 'KISA 보안공지', to: '/tables/advisories' },
      { label: '취약 자산', to: '/tables/vulnerable_assets' },
      { label: '조치 현황', to: '/vulns/remediation' },
      { label: '피드 동기화 · 제품 매핑', to: '/vulns/ops' },
    ],
  },
  { title: 'Agent Management', items: [{ label: 'Agent 관리', to: '/agents' }, { label: '미등록 서버', to: '/tables/discovered_hosts?f_status=unmanaged' }] },
  { title: 'Collection History', items: [{ label: '수집 이력', to: '/tables/collection_runs' }, { label: '자산 변경 이력', to: '/tables/asset_changes' }] },
  { title: 'Reports', items: [{ label: '리포트', to: '/reports' }] },
  { title: 'System Settings', items: [{ label: '시스템 설정', to: '/settings', role: 'admin' }] },
]

/** The most specific menu entry whose path and query are contained in the current location. */
function activeItem(pathname: string, search: string): string | null {
  const current = new URLSearchParams(search)
  let best: { to: string; score: number } | null = null
  for (const g of MENU)
    for (const it of g.items) {
      const [path, qs = ''] = it.to.split('?')
      if (path !== pathname) continue
      const want = [...new URLSearchParams(qs).entries()]
      if (!want.every(([k, v]) => current.get(k) === v)) continue
      if (!best || want.length > best.score) best = { to: it.to, score: want.length }
    }
  return best?.to ?? null
}

function ChangePassword({ forced, onClose }: { forced: boolean; onClose: () => void }) {
  const { reload } = useAuth()
  const [cur, setCur] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    if (next !== again) return setError(new Error('새 비밀번호가 서로 일치하지 않습니다.'))
    setBusy(true)
    try {
      await api('/api/v1/auth/change-password', { body: { current_password: cur, new_password: next } })
      await reload()
      onClose()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal
      title={forced ? '비밀번호 변경 필요' : '비밀번호 변경'}
      onClose={forced ? undefined : onClose}
      footer={<button className="btn btn-primary" disabled={busy || !cur || !next} onClick={submit}>변경</button>}
    >
      <div className="space-y-3">
        {forced && <p className="text-slate-300">초기(또는 관리자가 재설정한) 비밀번호입니다. 계속하려면 새 비밀번호로 변경하세요.</p>}
        <Field label="현재 비밀번호"><input type="password" className="input" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" /></Field>
        <Field label="새 비밀번호" hint="10자 이상, 영문 대/소문자·숫자·특수문자 중 3종류 이상">
          <input type="password" className="input" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
        </Field>
        <Field label="새 비밀번호 확인"><input type="password" className="input" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" /></Field>
        <ErrorBox error={error} />
      </div>
    </Modal>
  )
}

export default function Layout() {
  const { user, logout, can } = useAuth()
  const loc = useLocation()
  const navigate = useNavigate()
  const [summary, setSummary] = useState<any>(null)
  const [menuOpen, setMenuOpen] = useState(false)
  const [pwOpen, setPwOpen] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
  const userRef = useOutside(useCallback(() => setMenuOpen(false), []))
  const active = useMemo(() => activeItem(loc.pathname, loc.search), [loc.pathname, loc.search])

  useEffect(() => {
    let alive = true
    const load = () => api('/api/v1/dashboard/summary').then((s) => alive && setSummary(s)).catch(() => undefined)
    load()
    const t = setInterval(load, 60000)
    window.addEventListener('summary:refresh', load)
    return () => {
      alive = false
      clearInterval(t)
      window.removeEventListener('summary:refresh', load)
    }
  }, [])
  useEffect(() => setNavOpen(false), [loc.pathname, loc.search])

  const chips = summary && [
    { label: '서버', value: summary.servers.total, to: '/tables/servers', tone: 'text-slate-100' },
    { label: 'Agent 오프라인', value: summary.agents.offline, to: summary.agents.links.offline, tone: summary.agents.offline ? 'text-red-400' : 'text-emerald-400' },
    { label: 'Critical', value: summary.vulns.by_severity.Critical, to: summary.vulns.links.critical, tone: 'text-red-400' },
    { label: 'High', value: summary.vulns.by_severity.High, to: summary.vulns.links.high, tone: 'text-orange-400' },
    { label: '미조치', value: summary.vulns.open, to: summary.vulns.links.open, tone: 'text-amber-300' },
  ]

  return (
    <div className="flex h-full">
      <aside className={`${navOpen ? 'flex' : 'hidden'} fixed inset-y-0 left-0 z-40 w-60 flex-col border-r border-navy-700 bg-navy-900 lg:static lg:flex`}>
        <Link to="/" className="flex items-center gap-2.5 border-b border-navy-700 px-4 py-3.5 text-inherit hover:text-inherit">
          <span className="flex h-8 w-8 items-center justify-center rounded-md bg-blue-600 text-sm font-bold text-white">II</span>
          <span>
            <span className="block text-[13px] font-semibold leading-4 text-white">Infra Inventory</span>
            <span className="block text-[10.5px] text-slate-400">CMDB · ITAM · Vulnerability</span>
          </span>
        </Link>
        <nav className="flex-1 overflow-y-auto px-2 py-3">
          {MENU.map((g) => {
            const items = g.items.filter((it) => !it.role || can(it.role))
            if (!items.length) return null
            return (
              <div key={g.title || 'home'} className="mb-3">
                {g.title && <div className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">{g.title}</div>}
                {items.map((it) => (
                  <Link
                    key={it.to}
                    to={it.to}
                    className={`block rounded-md px-2.5 py-1.5 text-[12.5px] ${
                      active === it.to ? 'bg-blue-600/25 font-medium text-white ring-1 ring-blue-500/40' : 'text-slate-300 hover:bg-navy-800 hover:text-white'
                    }`}
                  >
                    {it.label}
                  </Link>
                ))}
              </div>
            )
          })}
        </nav>
        <div className="border-t border-navy-700 px-4 py-2 text-[10.5px] text-slate-500">읽기 전용 수집 · 원격 명령 실행 기능 없음</div>
      </aside>
      {navOpen && <div className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={() => setNavOpen(false)} />}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-3 border-b border-navy-700 bg-navy-900 px-4 py-2">
          <button className="btn btn-sm lg:hidden" onClick={() => setNavOpen(true)} aria-label="메뉴">☰</button>
          <div className="flex flex-1 flex-wrap items-center gap-x-5 gap-y-1">
            {chips ? (
              chips.map((c: any) => (
                <Link key={c.label} to={c.to} className="flex items-baseline gap-1.5 text-inherit hover:text-inherit">
                  <span className="text-[11px] text-slate-400">{c.label}</span>
                  <span className={`text-[15px] font-semibold tabular-nums ${c.tone}`}>{fmtNum(c.value)}</span>
                </Link>
              ))
            ) : (
              <span className="text-slate-500">요약 불러오는 중…</span>
            )}
            {summary?.sample_servers > 0 && (
              <Link to={can('admin') ? '/settings?tab=sample' : '/'} className="pill bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/50 hover:text-amber-200">
                샘플 데이터 {summary.sample_servers}대 포함
              </Link>
            )}
          </div>
          <div className="relative" ref={userRef}>
            <button className="btn btn-sm" onClick={() => setMenuOpen((o) => !o)}>
              {user?.username} <Badge value={user?.role} /> <span className="text-slate-500">▾</span>
            </button>
            {menuOpen && (
              <div className="absolute right-0 z-40 mt-1 w-44 rounded-md border border-navy-600 bg-navy-900 p-1 shadow-xl">
                <button className="block w-full rounded px-3 py-1.5 text-left hover:bg-navy-700" onClick={() => { setPwOpen(true); setMenuOpen(false) }}>비밀번호 변경</button>
                <button className="block w-full rounded px-3 py-1.5 text-left hover:bg-navy-700" onClick={() => { logout(); navigate('/login') }}>로그아웃</button>
              </div>
            )}
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto p-4 lg:p-5">
          <Outlet />
        </main>
      </div>
      {(pwOpen || user?.must_change_password) && <ChangePassword forced={!!user?.must_change_password} onClose={() => setPwOpen(false)} />}
    </div>
  )
}
