import { Link, useParams, useSearchParams } from 'react-router-dom'
import { FindingsTable } from '../components/Findings'
import { Badge, Card, ErrorBox, PageHeader, SampleTag, Severity, Spinner, Stat, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtDate, fmtNum, valueLabel } from '../lib/format'

const SEVS = ['Critical', 'High', 'Medium', 'Low'] as const
const TONE: Record<string, 'red' | 'orange' | 'amber' | 'green'> = { Critical: 'red', High: 'orange', Medium: 'amber', Low: 'green' }

/** CVSS view: open findings by severity, highest score first. */
export function CvssPage() {
  const [sp] = useSearchParams()
  const { data: s } = useAsync<any>(() => api('/api/v1/dashboard/summary'), [])
  const current = sp.get('f_severity')
  return (
    <div>
      <PageHeader title="CVSS 위험도별 취약점" desc="미조치 취약점을 CVSS 점수 순으로 표시합니다. 위험도 카드를 클릭하면 해당 등급만 필터링됩니다." />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        {SEVS.map((k) => (
          <Stat key={k} label={`${k}${current === k ? ' (선택됨)' : ''}`} value={fmtNum(s?.vulns.by_severity[k])} tone={TONE[k]}
            to={`/vulns/cvss?f_severity=${k}&f_match_status=confirmed`} sub={{ Critical: 'CVSS 9.0–10.0', High: 'CVSS 7.0–8.9', Medium: 'CVSS 4.0–6.9', Low: 'CVSS 0.1–3.9' }[k]} />
        ))}
        <Stat label="추가 확인 필요" value={fmtNum(s?.vulns.needs_review)} to="/vulns/cvss?f_match_status=needs_review" tone="amber" sub="버전 조건 불확실 (등급 집계 제외)" />
      </div>
      <FindingsTable syncUrl fixed={{ f_is_present: 'true', f_status: 'open,in_progress' }} defaultSort={{ key: 'cvss_score', order: 'desc' }} maxHeight="calc(100vh - 400px)" />
    </div>
  )
}

/** Remediation status: every finding with its workflow state. */
export function RemediationPage() {
  const [sp] = useSearchParams()
  const { data: s } = useAsync<any>(() => api('/api/v1/dashboard/summary'), [])
  const by = s?.vulns.by_status ?? {}
  const current = sp.get('f_status')
  return (
    <div>
      <PageHeader title="취약점 조치 현황" desc="조치 상태·담당자·기한을 관리합니다. 행을 선택해 일괄 조치하거나, 행을 클릭해 조치 이력을 확인하세요." />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        {(['open', 'in_progress', 'resolved', 'accepted_risk', 'false_positive'] as const).map((k) => (
          <Stat key={k} label={`${valueLabel(k)}${current === k ? ' (선택됨)' : ''}`} value={fmtNum(by[k] ?? 0)} to={`/vulns/remediation?f_status=${k}`}
            tone={k === 'open' ? 'red' : k === 'in_progress' ? 'amber' : k === 'resolved' ? 'green' : 'default'} />
        ))}
      </div>
      <FindingsTable syncUrl maxHeight="calc(100vh - 400px)" />
    </div>
  )
}

function range(a: any): string {
  if (a.version_exact && a.version_exact !== '*' && a.version_exact !== '-') return `= ${a.version_exact}${a.version_update && a.version_update !== '*' ? ` ${a.version_update}` : ''}`
  const parts = [a.start_incl && `≥ ${a.start_incl}`, a.start_excl && `> ${a.start_excl}`, a.end_incl && `≤ ${a.end_incl}`, a.end_excl && `< ${a.end_excl}`].filter(Boolean)
  return parts.length ? parts.join(', ') : '전체 버전(범위 미지정)'
}

export function CveDetail() {
  const { cveId } = useParams()
  const { data: v, error } = useAsync<any>(() => api(`/api/v1/vulns/cves/${cveId}`), [cveId])
  if (error) return <ErrorBox error={error} />
  if (!v) return <Spinner />
  const refs = (v.references ?? []).map((r: any) => (typeof r === 'string' ? { url: r } : r)).filter((r: any) => /^https?:\/\//i.test(r.url ?? ''))
  return (
    <div>
      <PageHeader
        title={<span className="flex flex-wrap items-center gap-2">{v.cve_id} <Severity value={v.severity} /> {v.cvss_score != null && <span className="text-slate-300">CVSS {v.cvss_score}</span>} {v.is_kev && <span className="pill bg-red-500/20 text-red-300 ring-1 ring-red-500/50">CISA KEV 악용 확인</span>} {v.source === 'sample' && <SampleTag />}</span>}
        desc={v.title}
        right={<a className="btn btn-sm" href={v.nvd_url} target="_blank" rel="noreferrer noopener">NVD에서 보기 ↗</a>}
      />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="취약점 정보" className="xl:col-span-2">
          <dl className="kv">
            <dt>설명</dt><dd className="!break-normal whitespace-pre-wrap">{v.description ?? '-'}</dd>
            <dt>CVSS 벡터</dt><dd className="font-mono text-[11.5px]">{v.cvss_vector ?? '-'} {v.cvss_version && <span className="text-slate-500">(v{v.cvss_version})</span>}</dd>
            <dt>공격 조건</dt><dd>공격 경로 {v.attack_vector ?? '-'} · 복잡도 {v.attack_complexity ?? '-'} · 필요 권한 {v.privileges_required ?? '-'} · 사용자 상호작용 {v.user_interaction ?? '-'}</dd>
            <dt>CWE</dt><dd>{(v.cwe_ids ?? []).join(', ') || '-'}</dd>
            <dt>수정 버전</dt><dd>{v.fixed_versions.length ? v.fixed_versions.join(', ') : 'NVD에 수정 버전 정보 없음 (벤더 권고문 확인)'}</dd>
            <dt>공개 / 수정일</dt><dd>{fmtDate(v.published_at, false)} / {fmtDate(v.modified_at, false)}</dd>
            <dt>NVD 상태 / 출처</dt><dd>{v.vuln_status ?? '-'} / <Badge value={v.source} /></dd>
          </dl>
        </Card>
        <div className="space-y-4">
          {v.kev && (
            <Card title="CISA KEV (실제 악용 확인)">
              <dl className="kv !grid-cols-[90px_1fr]">
                <dt>명칭</dt><dd>{v.kev.name}</dd><dt>등재일</dt><dd>{v.kev.date_added}</dd><dt>조치 기한</dt><dd>{v.kev.due_date ?? '-'}</dd>
                <dt>요구 조치</dt><dd className="!break-normal">{v.kev.required_action}</dd><dt>랜섬웨어</dt><dd>{v.kev.ransomware_use ?? '-'}</dd>
              </dl>
            </Card>
          )}
          <Card title="보안 권고문">
            <ul className="space-y-1.5">
              {v.advisories.map((a: any) => (
                <li key={a.id}><Badge value={a.source} /> {/^https?:\/\//i.test(a.url ?? '') ? <a href={a.url} target="_blank" rel="noreferrer noopener">{a.title} ↗</a> : a.title} <span className="text-slate-500">{fmtDate(a.published_at, false)}</span></li>
              ))}
              {refs.slice(0, 12).map((r: any, i: number) => (
                <li key={i} className="truncate"><a href={r.url} target="_blank" rel="noreferrer noopener" title={r.url}>{r.url} ↗</a></li>
              ))}
              {!v.advisories.length && !refs.length && <li className="text-slate-500">연결된 권고문 없음</li>}
            </ul>
          </Card>
        </div>
        <Card title={`영향받는 서버 (${v.findings.filter((f: any) => f.is_present).length}대 현재 탐지)`} className="xl:col-span-3">
          <table className="w-full text-[12.5px]">
            <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">서버</th><th className="pb-2 font-medium">IP</th><th className="pb-2 font-medium">구성요소</th><th className="pb-2 font-medium">판정</th><th className="pb-2 font-medium">영향 범위</th><th className="pb-2 font-medium">수정 버전</th><th className="pb-2 font-medium">조치 상태</th><th className="pb-2 font-medium">담당자</th></tr></thead>
            <tbody>
              {v.findings.map((f: any) => (
                <tr key={f.id} className={`border-t border-navy-700 ${f.is_present ? '' : 'opacity-50'}`}>
                  <td className="py-1.5"><Link to={`/servers/${f.server_id}?tab=vulns`}>{f.hostname}</Link> {f.data_source === 'sample' && <SampleTag />}</td>
                  <td>{f.primary_ip}</td><td>{f.component_name} {f.component_version}</td>
                  <td title={f.match_reason}><Badge value={f.match_status} k="match_status" /></td>
                  <td>{f.affected_range ?? '-'}</td><td>{f.fixed_version ?? '-'}</td><td><Badge value={f.status} />{!f.is_present && <span className="ml-1 text-slate-500">(현재 미탐지)</span>}</td><td>{f.assignee ?? '-'}</td>
                </tr>
              ))}
              {!v.findings.length && <tr><td colSpan={8} className="py-4 text-slate-500">현재 인벤토리에서 이 CVE의 영향을 받는 것으로 확인된 서버가 없습니다.</td></tr>}
            </tbody>
          </table>
        </Card>
        <Card title={`영향 제품 · 버전 (NVD CPE, ${v.affects.length}건)`} className="xl:col-span-3">
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">벤더</th><th className="pb-2 font-medium">제품</th><th className="pb-2 font-medium">영향 버전</th><th className="pb-2 font-medium">조건</th></tr></thead>
              <tbody>
                {v.affects.map((a: any, i: number) => (
                  <tr key={i} className="border-t border-navy-700"><td className="py-1">{a.vendor}</td><td>{a.product}</td><td className="font-mono text-[11.5px]">{range(a)}</td><td className="text-slate-400">{a.conditional ? a.condition_note || '특정 플랫폼/구성 조건부' : '-'}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  )
}
