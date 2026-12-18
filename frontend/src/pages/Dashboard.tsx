import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import EChart, { CHART_AXIS, CHART_TEXT } from '../components/EChart'
import { Badge, Card, ErrorBox, PageHeader, SampleTag, Spinner, Stat, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { SEVERITY_COLOR, fmtAgo, fmtDate, fmtNum, valueLabel } from '../lib/format'

const FEED_LABEL: Record<string, string> = { nvd: 'NVD (CVE/CVSS)', kev: 'CISA KEV', kisa: 'KISA 보호나라', eol: 'EOL (endoflife.date)', match: '취약점 재매칭', cloud: 'Cloud API' }

function barOption(items: { name: string; value: number }[], color: string) {
  const data = [...items].reverse()
  return {
    grid: { left: 8, right: 36, top: 8, bottom: 8, containLabel: true },
    xAxis: { type: 'value', minInterval: 1, axisLabel: { color: CHART_TEXT }, splitLine: { lineStyle: { color: CHART_AXIS } } },
    yAxis: { type: 'category', data: data.map((d) => d.name), axisLabel: { color: '#cbd5e1', width: 130, overflow: 'truncate' }, axisLine: { lineStyle: { color: CHART_AXIS } } },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    series: [{ type: 'bar', data: data.map((d) => d.value), itemStyle: { color, borderRadius: [0, 3, 3, 0] }, barMaxWidth: 16, label: { show: true, position: 'right', color: '#cbd5e1' } }],
  }
}

export default function Dashboard() {
  const navigate = useNavigate()
  const [realOnly, setRealOnly] = useState(false)
  const { data: s, error, loading, reload } = useAsync<any>(() => api(`/api/v1/dashboard/summary?real_only=${realOnly}`), [realOnly])

  const severityOption = useMemo(() => {
    if (!s) return null
    const sev = s.vulns.by_severity
    const data = [
      ...['Critical', 'High', 'Medium', 'Low'].map((k) => ({ name: k, value: sev[k] ?? 0, link: s.vulns.links[k.toLowerCase()], itemStyle: { color: SEVERITY_COLOR[k] } })),
      { name: '추가 확인 필요', value: s.vulns.needs_review, link: s.vulns.links.needs_review, itemStyle: { color: '#a78bfa' } },
    ].filter((d) => d.value > 0)
    return {
      tooltip: { trigger: 'item', formatter: '{b}: {c}건 ({d}%)' },
      legend: { bottom: 0, textStyle: { color: CHART_TEXT }, itemWidth: 10, itemHeight: 10 },
      series: [{ type: 'pie', radius: ['48%', '72%'], center: ['50%', '44%'], data, label: { color: '#cbd5e1', formatter: '{b}\n{c}' }, itemStyle: { borderColor: '#0d1730', borderWidth: 2 } }],
    }
  }, [s])

  const envOption = useMemo(() => {
    if (!s) return null
    const envs = s.environments
    return {
      grid: { left: 8, right: 12, top: 30, bottom: 8, containLabel: true },
      legend: { top: 0, textStyle: { color: CHART_TEXT }, itemWidth: 10, itemHeight: 10 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'category', data: envs.map((e: any) => e.name), axisLabel: { color: '#cbd5e1', interval: 0 }, axisLine: { lineStyle: { color: CHART_AXIS } } },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: CHART_TEXT }, splitLine: { lineStyle: { color: CHART_AXIS } } },
      series: [
        { name: 'Windows', type: 'bar', stack: 'os', data: envs.map((e: any) => e.windows), itemStyle: { color: '#38bdf8' }, barMaxWidth: 34 },
        { name: 'Linux', type: 'bar', stack: 'os', data: envs.map((e: any) => e.linux), itemStyle: { color: '#34d399' }, barMaxWidth: 34 },
      ],
    }
  }, [s])

  if (error) return <ErrorBox error={error} />
  if (!s) return <Spinner />

  const v = s.vulns
  const hasData = s.servers.total > 0

  return (
    <div className={loading ? 'opacity-70' : ''}>
      <PageHeader
        title="Dashboard"
        desc={`기준 시각 ${fmtDate(s.generated_at)} · 각 지표를 클릭하면 상세 목록으로 이동합니다.`}
        right={
          <>
            {(s.sample_servers > 0 || realOnly) && (
              <label className="flex cursor-pointer items-center gap-1.5 text-[12px] text-slate-300">
                <input type="checkbox" className="accent-blue-500" checked={realOnly} onChange={(e) => setRealOnly(e.target.checked)} />
                실제 수집 데이터만 보기
              </label>
            )}
            <button className="btn btn-sm" onClick={reload}>새로고침</button>
          </>
        }
      />

      {s.sample_servers > 0 && !realOnly && (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-md border border-amber-600/50 bg-amber-950/30 px-3 py-2 text-[12.5px] text-amber-200">
          <SampleTag />
          테스트용 샘플 서버 {s.sample_servers}대가 통계에 포함되어 있습니다. 샘플 데이터는 모든 화면에서 SAMPLE로 표시되며, 실제 Agent 수집 데이터가 아닙니다.
        </div>
      )}
      {!hasData && (
        <div className="mb-4 rounded-md border border-navy-600 bg-navy-850 px-4 py-3 text-slate-300">
          아직 수집된 서버가 없습니다. <Link to="/agents">Agent 관리</Link>에서 등록 토큰을 발급해 서버에 Agent를 설치하세요.
        </div>
      )}

      <div className="mb-3 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="전체 서버" value={fmtNum(s.servers.total)} to={s.servers.links.total} />
        <Stat label="온프레미스" value={fmtNum(s.servers.onprem)} to={s.servers.links.onprem} tone="blue" />
        <Stat label="클라우드" value={fmtNum(s.servers.cloud)} to={s.servers.links.cloud} tone="blue" />
        <Stat label="Windows" value={fmtNum(s.servers.windows)} to={s.servers.links.windows} />
        <Stat label="Linux" value={fmtNum(s.servers.linux)} to={s.servers.links.linux} />
        <Stat label="신규 서버 (7일)" value={fmtNum(s.servers.new_7d)} to={s.servers.links.new_7d} tone="green" />
      </div>
      <div className="mb-3 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Agent 설치" value={fmtNum(s.agents.installed)} to={s.agents.links.installed} />
        <Stat label="Agent 정상" value={fmtNum(s.agents.online)} to={s.agents.links.online} tone="green" />
        <Stat label="Agent 비정상(오프라인)" value={fmtNum(s.agents.offline)} to={s.agents.links.offline} tone={s.agents.offline ? 'red' : 'default'} />
        <Stat label="Agent 미설치 서버" value={fmtNum(s.agents.servers_without_agent)} to={s.agents.links.servers_without_agent} tone={s.agents.servers_without_agent ? 'amber' : 'default'} />
        <Stat label="미등록 호스트 탐지" value={fmtNum(s.unmanaged_hosts.count)} to={s.unmanaged_hosts.link} tone={s.unmanaged_hosts.count ? 'amber' : 'default'} sub="통신은 확인됐으나 Agent 없음" />
        <Stat label="최근 변경 (24시간)" value={fmtNum(s.changes.last_24h)} to={s.changes.links.last_24h} sub={`7일 ${fmtNum(s.changes.last_7d)}건`} />
      </div>
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="전체 취약점" value={fmtNum(v.total)} to={v.links.total} sub={`CVE DB ${fmtNum(v.cve_count)}건`} />
        <Stat label="Critical" value={fmtNum(v.by_severity.Critical)} to={v.links.critical} tone="red" />
        <Stat label="High" value={fmtNum(v.by_severity.High)} to={v.links.high} tone="orange" />
        <Stat label="미조치" value={fmtNum(v.open)} to={v.links.open} tone="amber" sub={`최근 30일 조치 ${fmtNum(v.resolved_30d)}건`} />
        <Stat label="악용 확인 (CISA KEV)" value={fmtNum(v.kev_open)} to={v.links.kev} tone={v.kev_open ? 'red' : 'default'} />
        <Stat label="추가 확인 필요" value={fmtNum(v.needs_review)} to={v.links.needs_review} tone="amber" sub="버전 조건 불확실" />
      </div>

      <div className="mb-4 grid gap-4 xl:grid-cols-3">
        <Card title="환경별 현황 (On-Prem / VPC)" className="xl:col-span-2">
          <div className="overflow-x-auto">
            <table className="w-full text-[12.5px]">
              <thead>
                <tr className="text-left text-slate-400">
                  <th className="pb-2 font-medium">환경</th><th className="pb-2 font-medium">구분</th>
                  <th className="pb-2 text-right font-medium">서버</th><th className="pb-2 text-right font-medium">Windows</th><th className="pb-2 text-right font-medium">Linux</th>
                  <th className="pb-2 text-right font-medium">미조치 취약점</th><th className="pb-2 text-right font-medium">Critical</th><th className="pb-2 text-right font-medium">High</th>
                </tr>
              </thead>
              <tbody>
                {s.environments.map((e: any) => (
                  <tr key={e.id} className="border-t border-navy-700">
                    <td className="py-2"><Link to={e.link} className="font-medium">{e.name}</Link></td>
                    <td><Badge value={e.env_type} /></td>
                    <td className="text-right tabular-nums"><Link to={e.link}>{fmtNum(e.servers)}</Link></td>
                    <td className="text-right tabular-nums text-slate-300">{fmtNum(e.windows)}</td>
                    <td className="text-right tabular-nums text-slate-300">{fmtNum(e.linux)}</td>
                    <td className="text-right tabular-nums"><Link to={e.vuln_link}>{fmtNum(e.vuln_open)}</Link></td>
                    <td className={`text-right tabular-nums ${e.vuln_critical ? 'text-red-400' : 'text-slate-500'}`}>{fmtNum(e.vuln_critical)}</td>
                    <td className={`text-right tabular-nums ${e.vuln_high ? 'text-orange-400' : 'text-slate-500'}`}>{fmtNum(e.vuln_high)}</td>
                  </tr>
                ))}
                {s.servers.unassigned > 0 && (
                  <tr className="border-t border-navy-700 text-slate-400">
                    <td className="py-2" colSpan={2}>환경 미지정</td>
                    <td className="text-right tabular-nums">{fmtNum(s.servers.unassigned)}</td><td colSpan={5} />
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {envOption && <div className="mt-3"><EChart option={envOption} height={190} onClick={(p) => { const e = s.environments[p.dataIndex]; if (e) navigate(e.link) }} /></div>}
        </Card>
        <Card title="미조치 취약점 위험도 (CVSS)">
          {severityOption && v.open > 0 ? (
            <EChart option={severityOption} height={300} onClick={(p) => p.data?.link && navigate(p.data.link)} />
          ) : (
            <div className="flex h-[300px] items-center justify-center text-slate-500">{v.cve_count ? '미조치 취약점이 없습니다.' : '취약점 DB가 아직 동기화되지 않았습니다.'}</div>
          )}
        </Card>
      </div>

      <div className="mb-4 grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <Card title={`Middleware (${s.middleware.length}종 / ${fmtNum(s.middleware.reduce((a: number, m: any) => a + m.instances, 0))}개)`} right={<Link to="/tables/middleware" className="text-[11.5px]">전체 보기</Link>}>
          {s.middleware.length ? (
            <EChart option={barOption(s.middleware.map((m: any) => ({ name: m.name, value: m.instances })), '#3b82f6')} height={Math.max(160, s.middleware.length * 24)}
              onClick={(p) => { const m = s.middleware.find((x: any) => x.name === p.name); if (m) navigate(m.link) }} />
          ) : <div className="py-8 text-center text-slate-500">탐지된 미들웨어 없음</div>}
        </Card>
        <Card title={`Database (${s.databases.length}종 / ${fmtNum(s.databases.reduce((a: number, m: any) => a + m.instances, 0))}개)`} right={<Link to="/tables/databases" className="text-[11.5px]">전체 보기</Link>}>
          {s.databases.length ? (
            <EChart option={barOption(s.databases.map((m: any) => ({ name: m.name, value: m.instances })), '#8b5cf6')} height={Math.max(160, s.databases.length * 24)}
              onClick={(p) => { const m = s.databases.find((x: any) => x.name === p.name); if (m) navigate(m.link) }} />
          ) : <div className="py-8 text-center text-slate-500">탐지된 DB 없음</div>}
        </Card>
        <Card title="OS 분포" right={<Link to="/tables/os_details" className="text-[11.5px]">전체 보기</Link>}>
          <ul className="max-h-[320px] space-y-1 overflow-y-auto">
            {s.os_distribution.map((o: any) => (
              <li key={o.name} className="flex items-center justify-between gap-2">
                <Link to={o.link} className="flex min-w-0 items-center gap-2 text-slate-200"><Badge value={o.family} /><span className="truncate">{o.name}</span></Link>
                <span className="tabular-nums text-slate-300">{fmtNum(o.count)}</span>
              </li>
            ))}
            {!s.os_distribution.length && <li className="py-6 text-center text-slate-500">데이터 없음</li>}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="최근 자산 변경" right={<Link to={s.changes.links.last_7d} className="text-[11.5px]">7일 전체</Link>} className="xl:col-span-2">
          <ul className="divide-y divide-navy-700">
            {s.changes.recent.map((c: any, i: number) => (
              <li key={i} className="flex flex-wrap items-center gap-2 py-1.5">
                <span className="w-24 shrink-0 text-[11.5px] text-slate-500">{fmtAgo(c.detected_at)}</span>
                <Link to={`/servers/${c.server_id}`} className="w-28 shrink-0 truncate font-medium">{c.hostname}</Link>
                <Badge value={c.category} /><Badge value={c.change_type} />
                <span className="min-w-0 flex-1 truncate text-slate-300" title={`${c.item} ${c.field ?? ''}`}>
                  {c.item}{c.field && <span className="text-slate-500"> · {c.field}: {c.old_value ?? '-'} → {c.new_value ?? '-'}</span>}
                </span>
                {c.data_source === 'sample' && <SampleTag />}
              </li>
            ))}
            {!s.changes.recent.length && <li className="py-6 text-center text-slate-500">변경 이력이 없습니다. (최초 수집은 기준선으로 기록되며 변경으로 집계하지 않습니다)</li>}
          </ul>
        </Card>
        <div className="space-y-4">
          <Card title="소프트웨어 지원 종료 (EOL)">
            <div className="grid grid-cols-2 gap-2">
              <Stat label="지원 종료" value={fmtNum(s.eol.eol)} to={s.eol.links.eol} tone={s.eol.eol ? 'red' : 'default'} />
              <Stat label="종료 임박" value={fmtNum(s.eol.eol_soon)} to={s.eol.links.eol_soon} tone={s.eol.eol_soon ? 'amber' : 'default'} />
            </div>
            <p className="mt-2 text-[11.5px] text-slate-500">지원 중 {fmtNum(s.eol.supported)}건 · 수명주기 확인 불가 {fmtNum(s.eol.unknown)}건</p>
          </Card>
          <Card title="취약점·EOL 데이터 동기화" right={<Link to="/vulns/ops" className="text-[11.5px]">관리</Link>}>
            <ul className="space-y-1.5">
              {Object.entries(s.feeds as Record<string, any>).map(([k, f]) => (
                <li key={k} className="flex items-center justify-between gap-2" title={f?.message ?? ''}>
                  <span className="text-slate-300">{FEED_LABEL[k] ?? k}</span>
                  <span className="flex items-center gap-2">
                    <span className="text-[11.5px] text-slate-500">{f ? fmtAgo(f.finished_at ?? f.started_at) : ''}</span>
                    {f ? <Badge value={f.status} /> : <span className="pill bg-slate-500/15 text-slate-400">{valueLabel('never')}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </div>
  )
}
