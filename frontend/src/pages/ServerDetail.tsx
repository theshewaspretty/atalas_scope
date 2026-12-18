import { type ReactNode, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth'
import DataTable from '../components/DataTable'
import { FindingsTable } from '../components/Findings'
import { Badge, Card, ErrorBox, PageHeader, SampleTag, Spinner, Stat, Tabs, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtDate, fmtDuration, fmtMB, fmtNum, valueLabel } from '../lib/format'

const HIDE = ['hostname', 'environment', 'primary_ip', 'data_source']
const SUB_H = 'calc(100vh - 420px)'

function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="kv">
      {rows.map(([k, v]) => (
        <div key={k} className="contents"><dt>{k}</dt><dd>{v === null || v === undefined || v === '' ? <span className="text-slate-600">-</span> : v}</dd></div>
      ))}
    </dl>
  )
}

function Chips({ items }: { items?: (string | number)[] | null }) {
  if (!items?.length) return <span className="text-slate-600">-</span>
  return <span className="flex flex-wrap gap-1">{items.map((x) => <span key={String(x)} className="pill bg-navy-700 text-slate-200">{x}</span>)}</span>
}

function References({ refs }: { refs?: any[] | null }) {
  if (!refs?.length) return <span className="text-slate-600">-</span>
  return (
    <ul className="space-y-0.5">
      {refs.map((r, i) => (
        <li key={i}><Badge value={r.type} /> <span className="font-mono text-[11.5px]">{r.host}{r.port ? `:${r.port}` : ''}</span> <span className="text-slate-500">{r.raw}</span></li>
      ))}
    </ul>
  )
}

function Instance({ item, kind }: { item: any; kind: 'mw' | 'db' }) {
  const summary = item.config_summary ?? item.listener_info
  return (
    <Card
      title={<span className="flex items-center gap-2 normal-case text-slate-100">{item.name} <span className="font-mono text-sky-300">{item.version ?? '버전 미확인'}</span> <Badge value={item.status} /></span>}
      right={<span className="text-[11px] text-slate-500">탐지 근거: {(item.detection_methods ?? []).join(', ') || '-'}</span>}
    >
      <KV rows={[
        ['에디션', item.edition],
        ...(kind === 'db' ? ([['인스턴스 / SID', [item.instance_name, item.sid].filter(Boolean).join(' / ')], ['포트', item.port], ['패치 정보', item.patch_info], ['데이터 경로', item.data_path]] as [string, ReactNode][]) : []),
        ['Listening 포트', <Chips key="p" items={item.ports} />],
        ['버전 확인 방법', item.version_source],
        ['설치 경로', item.install_path],
        ['실행 파일', item.exe_path],
        ['설정 파일', item.config_path],
        ['PID / 실행 계정', [item.pid, item.run_user].filter((x) => x != null).join(' / ')],
        ['서비스명', item.service_name],
        ['설치 방식', valueLabel(item.install_source)],
        ...(kind === 'mw' ? ([['설치일(추정)', item.install_date], ['연결 대상(설정 기반)', <References key="r" refs={item.references} />]] as [string, ReactNode][]) : []),
        [kind === 'mw' ? '주요 설정' : 'Listener / 서비스', summary ? <pre key="c" className="whitespace-pre-wrap break-all font-mono text-[11.5px] text-slate-300">{JSON.stringify(summary, null, 1)}</pre> : null],
      ]} />
    </Card>
  )
}

export default function ServerDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { can } = useAuth()
  const [sp, setSp] = useSearchParams()
  const tab = sp.get('tab') ?? 'overview'
  const [netTab, setNetTab] = useState('interfaces')
  const [swTab, setSwTab] = useState('software')
  const { data, error, reload } = useAsync<any>(() => api(`/api/v1/servers/${id}`), [id])
  const { data: envs } = useAsync<any[]>(() => api('/api/v1/environments'), [])
  const [actionError, setActionError] = useState<unknown>(null)

  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  const s = data.server
  const fixed = { f_server_id: String(s.id) }
  const agent = data.agents.find((a: any) => a.status === 'active') ?? data.agents[0]
  const vuln = data.vuln

  const move = async (envId: string) => {
    try {
      await api(`/api/v1/servers/${s.id}`, { method: 'PATCH', body: { environment_id: Number(envId) } })
      reload()
    } catch (e) {
      setActionError(e)
    }
  }
  const remove = async () => {
    if (!window.confirm(`${s.hostname} 서버와 수집된 인벤토리·이력을 모두 삭제합니다. 연결된 Agent는 폐기됩니다. 계속할까요?`)) return
    try {
      await api(`/api/v1/servers/${s.id}`, { method: 'DELETE' })
      navigate('/tables/servers')
    } catch (e) {
      setActionError(e)
    }
  }

  const tabs = [
    { id: 'overview', label: '개요' },
    { id: 'network', label: '네트워크' },
    { id: 'processes', label: '프로세스' },
    { id: 'services', label: '서비스' },
    { id: 'software', label: '소프트웨어 · 패키지' },
    { id: 'middleware', label: `미들웨어 (${data.middleware.length})` },
    { id: 'databases', label: `DB (${data.databases.length})` },
    { id: 'accounts', label: '계정 · 그룹' },
    { id: 'vulns', label: `취약점 (${fmtNum(vuln.open)})` },
    { id: 'links', label: `연결 (${data.links.length})` },
    { id: 'changes', label: '변경 이력' },
    { id: 'runs', label: '수집 이력' },
  ]

  return (
    <div>
      <PageHeader
        title={<span className="flex flex-wrap items-center gap-2">{s.hostname} <Badge value={s.os_family} /> {s.roles.map((r: string) => <span key={r} className="pill bg-blue-600/25 text-sky-200 ring-1 ring-blue-500/40">{r}</span>)} {s.data_source === 'sample' && <SampleTag />}</span>}
        desc={<>{s.fqdn} · {s.primary_ip ?? 'IP 미확인'} · {data.environment?.name ?? '환경 미지정'}{data.subnet ? ` / ${data.subnet.cidr}` : ''} · 마지막 수집 {fmtDate(s.last_collected_at)}</>}
        right={
          <>
            <Link className="btn btn-sm" to={`/topology?focus=${s.id}`}>토폴로지에서 보기</Link>
            {can('operator') && envs && (
              <select className="input !w-auto !py-1" value={data.environment?.id ?? ''} onChange={(e) => e.target.value && move(e.target.value)} title="환경 변경">
                <option value="">환경 미지정</option>
                {envs.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
              </select>
            )}
            {can('admin') && <button className="btn btn-sm btn-danger" onClick={remove}>서버 삭제</button>}
          </>
        }
      />
      <ErrorBox error={actionError} />

      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <Stat label="OS" value={<span className="text-[13px] leading-5">{s.os_name ?? '-'}</span>} sub={s.os_version} />
        <Stat label="CPU" value={<>{s.cpu_logical ?? '-'}<span className="text-sm text-slate-400"> vCPU</span></>} sub={s.cpu_model} />
        <Stat label="메모리" value={fmtMB(s.memory_total_mb)} />
        <Stat label="디스크" value={s.disk_total_gb != null ? `${fmtNum(s.disk_total_gb)} GB` : '-'} />
        <Stat label="Agent" value={<Badge value={agent?.health ?? 'none'} />} sub={agent ? `v${agent.version ?? '?'} · ${fmtDate(agent.last_seen_at)}` : '설치된 Agent 없음'} />
        <Stat label="Critical / High" value={<><span className="text-red-400">{fmtNum(vuln.Critical)}</span><span className="text-slate-500"> / </span><span className="text-orange-400">{fmtNum(vuln.High)}</span></>} to={`/servers/${s.id}?tab=vulns`} sub={`추가 확인 필요 ${fmtNum(vuln.needs_review)}`} />
        <Stat label="가동 시간" value={<span className="text-[15px]">{fmtDuration(s.uptime_seconds)}</span>} sub={`부팅 ${fmtDate(s.boot_time)}`} />
      </div>

      <Tabs tabs={tabs} value={tab} onChange={(t) => setSp({ tab: t }, { replace: true })} />
      <div className="mt-4 space-y-4">
        {tab === 'overview' && (
          <>
            {data.last_run?.errors?.length > 0 && (
              <div className="rounded-md border border-amber-600/50 bg-amber-950/30 px-3 py-2 text-[12.5px] text-amber-200">
                <b>마지막 수집 경고</b> (일부 항목이 수집되지 않았을 수 있습니다)
                <ul className="mt-1 list-disc pl-5">{data.last_run.errors.map((e: any, i: number) => <li key={i}>[{e.section}] {e.message}</li>)}</ul>
              </div>
            )}
            <div className="grid gap-4 xl:grid-cols-2">
              <Card title="시스템 / OS">
                <KV rows={[
                  ['호스트명 / FQDN', `${s.hostname} / ${s.fqdn ?? '-'}`], ['OS', s.os_name], ['OS 버전 / 빌드', `${s.os_version ?? '-'} / ${s.os_build ?? '-'}`],
                  ['커널', s.kernel_version], ['아키텍처', s.architecture], ['시간대', s.timezone], ['최초 발견', fmtDate(s.first_seen_at)],
                  ['자산 식별키', <span key="k" className="font-mono text-[11.5px]">{s.asset_key}</span>], ['데이터 출처', <Badge key="d" value={s.data_source} />],
                  ['클라우드 인스턴스 ID', s.cloud_instance_id],
                ]} />
              </Card>
              <Card title="하드웨어">
                <KV rows={[
                  ['제조사 / 모델', `${s.manufacturer ?? '-'} / ${s.model ?? '-'}`], ['시리얼', s.serial_number], ['가상화', s.virtualization],
                  ['CPU 모델', s.cpu_model], ['소켓 / 코어 / 논리', `${s.cpu_sockets ?? '-'} / ${s.cpu_cores ?? '-'} / ${s.cpu_logical ?? '-'}`],
                  ['메모리 / 스왑', `${fmtMB(s.memory_total_mb)} / ${fmtMB(s.swap_total_mb)}`],
                ]} />
              </Card>
              <Card title="네트워크 요약">
                <KV rows={[
                  ['대표 IP / MAC', `${s.primary_ip ?? '-'} / ${s.primary_mac ?? '-'}`], ['기본 게이트웨이', s.default_gateway], ['DNS', <Chips key="dns" items={s.dns_servers} />],
                  ['환경 / 서브넷', `${data.environment?.name ?? '-'} / ${data.subnet ? `${data.subnet.name} (${data.subnet.cidr})` : '-'}`],
                ]} />
              </Card>
              <Card title="보안 설정">
                <KV rows={[
                  ['방화벽', <span key="fw" className="flex items-center gap-2"><Badge value={s.firewall_status} /> <span className="text-slate-400">{s.firewall_detail?.engine}</span></span>],
                  ...Object.entries((s.security_settings ?? {}) as Record<string, unknown>).map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)] as [string, ReactNode]),
                ]} />
              </Card>
              <Card title="디스크">
                <table className="w-full text-[12.5px]"><tbody>
                  {data.disks.map((d: any) => <tr key={d.device} className="border-b border-navy-700"><td className="py-1 font-mono text-[11.5px]">{d.device}</td><td>{d.model ?? '-'}</td><td>{d.media_type ?? '-'}</td><td className="text-right tabular-nums">{fmtNum(d.size_gb)} GB</td></tr>)}
                  {!data.disks.length && <tr><td className="py-3 text-slate-500">수집된 디스크 정보 없음</td></tr>}
                </tbody></table>
              </Card>
              <Card title="파일시스템">
                <table className="w-full text-[12.5px]"><tbody>
                  {data.filesystems.map((f: any) => (
                    <tr key={f.mountpoint} className="border-b border-navy-700">
                      <td className="py-1 font-mono text-[11.5px]">{f.mountpoint}</td><td>{f.fstype}</td>
                      <td className="text-right tabular-nums">{fmtNum(f.used_gb)} / {fmtNum(f.total_gb)} GB</td>
                      <td className={`w-16 text-right tabular-nums ${f.use_pct >= 90 ? 'text-red-400' : f.use_pct >= 75 ? 'text-amber-300' : ''}`}>{f.use_pct}%</td>
                    </tr>
                  ))}
                  {!data.filesystems.length && <tr><td className="py-3 text-slate-500">수집된 파일시스템 정보 없음</td></tr>}
                </tbody></table>
              </Card>
              <Card title="소프트웨어 지원 상태 (EOL)">
                <table className="w-full text-[12.5px]"><tbody>
                  {data.eol.map((e: any, i: number) => (
                    <tr key={i} className="border-b border-navy-700"><td className="py-1"><Badge value={e.component_type} /></td><td>{e.product} {e.version}</td><td><Badge value={e.status} /></td><td className="text-slate-400">{e.eol_date ? `EOL ${e.eol_date}` : ''}</td><td className="text-slate-400">{e.latest ? `최신 ${e.latest}` : ''}</td></tr>
                  ))}
                  {!data.eol.length && <tr><td className="py-3 text-slate-500">평가된 항목 없음 (EOL 동기화 후 표시)</td></tr>}
                </tbody></table>
              </Card>
              <Card title="Agent / 마지막 수집">
                <KV rows={[
                  ['Agent ID', agent ? <span className="font-mono text-[11.5px]">{agent.agent_uid}</span> : null], ['상태', agent ? <Badge value={agent.health} /> : '미설치'],
                  ['수집 주기', agent ? fmtDuration(agent.collect_interval_sec) : null], ['마지막 통신', fmtDate(agent?.last_seen_at)], ['마지막 오류', agent?.last_error],
                  ['마지막 수집 결과', data.last_run ? <span className="flex items-center gap-2"><Badge value={data.last_run.status} /> {fmtDate(data.last_run.received_at)} · {fmtNum(data.last_run.duration_ms)} ms</span> : null],
                  ['무결성 검증', data.last_run ? (data.last_run.integrity_verified ? '서명·해시 검증됨' : '미검증') : null],
                ]} />
              </Card>
            </div>
          </>
        )}

        {tab === 'network' && (
          <>
            <div className="flex gap-1">
              {[['interfaces', '인터페이스 / IP'], ['routes', '라우팅'], ['ports', 'Listening 포트'], ['connections', '네트워크 연결']].map(([k, label]) => (
                <button key={k} className={`btn btn-sm ${netTab === k ? 'btn-primary' : ''}`} onClick={() => setNetTab(k)}>{label}</button>
              ))}
            </div>
            <DataTable key={netTab} tableId={netTab} fixed={fixed} hide={HIDE} maxHeight={SUB_H} />
          </>
        )}
        {tab === 'processes' && <DataTable tableId="processes" fixed={fixed} hide={HIDE} maxHeight={SUB_H} />}
        {tab === 'services' && <DataTable tableId="services" fixed={fixed} hide={HIDE} maxHeight={SUB_H} />}
        {tab === 'software' && (
          <>
            <div className="flex gap-1">
              {[['software', '설치 소프트웨어'], ['packages', 'OS 패키지 / 핫픽스']].map(([k, label]) => (
                <button key={k} className={`btn btn-sm ${swTab === k ? 'btn-primary' : ''}`} onClick={() => setSwTab(k)}>{label}</button>
              ))}
            </div>
            <DataTable key={swTab} tableId={swTab} fixed={fixed} hide={HIDE} maxHeight={SUB_H} />
          </>
        )}
        {tab === 'middleware' && (data.middleware.length ? data.middleware.map((m: any) => <Instance key={m.id} item={m} kind="mw" />) : <Card><p className="text-slate-500">이 서버에서 탐지된 미들웨어가 없습니다.</p></Card>)}
        {tab === 'databases' && (data.databases.length ? data.databases.map((d: any) => <Instance key={d.id} item={d} kind="db" />) : <Card><p className="text-slate-500">이 서버에서 탐지된 DB가 없습니다.</p></Card>)}
        {tab === 'accounts' && <DataTable tableId="accounts" fixed={fixed} hide={HIDE} maxHeight={SUB_H} />}
        {tab === 'vulns' && <FindingsTable fixed={{ ...fixed, f_is_present: 'true' }} maxHeight={SUB_H} />}
        {tab === 'links' && (
          <Card title="서버 간 연결" right={<span className="text-[11.5px] text-slate-500">확인 = 실제 소켓 연결 관측 · 추정 = 설정 파일 기반</span>}>
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">방향</th><th className="pb-2 font-medium">출발</th><th className="pb-2 font-medium">대상</th><th className="pb-2 font-medium">포트</th><th className="pb-2 font-medium">신뢰도</th><th className="pb-2 font-medium">구성요소</th><th className="pb-2 font-medium">근거</th><th className="pb-2 font-medium">최근 관측</th></tr></thead>
              <tbody>
                {data.links.map((l: any) => (
                  <tr key={l.id} className="border-t border-navy-700">
                    <td className="py-1.5">{l.direction === 'outbound' ? '→ 나가는' : '← 들어오는'}</td>
                    <td>{l.source_server_id && l.source_server_id !== s.id ? <Link to={`/servers/${l.source_server_id}`}>{l.source}</Link> : l.source}</td>
                    <td>{l.target_server_id && l.target_server_id !== s.id ? <Link to={`/servers/${l.target_server_id}`}>{l.target}</Link> : l.target}</td>
                    <td className="tabular-nums">{l.protocol}/{l.target_port}</td>
                    <td><Badge value={l.confidence} /></td>
                    <td className="text-slate-300">{[l.source_component, l.target_component].filter(Boolean).join(' → ') || '-'}</td>
                    <td className="max-w-[320px] truncate text-slate-400" title={l.evidence}>{l.evidence_type}: {l.evidence}</td>
                    <td className="whitespace-nowrap text-slate-400">{fmtDate(l.last_seen_at)}</td>
                  </tr>
                ))}
                {!data.links.length && <tr><td colSpan={8} className="py-4 text-slate-500">관측되거나 추정된 연결이 없습니다.</td></tr>}
              </tbody>
            </table>
          </Card>
        )}
        {tab === 'changes' && <DataTable tableId="asset_changes" fixed={fixed} hide={HIDE} maxHeight={SUB_H} />}
        {tab === 'runs' && <DataTable tableId="collection_runs" fixed={fixed} hide={HIDE} maxHeight={SUB_H} />}
      </div>
    </div>
  )
}
