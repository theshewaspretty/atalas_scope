import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth'
import DataTable from '../components/DataTable'
import { Badge, Card, ErrorBox, Field, Modal, PageHeader, Spinner, Tabs, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtAgo, fmtDate, fmtNum } from '../lib/format'

const SOURCES: { id: string; name: string; desc: string }[] = [
  { id: 'nvd', name: 'NVD (CVE · CVSS · CPE)', desc: '인벤토리에 존재하는 제품만 조회합니다. API 키가 없으면 요청 간 6.5초 대기(공개 제한).' },
  { id: 'kev', name: 'CISA KEV', desc: '실제 악용이 확인된 취약점 목록.' },
  { id: 'kisa', name: 'KISA 보호나라 보안공지', desc: 'RSS + 공지 본문에서 CVE ID 추출.' },
  { id: 'eol', name: 'EOL (endoflife.date)', desc: '제품 수명주기(지원 종료일).' },
  { id: 'match', name: '취약점 재매칭', desc: '현재 인벤토리와 CVE DB를 다시 대조합니다.' },
]

function Feeds() {
  const { can } = useAuth()
  const { data, error, reload } = useAsync<any>(() => api('/api/v1/vulns/sync/status'), [])
  const [actionError, setActionError] = useState<unknown>(null)
  const running = data && Object.values(data.sources as Record<string, any>).some((s) => s.last?.status === 'running')
  useEffect(() => {
    if (!running) return
    const t = setInterval(reload, 4000)
    return () => clearInterval(t)
  }, [running, reload])

  const run = async (source: string, full = false) => {
    setActionError(null)
    try {
      await api(`/api/v1/vulns/sync/${source}`, { body: { full } })
      reload()
    } catch (e) {
      setActionError(e)
    }
  }
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[['CVE DB', data.counts.cves], ['수동 업로드 CVE', data.counts.cves_manual], ['KEV 등재', data.counts.kev], ['보안 공지', data.counts.advisories]].map(([k, n]) => (
          <div key={k} className="card px-4 py-3"><div className="text-[11.5px] text-slate-400">{k}</div><div className="mt-1 text-xl font-semibold tabular-nums text-white">{fmtNum(n as number)}</div></div>
        ))}
      </div>
      <ErrorBox error={actionError} />
      <Card title="데이터 소스 동기화" right={<span className="text-[11.5px] text-slate-500">주기 동기화는 System Settings에서 설정</span>}>
        <table className="w-full text-[12.5px]">
          <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">소스</th><th className="pb-2 font-medium">최근 결과</th><th className="pb-2 font-medium">최근 성공</th><th className="pb-2 font-medium">내용</th><th /></tr></thead>
          <tbody>
            {SOURCES.map((src) => {
              const st = data.sources[src.id]
              const busy = st?.last?.status === 'running'
              return (
                <tr key={src.id} className="border-t border-navy-700 align-top">
                  <td className="py-2 pr-3"><div className="font-medium text-slate-100">{src.name}</div><div className="text-[11.5px] text-slate-500">{src.desc}</div></td>
                  <td className="py-2 pr-3 whitespace-nowrap">{st?.last ? <><Badge value={st.last.status} /> <span className="text-slate-500">{fmtAgo(st.last.started_at)} · {st.last.triggered_by}</span></> : <span className="text-slate-500">수행 이력 없음</span>}</td>
                  <td className="py-2 pr-3 whitespace-nowrap text-slate-300">{fmtDate(st?.last_success_at)}</td>
                  <td className="py-2 pr-3 text-slate-400"><div className="max-w-[520px] break-words">{st?.last?.message ?? '-'}</div></td>
                  <td className="py-2 text-right whitespace-nowrap">
                    {can('operator') && (
                      <>
                        <button className="btn btn-sm btn-primary" disabled={busy} onClick={() => run(src.id)}>{busy ? '실행 중…' : '지금 동기화'}</button>
                        {src.id === 'nvd' && <button className="btn btn-sm ml-1" disabled={busy} onClick={() => run('nvd', true)} title="증분이 아닌 전체 재조회">전체</button>}
                      </>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </Card>
      <Upload onDone={reload} />
      <Card title="동기화 이력"><div className="-m-4"><DataTable tableId="sync_runs" maxHeight="320px" pageSize={25} /></div></Card>
    </div>
  )
}

function Upload({ onDone }: { onDone: () => void }) {
  const { can } = useAuth()
  const [kind, setKind] = useState('nvd_json')
  const file = useRef<HTMLInputElement>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  if (!can('operator')) return null
  const submit = async () => {
    const f = file.current?.files?.[0]
    if (!f) return setError(new Error('파일을 선택하세요.'))
    const form = new FormData()
    form.append('kind', kind)
    form.append('file', f)
    setBusy(true)
    setError(null)
    try {
      const r = await api<any>('/api/v1/vulns/import', { form })
      setMsg(`${r.imported}건 반영${r.rematch_run_id ? ' · 재매칭 시작됨' : ''}`)
      onDone()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="수동 업로드 (외부 API 연동이 불가능한 환경)">
      <div className="grid gap-3 md:grid-cols-[220px_1fr_auto] md:items-end">
        <Field label="파일 종류">
          <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="nvd_json">NVD CVE JSON (API 2.0 형식)</option>
            <option value="cve_csv">CVE CSV (벤더 권고 등)</option>
            <option value="advisory_csv">보안 공지 CSV (KISA 등)</option>
          </select>
        </Field>
        <Field label="파일"><input ref={file} type="file" accept=".json,.csv" className="input" /></Field>
        <button className="btn btn-primary" disabled={busy} onClick={submit}>{busy ? '업로드 중…' : '업로드'}</button>
      </div>
      <p className="mt-2 text-[11.5px] text-slate-500">
        {kind === 'cve_csv' && 'CSV 컬럼: cve_id, title, description, cvss_score, cvss_vector, severity, cpe_vendor, cpe_product, version_exact, version_start_incl, version_start_excl, version_end_incl, version_end_excl, reference_url, published_at (같은 cve_id 여러 행 = 영향 범위 여러 개)'}
        {kind === 'advisory_csv' && 'CSV 컬럼: source, advisory_id, title, url, published_at, cve_ids(세미콜론 구분), summary'}
        {kind === 'nvd_json' && 'NVD API 2.0 응답(JSON, vulnerabilities 배열)을 그대로 업로드합니다. 업로드 후 자동으로 재매칭됩니다.'}
      </p>
      {msg && <p className="mt-2 text-emerald-300">{msg}</p>}
      <div className="mt-2"><ErrorBox error={error} /></div>
    </Card>
  )
}

const STATE_LABEL: Record<string, string> = { ok: '자동 매칭', unmapped: '매핑 없음', disabled: '비활성', not_synced: '동기화 전' }
const STATE_TONE: Record<string, string> = { ok: 'bg-emerald-500/15 text-emerald-300', unmapped: 'bg-red-500/15 text-red-300', disabled: 'bg-slate-500/15 text-slate-300', not_synced: 'bg-amber-500/15 text-amber-300' }

function Coverage() {
  const { data, error } = useAsync<any[]>(() => api('/api/v1/vulns/coverage'), [])
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  return (
    <Card title="매칭 커버리지" right={<span className="text-[11.5px] text-slate-500">인벤토리의 각 제품이 CVE와 자동 대조되는지 여부</span>}>
      <p className="mb-3 text-[12px] text-slate-400">"자동 매칭"이 아닌 제품은 취약점이 없다는 뜻이 아니라 <b className="text-slate-200">자동으로 진단되지 않는다</b>는 뜻입니다. 매핑을 추가하거나 벤더 권고를 수동 업로드하세요.</p>
      <table className="w-full text-[12.5px]">
        <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">유형</th><th className="pb-2 font-medium">제품</th><th className="pb-2 text-right font-medium">인스턴스</th><th className="pb-2 text-right font-medium">버전 미수집</th><th className="pb-2 pl-4 font-medium">상태</th><th className="pb-2 font-medium">설명</th></tr></thead>
        <tbody>
          {data.map((r, i) => (
            <tr key={i} className="border-t border-navy-700">
              <td className="py-1.5"><Badge value={r.component_type} /></td><td className="text-slate-100">{r.display_name} <span className="text-slate-500">{r.product_key}</span></td>
              <td className="text-right tabular-nums">{r.instances}</td><td className={`text-right tabular-nums ${r.without_version ? 'text-amber-300' : 'text-slate-500'}`}>{r.without_version}</td>
              <td className="pl-4"><span className={`pill ${STATE_TONE[r.state]}`}>{STATE_LABEL[r.state] ?? r.state}</span></td><td className="text-slate-400">{r.detail}</td>
            </tr>
          ))}
          {!data.length && <tr><td colSpan={6} className="py-4 text-slate-500">인벤토리가 비어 있습니다.</td></tr>}
        </tbody>
      </table>
    </Card>
  )
}

const EMPTY = { kind: 'middleware', product_key: '', display_name: '', aliases: '', cpe_part: 'a', cpe_vendor: '', cpe_product: '', eol_slug: '', nvd_sync: true, note: '' }

function Catalog() {
  const { can } = useAuth()
  const { data, error, reload } = useAsync<any[]>(() => api('/api/v1/vulns/catalog'), [])
  const [edit, setEdit] = useState<any | null>(null)
  const [saveError, setSaveError] = useState<unknown>(null)
  const admin = can('admin')
  const save = async () => {
    const body = { ...edit, aliases: String(edit.aliases ?? '').split(',').map((s: string) => s.trim()).filter(Boolean), cpe_alt: edit.cpe_alt ?? null }
    try {
      if (edit.id) await api(`/api/v1/vulns/catalog/${edit.id}`, { method: 'PUT', body })
      else await api('/api/v1/vulns/catalog', { body })
      setEdit(null)
      reload()
    } catch (e) {
      setSaveError(e)
    }
  }
  const remove = async (e: any) => {
    if (!window.confirm(`${e.display_name} 매핑을 삭제할까요?`)) return
    await api(`/api/v1/vulns/catalog/${e.id}`, { method: 'DELETE' }).then(reload).catch(setSaveError)
  }
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  const set = (k: string) => (e: { target: { value: string } }) => setEdit({ ...edit, [k]: e.target.value })
  return (
    <Card title="제품 ↔ CPE / EOL 매핑" right={admin && <button className="btn btn-sm btn-primary" onClick={() => { setSaveError(null); setEdit({ ...EMPTY }) }}>매핑 추가</button>}>
      <p className="mb-3 text-[12px] text-slate-400">Agent가 보고한 제품 키를 NVD CPE(벤더:제품)와 endoflife.date 식별자에 연결합니다. 새 제품은 코드 수정 없이 여기서 추가합니다.</p>
      <div className="overflow-x-auto">
        <table className="w-full text-[12.5px]">
          <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">유형</th><th className="pb-2 font-medium">제품</th><th className="pb-2 font-medium">제품 키</th><th className="pb-2 font-medium">CPE (vendor:product)</th><th className="pb-2 font-medium">EOL 식별자</th><th className="pb-2 font-medium">NVD 매칭</th><th className="pb-2 font-medium">최근 동기화</th><th className="pb-2 font-medium">비고</th><th /></tr></thead>
          <tbody>
            {data.map((e) => (
              <tr key={e.id} className="border-t border-navy-700 align-top">
                <td className="py-1.5"><Badge value={e.kind} /></td><td className="text-slate-100">{e.display_name}</td><td className="font-mono text-[11.5px]">{e.product_key}</td>
                <td className="font-mono text-[11.5px]">{e.cpe_vendor ? `${e.cpe_vendor}:${e.cpe_product}` : <span className="text-red-300">미지정</span>}{(e.cpe_alt ?? []).map((a: string[]) => <div key={a.join(':')} className="text-slate-500">{a.join(':')}</div>)}</td>
                <td className="font-mono text-[11.5px]">{e.eol_slug ?? '-'}</td>
                <td>{e.nvd_sync ? <span className="text-emerald-300">사용</span> : <span className="text-slate-500">비활성</span>}</td>
                <td className="whitespace-nowrap text-slate-400">{e.last_synced_at ? `${fmtDate(e.last_synced_at)} · ${fmtNum(e.last_sync_total)}건` : '-'}</td>
                <td className="max-w-[260px] text-[11.5px] text-slate-500">{e.note}</td>
                <td className="whitespace-nowrap text-right">
                  {admin && <button className="btn btn-sm" onClick={() => { setSaveError(null); setEdit({ ...e, aliases: (e.aliases ?? []).join(', '), cpe_vendor: e.cpe_vendor ?? '', cpe_product: e.cpe_product ?? '', eol_slug: e.eol_slug ?? '', note: e.note ?? '' }) }}>수정</button>}
                  {admin && !e.is_builtin && <button className="btn btn-sm btn-danger ml-1" onClick={() => remove(e)}>삭제</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {edit && (
        <Modal title={edit.id ? `매핑 수정: ${edit.display_name}` : '매핑 추가'} onClose={() => setEdit(null)} footer={<button className="btn btn-primary" onClick={save}>저장</button>}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="유형">
              <select className="input" value={edit.kind} onChange={set('kind')}>{['os', 'middleware', 'database', 'package'].map((k) => <option key={k}>{k}</option>)}</select>
            </Field>
            <Field label="제품 키" hint="Agent 플러그인이 보고하는 product 값 (수정 불가)"><input className="input" value={edit.product_key} onChange={set('product_key')} disabled={!!edit.id} /></Field>
            <Field label="표시 이름"><input className="input" value={edit.display_name} onChange={set('display_name')} /></Field>
            <Field label="별칭 (쉼표 구분)" hint="OS 패키지명 등"><input className="input" value={edit.aliases} onChange={set('aliases')} /></Field>
            <Field label="CPE vendor"><input className="input" value={edit.cpe_vendor} onChange={set('cpe_vendor')} placeholder="apache" /></Field>
            <Field label="CPE product"><input className="input" value={edit.cpe_product} onChange={set('cpe_product')} placeholder="tomcat" /></Field>
            <Field label="EOL 식별자 (endoflife.date)"><input className="input" value={edit.eol_slug} onChange={set('eol_slug')} placeholder="tomcat" /></Field>
            <Field label="NVD 자동 매칭">
              <select className="input" value={edit.nvd_sync ? '1' : '0'} onChange={(e) => setEdit({ ...edit, nvd_sync: e.target.value === '1' })}><option value="1">사용</option><option value="0">비활성</option></select>
            </Field>
            <div className="sm:col-span-2"><Field label="비고"><input className="input" value={edit.note} onChange={set('note')} /></Field></div>
          </div>
          <div className="mt-3"><ErrorBox error={saveError} /></div>
        </Modal>
      )}
      {!edit && <div className="mt-3"><ErrorBox error={saveError} /></div>}
    </Card>
  )
}

export default function VulnOps() {
  const [tab, setTab] = useState('feeds')
  return (
    <div>
      <PageHeader title="피드 동기화 · 제품 매핑" desc={<>CVE/CVSS/KEV/KISA/EOL 데이터 수집과, 인벤토리 제품을 취약점 DB에 연결하는 매핑을 관리합니다. 진단 결과는 <Link to="/tables/findings">전체 취약점</Link>에서 확인합니다.</>} />
      <Tabs tabs={[{ id: 'feeds', label: '데이터 소스 · 업로드' }, { id: 'coverage', label: '매칭 커버리지' }, { id: 'catalog', label: '제품 매핑 (CPE/EOL)' }]} value={tab} onChange={setTab} />
      <div className="mt-4">
        {tab === 'feeds' && <Feeds />}
        {tab === 'coverage' && <Coverage />}
        {tab === 'catalog' && <Catalog />}
      </div>
    </div>
  )
}
