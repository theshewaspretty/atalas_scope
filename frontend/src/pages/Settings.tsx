import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../auth'
import DataTable from '../components/DataTable'
import { Badge, Card, ErrorBox, Field, Modal, PageHeader, Spinner, Tabs, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtDate, fmtNum } from '../lib/format'

// ---- users ---------------------------------------------------------------------------------
function Users() {
  const { user: me } = useAuth()
  const [edit, setEdit] = useState<any | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const done = () => { setEdit(null); setReloadKey((k) => k + 1) }
  const save = async () => {
    setError(null)
    try {
      if (edit.user_id) {
        const body: any = { full_name: edit.full_name || null, email: edit.email || null, role: edit.role, is_active: edit.is_active }
        if (edit.new_password) body.new_password = edit.new_password
        await api(`/api/v1/admin/users/${edit.user_id}`, { method: 'PATCH', body })
      } else {
        await api('/api/v1/admin/users', { body: { username: edit.username, password: edit.new_password, full_name: edit.full_name || null, email: edit.email || null, role: edit.role } })
      }
      done()
    } catch (e) {
      setError(e)
    }
  }
  const remove = async () => {
    if (!window.confirm(`사용자 ${edit.username}을(를) 삭제할까요?`)) return
    await api(`/api/v1/admin/users/${edit.user_id}`, { method: 'DELETE' }).then(done).catch(setError)
  }
  return (
    <>
      <div className="mb-3 rounded border border-navy-700 bg-navy-900 px-3 py-2 text-[12px] text-slate-400">
        역할: <b className="text-slate-200">admin</b> 전체 관리(사용자·환경·설정·토큰 발급) · <b className="text-slate-200">operator</b> 조치 관리, 동기화 실행, 서버 배치 · <b className="text-slate-200">viewer</b> 조회 전용. 새 계정과 비밀번호 초기화 계정은 최초 로그인 시 비밀번호를 변경해야 합니다.
      </div>
      <DataTable
        tableId="users"
        reloadKey={reloadKey}
        toolbar={<button className="btn btn-sm btn-primary" onClick={() => { setError(null); setEdit({ username: '', full_name: '', email: '', role: 'viewer', is_active: true, new_password: '' }) }}>사용자 추가</button>}
        rowAction={(row) => <button className="btn btn-sm" onClick={() => { setError(null); setEdit({ ...row, full_name: row.full_name ?? '', email: row.email ?? '', new_password: '' }) }}>수정</button>}
      />
      {edit && (
        <Modal
          title={edit.user_id ? `사용자 수정: ${edit.username}` : '사용자 추가'}
          onClose={() => setEdit(null)}
          footer={<>{edit.user_id && edit.username !== me?.username && <button className="btn btn-danger mr-auto" onClick={remove}>삭제</button>}<button className="btn btn-primary" onClick={save}>저장</button></>}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="아이디"><input className="input" value={edit.username} disabled={!!edit.user_id} onChange={(e) => setEdit({ ...edit, username: e.target.value })} autoComplete="off" /></Field>
            <Field label="역할">
              <select className="input" value={edit.role} onChange={(e) => setEdit({ ...edit, role: e.target.value })}><option value="admin">admin (관리자)</option><option value="operator">operator (운영자)</option><option value="viewer">viewer (조회)</option></select>
            </Field>
            <Field label="이름"><input className="input" value={edit.full_name} onChange={(e) => setEdit({ ...edit, full_name: e.target.value })} /></Field>
            <Field label="이메일"><input className="input" value={edit.email} onChange={(e) => setEdit({ ...edit, email: e.target.value })} /></Field>
            <Field label={edit.user_id ? '비밀번호 초기화 (비우면 유지)' : '초기 비밀번호'} hint="10자 이상, 영문 대/소문자·숫자·특수문자 중 3종 이상">
              <input className="input" type="password" value={edit.new_password} onChange={(e) => setEdit({ ...edit, new_password: e.target.value })} autoComplete="new-password" />
            </Field>
            {edit.user_id && (
              <Field label="계정 상태">
                <select className="input" value={edit.is_active ? '1' : '0'} onChange={(e) => setEdit({ ...edit, is_active: e.target.value === '1' })}><option value="1">활성</option><option value="0">비활성 (로그인 불가)</option></select>
              </Field>
            )}
          </div>
          <div className="mt-3"><ErrorBox error={error} /></div>
        </Modal>
      )}
    </>
  )
}

// ---- environments / subnets -------------------------------------------------------------------
const ENV_EMPTY = { code: '', name: '', env_type: 'cloud', provider: '', region: '', cloud_vpc_id: '', cidr: '', description: '', sort_order: 100 }

function Environments() {
  const { data, error, reload } = useAsync<any[]>(() => api('/api/v1/environments'), [])
  const [env, setEnv] = useState<any | null>(null)
  const [subnet, setSubnet] = useState<any | null>(null)
  const [err, setErr] = useState<unknown>(null)
  const open = (fn: () => void) => { setErr(null); fn() }
  const saveEnv = async () => {
    const body = { ...env, sort_order: Number(env.sort_order) || 100 }
    try {
      if (env.id) await api(`/api/v1/admin/environments/${env.id}`, { method: 'PUT', body })
      else await api('/api/v1/admin/environments', { body })
      setEnv(null)
      reload()
    } catch (e) {
      setErr(e)
    }
  }
  const saveSubnet = async () => {
    try {
      if (subnet.id) await api(`/api/v1/admin/subnets/${subnet.id}`, { method: 'PUT', body: subnet })
      else await api('/api/v1/admin/subnets', { body: subnet })
      setSubnet(null)
      reload()
    } catch (e) {
      setErr(e)
    }
  }
  const del = async (path: string, label: string) => {
    if (!window.confirm(`${label}을(를) 삭제할까요?`)) return
    setErr(null)
    await api(path, { method: 'DELETE' }).then(reload).catch(setErr)
  }
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  const f = (k: string) => (e: { target: { value: string } }) => setEnv({ ...env, [k]: e.target.value })
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <p className="text-[12px] text-slate-400">
          환경(On-Premises / VPC)을 추가하면 대시보드·토폴로지·필터·리포트에 자동 반영됩니다(개발 불필요). CIDR을 입력하면 Agent 등록 시 IP로 환경을 자동 판별합니다.
        </p>
        <button className="btn btn-sm btn-primary shrink-0" onClick={() => open(() => setEnv({ ...ENV_EMPTY }))}>환경 추가</button>
      </div>
      {!env && !subnet && <ErrorBox error={err} />}
      {data.map((e) => (
        <Card
          key={e.id}
          title={<span className="flex flex-wrap items-center gap-2">{e.name} <Badge value={e.env_type} /> <span className="font-normal normal-case text-slate-500">{[e.code, e.provider, e.region, e.cloud_vpc_id, e.cidr].filter(Boolean).join(' · ')}</span></span>}
          right={
            <span className="flex items-center gap-1">
              <Link className="mr-2 text-[12px]" to={`/tables/servers?f_environment=${encodeURIComponent(e.name)}`}>서버 {fmtNum(e.server_count)}대</Link>
              <button className="btn btn-sm" onClick={() => open(() => setSubnet({ environment_id: e.id, name: '', cidr: '', zone: '' }))}>서브넷 추가</button>
              <button className="btn btn-sm" onClick={() => open(() => setEnv({ ...ENV_EMPTY, ...Object.fromEntries(Object.entries(e).map(([k, v]) => [k, v ?? ''])) }))}>수정</button>
              <button className="btn btn-sm btn-danger" disabled={e.server_count > 0} title={e.server_count > 0 ? '서버가 있는 환경은 삭제할 수 없습니다' : ''} onClick={() => del(`/api/v1/admin/environments/${e.id}`, `환경 ${e.name}`)}>삭제</button>
            </span>
          }
        >
          {e.subnets.length ? (
            <table className="w-full text-[12.5px]">
              <thead><tr className="text-left text-slate-400"><th className="pb-1.5 font-medium">서브넷</th><th className="pb-1.5 font-medium">CIDR</th><th className="pb-1.5 font-medium">Zone</th><th className="pb-1.5 font-medium">출처</th><th className="pb-1.5 text-right font-medium">서버</th><th /></tr></thead>
              <tbody>
                {e.subnets.map((s: any) => (
                  <tr key={s.id} className="border-t border-navy-700">
                    <td className="py-1.5 text-slate-100">{s.name}</td><td className="font-mono text-[11.5px]">{s.cidr}</td><td>{s.zone ?? '-'}</td><td><Badge value={s.data_source} k="data_source" /></td>
                    <td className="text-right tabular-nums">{s.server_count}</td>
                    <td className="text-right whitespace-nowrap">
                      <button className="btn btn-sm" onClick={() => open(() => setSubnet({ id: s.id, environment_id: e.id, name: s.name, cidr: s.cidr, zone: s.zone ?? '' }))}>수정</button>
                      <button className="btn btn-sm btn-danger ml-1" onClick={() => del(`/api/v1/admin/subnets/${s.id}`, `서브넷 ${s.cidr}`)}>삭제</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div className="text-[12.5px] text-slate-500">등록된 서브넷이 없습니다. Agent가 수집한 IP/넷마스크로 자동 식별되거나, 여기서 직접 등록할 수 있습니다.</div>}
        </Card>
      ))}
      {env && (
        <Modal title={env.id ? `환경 수정: ${env.name}` : '환경 추가'} onClose={() => setEnv(null)} footer={<button className="btn btn-primary" onClick={saveEnv}>저장</button>}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="코드" hint="영문 소문자/숫자/-/_ (예: vpc5)"><input className="input" value={env.code} onChange={f('code')} /></Field>
            <Field label="이름"><input className="input" value={env.name} onChange={f('name')} placeholder="Cloud VPC 5" /></Field>
            <Field label="유형"><select className="input" value={env.env_type} onChange={f('env_type')}><option value="onprem">On-Premises</option><option value="cloud">Cloud</option></select></Field>
            <Field label="Provider"><input className="input" value={env.provider} onChange={f('provider')} placeholder="aws / azure / gcp / ncp" /></Field>
            <Field label="리전"><input className="input" value={env.region} onChange={f('region')} placeholder="ap-northeast-2" /></Field>
            <Field label="VPC ID" hint="클라우드 API 연동 시 이 ID로 매핑"><input className="input" value={env.cloud_vpc_id} onChange={f('cloud_vpc_id')} placeholder="vpc-0abc…" /></Field>
            <Field label="CIDR"><input className="input" value={env.cidr} onChange={f('cidr')} placeholder="10.20.0.0/16" /></Field>
            <Field label="정렬 순서"><input className="input" type="number" value={env.sort_order} onChange={f('sort_order')} /></Field>
            <div className="sm:col-span-2"><Field label="설명"><input className="input" value={env.description} onChange={f('description')} /></Field></div>
          </div>
          <div className="mt-3"><ErrorBox error={err} /></div>
        </Modal>
      )}
      {subnet && (
        <Modal title={subnet.id ? '서브넷 수정' : '서브넷 추가'} onClose={() => setSubnet(null)} footer={<button className="btn btn-primary" onClick={saveSubnet}>저장</button>}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="이름"><input className="input" value={subnet.name} onChange={(e) => setSubnet({ ...subnet, name: e.target.value })} placeholder="WAS Subnet" /></Field>
            <Field label="CIDR" hint={subnet.id ? 'CIDR은 변경할 수 없습니다(삭제 후 재등록)' : undefined}><input className="input" value={subnet.cidr} disabled={!!subnet.id} onChange={(e) => setSubnet({ ...subnet, cidr: e.target.value })} placeholder="10.20.1.0/24" /></Field>
            <Field label="Zone"><input className="input" value={subnet.zone} onChange={(e) => setSubnet({ ...subnet, zone: e.target.value })} placeholder="ap-northeast-2a" /></Field>
          </div>
          <div className="mt-3"><ErrorBox error={err} /></div>
        </Modal>
      )}
    </div>
  )
}

// ---- schedule / policy --------------------------------------------------------------------------
const SCHEDULE_LABEL: Record<string, string> = { nvd_hours: 'NVD (CVE/CVSS)', kev_hours: 'CISA KEV', kisa_hours: 'KISA 보호나라', eol_hours: 'EOL 정보', cloud_hours: '클라우드 API' }

function Policy() {
  const { data, error, reload } = useAsync<any>(() => api('/api/v1/admin/settings'), [])
  const { data: info } = useAsync<any>(() => api('/api/v1/system/info'), [])
  const [draft, setDraft] = useState<any | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<unknown>(null)
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  const v = draft ?? data
  const set = (patch: any) => { setMsg(null); setDraft({ ...v, ...patch }) }
  const save = async () => {
    setErr(null)
    try {
      await api('/api/v1/admin/settings', {
        method: 'PUT',
        body: {
          unbounded_match_policy: v.unbounded_match_policy,
          schedule: Object.fromEntries(Object.entries(v.schedule).map(([k, x]) => [k, Number(x) || 0])),
          kisa_detail_fetch_limit: Number(v.kisa_detail_fetch_limit), audit_retention_days: Number(v.audit_retention_days),
        },
      })
      setDraft(null)
      setMsg('저장되었습니다.')
      reload()
    } catch (e) {
      setErr(e)
    }
  }
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="주기 동기화 (시간 단위, 0 = 사용 안 함)">
        <div className="grid gap-3 sm:grid-cols-2">
          {Object.keys(SCHEDULE_LABEL).map((k) => (
            <Field key={k} label={SCHEDULE_LABEL[k]}><input className="input" type="number" min={0} step="0.5" value={v.schedule[k] ?? 0} onChange={(e) => set({ schedule: { ...v.schedule, [k]: e.target.value } })} /></Field>
          ))}
        </div>
        <p className="mt-3 text-[11.5px] text-slate-500">
          스케줄러: {info ? (info.scheduler.running ? `동작 중 (작업 ${info.scheduler.jobs.length}개)` : '중지됨') : '-'} · 백엔드 프로세스 내부(APScheduler)에서 실행되며 10분마다 도래 여부를 확인합니다. 실패한 동기화는 최대 1시간 뒤 재시도합니다.
        </p>
      </Card>
      <Card title="취약점 매칭 정책">
        <Field label="버전 범위가 없는 CPE 일치 처리" hint="NVD가 영향 버전을 지정하지 않은 경우(전체 버전 표기). 정확한 영향 여부를 자동 판정할 수 없습니다.">
          <select className="input" value={v.unbounded_match_policy} onChange={(e) => set({ unbounded_match_policy: e.target.value })}>
            <option value="needs_review">추가 확인 필요로 분류 (권장)</option>
            <option value="ignore">무시 (진단 결과에서 제외)</option>
          </select>
        </Field>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <Field label="KISA 공지 본문 조회 한도(회/동기화)"><input className="input" type="number" min={0} max={200} value={v.kisa_detail_fetch_limit} onChange={(e) => set({ kisa_detail_fetch_limit: e.target.value })} /></Field>
          <Field label="감사 로그 보존 기간(일)"><input className="input" type="number" min={30} max={3650} value={v.audit_retention_days} onChange={(e) => set({ audit_retention_days: e.target.value })} /></Field>
        </div>
      </Card>
      <div className="flex items-center gap-3 xl:col-span-2">
        <button className="btn btn-primary" disabled={!draft} onClick={save}>설정 저장</button>
        {msg && <span className="text-emerald-300">{msg}</span>}
        <ErrorBox error={err} />
      </div>
    </div>
  )
}

// ---- cloud accounts -----------------------------------------------------------------------------
function Cloud() {
  const { data, error, reload } = useAsync<any[]>(() => api('/api/v1/cloud/accounts'), [])
  const [form, setForm] = useState<any | null>(null)
  const [err, setErr] = useState<unknown>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const save = async () => {
    try {
      await api('/api/v1/cloud/accounts', { body: { name: form.name, provider: 'aws', auth_mode: form.auth_mode, profile_name: form.profile_name || null, regions: String(form.regions).split(',').map((s) => s.trim()).filter(Boolean), enabled: true } })
      setForm(null)
      reload()
    } catch (e) {
      setErr(e)
    }
  }
  const sync = async (a: any) => {
    setErr(null)
    try {
      await api(`/api/v1/cloud/accounts/${a.id}/sync`, { method: 'POST' })
      setMsg(`${a.name} 동기화를 시작했습니다. 잠시 후 새로고침하면 결과가 표시됩니다.`)
      setTimeout(reload, 8000)
    } catch (e) {
      setErr(e)
    }
  }
  const remove = async (a: any) => {
    if (!window.confirm(`클라우드 계정 ${a.name} 연동을 삭제할까요? 수집된 리소스 목록도 삭제됩니다.`)) return
    await api(`/api/v1/cloud/accounts/${a.id}`, { method: 'DELETE' }).then(reload).catch(setErr)
  }
  return (
    <div className="space-y-4">
      <div className="rounded border border-amber-600/40 bg-amber-950/20 px-3 py-2 text-[12px] text-amber-100">
        클라우드 API 수집은 <b>읽기 전용(Describe*)</b> 호출만 사용합니다. 액세스 키는 이 시스템에 저장하지 않으며, 백엔드 서버의 표준 AWS 자격증명(IAM Role, 환경변수, 또는 공유 프로파일)을 사용합니다. ReadOnly 권한의 전용 계정/역할을 권장합니다.
        AWS 커넥터는 단위 테스트(모의 EC2 클라이언트)로만 검증되었고 실제 계정으로는 아직 실행해 보지 않았습니다.
      </div>
      <Card title="클라우드 계정" right={<><button className="btn btn-sm mr-1" onClick={reload}>새로고침</button><button className="btn btn-sm btn-primary" onClick={() => { setErr(null); setForm({ name: '', auth_mode: 'default', profile_name: '', regions: 'ap-northeast-2' }) }}>계정 추가</button></>}>
        <ErrorBox error={error ?? (form ? null : err)} />
        {msg && <p className="mb-2 text-emerald-300">{msg}</p>}
        <table className="w-full text-[12.5px]">
          <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">이름</th><th className="pb-2 font-medium">Provider</th><th className="pb-2 font-medium">인증</th><th className="pb-2 font-medium">리전</th><th className="pb-2 font-medium">최근 동기화</th><th className="pb-2 font-medium">결과</th><th /></tr></thead>
          <tbody>
            {(data ?? []).map((a) => (
              <tr key={a.id} className="border-t border-navy-700 align-top">
                <td className="py-1.5 text-slate-100">{a.name}</td><td>{a.provider}</td><td>{a.auth_mode === 'profile' ? `profile: ${a.profile_name}` : '기본 자격증명 체인'}</td><td>{(a.regions ?? []).join(', ')}</td>
                <td className="whitespace-nowrap">{fmtDate(a.last_sync_at)}</td><td className="max-w-[420px] break-words text-slate-400">{a.last_status ?? '-'}</td>
                <td className="whitespace-nowrap text-right"><button className="btn btn-sm btn-primary" onClick={() => sync(a)}>지금 수집</button><button className="btn btn-sm btn-danger ml-1" onClick={() => remove(a)}>삭제</button></td>
              </tr>
            ))}
            {data && !data.length && <tr><td colSpan={7} className="py-4 text-slate-500">등록된 클라우드 계정이 없습니다.</td></tr>}
          </tbody>
        </table>
      </Card>
      <Card title="수집된 클라우드 리소스 (VPC · 서브넷 · 인스턴스 · 보안그룹)"><div className="-m-4"><DataTable tableId="cloud_resources" maxHeight="420px" pageSize={25} /></div></Card>
      {form && (
        <Modal title="클라우드 계정 추가 (AWS)" onClose={() => setForm(null)} footer={<button className="btn btn-primary" disabled={!form.name.trim()} onClick={save}>저장</button>}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="이름"><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="운영 계정" /></Field>
            <Field label="리전 (쉼표 구분)"><input className="input" value={form.regions} onChange={(e) => setForm({ ...form, regions: e.target.value })} /></Field>
            <Field label="인증 방식">
              <select className="input" value={form.auth_mode} onChange={(e) => setForm({ ...form, auth_mode: e.target.value })}><option value="default">기본 자격증명 체인 (IAM Role / 환경변수)</option><option value="profile">공유 프로파일 (~/.aws)</option></select>
            </Field>
            {form.auth_mode === 'profile' && <Field label="프로파일 이름"><input className="input" value={form.profile_name} onChange={(e) => setForm({ ...form, profile_name: e.target.value })} /></Field>}
          </div>
          <p className="mt-3 text-[11.5px] text-slate-500">VPC ID가 환경 설정의 "VPC ID"와 일치하면 해당 환경에 매핑됩니다. Agent가 없는 인스턴스는 "미등록 서버"로 표시됩니다.</p>
          <div className="mt-3"><ErrorBox error={err} /></div>
        </Modal>
      )}
    </div>
  )
}

// ---- sample data / system ---------------------------------------------------------------------
function Sample() {
  const { data: info, reload } = useAsync<any>(() => api('/api/v1/system/info'), [])
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<unknown>(null)
  const run = async (method: 'POST' | 'DELETE') => {
    if (method === 'DELETE' && !window.confirm('샘플 데이터를 모두 삭제할까요? 실제 수집 데이터에는 영향이 없습니다.')) return
    setBusy(true)
    setErr(null)
    try {
      const r = await api<any>('/api/v1/admin/sample-data', { method })
      setMsg(method === 'POST' ? `샘플 서버 ${r.servers ?? r.servers_created ?? ''}대를 적재했습니다.` : `샘플 서버 ${r.servers_removed}대를 삭제했습니다.`)
      reload()
      window.dispatchEvent(new Event('summary:refresh'))
    } catch (e) {
      setErr(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="테스트용 샘플 데이터">
      <p className="text-[12.5px] text-slate-300">
        화면·토폴로지·취약점 매칭을 검증하기 위한 가상의 서버(On-Premises + VPC 1~4)를 적재합니다. 모든 샘플 행은 <span className="pill bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/50">SAMPLE</span> 로 표시되며
        실제 수집 데이터와 섞이지 않습니다. 샘플 서버의 취약점은 실제 CVE DB와 대조한 결과이지만 <b>자산 자체가 가상</b>이므로 실제 진단 결과가 아닙니다.
      </p>
      <div className="mt-3 grid grid-cols-2 gap-3 sm:max-w-md">
        <div className="rounded border border-navy-700 bg-navy-900 px-3 py-2"><div className="text-[11.5px] text-slate-400">실제 수집 서버</div><div className="text-lg font-semibold text-white">{fmtNum(info?.servers.real)}</div></div>
        <div className="rounded border border-navy-700 bg-navy-900 px-3 py-2"><div className="text-[11.5px] text-slate-400">샘플 서버</div><div className="text-lg font-semibold text-amber-300">{fmtNum(info?.servers.sample)}</div></div>
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <button className="btn btn-primary" disabled={busy} onClick={() => run('POST')}>{info?.servers.sample ? '샘플 데이터 다시 적재' : '샘플 데이터 적재'}</button>
        <button className="btn btn-danger" disabled={busy || !info?.servers.sample} onClick={() => run('DELETE')}>샘플 데이터 삭제</button>
        {busy && <span className="text-slate-400">처리 중… (취약점 매칭 포함, 수십 초 걸릴 수 있음)</span>}
        {msg && <span className="text-emerald-300">{msg}</span>}
      </div>
      <div className="mt-3"><ErrorBox error={err} /></div>
    </Card>
  )
}

function SystemInfo() {
  const { data, error } = useAsync<any>(() => api('/api/v1/system/info'), [])
  if (error) return <ErrorBox error={error} />
  if (!data) return <Spinner />
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="시스템 정보">
        <dl className="kv">
          <dt>버전</dt><dd>{data.version}</dd>
          <dt>데이터베이스</dt><dd>{data.database}{data.database === 'SQLite' && <span className="text-slate-500"> (단일 노드/검증용. 운영은 PostgreSQL 권장)</span>}</dd>
          <dt>Agent HTTPS 강제</dt><dd>{data.require_https_for_agents ? <span className="text-emerald-300">사용</span> : <span className="text-amber-300">미사용 — 운영 환경에서는 INFRA_REQUIRE_HTTPS_FOR_AGENTS=true 설정 필요</span>}</dd>
          <dt>NVD API 키</dt><dd>{data.nvd_api_key_configured ? '설정됨' : <span className="text-slate-400">미설정 (공개 속도 제한 적용: 동기화가 느림)</span>}</dd>
          <dt>Agent 기본 수집 주기</dt><dd>{fmtNum(data.agent_default_interval_sec)}초</dd>
          <dt>서버 시각(UTC)</dt><dd>{fmtDate(data.server_time)}</dd>
          <dt>자산</dt><dd>실제 서버 {fmtNum(data.servers.real)}대 · 샘플 서버 {fmtNum(data.servers.sample)}대 · 활성 Agent {fmtNum(data.agents.real)}개</dd>
        </dl>
      </Card>
      <Card title="스케줄러 작업">
        {data.scheduler.running ? (
          <table className="w-full text-[12.5px]">
            <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">작업</th><th className="pb-2 font-medium">다음 실행</th></tr></thead>
            <tbody>{data.scheduler.jobs.map((j: any) => <tr key={j.id} className="border-t border-navy-700"><td className="py-1.5 font-mono text-[11.5px]">{j.id}</td><td>{fmtDate(j.next_run_time)}</td></tr>)}</tbody>
          </table>
        ) : <div className="text-amber-300">스케줄러가 실행 중이 아닙니다 (INFRA_SCHEDULER_ENABLED 확인).</div>}
      </Card>
    </div>
  )
}

const TABS = [
  { id: 'users', label: '사용자 · 권한' },
  { id: 'environments', label: '환경 · 서브넷' },
  { id: 'policy', label: '동기화 주기 · 매칭 정책' },
  { id: 'cloud', label: '클라우드 API 연동' },
  { id: 'audit', label: '감사 로그' },
  { id: 'sample', label: '샘플 데이터' },
  { id: 'system', label: '시스템 정보' },
]

export default function Settings() {
  const { can } = useAuth()
  const [sp, setSp] = useSearchParams()
  const tab = TABS.some((t) => t.id === sp.get('tab')) ? sp.get('tab')! : 'users'
  if (!can('admin')) return <ErrorBox error="관리자 권한이 필요합니다." />
  return (
    <div>
      <PageHeader title="System Settings" desc="사용자 권한(RBAC), 환경(On-Premises/VPC), 동기화 정책, 클라우드 연동, 감사 로그를 관리합니다." />
      <Tabs tabs={TABS} value={tab} onChange={(id) => setSp({ tab: id }, { replace: true })} />
      <div className="mt-4">
        {tab === 'users' && <Users />}
        {tab === 'environments' && <Environments />}
        {tab === 'policy' && <Policy />}
        {tab === 'cloud' && <Cloud />}
        {tab === 'audit' && <DataTable tableId="audit_logs" maxHeight="calc(100vh - 300px)" />}
        {tab === 'sample' && <Sample />}
        {tab === 'system' && <SystemInfo />}
      </div>
    </div>
  )
}
