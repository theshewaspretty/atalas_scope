import { useState } from 'react'
import { useAuth } from '../auth'
import DataTable from '../components/DataTable'
import { Card, ErrorBox, Field, Modal, PageHeader, Stat, Tabs, useAsync } from '../components/ui'
import { api } from '../lib/api'
import { fmtDate, fmtNum } from '../lib/format'

function CopyBlock({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="label !mb-0">{label}</span>
        <button className="btn btn-sm" onClick={() => navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500) })}>{copied ? '복사됨' : '복사'}</button>
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-navy-600 bg-navy-950 p-2.5 font-mono text-[11.5px] text-slate-200">{text}</pre>
    </div>
  )
}

function TokenCreated({ token, expires, onClose }: { token: string; expires: string | null; onClose: () => void }) {
  const origin = window.location.origin
  const u = new URL(origin)
  const https = u.protocol === 'https:'
  const host = u.hostname
  const port = u.port || (https ? '443' : '80')
  const flag = https ? '' : ' --http --allow-insecure-http'
  const winOneShot = `# Admin PowerShell — one command (no inbound port on the client)\n.\\install.ps1 -Server ${host} -Port ${port} -Token '${token}'${https ? '' : ' -Http'}`
  const linuxOneShot = `# root — one command (systemd)\nsudo ./install.sh --server ${host} --port ${port} --token '${token}'${https ? '' : ' --http'}`
  const winManual = `$env:INFRA_AGENT_TOKEN = '${token}'\npython -m infra_agent install --server ${host} --port ${port}${flag}\nRemove-Item Env:INFRA_AGENT_TOKEN`
  const linuxManual = `export INFRA_AGENT_TOKEN='${token}'\npython3 -m infra_agent install --server ${host} --port ${port}${flag}\nunset INFRA_AGENT_TOKEN`
  return (
    <Modal title="등록 토큰이 발급되었습니다" onClose={onClose} wide footer={<button className="btn btn-primary" onClick={onClose}>토큰을 안전하게 보관했습니다</button>}>
      <div className="space-y-3">
        <div className="rounded border border-amber-600/50 bg-amber-950/30 px-3 py-2 text-[12.5px] text-amber-200">
          토큰 원문은 <b>지금 한 번만</b> 표시됩니다. 서버에는 해시만 저장되므로 창을 닫으면 다시 볼 수 없습니다. {expires && <>만료: {fmtDate(expires)}</>}
        </div>
        <p className="text-[12.5px] text-slate-300">
          Agent는 <b>인바운드 포트를 열지 않습니다</b>. 클라이언트는 이 서버(<code>{host}:{port}</code>)로만 아웃바운드 연결합니다.
          설치 스크립트는 저장소 <code>agent/install/</code>에 있습니다. Windows EXE는 <code>build_windows_exe.ps1</code>로 빌드합니다.
        </p>
        <CopyBlock label="등록 토큰" text={token} />
        <CopyBlock label="Windows 원클릭 (install.ps1, 관리자 권장)" text={winOneShot} />
        <CopyBlock label="Linux 원클릭 (install.sh, root 권장)" text={linuxOneShot} />
        <CopyBlock label="Windows (Python 직접)" text={winManual} />
        <CopyBlock label="Linux (Python 직접)" text={linuxManual} />
        {!https && (
          <p className="text-[12px] text-red-300">
            현재 이 서버는 HTTP로 접속 중입니다. 위 명령의 --http 는 로컬/시험용입니다. 운영 환경에서는 TLS를 구성한 뒤 https:// 주소로 등록하세요.
          </p>
        )}
        <p className="text-[12px] text-slate-400">사설 CA는 <code>--ca-file ca.pem</code> (또는 install.ps1 -CaFile). 인증서 검증을 끄는 옵션은 없습니다. Agent는 읽기 전용이며 서버로부터 명령을 받지 않습니다.</p>
      </div>
    </Modal>
  )
}

function Tokens() {
  const { can } = useAuth()
  const admin = can('admin')
  const { data, error, reload } = useAsync<any[]>(() => api('/api/v1/agents/tokens'), [])
  const { data: envs } = useAsync<any[]>(() => api('/api/v1/environments'), [])
  const [form, setForm] = useState<any | null>(null)
  const [created, setCreated] = useState<any | null>(null)
  const [actionError, setActionError] = useState<unknown>(null)
  const create = async () => {
    try {
      const r = await api<any>('/api/v1/agents/tokens', {
        body: { name: form.name, environment_id: form.environment_id ? Number(form.environment_id) : null, expires_in_hours: Number(form.expires_in_hours) || 72, max_uses: form.max_uses ? Number(form.max_uses) : null },
      })
      setForm(null)
      setCreated(r)
      reload()
    } catch (e) {
      setActionError(e)
    }
  }
  const revoke = async (t: any) => {
    if (!window.confirm(`토큰 "${t.name}"을(를) 폐기할까요? 이미 등록된 Agent에는 영향이 없습니다.`)) return
    await api(`/api/v1/agents/tokens/${t.id}`, { method: 'DELETE' }).then(reload).catch(setActionError)
  }
  return (
    <Card title="Agent 등록 토큰" right={admin && <button className="btn btn-sm btn-primary" onClick={() => { setActionError(null); setForm({ name: '', environment_id: '', expires_in_hours: 72, max_uses: '' }) }}>토큰 발급</button>}>
      <p className="mb-3 text-[12px] text-slate-400">
        Agent는 등록 토큰으로 최초 1회 등록하고, 이후에는 Agent별 고유 ID와 비밀키(HMAC 서명)로 인증합니다. 토큰에 환경을 지정하면 그 토큰으로 등록한 서버가 해당 환경(On-Premises / VPC)에 배치됩니다.
      </p>
      <ErrorBox error={error ?? (form ? null : actionError)} />
      <table className="w-full text-[12.5px]">
        <thead><tr className="text-left text-slate-400"><th className="pb-2 font-medium">이름</th><th className="pb-2 font-medium">토큰</th><th className="pb-2 font-medium">환경</th><th className="pb-2 font-medium">만료</th><th className="pb-2 font-medium">사용</th><th className="pb-2 font-medium">상태</th><th className="pb-2 font-medium">발급자</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((t) => (
            <tr key={t.id} className="border-t border-navy-700">
              <td className="py-1.5 text-slate-100">{t.name}</td><td className="font-mono text-[11.5px]">{t.token_prefix}</td><td>{t.environment ?? <span className="text-slate-500">자동(IP 기준)</span>}</td>
              <td>{fmtDate(t.expires_at)}</td><td className="tabular-nums">{t.used_count}{t.max_uses ? ` / ${t.max_uses}` : ''}</td>
              <td>{t.usable ? <span className="pill bg-emerald-500/15 text-emerald-300">사용 가능</span> : <span className="pill bg-slate-500/15 text-slate-400">{t.revoked ? '폐기됨' : '만료/소진'}</span>}</td>
              <td className="text-slate-400">{t.created_by}</td>
              <td className="text-right">{admin && t.usable && <button className="btn btn-sm btn-danger" onClick={() => revoke(t)}>폐기</button>}</td>
            </tr>
          ))}
          {data && !data.length && <tr><td colSpan={8} className="py-4 text-slate-500">발급된 토큰이 없습니다.</td></tr>}
        </tbody>
      </table>
      {form && (
        <Modal title="등록 토큰 발급" onClose={() => setForm(null)} footer={<button className="btn btn-primary" disabled={!form.name.trim()} onClick={create}>발급</button>}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2"><Field label="이름 (용도)"><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="예: VPC2 WAS 서버 배포" autoFocus /></Field></div>
            <Field label="배치할 환경" hint="미선택 시 Agent IP와 환경 CIDR로 자동 판별">
              <select className="input" value={form.environment_id} onChange={(e) => setForm({ ...form, environment_id: e.target.value })}>
                <option value="">자동</option>{(envs ?? []).map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
              </select>
            </Field>
            <Field label="유효 시간(시간)"><input className="input" type="number" min={1} value={form.expires_in_hours} onChange={(e) => setForm({ ...form, expires_in_hours: e.target.value })} /></Field>
            <Field label="최대 사용 횟수" hint="비우면 만료 전까지 무제한"><input className="input" type="number" min={1} value={form.max_uses} onChange={(e) => setForm({ ...form, max_uses: e.target.value })} /></Field>
          </div>
          <div className="mt-3"><ErrorBox error={actionError} /></div>
        </Modal>
      )}
      {created && <TokenCreated token={created.token} expires={created.expires_at} onClose={() => setCreated(null)} />}
    </Card>
  )
}

function AgentList() {
  const { can } = useAuth()
  const [interval, setIntervalFor] = useState<any | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const save = async () => {
    try {
      await api(`/api/v1/agents/${interval.agent_id}`, { method: 'PATCH', body: { collect_interval_sec: Number(interval.value) } })
      setIntervalFor(null)
      setReloadKey((k) => k + 1)
    } catch (e) {
      setError(e)
    }
  }
  const revoke = async (row: any) => {
    if (!window.confirm(`${row.hostname} Agent의 인증을 폐기할까요?\n이후 이 Agent의 요청은 거부됩니다. 수집된 인벤토리는 유지됩니다.`)) return
    await api(`/api/v1/agents/${row.agent_id}/revoke`, { method: 'POST' }).then(() => setReloadKey((k) => k + 1)).catch(setError)
  }
  return (
    <>
      {!interval && <div className="mb-2"><ErrorBox error={error} /></div>}
      <DataTable
        tableId="agents"
        syncUrl
        reloadKey={reloadKey}
        maxHeight="calc(100vh - 360px)"
        rowAction={can('operator') ? (row) => (
          <>
            <button className="btn btn-sm" disabled={row.status !== 'active'} onClick={() => { setError(null); setIntervalFor({ ...row, value: row.collect_interval_sec }) }}>주기</button>
            {can('admin') && row.status === 'active' && <button className="btn btn-sm btn-danger ml-1" onClick={() => revoke(row)}>폐기</button>}
          </>
        ) : undefined}
      />
      {interval && (
        <Modal title={`수집 주기 변경: ${interval.hostname}`} onClose={() => setIntervalFor(null)} footer={<button className="btn btn-primary" onClick={save}>저장</button>}>
          <Field label="수집 주기(초)" hint="300초(5분) ~ 604800초(7일). Agent가 다음 통신 때 새 주기를 받아 적용합니다.">
            <input className="input" type="number" min={300} max={604800} value={interval.value} onChange={(e) => setIntervalFor({ ...interval, value: e.target.value })} />
          </Field>
          <div className="mt-2 flex gap-1">{[[900, '15분'], [3600, '1시간'], [21600, '6시간'], [86400, '24시간']].map(([v, l]) => <button key={v} className="btn btn-sm" onClick={() => setIntervalFor({ ...interval, value: v })}>{l}</button>)}</div>
          <div className="mt-3"><ErrorBox error={error} /></div>
        </Modal>
      )}
    </>
  )
}

export default function Agents() {
  const { can } = useAuth()
  const [tab, setTab] = useState('agents')
  const { data: s } = useAsync<any>(() => api('/api/v1/dashboard/summary'), [])
  const a = s?.agents
  return (
    <div>
      <PageHeader title="Agent Management" desc="Agent 설치·등록 상태와 수집 주기를 관리합니다. Agent는 읽기 전용 수집만 수행하며 원격 명령 실행 기능은 없습니다." />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="등록된 Agent" value={fmtNum(a?.installed)} to="/agents" />
        <Stat label="정상" value={fmtNum(a?.online)} tone="green" to="/agents?f_health=online" />
        <Stat label="오프라인" value={fmtNum(a?.offline)} tone="red" to="/agents?f_health=offline" />
        <Stat label="미수집" value={fmtNum(a?.never)} tone="amber" to="/agents?f_health=never" />
        <Stat label="Agent 미설치 서버" value={fmtNum(a?.servers_without_agent)} tone="amber" to="/tables/servers?f_agent_health=none" />
      </div>
      <Tabs tabs={[{ id: 'agents', label: 'Agent 목록' }, ...(can('operator') ? [{ id: 'tokens', label: '등록 토큰 · 설치 안내' }] : [])]} value={tab} onChange={setTab} />
      <div className="mt-4">
        {tab === 'agents' && <AgentList />}
        {tab === 'tokens' && <Tokens />}
      </div>
    </div>
  )
}
