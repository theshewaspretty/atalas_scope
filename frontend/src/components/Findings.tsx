import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth'
import { api } from '../lib/api'
import { fmtDate, valueLabel } from '../lib/format'
import DataTable from './DataTable'
import { Badge, ErrorBox, Field, Modal, SampleTag, Severity, Spinner, useAsync } from './ui'

export const FINDING_STATUSES = ['open', 'in_progress', 'resolved', 'accepted_risk', 'false_positive']

type FormState = { status: string; assignee: string; due_date: string; note: string }

function RemediationForm({ value, onChange, bulk }: { value: FormState; onChange: (v: FormState) => void; bulk?: boolean }) {
  const set = (k: keyof FormState) => (e: { target: { value: string } }) => onChange({ ...value, [k]: e.target.value })
  return (
    <div className="grid gap-3 sm:grid-cols-3">
      <Field label="조치 상태">
        <select className="input" value={value.status} onChange={set('status')}>
          {bulk && <option value="">(변경 안 함)</option>}
          {FINDING_STATUSES.map((s) => <option key={s} value={s}>{valueLabel(s)}</option>)}
        </select>
      </Field>
      <Field label="담당자"><input className="input" value={value.assignee} onChange={set('assignee')} placeholder={bulk ? '(변경 안 함)' : ''} /></Field>
      <Field label="조치 기한"><input type="date" className="input" value={value.due_date} onChange={set('due_date')} /></Field>
      <div className="sm:col-span-3">
        <Field label="메모 / 사유" hint="위험 수용·오탐 처리 시 사유가 필요합니다. 모든 변경은 조치 이력에 기록됩니다.">
          <textarea className="input h-20" value={value.note} onChange={set('note')} />
        </Field>
      </div>
    </div>
  )
}

export function FindingModal({ id, onClose, onSaved }: { id: number; onClose: () => void; onSaved: () => void }) {
  const { can } = useAuth()
  const { data: f, error } = useAsync<any>(() => api(`/api/v1/vulns/findings/${id}`), [id])
  const [form, setForm] = useState<FormState | null>(null)
  const [saveError, setSaveError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const value = form ?? (f ? { status: f.status, assignee: f.assignee ?? '', due_date: f.due_date ?? '', note: f.note ?? '' } : null)

  const save = async () => {
    if (!value) return
    setBusy(true)
    try {
      await api(`/api/v1/vulns/findings/${id}`, { method: 'PATCH', body: value })
      onSaved()
      onClose()
    } catch (e) {
      setSaveError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      wide
      title={f ? <span className="flex items-center gap-2">{f.cve_id} <Severity value={f.severity} /> {f.is_kev && <span className="pill bg-red-500/20 text-red-300 ring-1 ring-red-500/50">KEV 악용 확인</span>} {f.data_source === 'sample' && <SampleTag />}</span> : '취약점 상세'}
      onClose={onClose}
      footer={can('operator') && value ? <button className="btn btn-primary" disabled={busy} onClick={save}>저장</button> : undefined}
    >
      {error ? <ErrorBox error={error} /> : !f ? <Spinner /> : (
        <div className="space-y-4">
          <dl className="kv">
            <dt>대상 서버</dt><dd><Link to={`/servers/${f.server_id}`} onClick={onClose}>{f.hostname}</Link></dd>
            <dt>대상 구성요소</dt><dd>{f.component_name} {f.component_version} <Badge value={f.component_type} /></dd>
            <dt>판정</dt><dd><Badge value={f.match_status} k="match_status" /> <span className="text-slate-400">{f.match_reason}</span></dd>
            <dt>영향 버전</dt><dd>{f.affected_range ?? '-'}</dd>
            <dt>수정 버전</dt><dd>{f.fixed_version ?? '벤더 권고문 확인 필요'}</dd>
            <dt>CVSS</dt><dd>{f.cvss_score ?? '-'} <span className="font-mono text-[11.5px] text-slate-400">{f.cvss_vector}</span></dd>
            <dt>공격 조건</dt><dd>경로 {f.attack_vector ?? '-'} · 복잡도 {f.attack_complexity ?? '-'} · 필요 권한 {f.privileges_required ?? '-'} · 사용자 상호작용 {f.user_interaction ?? '-'}</dd>
            <dt>설명</dt><dd className="!break-normal whitespace-pre-wrap">{f.description ?? f.title ?? '-'}</dd>
            <dt>탐지</dt><dd>최초 {fmtDate(f.first_detected_at)} · 최근 {fmtDate(f.last_detected_at)} {!f.is_present && <span className="pill bg-emerald-500/15 text-emerald-300">현재 미탐지(해소됨)</span>}</dd>
            <dt>권고문</dt>
            <dd>
              <Link to={`/vulns/cve/${f.cve_id}`} onClick={onClose}>CVE 상세</Link> · <a href={f.nvd_url} target="_blank" rel="noreferrer noopener">NVD ↗</a>
              {(f.references ?? []).filter((r: any) => /^https?:\/\//i.test(r.url ?? r)).slice(0, 4).map((r: any, i: number) => (
                <span key={i}> · <a href={r.url ?? r} target="_blank" rel="noreferrer noopener">참고 {i + 1} ↗</a></span>
              ))}
            </dd>
          </dl>
          {value && can('operator') && <RemediationForm value={value} onChange={setForm} />}
          <ErrorBox error={saveError} />
          <div>
            <div className="card-title mb-2">조치 이력</div>
            {f.history.length ? (
              <ul className="space-y-1 text-[12px]">
                {f.history.map((h: any, i: number) => (
                  <li key={i} className="flex flex-wrap gap-2 border-t border-navy-700 pt-1">
                    <span className="w-32 text-slate-500">{fmtDate(h.ts)}</span>
                    <span className="w-24 text-slate-300">{h.actor}</span>
                    <span>{valueLabel(h.from_status)} → <b>{valueLabel(h.to_status)}</b></span>
                    {h.assignee && <span className="text-slate-400">담당 {h.assignee}</span>}
                    {h.note && <span className="text-slate-300">“{h.note}”</span>}
                  </li>
                ))}
              </ul>
            ) : <p className="text-slate-500">기록된 조치 이력이 없습니다.</p>}
          </div>
        </div>
      )}
    </Modal>
  )
}

function BulkModal({ ids, onClose, onSaved }: { ids: number[]; onClose: () => void; onSaved: () => void }) {
  const [form, setForm] = useState<FormState>({ status: '', assignee: '', due_date: '', note: '' })
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const save = async () => {
    const body: Record<string, unknown> = { ids }
    if (form.status) body.status = form.status
    if (form.assignee) body.assignee = form.assignee
    if (form.due_date) body.due_date = form.due_date
    if (form.note) body.note = form.note
    setBusy(true)
    try {
      await api('/api/v1/vulns/findings/bulk', { body })
      onSaved()
      onClose()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal wide title={`선택한 ${ids.length}건 일괄 조치`} onClose={onClose} footer={<button className="btn btn-primary" disabled={busy} onClick={save}>일괄 적용</button>}>
      <RemediationForm value={form} onChange={setForm} bulk />
      <div className="mt-3"><ErrorBox error={error} /></div>
    </Modal>
  )
}

/** Findings table with remediation workflow (row click = detail, checkbox = bulk update). */
export function FindingsTable({ fixed, syncUrl = false, maxHeight, defaultSort }: {
  fixed?: Record<string, string>; syncUrl?: boolean; maxHeight?: string; defaultSort?: { key: string; order: 'asc' | 'desc' }
}) {
  const { can } = useAuth()
  const [open, setOpen] = useState<number | null>(null)
  const [ids, setIds] = useState<number[]>([])
  const [bulk, setBulk] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  const editable = can('operator')
  return (
    <>
      <DataTable
        tableId="findings"
        fixed={fixed}
        syncUrl={syncUrl}
        maxHeight={maxHeight}
        defaultSort={defaultSort}
        reloadKey={reloadKey}
        selectKey={editable ? 'finding_id' : undefined}
        onSelection={(v) => setIds(v as number[])}
        onRowClick={(row) => setOpen(row.finding_id)}
        toolbar={editable ? <button className="btn btn-sm btn-primary" disabled={!ids.length} onClick={() => setBulk(true)}>선택 항목 조치 ({ids.length})</button> : undefined}
      />
      {open !== null && <FindingModal id={open} onClose={() => setOpen(null)} onSaved={() => setReloadKey((k) => k + 1)} />}
      {bulk && <BulkModal ids={ids} onClose={() => setBulk(false)} onSaved={() => setReloadKey((k) => k + 1)} />}
    </>
  )
}
