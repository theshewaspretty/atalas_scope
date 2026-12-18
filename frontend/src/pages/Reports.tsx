import { useState } from 'react'
import { ErrorBox, PageHeader, Spinner, useAsync } from '../components/ui'
import { api, download } from '../lib/api'

export default function Reports() {
  const { data, error } = useAsync<any[]>(() => api('/api/v1/reports'), [])
  const [realOnly, setRealOnly] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [dlError, setDlError] = useState<unknown>(null)

  const get = async (id: string, format: 'xlsx' | 'pdf') => {
    setBusy(`${id}.${format}`)
    setDlError(null)
    try {
      await download(`/api/v1/reports/${id}/download?format=${format}&real_only=${realOnly}`, `${id}.${format}`)
    } catch (e) {
      setDlError(e)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div>
      <PageHeader
        title="Reports"
        desc="현재 인벤토리와 취약점 진단 결과로 리포트를 생성합니다. 다운로드 시점의 DB 데이터로 즉시 만들어지며, 다운로드 내역은 감사 로그에 기록됩니다."
        right={
          <label className="flex cursor-pointer items-center gap-2 text-[12.5px] text-slate-300">
            <input type="checkbox" className="accent-blue-500" checked={realOnly} onChange={(e) => setRealOnly(e.target.checked)} />
            실제 수집 데이터만 (샘플 제외)
          </label>
        }
      />
      <ErrorBox error={error ?? dlError} />
      {!data && !error && <Spinner />}
      <div className="mt-3 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(data ?? []).map((r) => (
          <div key={r.id} className="card flex flex-col p-4">
            <div className="text-[14px] font-semibold text-white">{r.title}</div>
            <p className="mt-1 flex-1 text-[12.5px] text-slate-400">{r.description}</p>
            <div className="mt-3 flex gap-2">
              {(r.formats as ('xlsx' | 'pdf')[]).map((f) => (
                <button key={f} className={`btn btn-sm ${f === 'xlsx' ? 'btn-primary' : ''}`} disabled={busy !== null} onClick={() => get(r.id, f)}>
                  {busy === `${r.id}.${f}` ? '생성 중…' : f === 'xlsx' ? 'Excel 다운로드' : 'PDF 다운로드'}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      <p className="mt-4 text-[11.5px] text-slate-500">샘플 데이터가 포함된 리포트에는 각 행의 "데이터 출처" 열과 표지에 샘플 포함 사실이 표기됩니다.</p>
    </div>
  )
}
