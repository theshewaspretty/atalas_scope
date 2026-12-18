import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { useAuth } from '../auth'
import DataTable, { type TableMeta } from '../components/DataTable'
import { FindingsTable } from '../components/Findings'
import { ErrorBox, Modal, PageHeader } from '../components/ui'
import { api } from '../lib/api'

const NOTES: Record<string, string> = {
  findings: '행을 클릭하면 상세·조치 이력을 볼 수 있습니다. "추가 확인 필요"는 버전 조건이 불확실해 자동 확정하지 않은 항목입니다.',
  topology_links: '"확인"은 실제 소켓 연결로 관측된 연결, "추정"은 설정 파일(JDBC URL, proxy_pass 등)에서 유추한 연결입니다.',
  discovered_hosts: '관리 서버와의 통신·설정·클라우드 API에서 발견됐지만 Agent가 설치되지 않은 호스트입니다.',
  advisories: 'CVE 기준 연결 건수만 실제 취약 자산으로 집계합니다. 키워드 관련성은 참고용입니다.',
  eol: '수명주기 정보 출처: endoflife.date. 확인 불가는 해당 제품/버전의 수명주기 정보가 없다는 뜻입니다.',
  collection_runs: '무결성 검증 = Agent 서명(HMAC-SHA256)과 본문 해시가 일치함을 서버가 확인한 수집입니다.',
}

function SnapshotButton({ runId }: { runId: number }) {
  const [data, setData] = useState<any>(null)
  const [error, setError] = useState<unknown>(null)
  const open = () => api(`/api/v1/snapshots/${runId}`).then(setData).catch(setError)
  return (
    <>
      <button className="btn btn-sm" onClick={open}>원본</button>
      {(data || error) ? (
        <Modal wide title={`수집 원본 스냅샷 (run #${runId})`} onClose={() => { setData(null); setError(null) }}>
          {error ? <ErrorBox error={error} /> : <pre className="whitespace-pre-wrap break-all font-mono text-[11.5px] text-slate-300">{JSON.stringify(data, null, 1).slice(0, 400000)}</pre>}
        </Modal>
      ) : null}
    </>
  )
}

export default function TablePage() {
  const { tableId = 'servers' } = useParams()
  const { can } = useAuth()
  const [meta, setMeta] = useState<TableMeta | null>(null)
  const current = meta?.id === tableId ? meta : null

  const hostAction = (row: any, reload: () => void) =>
    can('operator') ? (
      <button
        className="btn btn-sm"
        onClick={() => api(`/api/v1/discovered-hosts/${row.host_id}`, { method: 'PATCH', body: { status: row.status === 'ignored' ? 'unmanaged' : 'ignored' } }).then(reload)}
      >
        {row.status === 'ignored' ? '다시 추적' : '제외'}
      </button>
    ) : null

  return (
    <div>
      <PageHeader title={current?.title ?? '…'} desc={[current?.description, NOTES[tableId]].filter(Boolean).join(' · ')} />
      {tableId === 'findings' ? (
        <>
          <MetaProbe tableId="findings" onMeta={setMeta} />
          <FindingsTable syncUrl />
        </>
      ) : (
        <DataTable
          key={tableId}
          tableId={tableId}
          syncUrl
          onMeta={setMeta}
          rowAction={
            tableId === 'discovered_hosts' ? hostAction
              : tableId === 'collection_runs' && can('operator') ? (row) => <SnapshotButton runId={row.run_id} />
                : undefined
          }
        />
      )}
    </div>
  )
}

/** Fetches only the table title for pages that render their own table component. */
function MetaProbe({ tableId, onMeta }: { tableId: string; onMeta: (m: TableMeta) => void }) {
  useEffect(() => {
    api<TableMeta>(`/api/v1/tables/${tableId}/meta`).then(onMeta).catch(() => undefined)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tableId])
  return null
}
