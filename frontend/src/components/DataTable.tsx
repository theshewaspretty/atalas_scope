import { type ReactNode, useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, download } from '../lib/api'
import { fmtDate, fmtDuration, fmtMB, fmtNum, valueLabel } from '../lib/format'
import { Badge, ErrorBox, SampleTag, Severity, useOutside } from './ui'

export type ColumnMeta = {
  key: string
  label: string
  type: string
  hidden: boolean
  filter: string | null
  link: string | null
  searchable: boolean
  options?: { value: unknown; count: number }[]
}
export type TableMeta = {
  id: string
  title: string
  description: string
  columns: ColumnMeta[]
  default_sort: { key: string; order: string }
}

type Props = {
  tableId: string
  /** Filters that are always applied and not editable (e.g. f_server_id on the server page). */
  fixed?: Record<string, string>
  /** Keep search / filter / sort / page in the URL so views can be linked and bookmarked. */
  syncUrl?: boolean
  selectKey?: string
  onSelection?: (ids: unknown[]) => void
  onRowClick?: (row: any) => void
  rowAction?: (row: any, reload: () => void) => ReactNode
  toolbar?: ReactNode
  reloadKey?: number
  hide?: string[]
  pageSize?: number
  maxHeight?: string
  onMeta?: (meta: TableMeta) => void
  /** Sort used until the user picks one (defaults to the table's own default). */
  defaultSort?: { key: string; order: 'asc' | 'desc' }
}

const NULL_TOKEN = '(없음)'
const OP_LABEL: Record<string, string> = { gte: '≥', lte: '≤', gt: '>', lt: '<', ne: '≠', days: '최근(일)', null: '값 없음' }

function useTableParams(syncUrl: boolean): [URLSearchParams, (fn: (p: URLSearchParams) => void) => void] {
  const [sp, setSp] = useSearchParams()
  const [local, setLocal] = useState(() => new URLSearchParams())
  const update = useCallback(
    (fn: (p: URLSearchParams) => void) => {
      const apply = (prev: URLSearchParams) => {
        const next = new URLSearchParams(prev)
        fn(next)
        return next
      }
      if (syncUrl) setSp(apply, { replace: true })
      else setLocal(apply)
    },
    [syncUrl, setSp],
  )
  return [syncUrl ? sp : local, update]
}

function Cell({ col, row }: { col: ColumnMeta; row: any }) {
  const v = row[col.key]
  if (v === null || v === undefined || v === '') return <span className="text-slate-600">-</span>
  if (col.link === 'server' && row.server_id != null) return <Link to={`/servers/${row.server_id}`} className="whitespace-nowrap font-medium">{String(v)}</Link>
  if (col.link === 'cve' && row.cve_id) return <Link to={`/vulns/cve/${row.cve_id}`} className="whitespace-nowrap font-medium">{String(v)}</Link>
  switch (col.type) {
    case 'number':
      // identifiers (PID, port, MTU, ...) are numbers but must not get thousands separators
      return <span className="tabular-nums">{typeof v === 'number' && !/(^|_)(pid|ppid|port|mtu|metric|uid|gid)$/.test(col.key) ? fmtNum(v) : String(v)}</span>
    case 'datetime':
      return <span className="whitespace-nowrap tabular-nums text-slate-300">{fmtDate(v)}</span>
    case 'bool':
      return v ? <span className="text-emerald-400">✓</span> : <span className="text-slate-600">-</span>
    case 'severity':
      return <Severity value={v} />
    case 'badge':
      return col.key === 'data_source' && v === 'sample' ? <SampleTag /> : <Badge value={v} k={col.key} />
    case 'list':
      return <span title={Array.isArray(v) ? v.join(', ') : String(v)} className="block max-w-[320px] truncate">{Array.isArray(v) ? v.join(', ') : String(v)}</span>
    case 'json': {
      const s = typeof v === 'string' ? v : JSON.stringify(v)
      return <span title={s} className="block max-w-[320px] truncate font-mono text-[11.5px] text-slate-300">{s}</span>
    }
    case 'duration':
      return <span className="whitespace-nowrap">{fmtDuration(v)}</span>
    case 'mb':
      return <span className="whitespace-nowrap tabular-nums">{fmtMB(v)}</span>
    case 'gb':
      return <span className="whitespace-nowrap tabular-nums">{fmtNum(v)} GB</span>
    case 'pct': {
      const n = Number(v)
      const color = n >= 90 ? 'bg-red-500' : n >= 75 ? 'bg-amber-500' : 'bg-sky-500'
      return (
        <span className="flex items-center gap-2">
          <span className="h-1.5 w-16 overflow-hidden rounded bg-navy-600"><span className={`block h-full ${color}`} style={{ width: `${Math.min(100, n)}%` }} /></span>
          <span className="tabular-nums">{n}%</span>
        </span>
      )
    }
    case 'url':
      // only http(s) links are rendered as links (feed data is untrusted)
      return /^https?:\/\//i.test(String(v)) ? <a href={String(v)} target="_blank" rel="noreferrer noopener">열기 ↗</a> : <span>{String(v)}</span>
    default: {
      const s = String(v)
      return <span title={s.length > 40 ? s : undefined} className="block max-w-[420px] truncate">{s}</span>
    }
  }
}

function SelectFilter({ col, selected, onChange }: { col: ColumnMeta; selected: string[]; onChange: (v: string[]) => void }) {
  const [open, setOpen] = useState(false)
  const [find, setFind] = useState('')
  const ref = useOutside(useCallback(() => setOpen(false), []))
  const options = (col.options ?? []).map((o) => ({
    raw: o.value === null || o.value === undefined || o.value === '' ? NULL_TOKEN : String(o.value),
    count: o.count,
  }))
  const shown = find ? options.filter((o) => valueLabel(o.raw, col.key).toLowerCase().includes(find.toLowerCase()) || o.raw.toLowerCase().includes(find.toLowerCase())) : options
  const toggle = (raw: string) => onChange(selected.includes(raw) ? selected.filter((x) => x !== raw) : [...selected, raw])
  return (
    <div className="relative" ref={ref}>
      <button className={`btn btn-sm ${selected.length ? 'border-blue-500 text-white' : ''}`} onClick={() => setOpen((o) => !o)}>
        {col.label}
        {selected.length > 0 && <span className="rounded bg-blue-600 px-1 text-[10.5px]">{selected.length}</span>}
        <span className="text-slate-500">▾</span>
      </button>
      {open && (
        <div className="absolute left-0 z-30 mt-1 max-h-80 w-64 overflow-y-auto rounded-md border border-navy-600 bg-navy-900 p-1.5 shadow-xl">
          {options.length > 10 && <input autoFocus className="input mb-1" placeholder="값 검색" value={find} onChange={(e) => setFind(e.target.value)} />}
          {selected.length > 0 && <button className="mb-1 w-full rounded px-2 py-1 text-left text-[11.5px] text-sky-300 hover:bg-navy-700" onClick={() => onChange([])}>선택 해제</button>}
          {shown.map((o) => (
            <label key={o.raw} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 hover:bg-navy-700">
              <input type="checkbox" className="accent-blue-500" checked={selected.includes(o.raw)} onChange={() => toggle(o.raw)} />
              <span className="flex-1 truncate" title={o.raw}>{o.raw === NULL_TOKEN ? NULL_TOKEN : valueLabel(o.raw, col.key)}</span>
              <span className="tabular-nums text-slate-500">{fmtNum(o.count)}</span>
            </label>
          ))}
          {!shown.length && <div className="px-2 py-1 text-slate-500">값 없음</div>}
        </div>
      )}
    </div>
  )
}

function TextFilter({ col, value, onChange }: { col: ColumnMeta; value: string; onChange: (v: string) => void }) {
  const [text, setText] = useState(value)
  useEffect(() => setText(value), [value])
  return (
    <input
      className={`input !w-36 !py-1 text-[11.5px] ${value ? '!border-blue-500' : ''}`}
      placeholder={`${col.label} 포함`}
      value={text}
      onChange={(e) => setText(e.target.value)}
      onKeyDown={(e) => e.key === 'Enter' && onChange(text.trim())}
      onBlur={() => text.trim() !== value && onChange(text.trim())}
    />
  )
}

export default function DataTable({
  tableId, fixed, syncUrl = false, selectKey, onSelection, onRowClick, rowAction, toolbar, reloadKey = 0, hide,
  pageSize = 50, maxHeight = 'calc(100vh - 290px)', onMeta, defaultSort,
}: Props) {
  const [params, update] = useTableParams(syncUrl)
  const [meta, setMeta] = useState<TableMeta | null>(null)
  const [data, setData] = useState<{ total: number; rows: any[]; page: number; page_size: number } | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState(false)
  const [shown, setShown] = useState<Set<string>>(new Set())
  const [colMenu, setColMenu] = useState(false)
  const [selected, setSelected] = useState<Set<unknown>>(new Set())
  const [tick, setTick] = useState(0)
  const [qInput, setQInput] = useState(params.get('q') ?? '')
  const [exporting, setExporting] = useState(false)
  const colRef = useOutside(useCallback(() => setColMenu(false), []))
  const fixedKey = JSON.stringify(fixed ?? {})

  useEffect(() => {
    let alive = true
    setMeta(null)
    api<TableMeta>(`/api/v1/tables/${tableId}/meta`)
      .then((m) => {
        if (!alive) return
        setMeta(m)
        setShown(new Set(m.columns.filter((c) => !c.hidden && !(hide ?? []).includes(c.key)).map((c) => c.key)))
        onMeta?.(m)
      })
      .catch((e) => alive && setError(e))
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tableId, reloadKey])

  const query = useMemo(() => {
    const p = new URLSearchParams(params)
    for (const [k, v] of Object.entries(JSON.parse(fixedKey) as Record<string, string>)) p.set(k, v)
    if (!p.get('page_size')) p.set('page_size', String(pageSize))
    if (!p.get('sort') && defaultSort) {
      p.set('sort', defaultSort.key)
      p.set('order', defaultSort.order)
    }
    return p
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params, fixedKey, pageSize, defaultSort?.key, defaultSort?.order])
  const queryString = query.toString()

  useEffect(() => {
    let alive = true
    setLoading(true)
    api(`/api/v1/tables/${tableId}?${queryString}`)
      .then((d) => {
        if (!alive) return
        setData(d)
        setError(null)
      })
      .catch((e) => alive && setError(e))
      .finally(() => alive && setLoading(false))
    return () => {
      alive = false
    }
  }, [tableId, queryString, reloadKey, tick])

  useEffect(() => {
    setSelected(new Set())
    onSelection?.([])
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tableId, queryString, reloadKey, tick])

  useEffect(() => setQInput(params.get('q') ?? ''), [params])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  const setParam = (key: string, value: string | null) =>
    update((p) => {
      if (value) p.set(key, value)
      else p.delete(key)
      p.delete('page')
    })

  const sortKey = params.get('sort') ?? defaultSort?.key ?? meta?.default_sort.key
  const sortOrder = params.get('order') ?? (params.get('sort') ? 'asc' : (defaultSort?.order ?? meta?.default_sort.order))
  const onSort = (col: ColumnMeta) =>
    update((p) => {
      const firstDesc = ['number', 'datetime', 'severity', 'pct', 'mb', 'gb', 'duration'].includes(col.type)
      if (sortKey !== col.key) {
        p.set('sort', col.key)
        p.set('order', firstDesc ? 'desc' : 'asc')
      } else p.set('order', sortOrder === 'asc' ? 'desc' : 'asc')
      p.delete('page')
    })

  const columns = meta?.columns ?? []
  const visible = columns.filter((c) => shown.has(c.key))
  const filterCols = columns.filter((c) => c.filter && !(`f_${c.key}` in (fixed ?? {})))
  const byKey = useMemo(() => Object.fromEntries(columns.map((c) => [c.key, c])), [columns])
  const opChips = [...params.entries()].filter(([k]) => k.startsWith('f_') && k.includes('__'))
  const hasFilters = [...params.keys()].some((k) => k.startsWith('f_') || k === 'q')

  const total = data?.total ?? 0
  const page = data?.page ?? 1
  const size = data?.page_size ?? pageSize
  const pages = Math.max(1, Math.ceil(total / size))

  const toggleSelect = (ids: unknown[], on: boolean) => {
    const next = new Set(selected)
    ids.forEach((id) => (on ? next.add(id) : next.delete(id)))
    setSelected(next)
    onSelection?.([...next])
  }
  const pageIds = selectKey ? (data?.rows ?? []).map((r) => r[selectKey]) : []
  const allChecked = pageIds.length > 0 && pageIds.every((id) => selected.has(id))

  const onExport = async () => {
    setExporting(true)
    try {
      const p = new URLSearchParams(query)
      p.delete('page')
      p.delete('page_size')
      await download(`/api/v1/tables/${tableId}/export?${p.toString()}`, `${meta?.title ?? tableId}.xlsx`)
    } catch (e) {
      setError(e)
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="card">
      <div className="flex flex-wrap items-center gap-2 border-b border-navy-700 px-3 py-2.5">
        <input
          className="input !w-60"
          placeholder="검색 (Enter)"
          value={qInput}
          onChange={(e) => setQInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && setParam('q', qInput.trim() || null)}
        />
        {filterCols.map((c) =>
          c.filter === 'select' ? (
            <SelectFilter
              key={c.key}
              col={c}
              selected={(params.get(`f_${c.key}`) ?? '').split(',').filter(Boolean)}
              onChange={(v) => setParam(`f_${c.key}`, v.join(',') || null)}
            />
          ) : (
            <TextFilter key={c.key} col={c} value={params.get(`f_${c.key}`) ?? ''} onChange={(v) => setParam(`f_${c.key}`, v || null)} />
          ),
        )}
        {hasFilters && (
          <button
            className="btn btn-sm"
            onClick={() => update((p) => [...p.keys()].filter((k) => k.startsWith('f_') || k === 'q' || k === 'page').forEach((k) => p.delete(k)))}
          >
            필터 초기화
          </button>
        )}
        <div className="ml-auto flex items-center gap-2">
          {toolbar}
          <div className="relative" ref={colRef}>
            <button className="btn btn-sm" onClick={() => setColMenu((o) => !o)}>컬럼 ▾</button>
            {colMenu && (
              <div className="absolute right-0 z-30 mt-1 max-h-96 w-56 overflow-y-auto rounded-md border border-navy-600 bg-navy-900 p-1.5 shadow-xl">
                {columns.map((c) => (
                  <label key={c.key} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 hover:bg-navy-700">
                    <input
                      type="checkbox"
                      className="accent-blue-500"
                      checked={shown.has(c.key)}
                      onChange={() => {
                        const next = new Set(shown)
                        if (next.has(c.key)) next.delete(c.key)
                        else next.add(c.key)
                        setShown(next)
                      }}
                    />
                    {c.label}
                  </label>
                ))}
              </div>
            )}
          </div>
          <button className="btn btn-sm" onClick={reload} title="새로고침">⟳</button>
          <button className="btn btn-sm" onClick={onExport} disabled={exporting || !meta}>{exporting ? '생성 중…' : 'Excel 다운로드'}</button>
        </div>
      </div>

      {opChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 border-b border-navy-700 px-3 py-2 text-[11.5px]">
          <span className="text-slate-500">적용된 조건:</span>
          {opChips.map(([k, v]) => {
            const [colKey, op] = k.slice(2).split('__')
            return (
              <span key={k} className="pill bg-blue-500/15 text-sky-200 ring-1 ring-blue-500/40">
                {byKey[colKey]?.label ?? colKey} {OP_LABEL[op] ?? op} {op === 'null' ? '' : v}
                <button className="ml-1 text-sky-300 hover:text-white" onClick={() => setParam(k, null)} aria-label="조건 제거">✕</button>
              </span>
            )
          })}
        </div>
      )}

      {error ? <div className="p-3"><ErrorBox error={error} /></div> : null}

      <div className="overflow-auto" style={{ maxHeight }}>
        <table className="w-full border-collapse text-[12.5px]">
          <thead>
            <tr>
              {selectKey && (
                <th className="th w-8">
                  <input type="checkbox" className="accent-blue-500" checked={allChecked} onChange={(e) => toggleSelect(pageIds, e.target.checked)} />
                </th>
              )}
              {visible.map((c) => (
                <th key={c.key} className="th cursor-pointer select-none hover:text-white" onClick={() => onSort(c)}>
                  {c.label}
                  {sortKey === c.key && <span className="ml-1 text-sky-400">{sortOrder === 'asc' ? '▲' : '▼'}</span>}
                </th>
              ))}
              {rowAction && <th className="th" />}
            </tr>
          </thead>
          <tbody className={loading ? 'opacity-60' : ''}>
            {(data?.rows ?? []).map((row, i) => (
              <tr
                key={selectKey ? String(row[selectKey]) : i}
                className={`hover:bg-navy-800/70 ${onRowClick ? 'cursor-pointer' : ''} ${row.data_source === 'sample' ? 'bg-amber-500/[0.03]' : ''}`}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
              >
                {selectKey && (
                  <td className="td" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" className="accent-blue-500" checked={selected.has(row[selectKey])} onChange={(e) => toggleSelect([row[selectKey]], e.target.checked)} />
                  </td>
                )}
                {visible.map((c) => (
                  <td key={c.key} className="td"><Cell col={c} row={row} /></td>
                ))}
                {rowAction && <td className="td whitespace-nowrap text-right" onClick={(e) => e.stopPropagation()}>{rowAction(row, reload)}</td>}
              </tr>
            ))}
            {data && !data.rows.length && (
              <tr>
                <td className="td py-10 text-center text-slate-500" colSpan={visible.length + 2}>
                  {hasFilters ? '조건에 맞는 데이터가 없습니다.' : '수집된 데이터가 없습니다.'}
                </td>
              </tr>
            )}
            {!data && !error && (
              <tr><td className="td py-10 text-center text-slate-500" colSpan={visible.length + 2}>불러오는 중…</td></tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-navy-700 px-3 py-2 text-[12px] text-slate-400">
        <span>
          총 <b className="text-slate-100">{fmtNum(total)}</b>건
          {selected.size > 0 && <span className="ml-2 text-sky-300">{selected.size}건 선택</span>}
        </span>
        <div className="flex items-center gap-2">
          <select
            className="input !w-auto !py-1"
            value={size}
            onChange={(e) => update((p) => { p.set('page_size', e.target.value); p.delete('page') })}
          >
            {[25, 50, 100, 200, 500].map((n) => <option key={n} value={n}>{n}건씩</option>)}
          </select>
          <button className="btn btn-sm" disabled={page <= 1} onClick={() => update((p) => p.set('page', '1'))}>«</button>
          <button className="btn btn-sm" disabled={page <= 1} onClick={() => update((p) => p.set('page', String(page - 1)))}>이전</button>
          <span className="tabular-nums">{page} / {fmtNum(pages)}</span>
          <button className="btn btn-sm" disabled={page >= pages} onClick={() => update((p) => p.set('page', String(page + 1)))}>다음</button>
          <button className="btn btn-sm" disabled={page >= pages} onClick={() => update((p) => p.set('page', String(pages)))}>»</button>
        </div>
      </div>
    </div>
  )
}
