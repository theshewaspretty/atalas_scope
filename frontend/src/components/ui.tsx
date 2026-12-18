import { type ReactNode, useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { SEVERITY_CLASS, badgeClass, valueLabel } from '../lib/format'

export function Spinner({ label = '불러오는 중…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 p-6 text-slate-400">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-500 border-t-transparent" />
      {label}
    </div>
  )
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null
  const msg = error instanceof Error ? error.message : String(error)
  return <div className="rounded-md border border-red-700/60 bg-red-950/40 px-3 py-2 text-[12.5px] text-red-200">{msg}</div>
}

export function Badge({ value, k }: { value: unknown; k?: string }) {
  if (value === null || value === undefined || value === '') return <span className="text-slate-600">-</span>
  return <span className={`pill ${badgeClass(value)}`}>{valueLabel(value, k)}</span>
}

export function Severity({ value }: { value?: string | null }) {
  if (!value) return <span className="text-slate-600">-</span>
  return <span className={`pill ${SEVERITY_CLASS[value] ?? SEVERITY_CLASS.None}`}>{value}</span>
}

/** Marks test fixtures so they are never mistaken for collected data. */
export function SampleTag() {
  return <span className="pill bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/50">SAMPLE</span>
}

export function Card({ title, right, children, className = '' }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || right) && (
        <header className="flex items-center justify-between gap-2 border-b border-navy-700 px-4 py-2.5">
          <h3 className="card-title">{title}</h3>
          {right}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  )
}

export function Stat({ label, value, to, tone = 'default', sub }: {
  label: string; value: ReactNode; to?: string; tone?: 'default' | 'red' | 'orange' | 'green' | 'amber' | 'blue'; sub?: ReactNode
}) {
  const color = { default: 'text-slate-50', red: 'text-red-400', orange: 'text-orange-400', green: 'text-emerald-400', amber: 'text-amber-300', blue: 'text-sky-300' }[tone]
  const body = (
    <div className="card h-full px-4 py-3 transition hover:border-blue-500/70 hover:bg-navy-800">
      <div className="text-[11.5px] text-slate-400">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${color}`}>{value}</div>
      {sub && <div className="mt-0.5 text-[11px] text-slate-500">{sub}</div>}
    </div>
  )
  return to ? <Link to={to} className="block text-inherit hover:text-inherit">{body}</Link> : body
}

export function Modal({ title, onClose, children, wide = false, footer }: {
  title: ReactNode; onClose?: () => void; children: ReactNode; wide?: boolean; footer?: ReactNode
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose?.()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-6" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className={`card mt-10 w-full ${wide ? 'max-w-4xl' : 'max-w-lg'} shadow-2xl`}>
        <header className="flex items-center justify-between border-b border-navy-700 px-4 py-3">
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          {onClose && <button className="text-slate-400 hover:text-white" onClick={onClose} aria-label="닫기">✕</button>}
        </header>
        <div className="max-h-[70vh] overflow-y-auto p-4">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-navy-700 px-4 py-3">{footer}</footer>}
      </div>
    </div>
  )
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-slate-500">{hint}</span>}
    </label>
  )
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: ReactNode }[]; value: string; onChange: (id: string) => void }) {
  return (
    <div className="flex flex-wrap gap-1 border-b border-navy-700">
      {tabs.map((t) => (
        <button
          key={t.id}
          onClick={() => onChange(t.id)}
          className={`-mb-px border-b-2 px-3 py-2 text-[12.5px] font-medium transition ${
            value === t.id ? 'border-blue-500 text-white' : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          {t.label}
        </button>
      ))}
    </div>
  )
}

export function PageHeader({ title, desc, right }: { title: ReactNode; desc?: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-lg font-semibold text-slate-50">{title}</h1>
        {desc && <p className="mt-0.5 text-[12.5px] text-slate-400">{desc}</p>}
      </div>
      {right && <div className="flex flex-wrap items-center gap-2">{right}</div>}
    </div>
  )
}

/** Data loader hook: `reload()` re-runs the fetch. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState(true)
  const seq = useRef(0)
  const run = useCallback(() => {
    const id = ++seq.current
    setLoading(true)
    fn()
      .then((d) => {
        if (id === seq.current) {
          setData(d)
          setError(null)
        }
      })
      .catch((e) => id === seq.current && setError(e))
      .finally(() => id === seq.current && setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  useEffect(run, [run])
  return { data, error, loading, reload: run }
}

/** Closes a popover when clicking outside of it. */
export function useOutside(onOutside: () => void) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onOutside()
    }
    document.addEventListener('mousedown', h)
    return () => document.removeEventListener('mousedown', h)
  }, [onOutside])
  return ref
}
