export function fmtDate(v?: string | null, withTime = true): string {
  if (!v) return '-'
  const d = new Date(v)
  if (isNaN(d.getTime())) return String(v)
  const p = (n: number) => String(n).padStart(2, '0')
  const date = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
  return withTime ? `${date} ${p(d.getHours())}:${p(d.getMinutes())}` : date
}

export function fmtAgo(v?: string | null): string {
  if (!v) return '-'
  const sec = Math.max(0, (Date.now() - new Date(v).getTime()) / 1000)
  if (sec < 60) return '방금 전'
  if (sec < 3600) return `${Math.floor(sec / 60)}분 전`
  if (sec < 86400) return `${Math.floor(sec / 3600)}시간 전`
  return `${Math.floor(sec / 86400)}일 전`
}

export function fmtDuration(sec?: number | null): string {
  if (sec == null) return '-'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d) return `${d}일 ${h}시간`
  if (h) return `${h}시간 ${m}분`
  return `${m}분`
}

export const fmtNum = (n?: number | null) => (n == null ? '-' : Number(n).toLocaleString('ko-KR'))

export function fmtMB(mb?: number | null): string {
  if (mb == null) return '-'
  return mb >= 1024 ? `${(mb / 1024).toFixed(mb >= 10240 ? 0 : 1)} GB` : `${Math.round(mb)} MB`
}

export const SEVERITY_COLOR: Record<string, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#22c55e',
  None: '#64748b',
}

export const SEVERITY_CLASS: Record<string, string> = {
  Critical: 'bg-red-500/20 text-red-300 ring-1 ring-red-500/50',
  High: 'bg-orange-500/20 text-orange-300 ring-1 ring-orange-500/50',
  Medium: 'bg-yellow-500/15 text-yellow-300 ring-1 ring-yellow-500/40',
  Low: 'bg-green-500/15 text-green-300 ring-1 ring-green-500/40',
  None: 'bg-slate-500/20 text-slate-300 ring-1 ring-slate-500/40',
}

const TONES = {
  green: 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30',
  red: 'bg-red-500/15 text-red-300 ring-1 ring-red-500/40',
  amber: 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/40',
  blue: 'bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30',
  violet: 'bg-violet-500/15 text-violet-300 ring-1 ring-violet-500/30',
  gray: 'bg-slate-500/15 text-slate-300 ring-1 ring-slate-500/30',
}

const TONE_BY_VALUE: Record<string, keyof typeof TONES> = {
  online: 'green', running: 'green', success: 'green', active: 'green', enabled: 'green', supported: 'green',
  resolved: 'green', listen: 'green', established: 'green', added: 'green', registered: 'green',
  offline: 'red', failed: 'red', revoked: 'red', disabled: 'red', eol: 'red', removed: 'red', open: 'red',
  never: 'amber', partial: 'amber', eol_soon: 'amber', needs_review: 'amber', inferred: 'amber', sample: 'amber',
  in_progress: 'amber', unmanaged: 'amber', modified: 'amber', stopped: 'amber', accepted_risk: 'violet',
  false_positive: 'gray', confirmed: 'blue', agent: 'blue', cloud_api: 'violet', cloud: 'violet', onprem: 'blue',
  windows: 'blue', linux: 'green', admin: 'red', operator: 'amber', viewer: 'gray', network: 'blue',
}

export function badgeClass(value: unknown): string {
  return TONES[TONE_BY_VALUE[String(value).toLowerCase()] ?? 'gray']
}

const LABELS: Record<string, string> = {
  online: '정상', offline: '오프라인', never: '미수집', none: '미설치', revoked: '폐기',
  open: '미조치', in_progress: '조치 중', resolved: '조치 완료', accepted_risk: '위험 수용', false_positive: '오탐',
  confirmed: '확인', needs_review: '추가 확인 필요', inferred: '추정',
  eol: '지원 종료', eol_soon: '종료 임박', supported: '지원 중', unknown: '확인 불가',
  sample: 'SAMPLE', agent: 'Agent 수집', cloud_api: 'Cloud API', manual: '수동', agent_derived: 'Agent 추정',
  onprem: 'On-Prem', cloud: 'Cloud', added: '추가', removed: '삭제', modified: '변경',
  unmanaged: '미등록', ignored: '제외', success: '성공', failed: '실패', partial: '부분 성공', running: '실행 중',
  stopped: '중지', installed: '설치됨', active: '활성', enabled: '사용', disabled: '미사용',
}

/** Human label of a coded value (raw value is kept for filtering). */
export function valueLabel(value: unknown, key?: string): string {
  if (value === null || value === undefined || value === '') return '-'
  const s = String(value)
  if (key === 'match_status' && s === 'confirmed') return '확정'
  return LABELS[s] ?? s
}
