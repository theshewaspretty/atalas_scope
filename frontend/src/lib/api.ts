// REST client. The JWT lives in sessionStorage (cleared when the browser tab closes).
const KEY = 'infra.token'
let token: string | null = sessionStorage.getItem(KEY)

export const getToken = () => token

export function setToken(t: string | null) {
  token = t
  if (t) sessionStorage.setItem(KEY, t)
  else sessionStorage.removeItem(KEY)
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function detailText(d: any): string {
  if (!d) return ''
  if (typeof d === 'string') return d
  if (Array.isArray(d))
    return d.map((x) => (x?.loc ? `${x.loc.slice(1).join('.')}: ${x.msg}` : JSON.stringify(x))).join('; ')
  return JSON.stringify(d)
}

async function request(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers)
  if (token) headers.set('Authorization', `Bearer ${token}`)
  let res: Response
  try {
    res = await fetch(path, { ...init, headers })
  } catch {
    throw new ApiError(0, '서버에 연결할 수 없습니다.')
  }
  if (res.status === 401 && !path.endsWith('/auth/login')) {
    setToken(null)
    window.dispatchEvent(new Event('auth:expired'))
  }
  if (!res.ok) {
    let msg = res.statusText || `HTTP ${res.status}`
    try {
      msg = detailText((await res.json()).detail) || msg
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, msg)
  }
  return res
}

export async function api<T = any>(
  path: string,
  opts: { method?: string; body?: unknown; form?: FormData } = {},
): Promise<T> {
  const init: RequestInit = { method: opts.method ?? (opts.body !== undefined || opts.form ? 'POST' : 'GET') }
  if (opts.form) init.body = opts.form
  else if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body)
    init.headers = { 'Content-Type': 'application/json' }
  }
  const res = await request(path, init)
  return (await res.json()) as T
}

/** Authenticated file download (Excel / PDF). */
export async function download(path: string, fallback = 'download') {
  const res = await request(path, { method: 'GET' })
  const cd = res.headers.get('Content-Disposition') || ''
  const m = /filename\*=UTF-8''([^;]+)/i.exec(cd)
  const name = m ? decodeURIComponent(m[1]) : fallback
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
}
