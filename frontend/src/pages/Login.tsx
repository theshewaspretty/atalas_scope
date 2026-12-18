import { type FormEvent, useState } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '../auth'
import { ErrorBox } from '../components/ui'

export default function Login() {
  const { user, login } = useAuth()
  const loc = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to={(loc.state as any)?.from ?? '/'} replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username.trim(), password)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex h-full items-center justify-center bg-gradient-to-br from-navy-950 via-navy-900 to-navy-800 p-4">
      <form onSubmit={submit} className="card w-full max-w-sm p-7 shadow-2xl">
        <div className="mb-6 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-md bg-blue-600 text-base font-bold text-white">II</span>
          <div>
            <div className="text-[15px] font-semibold text-white">통합 인프라 자산관리</div>
            <div className="text-[11.5px] text-slate-400">자산 인벤토리 · 토폴로지 · 취약점 진단</div>
          </div>
        </div>
        <label className="label" htmlFor="username">아이디</label>
        <input id="username" className="input mb-3" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus />
        <label className="label" htmlFor="password">비밀번호</label>
        <input id="password" type="password" className="input mb-4" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        <ErrorBox error={error} />
        <button className="btn btn-primary mt-4 w-full !py-2" disabled={busy || !username || !password}>{busy ? '확인 중…' : '로그인'}</button>
        <p className="mt-4 text-[11px] leading-4 text-slate-500">모든 로그인 시도와 데이터 변경 작업은 감사 로그에 기록됩니다.</p>
      </form>
    </div>
  )
}
