import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { type Alert, api, HttpError, type Machine } from './api'
import { Alerts } from './Alerts'
import { Machines } from './Machines'

export function App() {
  const [user, setUser] = useState<string | null>()
  const [unreachable, setUnreachable] = useState(false)

  const checkLogin = useCallback(async () => {
    try {
      setUser((await api<{ username: string }>('GET', '/me')).username)
      setUnreachable(false)
    } catch (error) {
      if (error instanceof HttpError && error.status === 401) setUser(null)
      else setUnreachable(true)
    }
  }, [])

  useEffect(() => void checkLogin(), [checkLogin])

  if (user) return <Dashboard user={user} onSignedOut={checkLogin} />
  if (user === null) return <Login onSignedIn={checkLogin} />
  return unreachable ? (
    <main className="login">
      <p role="alert">Can't reach the monitor API.</p>
      <button onClick={checkLogin}>Try again</button>
    </main>
  ) : null
}

function Login({ onSignedIn }: { onSignedIn: () => Promise<void> }) {
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    try {
      await api('POST', '/login', new URLSearchParams([...form].map(([key, value]) => [key, String(value)])))
      await onSignedIn()
    } catch (e) {
      setError(e instanceof HttpError && e.status === 401 ? 'Wrong username or password.' : 'Sign-in failed. Try again.')
    }
  }

  return (
    <main className="login">
      <h1>Instance monitor</h1>
      <form onSubmit={submit}>
        <label>
          Username
          <input name="username" autoComplete="username" required autoFocus />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        {error && <p role="alert">{error}</p>}
        <button className="primary">Sign in</button>
      </form>
    </main>
  )
}

function Dashboard({ user, onSignedOut }: { user: string; onSignedOut: () => Promise<void> }) {
  const [resolved, setResolved] = useState(false)
  const [alerts, setAlerts] = useState<Alert[]>()
  const [machines, setMachines] = useState<Machine[]>()
  const [stale, setStale] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const [newAlerts, newMachines] = await Promise.all([
        api<Alert[]>('GET', `/alerts?resolved=${resolved}`),
        api<Machine[]>('GET', '/machines'),
      ])
      setAlerts(newAlerts)
      setMachines(newMachines)
      setStale(false)
    } catch (error) {
      if (error instanceof HttpError && error.status === 401) await onSignedOut()
      else setStale(true)
    }
  }, [resolved, onSignedOut])

  useEffect(() => {
    void refresh()
    const timer = setInterval(refresh, 5000)
    return () => clearInterval(timer)
  }, [refresh])

  async function signOut() {
    await api('POST', '/logout').catch(() => {})
    await onSignedOut()
  }

  return (
    <>
      <header>
        <h1>Instance monitor</h1>
        <span>{user}</span>
        <button onClick={signOut}>Sign out</button>
      </header>
      {stale && (
        <p className="banner" role="alert">
          Can't reach the monitor API. What you see may be out of date.
        </p>
      )}
      <main className="dashboard">
        {alerts && (
          <Alerts
            alerts={alerts}
            resolved={resolved}
            onShowResolved={(show) => {
              setAlerts(undefined)
              setResolved(show)
            }}
            onChange={refresh}
          />
        )}
        {machines && <Machines machines={machines} onChange={refresh} />}
      </main>
    </>
  )
}
