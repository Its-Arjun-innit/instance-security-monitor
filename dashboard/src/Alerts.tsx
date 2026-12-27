import { useState } from 'react'
import { type Alert, api, type Severity } from './api'
import { Time } from './Time'

const SEVERITIES: Record<Severity, string> = { CRITICAL: 'Critical', HIGH: 'High', LOW: 'Low' }

type Props = {
  alerts: Alert[]
  resolved: boolean
  onShowResolved: (show: boolean) => void
  onChange: () => Promise<void>
}

export function Alerts({ alerts, resolved, onShowResolved, onChange }: Props) {
  const [severity, setSeverity] = useState<Severity | null>(null)
  const [error, setError] = useState('')
  const shown = alerts.filter((alert) => !severity || alert.severity === severity)

  async function resolve(alert: Alert) {
    try {
      await api('POST', `/alerts/${alert.id}/resolve`)
      setError('')
    } catch {
      setError(`Couldn't resolve the alert on ${alert.machine}. Try again.`)
    }
    await onChange()
  }

  return (
    <section aria-labelledby="alerts">
      <h2 id="alerts">Alerts</h2>
      <div className="filters">
        <div role="group" aria-label="Status">
          <button aria-pressed={!resolved} onClick={() => resolved && onShowResolved(false)}>Open</button>
          <button aria-pressed={resolved} onClick={() => resolved || onShowResolved(true)}>Resolved</button>
        </div>
        <div role="group" aria-label="Severity">
          <button aria-pressed={!severity} onClick={() => setSeverity(null)}>
            All {alerts.length}
          </button>
          {(Object.keys(SEVERITIES) as Severity[]).map((key) => (
            <button key={key} aria-pressed={severity === key} onClick={() => setSeverity(key)}>
              {SEVERITIES[key]} {alerts.filter((alert) => alert.severity === key).length}
            </button>
          ))}
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      {shown.length === 0 ? (
        <p className="empty">{resolved ? 'No resolved alerts.' : 'No open alerts.'}</p>
      ) : (
        <ul className="alerts">
          {shown.map((alert) => (
            <li key={alert.id} className={alert.severity.toLowerCase()}>
              <strong className="severity">{SEVERITIES[alert.severity]}</strong>
              <div>
                <p className="message">{alert.message}</p>
                <p className="detail">
                  {alert.machine}, first seen <Time at={alert.firstSeenAt} />, last seen <Time at={alert.lastSeenAt} />
                  {alert.resolvedAt && <>, resolved <Time at={alert.resolvedAt} /></>}
                </p>
              </div>
              {!alert.resolvedAt && (
                <button onClick={() => resolve(alert)} aria-label={`Resolve: ${alert.message}`}>Resolve</button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
