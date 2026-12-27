import { type FormEvent, useState } from 'react'
import { api, HttpError, type Machine } from './api'
import { Time } from './Time'

const QUIET_AFTER_MS = 3 * 60_000 // three missed reports at the default interval

type Props = { machines: Machine[]; onChange: () => Promise<void> }

export function Machines({ machines, onChange }: Props) {
  const [token, setToken] = useState<{ machine: string; value: string }>()
  const [error, setError] = useState('')

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const name = String(new FormData(form).get('name')).trim()
    try {
      setToken({ machine: name, value: (await api<{ token: string }>('POST', '/machines', { name })).token })
      setError('')
      form.reset()
      await onChange()
    } catch (e) {
      setError(e instanceof HttpError && e.status === 409 ? `There is already a machine called ${name}.` : "Couldn't add the machine.")
    }
  }

  async function replaceToken(machine: Machine) {
    if (!confirm(`Replace the token for ${machine.name}? Its agent stops reporting until you give it the new one.`)) return
    try {
      const { token } = await api<{ token: string }>('POST', `/machines/${machine.id}/token`)
      setToken({ machine: machine.name, value: token })
      setError('')
    } catch {
      setError("Couldn't replace the token.")
    }
  }

  return (
    <section aria-labelledby="machines">
      <h2 id="machines">Machines</h2>
      <form className="inline" onSubmit={add}>
        <input name="name" aria-label="Name of the new machine" placeholder="Machine name" maxLength={100} required />
        <button>Add machine</button>
      </form>
      {error && <p role="alert">{error}</p>}
      {token && (
        <div className="token" role="status">
          <p>Token for {token.machine}. Copy it now, it won't be shown again.</p>
          <code>{token.value}</code>
          <button onClick={() => navigator.clipboard.writeText(token.value)}>Copy</button>
          <button onClick={() => setToken(undefined)}>Done</button>
        </div>
      )}
      {machines.length === 0 && <p className="empty">Add a machine to get a token for its agent.</p>}
      <ul className="machines">
        {machines.map((machine) => (
          <li key={machine.id}>
            <h3>{machine.name}</h3>
            <Status machine={machine} />
            <Ports machine={machine} onChange={onChange} />
            <button className="link" onClick={() => replaceToken(machine)}>Replace token</button>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Status({ machine }: { machine: Machine }) {
  if (!machine.lastSeenAt) return <p className="detail">Waiting for its first report</p>
  const quiet = Date.now() - new Date(machine.lastSeenAt).getTime() > QUIET_AFTER_MS
  const warnings = [...machine.problems]
  // One or two waiting reports are normal; more means the detector has stopped or can't keep up.
  if (machine.waiting > 2) warnings.push(`${machine.waiting} reports not checked yet. Is the detector running?`)
  if (machine.failed > 0) warnings.push(`${machine.failed} reports could not be checked. See the detector's log.`)
  return (
    <>
      <p className={quiet ? 'warning' : 'detail'}>
        {quiet ? 'Stopped reporting, last seen ' : 'Last seen '}
        <Time at={machine.lastSeenAt} />, {machine.os}
      </p>
      {warnings.map((warning) => <p key={warning} className="warning">{warning}</p>)}
    </>
  )
}

function Ports({ machine, onChange }: { machine: Machine; onChange: () => Promise<void> }) {
  const [editing, setEditing] = useState(false)
  const [error, setError] = useState('')
  if (!machine.expectedPorts) return null
  const text = machine.expectedPorts.join(', ')

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const ports = String(new FormData(event.currentTarget).get('ports')).split(/[\s,]+/).filter(Boolean).map(Number)
    if (!ports.every((port) => Number.isInteger(port) && port >= 1 && port <= 65535)) {
      setError('Use port numbers from 1 to 65535, separated by commas.')
      return
    }
    try {
      await api('PUT', `/machines/${machine.id}/expected-ports`, { ports })
      await onChange()
      setEditing(false)
      setError('')
    } catch {
      setError("Couldn't save the ports.")
    }
  }

  if (!editing) {
    return (
      <p className="detail">
        Expected ports: {text || 'none'}{' '}
        <button className="link" onClick={() => setEditing(true)} aria-label={`Edit expected ports of ${machine.name}`}>Edit</button>
      </p>
    )
  }
  return (
    <form onSubmit={save}>
      <label>
        Expected ports
        <textarea name="ports" defaultValue={text} rows={3} autoFocus />
      </label>
      {error && <p role="alert">{error}</p>}
      <button className="primary">Save</button> <button type="button" onClick={() => setEditing(false)}>Cancel</button>
    </form>
  )
}
