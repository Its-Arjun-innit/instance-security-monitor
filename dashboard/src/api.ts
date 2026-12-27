export type Severity = 'CRITICAL' | 'HIGH' | 'LOW'

export type Alert = {
  id: number
  machine: string
  rule: string
  severity: Severity
  message: string
  firstSeenAt: string
  lastSeenAt: string
  resolvedAt: string | null
}

export type Machine = {
  id: number
  name: string
  os: string | null
  lastSeenAt: string | null
  problems: string[]
  expectedPorts: number[] | null
  waiting: number
  failed: number
}

export class HttpError extends Error {
  constructor(readonly status: number) {
    super(`The server answered ${status}`)
  }
}

export async function api<T = void>(method: string, path: string, body?: object | URLSearchParams): Promise<T> {
  const headers: Record<string, string> = {}
  // Spring puts the CSRF token in this cookie and expects it back in a header.
  const csrf = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/)?.[1]
  if (csrf) headers['X-XSRF-TOKEN'] = decodeURIComponent(csrf)
  if (body && !(body instanceof URLSearchParams)) headers['Content-Type'] = 'application/json'

  const response = await fetch(`/api${path}`, {
    method,
    headers,
    body: body instanceof URLSearchParams ? body : body && JSON.stringify(body),
  })
  if (!response.ok) throw new HttpError(response.status)
  const text = await response.text()
  return (text ? JSON.parse(text) : undefined) as T
}
