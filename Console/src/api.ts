const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '')

export const SESSION_EXPIRED = 'vectorone-session-expired'

/** Calls the Brain and announces when an authenticated session has ended. */
export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(`${API_BASE}${path}`, init)
  if (response.status === 401 && path !== '/api/auth/login') {
    window.dispatchEvent(new Event(SESSION_EXPIRED))
  }
  return response
}

/** Calls the Brain with a session token and returns parsed JSON, or throws its error message. */
export async function apiJson<T>(token: string, path: string, body?: unknown): Promise<T> {
  const response = await apiFetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const result = await response.json().catch(() => null)
  if (!response.ok) {
    throw new Error(typeof result?.detail === 'string' ? result.detail : `Brain returned HTTP ${response.status}`)
  }
  return result as T
}

/** Formats a stored timestamp in local time, leaving unparseable legacy values as they are. */
export function formatTime(value: string | null | undefined): string {
  if (!value) return ''
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  const pad = (part: number) => part.toString().padStart(2, '0')
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())} ${pad(parsed.getHours())}:${pad(parsed.getMinutes())}:${pad(parsed.getSeconds())}`
}
