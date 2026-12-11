import { Fragment, useCallback, useEffect, useState } from 'react'
import {
  Activity,
  Archive,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Clock3,
  Cpu,
  FileCode2,
  FileWarning,
  Filter,
  HardDrive,
  History,
  ListFilter,
  ListTree,
  LoaderCircle,
  LockKeyhole,
  LogOut,
  Mail,
  Copy,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserRound,
  X,
} from 'lucide-react'
import { apiFetch, apiJson, formatTime, SESSION_EXPIRED } from './api'
import { ProcessesPanel, TimelinePanel } from './investigate'
import { ConfirmModal, ErrorBoundary, MitreBadges, RuleMatchList, VerdictBadge, type AgentRecord, type MitreContext, type RuleMatch } from './shared'
import { useEscape } from './useEscape'
import './App.css'
import './auth.css'
import './response.css'
import './event-details.css'
import './fleet.css'
import './quarantine.css'
import './rules.css'
import './siem.css'
import './investigate.css'

type RuleDefinition = {
  type: 'YARA' | 'SIGMA'
  name: string
  title: string
  severity: string
  level?: string
  description: string
  tags: string[]
  source_file: string
  raw_content: string
  unsupported_reason?: string | null
}

type RuleCatalog = {
  yara_available: boolean
  sigma_available: boolean
  rules: RuleDefinition[]
}

type SIEMStatus = {
  status: 'disabled' | 'connected' | 'degraded'
  enabled: boolean
  type: 'splunk_hec' | 'http_webhook' | 'syslog'
  endpoint_url: string
  auth_token_masked: string
  index: string
  verify_tls: boolean
  forward_clean_events: boolean
  configuration_error: string | null
  queue_depth: number
  total_queued: number
  total_sent: number
  total_failed: number
  last_sent_at: string | null
  last_error: string | null
}

type EventRecord = {
  id: number
  filename: string
  username: string
  filetype: string
  file_size?: number | null
  datecreated: string
  observed_at: string | null
  last_seen_at: string | null
  occurrences: number
  filehash: string
  filepath: string
  device_name: string
  mitre_id: string | null
  mitre_tactics: string | null
  mitre_context: MitreContext
  rule_matches: RuleMatch[]
  verdict: string
  response_status: string | null
  virustotal_result: string | null
  abuse_ch_result: string | null
}

type ResponseRecord = {
  id: number
  filepath: string
  action: string
  status: string
  created_at: string
  requested_by: number | null
  requested_by_name: string | null
  requested_by_email: string | null
  filename: string | null
  username: string | null
  filehash: string | null
  hostname: string
  details: string | null
  verdict: string
}

type QuarantineAuditEntry = {
  id: number
  quarantine_id: string
  action: string
  actor: string
  details: Record<string, unknown> | null
  timestamp: string
}

type QuarantineRecord = {
  quarantine_id: string
  event_id: number | null
  agent_id: string
  hostname: string
  original_path: string
  file_name: string
  sha256: string
  file_size: number
  vault_path: string | null
  status: string
  isolated_at: string | null
  updated_at: string
  audit_history: QuarantineAuditEntry[]
}

type AnalystProfile = {
  id: number
  email: string
  full_name: string
  company_name: string
}

function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem('vectorone-session') || '')
  const [analyst, setAnalyst] = useState<AnalystProfile | null>(null)
  const [checkingSession, setCheckingSession] = useState(() => Boolean(sessionStorage.getItem('vectorone-session')))
  const [brainUnreachable, setBrainUnreachable] = useState(false)
  const [sessionAttempt, setSessionAttempt] = useState(0)

  useEffect(() => {
    const onExpired = () => {
      sessionStorage.removeItem('vectorone-session')
      setToken('')
      setAnalyst(null)
      setCheckingSession(false)
    }
    window.addEventListener(SESSION_EXPIRED, onExpired)
    return () => window.removeEventListener(SESSION_EXPIRED, onExpired)
  }, [])

  useEffect(() => {
    if (!token) return
    let retry = 0
    const controller = new AbortController()
    void apiFetch(`/api/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    }).then(async (response) => {
      if (response.status === 401) return
      if (!response.ok) throw new Error(`Session verification failed (${response.status})`)
      setAnalyst((await response.json()) as AnalystProfile)
      setBrainUnreachable(false)
      setCheckingSession(false)
    }).catch(() => {
      // The session may still be valid, so wait for the Brain instead of signing out.
      if (controller.signal.aborted) return
      setBrainUnreachable(true)
      retry = window.setTimeout(() => setSessionAttempt((attempt) => attempt + 1), 3000)
    })
    return () => {
      controller.abort()
      window.clearTimeout(retry)
    }
  }, [token, sessionAttempt])

  async function signIn(email: string, password: string) {
    const response = await apiFetch(`/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    })
    const result = await response.json()
    if (!response.ok) throw new Error(result.detail || 'Unable to sign in')
    sessionStorage.setItem('vectorone-session', result.access_token)
    setToken(result.access_token)
    setAnalyst(result.analyst as AnalystProfile)
  }

  async function signOut() {
    if (token) {
      void apiFetch(`/api/auth/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
    }
    sessionStorage.removeItem('vectorone-session')
    setToken('')
    setAnalyst(null)
    setCheckingSession(false)
  }

  if (checkingSession) return <div className="auth-loading"><LoaderCircle className="spin" size={19} /> {brainUnreachable ? 'WAITING FOR THE BRAIN' : 'VERIFYING ANALYST SESSION'}</div>
  if (!analyst || !token) return <LoginPage onSignIn={signIn} />
  return <Dashboard token={token} analyst={analyst} onSignOut={() => void signOut()} />
}

const VIEWS = {
  events: { icon: Activity, crumb: 'DETECTION EVENTS', eyebrow: 'ENDPOINT TELEMETRY', title: 'Detection events', subtitle: 'File activity observed by VectorOne endpoint agents' },
  processes: { icon: Cpu, crumb: 'PROCESSES', eyebrow: 'PROCESS MONITORING', title: 'Processes', subtitle: 'Which program ran, what started it, and with what command' },
  timeline: { icon: ListTree, crumb: 'ATTACK TIMELINE', eyebrow: 'INVESTIGATION', title: 'Attack timeline', subtitle: 'File, process, and response activity in the order it happened' },
  endpoints: { icon: HardDrive, crumb: 'ENDPOINTS', eyebrow: 'MANAGED ASSETS', title: 'Endpoints', subtitle: 'Connection health and network isolation for registered agents' },
  quarantine: { icon: Archive, crumb: 'QUARANTINE VAULT', eyebrow: 'ENCRYPTED FILE ISOLATION', title: 'Quarantine vault', subtitle: 'Encrypted artifacts and analyst-controlled recovery workflows' },
  history: { icon: History, crumb: 'RESPONSE HISTORY', eyebrow: 'ANALYST RESPONSE AUDIT', title: 'Response history', subtitle: 'Threats and analyst-issued endpoint response actions' },
  rules: { icon: FileCode2, crumb: 'DETECTION RULES', eyebrow: 'EXPLAINABLE DETECTION', title: 'Detection rules', subtitle: 'Inspect active YARA and Sigma rules and their source definitions' },
  siem: { icon: Radio, crumb: 'SIEM TELEMETRY', eyebrow: 'ASYNC EVENT SHIPMENT', title: 'SIEM & telemetry', subtitle: 'Monitor structured security events and configured SIEM delivery' },
} as const

type ViewName = keyof typeof VIEWS

function Dashboard({ token, analyst, onSignOut }: { token: string; analyst: AnalystProfile; onSignOut: () => void }) {
  const [activeView, setActiveView] = useState<ViewName>('events')
  const [selectedProcess, setSelectedProcess] = useState<string | null>(null)
  const view = VIEWS[activeView]
  const [events, setEvents] = useState<EventRecord[]>([])
  const [query, setQuery] = useState('')
  const [verdictFilter, setVerdictFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [queueingId, setQueueingId] = useState<number | null>(null)
  const [enrichingId, setEnrichingId] = useState<number | null>(null)
  const [quarantineTarget, setQuarantineTarget] = useState<EventRecord | null>(null)
  const [expandedEventId, setExpandedEventId] = useState<number | null>(null)
  const [notice, setNotice] = useState('')
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)

  const loadEvents = useCallback(async (showLoader = false) => {
    if (showLoader) setLoading(true)
    try {
      const response = await apiFetch(`/api/events`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      const data = (await response.json()) as EventRecord[]
      setEvents(data)
      setError('')
      setLastUpdated(new Date())
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to reach the Brain')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const initialSync = window.setTimeout(() => void loadEvents(), 0)
    const timer = window.setInterval(() => void loadEvents(), 10_000)
    return () => {
      window.clearTimeout(initialSync)
      window.clearInterval(timer)
    }
  }, [loadEvents])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const typing = event.target instanceof HTMLElement && /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName)
      if (event.key !== '/' || typing || event.ctrlKey || event.metaKey || event.altKey) return
      const search = document.querySelector<HTMLInputElement>('.search-control input')
      if (!search) return
      event.preventDefault()
      search.focus()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  async function queueQuarantine(event: EventRecord) {
    if (!event.filepath) {
      setNotice('No file path is stored for this event. New agent telemetry includes the full path.')
      return
    }

    setQueueingId(event.id)
    setNotice('')
    try {
      const response = await apiFetch(`/api/commands/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ filepath: event.filepath, action: 'quarantine', event_id: event.id }),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Brain returned HTTP ${response.status}`)
      setNotice(`Isolation request #${result.id} queued for the encrypted quarantine vault.`)
      setQuarantineTarget(null)
      void loadEvents()
    } catch (queueError) {
      setNotice(queueError instanceof Error ? queueError.message : 'Unable to queue command')
    } finally {
      setQueueingId(null)
    }
  }

  async function enrichMitre(event: EventRecord) {
    setEnrichingId(event.id)
    setNotice('')
    try {
      const response = await apiFetch(`/api/detections/${event.id}/enrich-mitre`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Brain returned HTTP ${response.status}`)
      setEvents((currentEvents) =>
        currentEvents.map((currentEvent) => currentEvent.id === event.id ? result as EventRecord : currentEvent),
      )
      setNotice(`MITRE context refreshed for event EV-${event.id.toString().padStart(5, '0')}.`)
    } catch (enrichError) {
      setNotice(enrichError instanceof Error ? enrichError.message : 'Unable to refresh MITRE context')
    } finally {
      setEnrichingId(null)
    }
  }

  const filteredEvents = events.filter((event) => {
    const matchesVerdict = verdictFilter === 'all' || event.verdict.toLowerCase() === verdictFilter
    const searchable = `${event.filename} ${event.filepath} ${event.filehash} ${event.username} ${event.device_name} ${event.mitre_context.techniques.map((technique) => `${technique.id} ${technique.name}`).join(' ')}`.toLowerCase()
    return matchesVerdict && searchable.includes(query.toLowerCase())
  })
  const maliciousCount = events.filter((event) => event.verdict.toLowerCase() === 'malicious').length
  const suspiciousCount = events.filter((event) => event.verdict.toLowerCase() === 'suspicious').length

  return (
    <div className="console-shell">
      <aside className="rail" aria-label="Primary navigation">
        <div className="brand-mark"><ShieldAlert size={19} strokeWidth={1.8} /></div>
        {(Object.keys(VIEWS) as ViewName[]).map((name) => {
          const Icon = VIEWS[name].icon
          return <button key={name} className={`rail-item ${activeView === name ? 'active' : ''}`} onClick={() => setActiveView(name)} aria-label={VIEWS[name].title} aria-current={activeView === name ? 'page' : undefined} title={VIEWS[name].title}><Icon size={18} /></button>
        })}
        <div className="rail-spacer" />
        <div className="operator-mark">SOC</div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <span className="product-name">VECTOR<span>ONE</span></span>
            <span className="topbar-divider" />
            <span className="environment-label"><span className={`online-dot ${error ? 'offline-dot' : ''}`} /> {error ? 'BRAIN UNREACHABLE' : 'BRAIN LINK ACTIVE'}</span>
          </div>
          <div className="topbar-right">
            <span className="tenant-label">{analyst.company_name.toUpperCase()}</span>
            <span className="topbar-divider" />
            <span className="operator-name"><span className="operator-avatar">{analyst.full_name.slice(0, 1).toUpperCase()}</span><span className="operator-details"><strong>{analyst.full_name}</strong><small>{analyst.email}</small></span></span>
            <button className="signout-button" onClick={onSignOut} title="Sign out" aria-label="Sign out"><LogOut size={15} /></button>
          </div>
        </header>

        <div className="page-content">
          <div className="breadcrumb"><span>SECURITY OPERATIONS</span><span className="crumb-sep">/</span><strong>{view.crumb}</strong></div>
          <section className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> {view.eyebrow}</div>
              <h1>{view.title}</h1>
              <p className="subtitle">{view.subtitle}</p>
            </div>
            <div className="heading-status">
              <span className="status-icon"><LockKeyhole size={15} /></span>
              <span>RESPONSE CONTROL</span>
              <span className="status-divider" />
              <span className="status-enabled">ENABLED</span>
            </div>
          </section>

          {activeView === 'events' && <section className="metric-strip" aria-label="Event summary">
            <div className="metric-cell">
              <div className="metric-label"><span>INGESTED EVENTS</span><Activity size={14} /></div>
              <div className="metric-value">{events.length.toString().padStart(2, '0')}<span className="metric-unit">TOTAL</span></div>
            </div>
            <div className="metric-cell alert-metric">
              <div className="metric-label"><span>MALICIOUS</span><AlertTriangle size={14} /></div>
              <div className="metric-value">{maliciousCount.toString().padStart(2, '0')}<span className="metric-unit">DETECTIONS</span></div>
            </div>
            <div className="metric-cell warning-metric">
              <div className="metric-label"><span>SUSPICIOUS</span><FileWarning size={14} /></div>
              <div className="metric-value">{suspiciousCount.toString().padStart(2, '0')}<span className="metric-unit">REVIEW</span></div>
            </div>
            <div className="metric-cell refresh-cell">
              <div className="metric-label"><span>LAST SYNCHRONIZED</span><Clock3 size={14} /></div>
              <div className="sync-value">{lastUpdated ? lastUpdated.toLocaleTimeString() : 'CONNECTING'}<span className="sync-pulse" /></div>
            </div>
          </section>}

          {notice && <div className="notice-bar" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss notice">×</button></div>}
          {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>Brain connection unavailable: {error}</span><span className="error-hint">VERIFY API BASE URL / CORS</span></div>}

          <ErrorBoundary key={activeView}>{activeView === 'events' ? <section className="events-panel">
            <div className="panel-header">
              <div className="panel-title"><span className="panel-index">01</span><h2>Event stream</h2><span className="result-count">{filteredEvents.length} RECORDS</span></div>
              <div className="panel-tools">
                <label className="search-control">
                  <Search size={15} />
                  <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search path, hash, host..." aria-label="Search events" />
                  <kbd>/</kbd>
                </label>
                <label className="filter-control"><Filter size={14} /><select value={verdictFilter} onChange={(event) => setVerdictFilter(event.target.value)} aria-label="Filter by verdict"><option value="all">All verdicts</option><option value="malicious">Malicious</option><option value="suspicious">Suspicious</option><option value="new">New</option><option value="unknown">Unknown</option></select><ChevronDown size={13} /></label>
                <button className="icon-button" onClick={() => void loadEvents(true)} title="Refresh events" aria-label="Refresh events"><RefreshCw size={15} className={loading ? 'spin' : ''} /></button>
              </div>
            </div>

            <div className="table-scroll">
              <table className="events-table">
                <thead><tr><th className="col-id">ID</th><th className="col-verdict">SEVERITY</th><th className="col-file">FILE / PATH</th><th className="col-mitre">MITRE ATT&amp;CK</th><th className="col-hash">SHA-256</th><th className="col-user">USER / HOST</th><th className="col-time">OBSERVED</th><th className="col-action"><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {loading ? <tr><td colSpan={8} className="table-message"><LoaderCircle className="spin" size={17} /> Syncing event records</td></tr> : filteredEvents.length === 0 ? <tr><td colSpan={8} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No matching event records'}</td></tr> : filteredEvents.map((event) => (
                    <Fragment key={event.id}>
                      <tr className={`event-row ${expandedEventId === event.id ? 'event-row-expanded' : ''}`} onClick={() => setExpandedEventId(expandedEventId === event.id ? null : event.id)}>
                        <td className="event-id">EV-{event.id.toString().padStart(5, '0')}</td>
                        <td><VerdictBadge verdict={event.verdict} /></td>
                        <td className="file-cell"><button className="event-expand-button" aria-expanded={expandedEventId === event.id} onClick={(clickEvent) => { clickEvent.stopPropagation(); setExpandedEventId(expandedEventId === event.id ? null : event.id) }}><ChevronRight size={13} /><span className="event-file-label"><span className="file-name">{event.filename}</span><span className="file-path" title={event.filepath || 'No filepath stored'}>{event.filepath || 'PATH NOT AVAILABLE'}</span></span></button></td>
                        <td><MitreBadges context={event.mitre_context} compact /></td>
                        <td className="hash-cell" title={event.filehash}>{event.filehash}</td>
                        <td className="user-cell" title={`${event.username} on ${event.device_name}`}>{event.username}<span className="file-path">{event.device_name}</span></td>
                        <td className="time-cell">{formatTime(event.last_seen_at || event.datecreated)}</td>
                        <td className="action-cell">{event.response_status && <ResponseStatus status={event.response_status} />}{(!event.response_status || RETRYABLE_RESPONSES.has(event.response_status)) && <button className="quarantine-button" disabled={!event.filepath || queueingId === event.id} onClick={(clickEvent) => { clickEvent.stopPropagation(); setQuarantineTarget(event) }} title={!event.filepath ? 'No filepath is available for this event' : 'Open quarantine confirmation'}>{queueingId === event.id ? <LoaderCircle size={13} className="spin" /> : <ShieldAlert size={13} />}<span>QUARANTINE</span></button>}</td>
                      </tr>
                      {expandedEventId === event.id && <tr className="details-row" key={`${event.id}-details`}><td colSpan={8}><EventDetails event={event} token={token} onEnrich={() => void enrichMitre(event)} enriching={enrichingId === event.id} /></td></tr>}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <footer className="table-footer"><div><span className="footer-live-dot" /> LIVE POLL <span className="footer-separator">/</span> 10 SEC</div><div>SHOWING {filteredEvents.length} OF {events.length} EVENTS <span className="footer-separator">/</span> <span className="footer-lock"><ShieldCheck size={12} /> COMMANDS REQUIRE ANALYST ACTION</span></div></footer>
          </section> : activeView === 'processes' ? <ProcessesPanel token={token} selectedGuid={selectedProcess} onSelect={setSelectedProcess} /> : activeView === 'timeline' ? <TimelinePanel token={token} onOpenProcess={(guid) => { setSelectedProcess(guid); setActiveView('processes') }} /> : activeView === 'endpoints' ? <EndpointsPanel token={token} /> : activeView === 'quarantine' ? <QuarantineVaultPanel token={token} /> : activeView === 'rules' ? <RulesPanel token={token} /> : activeView === 'siem' ? <SIEMPanel token={token} /> : <ResponseHistoryPanel token={token} />}</ErrorBoundary>
          <footer className="page-footer"><span>VECTORONE SECURITY PLATFORM</span><span>{error ? 'BRAIN UNREACHABLE' : 'BRAIN CONNECTED'}</span></footer>
        </div>
      </main>
      {quarantineTarget && <QuarantineModal event={quarantineTarget} busy={queueingId === quarantineTarget.id} onCancel={() => setQuarantineTarget(null)} onConfirm={() => void queueQuarantine(quarantineTarget)} />}
    </div>
  )
}

const MONITOR_LABELS: Record<string, string> = { etw: 'Real time', polling: 'Polling', unavailable: 'Unavailable' }
const NETWORK_LABELS: Record<AgentRecord['isolation_status'], string> = { normal: 'Normal', pending_isolation: 'Isolating', isolated: 'Isolated', pending_release: 'Releasing' }

function EndpointsPanel({ token }: { token: string }) {
  const [agents, setAgents] = useState<AgentRecord[]>([])
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [target, setTarget] = useState<AgentRecord | null>(null)
  const [busy, setBusy] = useState(false)

  async function changeIsolation(agent: AgentRecord, action: 'isolate' | 'release') {
    setBusy(true)
    try {
      await apiJson(token, `/api/agents/${encodeURIComponent(agent.agent_id)}/${action}`, {})
      setNotice(`${action === 'isolate' ? 'Isolation' : 'Release'} request queued for ${agent.hostname}. Response history shows the outcome.`)
      await loadAgents()
    } catch (actionError) {
      setNotice(actionError instanceof Error ? actionError.message : 'Unable to queue the request')
    } finally {
      setBusy(false)
      setTarget(null)
    }
  }

  const loadAgents = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/agents`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      setAgents((await response.json()) as AgentRecord[])
      setError('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load agent fleet')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void loadAgents(), 0)
    const poll = window.setInterval(() => void loadAgents(), 10_000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(poll)
    }
  }, [loadAgents])

  const filteredAgents = agents.filter((agent) =>
    `${agent.hostname} ${agent.ip_address} ${agent.os_version} ${agent.agent_id}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  )
  const activeCount = agents.filter((agent) => agent.status === 'online').length
  const offlineCount = agents.length - activeCount

  return <>
    <section className="metric-strip fleet-metrics" aria-label="Endpoint fleet summary">
      <div className="metric-cell"><div className="metric-label"><span>TOTAL ENDPOINTS</span><HardDrive size={14} /></div><div className="metric-value">{agents.length.toString().padStart(2, '0')}<span className="metric-unit">REGISTERED</span></div></div>
      <div className="metric-cell fleet-online-metric"><div className="metric-label"><span>ACTIVE AGENTS</span><Check size={14} /></div><div className="metric-value">{activeCount.toString().padStart(2, '0')}<span className="metric-unit">ONLINE</span></div></div>
      <div className="metric-cell alert-metric"><div className="metric-label"><span>OFFLINE FLEET COUNT</span><AlertTriangle size={14} /></div><div className="metric-value">{offlineCount.toString().padStart(2, '0')}<span className="metric-unit">OFFLINE</span></div></div>
    </section>
    {notice && <div className="notice-bar" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss notice">×</button></div>}
    {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>Agent fleet unavailable: {error}</span></div>}
    <section className="events-panel">
      <div className="panel-header">
        <div className="panel-title"><span className="panel-index">03</span><h2>Agent fleet</h2><span className="result-count">{filteredAgents.length} NODES</span></div>
        <div className="panel-tools">
          <label className="search-control"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search host, IP, OS..." aria-label="Search agents" /><kbd>/</kbd></label>
          <button className="icon-button" onClick={() => void loadAgents()} title="Refresh agent fleet" aria-label="Refresh agent fleet"><RefreshCw size={15} /></button>
        </div>
      </div>
      <div className="table-scroll">
        <table className="fleet-table">
          <thead><tr><th>HOSTNAME</th><th>IP ADDRESS</th><th>OPERATING SYSTEM</th><th>STATUS</th><th>PROCESS MONITOR</th><th>LAST SEEN</th><th>NETWORK</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {loading ? <tr><td colSpan={8} className="table-message"><LoaderCircle className="spin" size={17} /> Loading agent fleet</td></tr> : filteredAgents.length === 0 ? <tr><td colSpan={8} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No registered agents match this search'}</td></tr> : filteredAgents.map((agent) => (
              <tr key={agent.agent_id}>
                <td className="fleet-hostname" title={agent.agent_id}>{agent.hostname}</td>
                <td className="fleet-mono">{agent.ip_address || 'Not reported'}</td>
                <td className="fleet-os" title={agent.os_version}>{agent.os_version || 'Not reported'}</td>
                <td><span className={`agent-status agent-status-${agent.status}`}>{agent.status}</span></td>
                <td className="fleet-mono">{MONITOR_LABELS[agent.process_monitoring || ''] || 'Not reported'}</td>
                <td className="fleet-mono">{formatTime(agent.last_seen)}</td>
                <td><span className={`network-status network-status-${agent.isolation_status}`}>{NETWORK_LABELS[agent.isolation_status]}</span></td>
                <td className="action-cell">{agent.isolation_status === 'isolated'
                  ? <button className="quarantine-restore-button" disabled={busy} onClick={() => void changeIsolation(agent, 'release')}>RELEASE</button>
                  : <button className="quarantine-purge-button" disabled={busy || agent.isolation_status !== 'normal' || agent.elevated === false} title={agent.elevated === false ? 'Run the Agent as administrator (or root) to enable isolation' : 'Block all network traffic except to the Brain'} onClick={() => setTarget(agent)}>ISOLATE</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <footer className="table-footer"><div><span className="footer-live-dot" /> AUTO-REFRESH <span className="footer-separator">/</span> 10 SEC</div><div>SHOWING {filteredAgents.length} OF {agents.length} ENDPOINTS <span className="footer-separator">/</span> OFFLINE AFTER 180 SEC</div></footer>
    </section>
    {target && <ConfirmModal kicker="LIVE RESPONSE" title="Isolate host" confirmLabel="ISOLATE HOST" busy={busy} onCancel={() => setTarget(null)} onConfirm={() => void changeIsolation(target, 'isolate')}>
      <p>This blocks all network traffic on the endpoint except its connection to the Brain. People using it lose internet, file shares, and remote sessions until you release it.</p>
      <div className="modal-target"><span>ENDPOINT</span><strong>{target.hostname}</strong><code>{target.ip_address || target.agent_id}</code></div>
      {target.status === 'offline' && <p className="modal-note">This endpoint is offline. The request will wait until it reconnects.</p>}
    </ConfirmModal>}
  </>
}

function SIEMPanel({ token }: { token: string }) {
  const [status, setStatus] = useState<SIEMStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const loadStatus = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/siem/status`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      setStatus((await response.json()) as SIEMStatus)
      setError('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load SIEM status')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void loadStatus(), 0)
    const poll = window.setInterval(() => void loadStatus(), 10_000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(poll)
    }
  }, [loadStatus])

  async function sendTestEvent() {
    setTesting(true)
    setNotice('')
    try {
      const response = await apiFetch(`/api/siem/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Brain returned HTTP ${response.status}`)
      if (result.ok) {
        setNotice(`Test event delivered (${result.status_code || 'syslog'} · ${result.latency_ms} ms).`)
      } else {
        setNotice(`Test event failed${result.status_code ? ` (HTTP ${result.status_code})` : ''}: ${result.error || 'Unknown SIEM error'}`)
      }
      await loadStatus()
    } catch (testError) {
      setNotice(testError instanceof Error ? testError.message : 'Unable to send SIEM test event')
    } finally {
      setTesting(false)
    }
  }

  const sinkLabel = status?.type === 'splunk_hec'
    ? 'Splunk HEC'
    : status?.type === 'syslog'
      ? 'Syslog'
      : 'HTTP / JSON Webhook'

  return <>
    {notice && <div className="notice-bar" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss SIEM notification">×</button></div>}
    {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>SIEM status unavailable: {error}</span></div>}
    <section className="events-panel siem-panel">
      <div className="panel-header">
        <div className="panel-title"><span className="panel-index">06</span><h2>SIEM forwarder</h2><span className="result-count">{status ? status.queue_depth + ' QUEUED' : 'STATUS UNKNOWN'}</span></div>
        <button className="icon-button" onClick={() => void loadStatus()} title="Refresh SIEM status" aria-label="Refresh SIEM status"><RefreshCw size={15} /></button>
      </div>
      {loading && !status
        ? <div className="siem-loading"><LoaderCircle size={16} className="spin" /> Loading forwarder status</div>
        : status && <>
          <div className="siem-status-overview">
            <div className={`siem-status-card siem-status-${status.status}`}>
              <span>FORWARDER</span>
              <strong>{status.status.toUpperCase()}</strong>
              <small>{sinkLabel}</small>
            </div>
            <div className="siem-config-card">
              <span>TARGET</span>
              <strong title={status.endpoint_url || 'No endpoint configured'}>{status.endpoint_url || 'Not configured'}</strong>
              <small>{status.enabled ? 'Enabled' : 'Disabled'} · TLS verification {status.verify_tls ? 'on' : 'off'}</small>
            </div>
            {status.type === 'splunk_hec' && <div className="siem-config-card">
              <span>SPLUNK INDEX</span>
              <strong>{status.index}</strong>
              <small>Auth token {status.auth_token_masked ? 'configured and masked' : 'not configured'}</small>
            </div>}
          </div>
          {(status.configuration_error || status.last_error) && <div className="siem-error-detail"><AlertTriangle size={13} /><span>{status.configuration_error || status.last_error}</span></div>}
          <div className="siem-metrics">
            <div><span>QUEUED</span><strong>{status.total_queued}</strong></div>
            <div><span>SENT</span><strong>{status.total_sent}</strong></div>
            <div><span>FAILED</span><strong>{status.total_failed}</strong></div>
            <div><span>LAST SENT</span><strong>{status.last_sent_at ? new Date(status.last_sent_at).toLocaleString() : 'Never'}</strong></div>
          </div>
        </>}
      <div className="siem-actions">
        <div><strong>Send a synthetic ECS event</strong><small>Checks sink configuration and delivery without waiting for endpoint telemetry.</small></div>
        <button className="siem-test-button" onClick={() => void sendTestEvent()} disabled={testing}>
          {testing ? <LoaderCircle size={13} className="spin" /> : <Radio size={13} />}
          {testing ? 'SENDING TEST' : 'SEND TEST EVENT'}
        </button>
      </div>
      <footer className="table-footer"><div><span className="footer-live-dot" /> ASYNC DELIVERY <span className="footer-separator">/</span> RETRY ENABLED</div><div>METRICS PERSIST IN BRAIN SQLITE</div></footer>
    </section>
  </>
}

function RulesPanel({ token }: { token: string }) {
  const [catalog, setCatalog] = useState<RuleCatalog | null>(null)
  const [loading, setLoading] = useState(true)
  const [reloading, setReloading] = useState(false)
  const [error, setError] = useState('')
  const [selectedRule, setSelectedRule] = useState<RuleDefinition | null>(null)

  const loadRules = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/rules`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      setCatalog((await response.json()) as RuleCatalog)
      setError('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load rules')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const loadTimer = window.setTimeout(() => void loadRules(), 0)
    return () => window.clearTimeout(loadTimer)
  }, [loadRules])

  async function reloadRules() {
    setReloading(true)
    setError('')
    try {
      const response = await apiFetch(`/api/rules/reload`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Brain returned HTTP ${response.status}`)
      setCatalog(result as RuleCatalog)
    } catch (reloadError) {
      setError(reloadError instanceof Error ? reloadError.message : 'Unable to reload rules')
    } finally {
      setReloading(false)
    }
  }

  const rules = catalog?.rules || []
  return <>
    {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>Rule catalog unavailable: {error}</span></div>}
    <section className="events-panel rules-panel">
      <div className="panel-header">
        <div className="panel-title"><span className="panel-index">05</span><h2>Active rule pack</h2><span className="result-count">{rules.length} RULES</span></div>
      </div>
      <div className="rules-summary">
        <span>YARA ENGINE <strong>{catalog?.yara_available ? 'AVAILABLE' : 'UNAVAILABLE'}</strong></span>
        <span>SIGMA ENGINE <strong>{catalog?.sigma_available ? 'AVAILABLE' : 'UNAVAILABLE'}</strong></span>
        <span>PACKS <strong>LOCAL / EXPLAINABLE</strong></span>
      </div>
      <div className="rules-toolbar">
        <p>Inspect rule logic and the evidence it produces on matching telemetry.</p>
        <button className="rules-reload" onClick={() => void reloadRules()} disabled={reloading}>
          {reloading ? <LoaderCircle size={13} className="spin" /> : <RefreshCw size={13} />}
          {reloading ? 'RELOADING' : 'RELOAD RULES'}
        </button>
      </div>
      {loading
        ? <div className="rules-empty"><LoaderCircle size={16} className="spin" /> Loading rule catalog</div>
        : rules.length === 0
          ? <div className="rules-empty">No rules are currently loaded.</div>
          : <div className="rule-catalog">
            {rules.map((rule, index) => (
              <button className="rule-catalog-card" key={`${rule.type}-${rule.name}-${index}`} onClick={() => setSelectedRule(rule)}>
                <span className="rule-card-top">
                  <span className={`rule-type-badge rule-type-${rule.type.toLowerCase()}`}>{rule.type}</span>
                  <span className={`rule-severity rule-severity-${rule.severity.toLowerCase()}`}>{rule.level || rule.severity}</span>
                </span>
                <h3>{rule.title || rule.name}</h3>
                <p>{rule.description || 'No description supplied.'}</p>
                {rule.unsupported_reason && <p className="rule-unsupported">Not active: {rule.unsupported_reason}</p>}
                <span className="rule-source" title={rule.source_file}>{rule.source_file}</span>
                <span className="rule-tag-list">{rule.tags.map((tag) => <span className="rule-tag" key={tag}>{tag}</span>)}</span>
              </button>
            ))}
          </div>}
      <footer className="table-footer"><div><span className="footer-live-dot" /> RULES LOADED AT STARTUP</div><div>YARA PAYLOAD CAP <span className="footer-separator">/</span> 256 KB</div></footer>
    </section>
    {selectedRule && <div className="rule-viewer-backdrop" role="presentation" onClick={() => setSelectedRule(null)}>
      <aside className="rule-viewer" role="dialog" aria-modal="true" aria-labelledby="rule-viewer-title" onClick={(clickEvent) => clickEvent.stopPropagation()}>
        <header>
          <span className={`rule-type-badge rule-type-${selectedRule.type.toLowerCase()}`}>{selectedRule.type}</span>
          <div className="rule-viewer-heading">
            <h2 id="rule-viewer-title">{selectedRule.title || selectedRule.name}</h2>
            <small>{selectedRule.source_file}</small>
          </div>
          <button className="rule-viewer-close" onClick={() => setSelectedRule(null)} aria-label="Close rule definition"><X size={15} /></button>
        </header>
        <pre><code>{selectedRule.raw_content}</code></pre>
      </aside>
    </div>}
  </>
}

function QuarantineVaultPanel({ token }: { token: string }) {
  const [records, setRecords] = useState<QuarantineRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [confirmation, setConfirmation] = useState<{ record: QuarantineRecord; action: 'restore' | 'purge' } | null>(null)
  const [actioning, setActioning] = useState<{ quarantineId: string; action: 'restore' | 'purge' } | null>(null)

  const loadRecords = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/quarantine`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      setRecords((await response.json()) as QuarantineRecord[])
      setError('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load quarantine records')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void loadRecords(), 0)
    const poll = window.setInterval(() => void loadRecords(), 10_000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(poll)
    }
  }, [loadRecords])

  async function submitAction() {
    if (!confirmation) return
    const { record, action } = confirmation
    setActioning({ quarantineId: record.quarantine_id, action })
    setNotice('')
    try {
      const response = await apiFetch(`/api/quarantine/${record.quarantine_id}/${action}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({}),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Brain returned HTTP ${response.status}`)
      setConfirmation(null)
      setNotice(
        action === 'restore'
          ? `Restore request queued for ${record.file_name}.`
          : `Permanent purge request queued for ${record.file_name}.`,
      )
      await loadRecords()
    } catch (actionError) {
      setNotice(actionError instanceof Error ? actionError.message : 'Unable to queue quarantine action')
    } finally {
      setActioning(null)
    }
  }

  return <>
    {notice && <div className="notice-bar" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss notice">×</button></div>}
    {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>Quarantine vault unavailable: {error}</span></div>}
    <section className="events-panel quarantine-panel">
      <div className="panel-header">
        <div className="panel-title"><span className="panel-index">04</span><h2>Quarantined artifacts</h2><span className="result-count">{records.length} RECORDS</span></div>
        <button className="icon-button" onClick={() => void loadRecords()} title="Refresh quarantine records" aria-label="Refresh quarantine records"><RefreshCw size={15} /></button>
      </div>
      <div className="table-scroll">
        <table className="quarantine-table">
          <thead><tr><th>ORIGINAL FILE / PATH</th><th>HOSTNAME</th><th>SHA-256</th><th>ISOLATED AT</th><th>STATUS</th><th>ACTIONS</th></tr></thead>
          <tbody>
            {loading
              ? <tr><td colSpan={6} className="table-message"><LoaderCircle className="spin" size={17} /> Loading quarantine vault</td></tr>
              : records.length === 0
                ? <tr><td colSpan={6} className="table-message"><Archive size={17} /> No quarantine records</td></tr>
                : records.map((record) => (
                  <Fragment key={record.quarantine_id}>
                    <tr>
                      <td className="quarantine-file-cell">
                        <button className="quarantine-audit-toggle" onClick={() => setExpandedId(expandedId === record.quarantine_id ? null : record.quarantine_id)} aria-expanded={expandedId === record.quarantine_id}>
                          <ChevronRight size={13} />
                          <span><strong>{record.file_name}</strong><small title={record.original_path}>{record.original_path}</small></span>
                        </button>
                      </td>
                      <td className="fleet-hostname">{record.hostname || record.agent_id || 'Unknown'}</td>
                      <td className="hash-cell" title={record.sha256}>{record.sha256 || 'Not reported'}</td>
                      <td className="time-cell">{formatTime(record.isolated_at) || 'Awaiting isolation'}</td>
                      <td><QuarantineStatus status={record.status} /></td>
                      <td className="quarantine-actions">
                        {record.status === 'isolated'
                          ? <>
                            <button className="quarantine-restore-button" disabled={actioning?.quarantineId === record.quarantine_id} onClick={() => setConfirmation({ record, action: 'restore' })}><RotateCcw size={12} /> RESTORE</button>
                            <button className="quarantine-purge-button" disabled={actioning?.quarantineId === record.quarantine_id} onClick={() => setConfirmation({ record, action: 'purge' })}><Trash2 size={12} /> PURGE</button>
                          </>
                          : <span className="quarantine-no-action">NO ACTION</span>}
                      </td>
                    </tr>
                    {expandedId === record.quarantine_id && <tr className="quarantine-audit-row"><td colSpan={6}>
                      <div className="quarantine-audit">
                        <h3>Audit history <span>{record.audit_history.length} ENTRIES</span></h3>
                        {record.audit_history.length
                          ? <ol>{record.audit_history.map((entry) => (
                            <li key={entry.id}>
                              <span className="audit-marker" />
                              <div><strong>{entry.action.replace(/_/g, ' ')}</strong><small>{entry.actor} · {formatTime(entry.timestamp)}</small>
                                {entry.details && <code>{JSON.stringify(entry.details)}</code>}
                              </div>
                            </li>
                          ))}</ol>
                          : <p>No audit entries recorded.</p>}
                      </div>
                    </td></tr>}
                  </Fragment>
                ))}
          </tbody>
        </table>
      </div>
      <footer className="table-footer"><div><span className="footer-live-dot" /> AUTO-REFRESH <span className="footer-separator">/</span> 10 SEC</div><div>ISOLATED FILES ARE ENCRYPTED AT REST <span className="footer-separator">/</span> ANALYST ACTION REQUIRED</div></footer>
    </section>
    {confirmation && <QuarantineActionModal
      record={confirmation.record}
      action={confirmation.action}
      busy={actioning?.quarantineId === confirmation.record.quarantine_id}
      onCancel={() => setConfirmation(null)}
      onConfirm={() => void submitAction()}
    />}
  </>
}

function QuarantineStatus({ status }: { status: string }) {
  return <span className={`quarantine-status quarantine-status-${status}`}>
    {status.replace(/_/g, ' ')}
  </span>
}

function QuarantineActionModal({
  record,
  action,
  busy,
  onCancel,
  onConfirm,
}: {
  record: QuarantineRecord
  action: 'restore' | 'purge'
  busy: boolean
  onCancel: () => void
  onConfirm: () => void
}) {
  const restoring = action === 'restore'
  useEscape(onCancel, busy)
  return <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onCancel() }}>
    <section className="quarantine-modal" role="dialog" aria-modal="true" aria-labelledby="quarantine-action-title">
      <header className="modal-header">
        <span className={`modal-icon ${restoring ? 'quarantine-restore-icon' : 'quarantine-purge-icon'}`}>{restoring ? <RotateCcw size={17} /> : <Trash2 size={17} />}</span>
        <div><span className="modal-kicker">QUARANTINE VAULT</span><h2 id="quarantine-action-title">{restoring ? 'Restore file' : 'Purge permanently'}</h2></div>
        <button className="modal-close" onClick={onCancel} disabled={busy} aria-label="Close dialog"><X size={17} /></button>
      </header>
      <div className="modal-content">
        <p>{restoring
          ? 'The encrypted artifact will be decrypted and written back to its original path. This restores the binary to the endpoint filesystem.'
          : 'This permanently deletes the encrypted artifact and its metadata from the endpoint vault. This action cannot be undone.'}</p>
        <div className="modal-target"><span>FILE</span><strong>{record.file_name}</strong><code>{record.original_path}</code></div>
      </div>
      <footer className="modal-actions">
        <button className="modal-cancel" onClick={onCancel} disabled={busy}>CANCEL</button>
        <button className={restoring ? 'quarantine-confirm-restore' : 'quarantine-confirm-purge'} onClick={onConfirm} disabled={busy}>
          {busy ? <LoaderCircle size={14} className="spin" /> : restoring ? <RotateCcw size={14} /> : <Trash2 size={14} />}
          <span>{busy ? 'QUEUEING' : restoring ? 'QUEUE RESTORE' : 'QUEUE PURGE'}</span>
        </button>
      </footer>
    </section>
  </div>
}

function ResponseHistoryPanel({ token }: { token: string }) {
  const [records, setRecords] = useState<ResponseRecord[]>([])
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [verdictFilter, setVerdictFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadHistory = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/commands/history`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Brain returned HTTP ${response.status}`)
      setRecords((await response.json()) as ResponseRecord[])
      setError('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Unable to load response history')
    } finally {
      setLoading(false)
    }
  }, [token])

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void loadHistory(), 0)
    const poll = window.setInterval(() => void loadHistory(), 10_000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(poll)
    }
  }, [loadHistory])

  const filteredRecords = records.filter((record) => {
    const matchesStatus = statusFilter === 'all' || responseOutcome(record.status) === statusFilter
    const matchesVerdict = verdictFilter === 'all' || record.verdict.toLowerCase() === verdictFilter
    const searchable = `${record.filename || ''} ${record.filepath} ${record.filehash || ''} ${record.hostname} ${record.requested_by_name || ''} ${record.requested_by_email || ''}`.toLowerCase()
    return matchesStatus && matchesVerdict && searchable.includes(query.toLowerCase())
  })
  const completedCount = records.filter((record) => responseOutcome(record.status) === 'completed').length
  const pendingCount = records.filter((record) => record.status === 'pending').length
  const threatCount = records.filter((record) => record.verdict.toLowerCase() === 'malicious').length

  return (
    <>
      <section className="metric-strip history-metrics" aria-label="Response summary">
        <div className="metric-cell"><div className="metric-label"><span>RESPONSE ACTIONS</span><History size={14} /></div><div className="metric-value">{records.length.toString().padStart(2, '0')}<span className="metric-unit">TOTAL</span></div></div>
        <div className="metric-cell alert-metric"><div className="metric-label"><span>THREAT FILES</span><ShieldAlert size={14} /></div><div className="metric-value">{threatCount.toString().padStart(2, '0')}<span className="metric-unit">MALICIOUS</span></div></div>
        <div className="metric-cell warning-metric"><div className="metric-label"><span>AWAITING AGENT</span><Clock3 size={14} /></div><div className="metric-value">{pendingCount.toString().padStart(2, '0')}<span className="metric-unit">QUEUED</span></div></div>
        <div className="metric-cell completed-metric"><div className="metric-label"><span>EXECUTED</span><Check size={14} /></div><div className="metric-value">{completedCount.toString().padStart(2, '0')}<span className="metric-unit">COMPLETED</span></div></div>
      </section>

      {error && <div className="error-bar" role="alert"><AlertTriangle size={15} /><span>Response history unavailable: {error}</span></div>}

      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title"><span className="panel-index">02</span><h2>Response audit trail</h2><span className="result-count">{filteredRecords.length} RECORDS</span></div>
          <div className="panel-tools">
            <label className="search-control"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search target, hash, analyst..." aria-label="Search response history" /><kbd>/</kbd></label>
            <label className="filter-control"><Filter size={14} /><select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} aria-label="Filter response status"><option value="all">All statuses</option><option value="pending">Queued</option><option value="completed">Completed</option><option value="failed">Failed</option></select><ChevronDown size={13} /></label>
            <label className="filter-control"><ShieldAlert size={14} /><select value={verdictFilter} onChange={(event) => setVerdictFilter(event.target.value)} aria-label="Filter threat verdict"><option value="all">All verdicts</option><option value="malicious">Malicious</option><option value="suspicious">Suspicious</option><option value="new">New</option><option value="unknown">Unknown</option></select><ChevronDown size={13} /></label>
            <button className="icon-button" onClick={() => void loadHistory()} title="Refresh response history" aria-label="Refresh response history"><RefreshCw size={15} /></button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="history-table">
            <thead><tr><th>COMMAND</th><th>OUTCOME</th><th>THREAT</th><th>FILE / TARGET</th><th>SHA-256</th><th>REQUESTED BY</th><th>QUEUED AT</th></tr></thead>
            <tbody>
              {loading ? <tr><td colSpan={7} className="table-message"><LoaderCircle className="spin" size={17} /> Loading response actions</td></tr> : filteredRecords.length === 0 ? <tr><td colSpan={7} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No response actions match these filters'}</td></tr> : filteredRecords.map((record) => (
                <tr key={record.id}>
                  <td className="event-id">RC-{record.id.toString().padStart(5, '0')}<span className="file-path">{record.action.replace(/_/g, ' ')}</span></td>
                  <td title={record.details || ''}><ResponseStatus status={record.status} /></td>
                  <td><VerdictBadge verdict={record.verdict} /></td>
                  <td className="file-cell"><span className="file-name">{record.filename || record.filepath}</span><span className="file-path" title={record.details || record.filepath}>{record.status === 'failed' && record.details ? record.details : record.filename ? record.filepath : record.hostname}</span></td>
                  <td className="hash-cell" title={record.filehash || ''}>{record.filehash || 'N/A'}</td>
                  <td className="user-cell">{record.requested_by_name || record.requested_by_email || 'Legacy command'}</td>
                  <td className="time-cell">{formatTime(record.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <footer className="table-footer"><div><span className="footer-live-dot" /> AUTO-REFRESH <span className="footer-separator">/</span> 10 SEC</div><div>SHOWING {filteredRecords.length} OF {records.length} ACTIONS <span className="footer-separator">/</span> ANALYST RESPONSE AUDIT</div></footer>
      </section>
    </>
  )
}

function EventDetails({ event, token, onEnrich, enriching }: { event: EventRecord; token: string; onEnrich: () => void; enriching: boolean }) {
  const [ecsPayload, setEcsPayload] = useState<Record<string, unknown> | null>(null)
  const [showEcs, setShowEcs] = useState(false)
  const [ecsLoading, setEcsLoading] = useState(false)
  const [ecsError, setEcsError] = useState('')
  const [copied, setCopied] = useState(false)

  async function toggleEcsPayload() {
    if (showEcs) {
      setShowEcs(false)
      return
    }
    if (ecsPayload) {
      setShowEcs(true)
      return
    }
    setEcsLoading(true)
    setEcsError('')
    try {
      const response = await apiFetch(`/api/detections/${event.id}/ecs`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      const body = await response.json()
      if (!response.ok) throw new Error(body.detail || `Brain returned HTTP ${response.status}`)
      setEcsPayload(body as Record<string, unknown>)
      setShowEcs(true)
    } catch (loadError) {
      setEcsError(loadError instanceof Error ? loadError.message : 'Unable to load ECS payload')
    } finally {
      setEcsLoading(false)
    }
  }

  async function copyEcsPayload() {
    if (!ecsPayload) return
    try {
      await navigator.clipboard.writeText(JSON.stringify(ecsPayload, null, 2))
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setEcsError('Clipboard access is unavailable in this browser context.')
    }
  }

  return <div className="event-details" onClick={(clickEvent) => clickEvent.stopPropagation()}>
    <section className="detail-section endpoint-section">
      <div className="detail-section-heading"><UserRound size={14} /><h3>Endpoint and file</h3><span>OBSERVED ENTITY</span></div>
      <dl className="detail-grid">
        <DetailField label="DEVICE NAME" value={event.device_name || 'Not reported'} />
        <DetailField label="USER" value={event.username || 'Not reported'} />
        <DetailField label="FILE TYPE" value={event.filetype || 'Unknown'} />
        <DetailField label="OBSERVED AT" value={`${formatTime(event.observed_at || event.datecreated) || 'Unknown'}${event.occurrences > 1 ? ` (seen ${event.occurrences} times)` : ''}`} />
        <div className="detail-field detail-field-wide">
          <dt>MITRE ATT&amp;CK</dt>
          <dd className="mitre-detail">
            <div className="mitre-detail-heading">
              <span className={`mitre-source mitre-source-${event.mitre_context.source}`}>
                {event.mitre_context.source === 'virustotal_sandbox' ? 'VT Sandbox Behavior' : 'Local Heuristic'}
              </span>
              <button className="mitre-enrich-button" onClick={onEnrich} disabled={enriching}>
                {enriching ? <LoaderCircle size={12} className="spin" /> : <RefreshCw size={12} />}
                {enriching ? 'ENRICHING' : 'ENRICH MITRE'}
              </button>
            </div>
            <MitreBadges context={event.mitre_context} />
          </dd>
        </div>
        <DetailField label="FILE PATH" value={event.filepath || 'Not available'} mono wide />
        <DetailField label="SHA-256" value={event.filehash || 'Not available'} mono wide />
      </dl>
    </section>
    {event.rule_matches?.length > 0 && <section className="detail-section rule-match-section">
      <div className="detail-section-heading"><FileCode2 size={14} /><h3>Detection rules matched</h3><span>{event.rule_matches.length} RULES</span></div>
      <RuleMatchList matches={event.rule_matches} />
    </section>}
    <section className="detail-section ecs-section">
      <div className="detail-section-heading"><Radio size={14} /><h3>SIEM / ECS document</h3><span>ELASTIC COMMON SCHEMA 8.11.0</span></div>
      <div className="ecs-toolbar">
        <button className="ecs-toggle" onClick={() => void toggleEcsPayload()} disabled={ecsLoading}>
          {ecsLoading ? <LoaderCircle size={12} className="spin" /> : <Radio size={12} />}
          {ecsLoading ? 'LOADING ECS' : showEcs ? 'HIDE ECS JSON' : 'VIEW SIEM PAYLOAD'}
        </button>
        {showEcs && <button className="ecs-copy" onClick={() => void copyEcsPayload()}><Copy size={12} />{copied ? 'COPIED' : 'COPY JSON'}</button>}
      </div>
      {ecsError && <p className="ecs-error" role="alert">{ecsError}</p>}
      {showEcs && ecsPayload && <pre className="ecs-document"><code>{JSON.stringify(ecsPayload, null, 2)}</code></pre>}
    </section>
    <section className="detail-section cti-section">
      <div className="detail-section-heading"><ShieldCheck size={14} /><h3>Threat intelligence</h3><span>STORED PROVIDER CHECKS</span></div>
      <div className="provider-grid">
        <ProviderCheck name="VIRUSTOTAL" serializedResult={event.virustotal_result} />
        <ProviderCheck name="ABUSE.CH / MALWAREBAZAAR" serializedResult={event.abuse_ch_result} />
      </div>
    </section>
  </div>
}

function DetailField({ label, value, mono = false, wide = false }: { label: string; value: string; mono?: boolean; wide?: boolean }) {
  return <div className={`detail-field ${wide ? 'detail-field-wide' : ''}`}><dt>{label}</dt><dd className={mono ? 'detail-mono' : ''} title={value}>{value}</dd></div>
}

function ProviderCheck({ name, serializedResult }: { name: string; serializedResult: string | null }) {
  let result: Record<string, unknown> | null = null
  try {
    result = serializedResult ? JSON.parse(serializedResult) as Record<string, unknown> : null
  } catch {
    result = null
  }

  const available = result?.available === true
  const malicious = Number(result?.malicious || 0) > 0 || result?.malicious === true
  const suspicious = Number(result?.suspicious || 0) > 0
  const stats = result?.stats && typeof result.stats === 'object' ? result.stats as Record<string, unknown> : null
  const results = Array.isArray(result?.results) ? result.results : []
  const error = typeof result?.error === 'string' ? result.error : ''
  const state = !result ? 'NO SNAPSHOT' : !available ? 'UNAVAILABLE' : malicious ? 'MALICIOUS' : suspicious ? 'SUSPICIOUS' : 'NO DETECTION'

  return <article className="provider-card">
    <div className="provider-card-heading"><span>{name}</span><span className={`provider-state ${malicious ? 'provider-state-bad' : suspicious ? 'provider-state-warn' : available ? 'provider-state-clear' : ''}`}>{state}</span></div>
    {!result ? <p className="provider-note">No stored result for this event.</p> : <>
      {stats && <div className="provider-stats">{Object.entries(stats).map(([key, value]) => <div key={key}><span>{key.toUpperCase()}</span><strong>{String(value)}</strong></div>)}</div>}
      {name.startsWith('ABUSE') && <>
        <p className="provider-note">{results.length} matching sample{results.length === 1 ? '' : 's'} in stored provider response.</p>
        {results.slice(0, 2).map((item, index) => {
          const sample = item && typeof item === 'object' ? item as Record<string, unknown> : {}
          return <div className="abuse-sample" key={String(sample.sha256_hash || index)}><strong>{String(sample.signature || sample.file_name || 'MalwareBazaar match')}</strong><span>{String(sample.first_seen || sample.file_type || sample.sha256_hash || '')}</span></div>
        })}
      </>}
      {error && <p className="provider-note provider-error">{error}</p>}
      {!available && !error && <p className="provider-note">Provider lookup was unavailable when this event was analyzed.</p>}
    </>}
  </article>
}

function QuarantineModal({ event, busy, onCancel, onConfirm }: { event: EventRecord; busy: boolean; onCancel: () => void; onConfirm: () => void }) {
  useEscape(onCancel, busy)

  return <div className="modal-backdrop" onMouseDown={(mouseEvent) => { if (mouseEvent.target === mouseEvent.currentTarget && !busy) onCancel() }}>
    <section className="quarantine-modal" role="dialog" aria-modal="true" aria-labelledby="quarantine-title" aria-describedby="quarantine-description">
      <header className="modal-header"><span className="modal-icon"><ShieldAlert size={17} /></span><div><span className="modal-kicker">ANALYST RESPONSE</span><h2 id="quarantine-title">Quarantine file</h2></div><button className="modal-close" onClick={onCancel} disabled={busy} aria-label="Close dialog"><X size={17} /></button></header>
      <div className="modal-content">
        <p id="quarantine-description">This queues a quarantine action for the endpoint Agent. The file will be removed from its current location when the Agent processes the command.</p>
        <div className="modal-target"><span>TARGET FILE</span><strong>{event.filename}</strong><code>{event.filepath}</code></div>
        <div className="modal-context"><span><b>VERDICT</b><VerdictBadge verdict={event.verdict} /></span><span><b>DEVICE</b>{event.device_name || 'Unknown device'}</span><span><b>USER</b>{event.username || 'Unknown user'}</span></div>
      </div>
      <footer className="modal-actions"><button className="modal-cancel" onClick={onCancel} disabled={busy}>CANCEL</button><button className="modal-confirm" onClick={onConfirm} disabled={busy}>{busy ? <LoaderCircle size={14} className="spin" /> : <ShieldAlert size={14} />}<span>{busy ? 'QUEUEING' : 'QUEUE QUARANTINE'}</span></button></footer>
    </section>
  </div>
}

function LoginPage({ onSignIn }: { onSignIn: (email: string, password: string) => Promise<void> }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      await onSignIn(email, password)
    } catch (signInError) {
      setError(signInError instanceof Error ? signInError.message : 'Unable to sign in')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="login-screen">
      <section className="login-identity">
        <div className="login-brand"><span className="login-brand-mark"><ShieldAlert size={20} /></span><span>VECTOR<span>ONE</span></span></div>
        <div className="identity-content">
          <div className="eyebrow"><span className="eyebrow-line" /> SECURITY OPERATIONS PLATFORM</div>
          <h1>Endpoint visibility.<br /><span>Analyst-controlled response.</span></h1>
          <div className="identity-rule" />
          <div className="identity-metadata"><div><span>CONTROL PLANE</span><strong>VECTORONE BRAIN</strong></div><div><span>ACCESS SCOPE</span><strong>AUTHORIZED ANALYSTS</strong></div></div>
        </div>
        <div className="login-footnote"><span>VECTORONE SECURITY PLATFORM</span><span>INTERNAL OPERATIONS</span></div>
      </section>
      <section className="login-form-side">
        <div className="login-form-wrap">
          <div className="login-kicker"><LockKeyhole size={14} /> SECURE ANALYST ACCESS</div>
          <h2>Sign in</h2>
          <p className="login-intro">Use your provisioned analyst account to access endpoint telemetry.</p>
          <form onSubmit={(event) => void handleSubmit(event)}>
            <label className="login-label" htmlFor="analyst-email">WORK EMAIL</label>
            <div className="login-input-wrap"><Mail size={15} /><input id="analyst-email" type="email" autoComplete="username" required value={email} onChange={(event) => setEmail(event.target.value)} placeholder="analyst@company.com" /></div>
            <label className="login-label password-label" htmlFor="analyst-password">PASSWORD</label>
            <div className="login-input-wrap"><LockKeyhole size={15} /><input id="analyst-password" type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Enter your password" /></div>
            {error && <div className="login-error" role="alert"><AlertTriangle size={14} />{error}</div>}
            <button className="login-submit" type="submit" disabled={submitting}>{submitting ? <LoaderCircle className="spin" size={15} /> : <LockKeyhole size={15} />}<span>{submitting ? 'AUTHENTICATING' : 'AUTHENTICATE'}</span></button>
          </form>
          <div className="login-policy"><ShieldCheck size={14} /><span>Account access is provisioned by your VectorOne administrator.</span></div>
        </div>
        <div className="login-side-footer"><span>VECTORONE CONSOLE</span><span>VERSION 1.2.0</span></div>
      </section>
    </main>
  )
}

const RESPONSE_LABELS: Record<string, string> = {
  completed: 'REMOVED',
  isolated: 'ISOLATED',
  restored: 'RESTORED',
  purged: 'PURGED',
  killed: 'KILLED',
  already_exited: 'ALREADY EXITED',
  host_isolated: 'HOST ISOLATED',
  host_released: 'HOST RELEASED',
}

// After these, the file is back on disk or was never moved, so it can be quarantined again.
const RETRYABLE_RESPONSES = new Set(['restored', 'failed'])

function responseOutcome(status: string): 'completed' | 'failed' | 'pending' {
  return status in RESPONSE_LABELS ? 'completed' : status === 'failed' ? 'failed' : 'pending'
}

function ResponseStatus({ status }: { status: string }) {
  const label = RESPONSE_LABELS[status] || (status === 'failed' ? 'FAILED' : 'QUEUED')
  const outcome = responseOutcome(status)
  const failed = outcome === 'failed'
  const completed = outcome === 'completed'
  return <span className={`response-status ${failed ? 'response-failed' : completed ? 'response-completed' : 'response-pending'}`}>
    {failed ? <AlertTriangle size={12} /> : completed ? <Check size={12} /> : <Clock3 size={12} />}
    {label}
  </span>
}

export default App
