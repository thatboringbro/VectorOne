import { Fragment, useCallback, useEffect, useState } from 'react'
import {
  Activity,
  Archive,
  AlertTriangle,
  Check,
  ChevronRight,
  Clock3,
  Copy,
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
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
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
import { AntivirusPanel, ProcessesPanel, TimelinePanel } from './investigate'
import { BrandMark, ConfirmModal, ErrorBoundary, MitreBadges, ModalError, NoticeBar, RuleMatchList, ThemeToggle, VerdictBadge, type AgentRecord, type MitreContext, type Notice, type RuleMatch } from './shared'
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
  author?: string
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

  if (checkingSession) {
    return (
      <div className="auth-loading">
        <LoaderCircle className="spin" size={20} />
        <span>{brainUnreachable ? 'Waiting for VectorOne Brain…' : 'Verifying session…'}</span>
      </div>
    )
  }
  if (!analyst || !token) return <LoginPage onSignIn={signIn} />
  return <Dashboard token={token} analyst={analyst} onSignOut={() => void signOut()} />
}

const VIEWS = {
  events: { icon: Activity, group: 'Monitor', title: 'Detection events', subtitle: 'File activity observed by registered endpoint agents' },
  processes: { icon: Cpu, group: 'Monitor', title: 'Processes', subtitle: 'Inspect running programs, parent trees, and command lines' },
  antivirus: { icon: ShieldCheck, group: 'Monitor', title: 'Antivirus alerts', subtitle: 'Threats found by Microsoft Defender on Windows endpoints, and what it did about them' },
  timeline: { icon: ListTree, group: 'Monitor', title: 'Attack timeline', subtitle: 'File, process, antivirus, and response activity in chronological order' },
  endpoints: { icon: HardDrive, group: 'Manage', title: 'Endpoints', subtitle: 'Connection health and network isolation for registered agents' },
  quarantine: { icon: Archive, group: 'Manage', title: 'Quarantine vault', subtitle: 'Encrypted artifacts and analyst-controlled recovery actions' },
  history: { icon: History, group: 'Manage', title: 'Response history', subtitle: 'Audit log of analyst-issued containment and recovery actions' },
  rules: { icon: FileCode2, group: 'Configure', title: 'Detection rules', subtitle: 'Browse active YARA and Sigma rules and inspect source definitions' },
  siem: { icon: Radio, group: 'Configure', title: 'SIEM & telemetry', subtitle: 'Monitor structured ECS event delivery and forwarder health' },
} as const

type ViewName = keyof typeof VIEWS

const NAV_GROUPS: { label: string; items: ViewName[] }[] = [
  { label: 'Monitor', items: ['events', 'processes', 'antivirus', 'timeline'] },
  { label: 'Manage', items: ['endpoints', 'quarantine', 'history'] },
  { label: 'Configure', items: ['rules', 'siem'] },
]

function Dashboard({ token, analyst, onSignOut }: { token: string; analyst: AnalystProfile; onSignOut: () => void }) {
  const [activeView, setActiveView] = useState<ViewName>('events')
  const [selectedProcess, setSelectedProcess] = useState<string | null>(null)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => localStorage.getItem('vectorone-sidebar') === 'collapsed')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const view = VIEWS[activeView]
  const [events, setEvents] = useState<EventRecord[]>([])
  const [query, setQuery] = useState('')
  const [verdictFilter, setVerdictFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [queueingId, setQueueingId] = useState<number | null>(null)
  const [enrichingId, setEnrichingId] = useState<number | null>(null)
  const [quarantineTarget, setQuarantineTarget] = useState<EventRecord | null>(null)
  const [quarantineError, setQuarantineError] = useState('')
  const [expandedEventId, setExpandedEventId] = useState<number | null>(null)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev
      localStorage.setItem('vectorone-sidebar', next ? 'collapsed' : 'expanded')
      return next
    })
  }

  const navigate = (name: ViewName) => {
    setActiveView(name)
    setNotice(null)
    setMobileMenuOpen(false)
  }

  const loadEvents = useCallback(async (showLoader = false) => {
    if (showLoader) setLoading(true)
    try {
      const response = await apiFetch(`/api/events`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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
      if (document.querySelector('[aria-modal="true"]')) return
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
      setQuarantineError('No file path is stored for this event. New agent telemetry includes the full path.')
      return
    }

    setQueueingId(event.id)
    setNotice(null)
    setQuarantineError('')
    try {
      const response = await apiFetch(`/api/commands/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ filepath: event.filepath, action: 'quarantine', event_id: event.id }),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Server returned HTTP ${response.status}`)
      setNotice({ tone: 'success', text: `Quarantine request #${result.id} queued. The Agent will move the file into its encrypted vault.` })
      setQuarantineTarget(null)
      void loadEvents()
    } catch (queueError) {
      setQuarantineError(queueError instanceof Error ? queueError.message : 'Unable to queue command')
    } finally {
      setQueueingId(null)
    }
  }

  async function enrichMitre(event: EventRecord) {
    setEnrichingId(event.id)
    setNotice(null)
    try {
      const response = await apiFetch(`/api/detections/${event.id}/enrich-mitre`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Server returned HTTP ${response.status}`)
      setEvents((currentEvents) =>
        currentEvents.map((currentEvent) => currentEvent.id === event.id ? result as EventRecord : currentEvent),
      )
      setNotice({ tone: 'success', text: `MITRE context refreshed for event EV-${event.id.toString().padStart(5, '0')}.` })
    } catch (enrichError) {
      setNotice({ tone: 'error', text: enrichError instanceof Error ? enrichError.message : 'Unable to refresh MITRE context' })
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
  const initials = analyst.full_name.split(' ').map((part) => part[0]).filter(Boolean).slice(0, 2).join('').toUpperCase() || 'A'

  return (
    <div className={`console-shell ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
      {mobileMenuOpen && <div className="sidebar-backdrop" onClick={() => setMobileMenuOpen(false)} aria-hidden="true" />}

      <aside className={`sidebar ${mobileMenuOpen ? 'sidebar-open' : ''}`} aria-label="Primary navigation">
        <div className="sidebar-brand">
          <div className="brand-identity">
            <span className="brand-mark"><BrandMark size={20} /></span>
            <span className="brand-name">VectorOne</span>
          </div>
          <button
            className="sidebar-toggle"
            onClick={toggleSidebar}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
          <button className="sidebar-close-mobile" onClick={() => setMobileMenuOpen(false)} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((name) => {
                const item = VIEWS[name]
                const Icon = item.icon
                const active = activeView === name
                return (
                  <button
                    key={name}
                    className={`nav-item ${active ? 'active' : ''}`}
                    onClick={() => navigate(name)}
                    aria-current={active ? 'page' : undefined}
                    title={sidebarCollapsed ? item.title : undefined}
                  >
                    <Icon size={17} strokeWidth={active ? 2 : 1.75} />
                    <span className="nav-item-label">{item.title}</span>
                    {name === 'events' && maliciousCount > 0 && (
                      <span className="nav-badge">{maliciousCount}</span>
                    )}
                  </button>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-org" title={analyst.company_name}>
            <span className={`status-dot ${error ? 'status-dot-danger' : 'status-dot-success'}`} />
            <div className="sidebar-org-text">
              <strong>{analyst.company_name}</strong>
              <small>{error ? 'Brain unreachable' : 'Brain connected'}</small>
            </div>
          </div>
          <div className="sidebar-profile">
            <span className="operator-avatar">{initials}</span>
            <div className="operator-details">
              <strong>{analyst.full_name}</strong>
              <small title={analyst.email}>{analyst.email}</small>
            </div>
            <button className="signout-button" onClick={onSignOut} title="Sign out" aria-label="Sign out">
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <button className="mobile-menu-button" onClick={() => setMobileMenuOpen(true)} aria-label="Open navigation">
              <Menu size={18} />
            </button>
            <div className="breadcrumb">
              <span>{view.group}</span>
              <span className="crumb-sep">/</span>
              <strong>{view.title}</strong>
            </div>
          </div>
          <div className="topbar-right">
            <span className={`connection-pill ${error ? 'connection-pill-error' : 'connection-pill-ok'}`}>
              <span className={`status-dot ${error ? 'status-dot-danger' : 'status-dot-success'}`} />
              <span>{error ? 'Disconnected' : 'Connected'}</span>
            </span>
            <span className="response-pill" title="All containment actions require analyst confirmation">
              <LockKeyhole size={13} />
              <span>Analyst approval on</span>
            </span>
            <ThemeToggle />
          </div>
        </header>

        <div className="page-content">
          <section className="page-heading">
            <div>
              <h1>{view.title}</h1>
              <p className="subtitle">{view.subtitle}</p>
            </div>
          </section>

          {activeView === 'events' && (
            <section className="metric-grid" aria-label="Event summary">
              <div className="metric-card">
                <div className="metric-card-top">
                  <span className="metric-label">Total events</span>
                  <span className="metric-icon"><Activity size={16} /></span>
                </div>
                <div className="metric-value">{events.length}</div>
                <div className="metric-hint">Ingested telemetry records</div>
              </div>
              <div className="metric-card metric-card-danger">
                <div className="metric-card-top">
                  <span className="metric-label">Malicious</span>
                  <span className="metric-icon"><AlertTriangle size={16} /></span>
                </div>
                <div className="metric-value">{maliciousCount}</div>
                <div className="metric-hint">High-confidence detections</div>
              </div>
              <div className="metric-card metric-card-warning">
                <div className="metric-card-top">
                  <span className="metric-label">Suspicious</span>
                  <span className="metric-icon"><FileWarning size={16} /></span>
                </div>
                <div className="metric-value">{suspiciousCount}</div>
                <div className="metric-hint">Pending analyst review</div>
              </div>
              <div className="metric-card metric-card-neutral">
                <div className="metric-card-top">
                  <span className="metric-label">Last synced</span>
                  <span className="metric-icon"><Clock3 size={16} /></span>
                </div>
                <div className="metric-value metric-value-time">{lastUpdated ? lastUpdated.toLocaleTimeString() : 'Connecting…'}</div>
                <div className="metric-hint">Polls every 10 seconds</div>
              </div>
            </section>
          )}

          <NoticeBar notice={notice} onDismiss={() => setNotice(null)} />
          {error && (
            <div className="error-bar" role="alert">
              <AlertTriangle size={16} />
              <span>Brain connection unavailable: {error}</span>
              <span className="error-hint">Check API URL or CORS settings</span>
            </div>
          )}

          <ErrorBoundary key={activeView}>
            {activeView === 'events' ? (
              <section className="events-panel">
                <div className="panel-header">
                  <div className="panel-title">
                    <h2>Event stream</h2>
                    <span className="result-count">{filteredEvents.length}</span>
                  </div>
                  <div className="panel-tools">
                    <label className="search-control">
                      <Search size={15} />
                      <input
                        value={query}
                        onChange={(event) => setQuery(event.target.value)}
                        placeholder="Search path, hash, host, MITRE…"
                        aria-label="Search events"
                      />
                      <kbd>/</kbd>
                    </label>
                    <label className="filter-control">
                      <Filter size={14} />
                      <select value={verdictFilter} onChange={(event) => setVerdictFilter(event.target.value)} aria-label="Filter by verdict">
                        <option value="all">All verdicts</option>
                        <option value="malicious">Malicious</option>
                        <option value="suspicious">Suspicious</option>
                        <option value="new">New</option>
                        <option value="unknown">Unknown</option>
                      </select>
                    </label>
                    <button className="icon-button" onClick={() => void loadEvents(true)} title="Refresh events" aria-label="Refresh events">
                      <RefreshCw size={15} className={loading ? 'spin' : ''} />
                    </button>
                  </div>
                </div>

                <div className="table-scroll">
                  <table className="events-table">
                    <thead>
                      <tr>
                        <th className="col-id">ID</th>
                        <th className="col-verdict">Severity</th>
                        <th className="col-file">File &amp; path</th>
                        <th className="col-mitre">MITRE ATT&amp;CK</th>
                        <th className="col-hash">SHA-256</th>
                        <th className="col-user">User / host</th>
                        <th className="col-time">Observed</th>
                        <th className="col-action"><span className="sr-only">Actions</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {loading ? (
                        <tr><td colSpan={8} className="table-message"><LoaderCircle className="spin" size={17} /> Syncing event records…</td></tr>
                      ) : filteredEvents.length === 0 ? (
                        <tr><td colSpan={8} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No matching event records'}</td></tr>
                      ) : filteredEvents.map((event) => (
                        <Fragment key={event.id}>
                          <tr
                            className={`event-row ${expandedEventId === event.id ? 'event-row-expanded' : ''}`}
                            onClick={() => setExpandedEventId(expandedEventId === event.id ? null : event.id)}
                          >
                            <td className="event-id">EV-{event.id.toString().padStart(5, '0')}</td>
                            <td><VerdictBadge verdict={event.verdict} /></td>
                            <td className="file-cell">
                              <button
                                className="event-expand-button"
                                aria-expanded={expandedEventId === event.id}
                                onClick={(clickEvent) => { clickEvent.stopPropagation(); setExpandedEventId(expandedEventId === event.id ? null : event.id) }}
                              >
                                <ChevronRight size={15} />
                                <span className="event-file-label">
                                  <span className="file-name">{event.filename}</span>
                                  <span className="file-path" title={event.filepath || 'No filepath stored'}>
                                    {event.filepath || 'Path not available'}
                                  </span>
                                </span>
                              </button>
                            </td>
                            <td><MitreBadges context={event.mitre_context} compact /></td>
                            <td className="hash-cell" title={event.filehash}>{event.filehash}</td>
                            <td className="user-cell" title={`${event.username || 'Unknown user'} on ${event.device_name}`}>
                              <span className="user-primary">{event.username || 'Unknown user'}</span>
                              <span className="file-path">{event.device_name}</span>
                            </td>
                            <td className="time-cell">{formatTime(event.last_seen_at || event.datecreated)}</td>
                            <td className="action-cell">
                              {event.response_status && <ResponseStatus status={event.response_status} />}
                              {(!event.response_status || RETRYABLE_RESPONSES.has(event.response_status)) && (
                                <button
                                  className="quarantine-button"
                                  disabled={!event.filepath || queueingId === event.id}
                                  onClick={(clickEvent) => { clickEvent.stopPropagation(); setQuarantineError(''); setQuarantineTarget(event) }}
                                  title={!event.filepath ? 'No filepath is available for this event' : 'Open quarantine confirmation'}
                                >
                                  {queueingId === event.id ? <LoaderCircle size={13} className="spin" /> : <ShieldAlert size={13} />}
                                  <span>Quarantine</span>
                                </button>
                              )}
                            </td>
                          </tr>
                          {expandedEventId === event.id && (
                            <tr className="details-row" key={`${event.id}-details`}>
                              <td colSpan={8}>
                                <EventDetails event={event} token={token} onEnrich={() => void enrichMitre(event)} enriching={enrichingId === event.id} />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
                <footer className="table-footer">
                  <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
                  <div>Showing {filteredEvents.length} of {events.length} events</div>
                </footer>
              </section>
            ) : activeView === 'processes' ? (
              <ProcessesPanel token={token} selectedGuid={selectedProcess} onSelect={setSelectedProcess} />
            ) : activeView === 'antivirus' ? (
              <AntivirusPanel token={token} />
            ) : activeView === 'timeline' ? (
              <TimelinePanel token={token} onOpenProcess={(guid) => { setSelectedProcess(guid); setActiveView('processes') }} />
            ) : activeView === 'endpoints' ? (
              <EndpointsPanel token={token} />
            ) : activeView === 'quarantine' ? (
              <QuarantineVaultPanel token={token} />
            ) : activeView === 'rules' ? (
              <RulesPanel token={token} />
            ) : activeView === 'siem' ? (
              <SIEMPanel token={token} />
            ) : (
              <ResponseHistoryPanel token={token} />
            )}
          </ErrorBoundary>
        </div>
      </main>

      {quarantineTarget && (
        <QuarantineModal
          event={quarantineTarget}
          busy={queueingId === quarantineTarget.id}
          error={quarantineError}
          onCancel={() => setQuarantineTarget(null)}
          onConfirm={() => void queueQuarantine(quarantineTarget)}
        />
      )}
    </div>
  )
}

const MONITOR_LABELS: Record<string, string> = { etw: 'Real-time (ETW)', polling: 'Polling', unavailable: 'Unavailable' }
const NETWORK_LABELS: Record<AgentRecord['isolation_status'], string> = {
  normal: 'Normal',
  pending_isolation: 'Isolating…',
  isolated: 'Isolated',
  pending_release: 'Releasing…',
}

function EndpointsPanel({ token }: { token: string }) {
  const [agents, setAgents] = useState<AgentRecord[]>([])
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)
  const [target, setTarget] = useState<AgentRecord | null>(null)
  const [busy, setBusy] = useState(false)

  async function changeIsolation(agent: AgentRecord, action: 'isolate' | 'release') {
    setBusy(true)
    try {
      await apiJson(token, `/api/agents/${encodeURIComponent(agent.agent_id)}/${action}`, {})
      setNotice({ tone: 'success', text: `${action === 'isolate' ? 'Isolation' : 'Release'} request queued for ${agent.hostname}. Check Response history for the outcome.` })
      await loadAgents()
    } catch (actionError) {
      setNotice({ tone: 'error', text: actionError instanceof Error ? actionError.message : 'Unable to queue the request' })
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
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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

  return (
    <>
      <section className="metric-grid metric-grid-3" aria-label="Endpoint fleet summary">
        <div className="metric-card">
          <div className="metric-card-top">
            <span className="metric-label">Total endpoints</span>
            <span className="metric-icon"><HardDrive size={16} /></span>
          </div>
          <div className="metric-value">{agents.length}</div>
          <div className="metric-hint">Registered agents</div>
        </div>
        <div className="metric-card metric-card-success">
          <div className="metric-card-top">
            <span className="metric-label">Online</span>
            <span className="metric-icon"><Check size={16} /></span>
          </div>
          <div className="metric-value">{activeCount}</div>
          <div className="metric-hint">Reporting telemetry</div>
        </div>
        <div className="metric-card metric-card-danger">
          <div className="metric-card-top">
            <span className="metric-label">Offline</span>
            <span className="metric-icon"><AlertTriangle size={16} /></span>
          </div>
          <div className="metric-value">{offlineCount}</div>
          <div className="metric-hint">Unseen for over 180s</div>
        </div>
      </section>

      <NoticeBar notice={notice} onDismiss={() => setNotice(null)} />
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Agent fleet unavailable: {error}</span>
        </div>
      )}

      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Agent fleet</h2>
            <span className="result-count">{filteredAgents.length}</span>
          </div>
          <div className="panel-tools">
            <label className="search-control">
              <Search size={15} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search host, IP, OS…" aria-label="Search agents" />
              <kbd>/</kbd>
            </label>
            <button className="icon-button" onClick={() => void loadAgents()} title="Refresh agent fleet" aria-label="Refresh agent fleet">
              <RefreshCw size={15} />
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="fleet-table">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>IP address</th>
                <th>Operating system</th>
                <th>Status</th>
                <th>Process monitor</th>
                <th>Last seen</th>
                <th>Network</th>
                <th><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={8} className="table-message"><LoaderCircle className="spin" size={17} /> Loading agent fleet…</td></tr>
              ) : filteredAgents.length === 0 ? (
                <tr><td colSpan={8} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No registered agents match this search'}</td></tr>
              ) : filteredAgents.map((agent) => (
                <tr key={agent.agent_id}>
                  <td className="fleet-hostname" title={agent.agent_id}>{agent.hostname}</td>
                  <td className="fleet-mono">{agent.ip_address || 'Not reported'}</td>
                  <td className="fleet-os" title={agent.os_version}>{agent.os_version || 'Not reported'}</td>
                  <td><span className={`agent-status agent-status-${agent.status}`}>{agent.status === 'online' ? 'Online' : 'Offline'}</span></td>
                  <td className="fleet-secondary">{MONITOR_LABELS[agent.process_monitoring || ''] || 'Not reported'}</td>
                  <td className="fleet-mono">{formatTime(agent.last_seen)}</td>
                  <td><span className={`network-status network-status-${agent.isolation_status}`}>{NETWORK_LABELS[agent.isolation_status]}</span></td>
                  <td className="action-cell">
                    {agent.isolation_status === 'isolated' ? (
                      <button className="quarantine-restore-button" disabled={busy} onClick={() => void changeIsolation(agent, 'release')}>
                        Release
                      </button>
                    ) : (
                      <button
                        className="quarantine-purge-button"
                        disabled={busy || agent.isolation_status !== 'normal' || agent.elevated === false}
                        title={agent.elevated === false ? 'Run the Agent as administrator (or root) to enable isolation' : 'Block all network traffic except to the Brain'}
                        onClick={() => setTarget(agent)}
                      >
                        Isolate
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
          <div>Showing {filteredAgents.length} of {agents.length} endpoints · Marked offline after 180s</div>
        </footer>
      </section>

      {target && (
        <ConfirmModal kicker="Live response" title="Isolate host" confirmLabel="Isolate host" busy={busy} onCancel={() => setTarget(null)} onConfirm={() => void changeIsolation(target, 'isolate')}>
          <p>This blocks all network traffic on the endpoint except its connection to the Brain. Users will lose internet, file shares, and remote sessions until released.</p>
          <div className="modal-target">
            <span>Endpoint</span>
            <strong>{target.hostname}</strong>
            <code>{target.ip_address || target.agent_id}</code>
          </div>
          {target.status === 'offline' && <p className="modal-note">This endpoint is currently offline. The request will wait until it reconnects.</p>}
        </ConfirmModal>
      )}
    </>
  )
}

function SIEMPanel({ token }: { token: string }) {
  const [status, setStatus] = useState<SIEMStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)

  const loadStatus = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/siem/status`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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
    setNotice(null)
    try {
      const response = await apiFetch(`/api/siem/test`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.detail || `Server returned HTTP ${response.status}`)
      if (result.ok) {
        setNotice({ tone: 'success', text: `Test event delivered (${result.status_code || 'syslog'} · ${result.latency_ms} ms).` })
      } else {
        setNotice({ tone: 'error', text: `Test event failed${result.status_code ? ` (HTTP ${result.status_code})` : ''}: ${result.error || 'Unknown SIEM error'}` })
      }
      await loadStatus()
    } catch (testError) {
      setNotice({ tone: 'error', text: testError instanceof Error ? testError.message : 'Unable to send SIEM test event' })
    } finally {
      setTesting(false)
    }
  }

  const sinkLabel = status?.type === 'splunk_hec'
    ? 'Splunk HEC'
    : status?.type === 'syslog'
      ? 'Syslog'
      : 'HTTP / JSON Webhook'

  return (
    <>
      <NoticeBar notice={notice} onDismiss={() => setNotice(null)} />
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>SIEM status unavailable: {error}</span>
        </div>
      )}
      <section className="events-panel siem-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>SIEM forwarder</h2>
            <span className="result-count">{status ? `${status.queue_depth} queued` : 'Unknown'}</span>
          </div>
          <button className="icon-button" onClick={() => void loadStatus()} title="Refresh SIEM status" aria-label="Refresh SIEM status">
            <RefreshCw size={15} />
          </button>
        </div>
        {loading && !status ? (
          <div className="siem-loading"><LoaderCircle size={17} className="spin" /> Loading forwarder status…</div>
        ) : status && (
          <>
            <div className="siem-status-overview">
              <div className={`siem-status-card siem-status-${status.status}`}>
                <span>Forwarder status</span>
                <strong>{status.status.charAt(0).toUpperCase() + status.status.slice(1)}</strong>
                <small>{sinkLabel}</small>
              </div>
              <div className="siem-config-card">
                <span>Target endpoint</span>
                <strong title={status.endpoint_url || 'No endpoint configured'}>{status.endpoint_url || 'Not configured'}</strong>
                <small>{status.enabled ? 'Enabled' : 'Disabled'}{status.endpoint_url && ` · ${describeTransport(status)}`}</small>
              </div>
              {status.type === 'splunk_hec' && (
                <div className="siem-config-card">
                  <span>Splunk index</span>
                  <strong>{status.index}</strong>
                  <small>Auth token {status.auth_token_masked ? 'configured and masked' : 'not configured'}</small>
                </div>
              )}
            </div>
            {(status.configuration_error || status.last_error) && (
              <div className="siem-error-detail">
                <AlertTriangle size={15} />
                <span>{status.configuration_error || status.last_error}</span>
              </div>
            )}
            <div className="siem-metrics">
              <div><span>Total queued</span><strong>{status.total_queued}</strong></div>
              <div><span>Sent</span><strong>{status.total_sent}</strong></div>
              <div><span>Failed</span><strong>{status.total_failed}</strong></div>
              <div><span>Last sent</span><strong className="siem-metric-date">{status.last_sent_at ? new Date(status.last_sent_at).toLocaleString() : 'Never'}</strong></div>
            </div>
          </>
        )}
        <div className="siem-actions">
          <div>
            <strong>Send a synthetic ECS event</strong>
            <small>Verify sink configuration and delivery without waiting for live endpoint telemetry.</small>
          </div>
          <button className="siem-test-button" onClick={() => void sendTestEvent()} disabled={testing}>
            {testing ? <LoaderCircle size={14} className="spin" /> : <Radio size={14} />}
            {testing ? 'Sending test…' : 'Send test event'}
          </button>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Async delivery with automatic retry</div>
          <div>Metrics persisted in SQLite</div>
        </footer>
      </section>
    </>
  )
}

const RULES_PER_PAGE = 60

function RulesPanel({ token }: { token: string }) {
  const [catalog, setCatalog] = useState<RuleCatalog | null>(null)
  const [loading, setLoading] = useState(true)
  const [reloading, setReloading] = useState(false)
  const [error, setError] = useState('')
  const [selectedRule, setSelectedRule] = useState<RuleDefinition | null>(null)
  const [query, setQuery] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [visibleCount, setVisibleCount] = useState(RULES_PER_PAGE)

  const loadRules = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/rules`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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
      if (!response.ok) throw new Error(result.detail || `Server returned HTTP ${response.status}`)
      setCatalog(result as RuleCatalog)
    } catch (reloadError) {
      setError(reloadError instanceof Error ? reloadError.message : 'Unable to reload rules')
    } finally {
      setReloading(false)
    }
  }

  const rules = catalog?.rules || []
  const inactiveCount = rules.filter((rule) => rule.unsupported_reason).length
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const matching = rules.filter((rule) => {
    if (typeFilter !== 'all' && rule.type !== typeFilter) return false
    if (severityFilter === 'inactive' ? !rule.unsupported_reason : severityFilter !== 'all' && rule.severity !== severityFilter) return false
    const searchable = `${rule.title} ${rule.name} ${rule.description} ${rule.author || ''} ${rule.tags.join(' ')} ${rule.source_file}`.toLowerCase()
    return words.every((word) => searchable.includes(word))
  })
  const visible = matching.slice(0, visibleCount)
  const resetPage = () => setVisibleCount(RULES_PER_PAGE)
  return (
    <>
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Rule catalog unavailable: {error}</span>
        </div>
      )}
      <section className="events-panel rules-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Active rule pack</h2>
            <span className="result-count">{rules.length - inactiveCount}</span>
          </div>
          <div className="panel-tools">
            <label className="search-control">
              <Search size={15} />
              <span className="sr-only">Search rules</span>
              <input value={query} onChange={(event) => { setQuery(event.target.value); resetPage() }} placeholder="Search name, technique, author…" />
              <kbd>/</kbd>
            </label>
            <label className="filter-control">
              <ListFilter size={14} />
              <span className="sr-only">Filter by rule type</span>
              <select value={typeFilter} onChange={(event) => { setTypeFilter(event.target.value); resetPage() }}>
                <option value="all">All types</option>
                <option value="SIGMA">Sigma</option>
                <option value="YARA">YARA</option>
              </select>
            </label>
            <label className="filter-control">
              <Filter size={14} />
              <span className="sr-only">Filter by severity</span>
              <select value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); resetPage() }}>
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="inactive">Not active</option>
              </select>
            </label>
            <button className="rules-reload" onClick={() => void reloadRules()} disabled={reloading}>
              {reloading ? <LoaderCircle size={14} className="spin" /> : <RefreshCw size={14} />}
              {reloading ? 'Reloading…' : 'Reload rules'}
            </button>
          </div>
        </div>
        <div className="rules-summary">
          <span className="engine-pill">
            <span className={`status-dot ${catalog?.yara_available ? 'status-dot-success' : 'status-dot-muted'}`} />
            YARA engine: <strong>{catalog?.yara_available ? 'Available' : 'Unavailable'}</strong>
          </span>
          <span className="engine-pill">
            <span className={`status-dot ${catalog?.sigma_available ? 'status-dot-success' : 'status-dot-muted'}`} />
            Sigma engine: <strong>{catalog?.sigma_available ? 'Available' : 'Unavailable'}</strong>
          </span>
          <span className="rules-summary-note">Click any rule card to inspect its raw source definition.</span>
        </div>
        {loading ? (
          <div className="rules-empty"><LoaderCircle size={17} className="spin" /> Loading rule catalog…</div>
        ) : rules.length === 0 ? (
          <div className="rules-empty">No rules are currently loaded.</div>
        ) : matching.length === 0 ? (
          <div className="rules-empty">No rules match your search.</div>
        ) : (
          <div className="rule-catalog">
            {visible.map((rule, index) => (
              <button className="rule-catalog-card" key={`${rule.type}-${rule.name}-${index}`} onClick={() => setSelectedRule(rule)}>
                <span className="rule-card-top">
                  <span className={`rule-type-badge rule-type-${rule.type.toLowerCase()}`}>{rule.type}</span>
                  <span className={`rule-severity rule-severity-${rule.severity.toLowerCase()}`}>{rule.level || rule.severity}</span>
                </span>
                <h3>{rule.title || rule.name}</h3>
                <p>{rule.description || 'No description supplied.'}</p>
                {rule.unsupported_reason && <p className="rule-unsupported">Not active: {rule.unsupported_reason}</p>}
                <span className="rule-source" title={rule.source_file}>{rule.source_file}</span>
                {rule.tags.length > 0 && (
                  <span className="rule-tag-list">{rule.tags.map((tag) => <span className="rule-tag" key={tag}>{tag}</span>)}</span>
                )}
              </button>
            ))}
          </div>
        )}
        <footer className="table-footer">
          <div>
            <span className="footer-live-dot" />
            Showing {visible.length} of {matching.length} rules{inactiveCount > 0 && ` · ${inactiveCount} not active`}
          </div>
          {visible.length < matching.length
            ? <button className="rules-more" onClick={() => setVisibleCount((count) => count + RULES_PER_PAGE)}>Show more</button>
            : <div>YARA payload cap: 256 KB</div>}
        </footer>
      </section>

      {selectedRule && (
        <div className="rule-viewer-backdrop" role="presentation" onClick={() => setSelectedRule(null)}>
          <aside className="rule-viewer" role="dialog" aria-modal="true" aria-labelledby="rule-viewer-title" onClick={(clickEvent) => clickEvent.stopPropagation()}>
            <header>
              <span className={`rule-type-badge rule-type-${selectedRule.type.toLowerCase()}`}>{selectedRule.type}</span>
              <div className="rule-viewer-heading">
                <h2 id="rule-viewer-title">{selectedRule.title || selectedRule.name}</h2>
                <small>{selectedRule.source_file}{selectedRule.author && ` · by ${selectedRule.author}`}</small>
              </div>
              <button className="rule-viewer-close" onClick={() => setSelectedRule(null)} aria-label="Close rule definition">
                <X size={16} />
              </button>
            </header>
            <pre><code>{selectedRule.raw_content}</code></pre>
          </aside>
        </div>
      )}
    </>
  )
}

function QuarantineVaultPanel({ token }: { token: string }) {
  const [records, setRecords] = useState<QuarantineRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [confirmation, setConfirmation] = useState<{ record: QuarantineRecord; action: 'restore' | 'purge' } | null>(null)
  const [confirmationError, setConfirmationError] = useState('')
  const [actioning, setActioning] = useState<{ quarantineId: string; action: 'restore' | 'purge' } | null>(null)

  const loadRecords = useCallback(async () => {
    try {
      const response = await apiFetch(`/api/quarantine`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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
    setNotice(null)
    setConfirmationError('')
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
      if (!response.ok) throw new Error(result.detail || `Server returned HTTP ${response.status}`)
      setConfirmation(null)
      setNotice({
        tone: 'success',
        text: action === 'restore'
          ? `Restore request queued for ${record.file_name}.`
          : `Permanent purge request queued for ${record.file_name}.`,
      })
      await loadRecords()
    } catch (actionError) {
      setConfirmationError(actionError instanceof Error ? actionError.message : 'Unable to queue quarantine action')
    } finally {
      setActioning(null)
    }
  }

  return (
    <>
      <NoticeBar notice={notice} onDismiss={() => setNotice(null)} />
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Quarantine vault unavailable: {error}</span>
        </div>
      )}
      <section className="events-panel quarantine-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Quarantined artifacts</h2>
            <span className="result-count">{records.length}</span>
          </div>
          <button className="icon-button" onClick={() => void loadRecords()} title="Refresh quarantine records" aria-label="Refresh quarantine records">
            <RefreshCw size={15} />
          </button>
        </div>
        <div className="table-scroll">
          <table className="quarantine-table">
            <thead>
              <tr>
                <th>Original file &amp; path</th>
                <th>Hostname</th>
                <th>SHA-256</th>
                <th>Isolated at</th>
                <th>Status</th>
                <th className="col-action">Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6} className="table-message"><LoaderCircle className="spin" size={17} /> Loading quarantine vault…</td></tr>
              ) : records.length === 0 ? (
                <tr><td colSpan={6} className="table-message"><Archive size={17} /> No quarantined artifacts</td></tr>
              ) : records.map((record) => (
                <Fragment key={record.quarantine_id}>
                  <tr>
                    <td className="quarantine-file-cell">
                      <button
                        className="quarantine-audit-toggle"
                        onClick={() => setExpandedId(expandedId === record.quarantine_id ? null : record.quarantine_id)}
                        aria-expanded={expandedId === record.quarantine_id}
                      >
                        <ChevronRight size={15} />
                        <span>
                          <strong>{record.file_name}</strong>
                          <small title={record.original_path}>{record.original_path}</small>
                        </span>
                      </button>
                    </td>
                    <td className="fleet-hostname">{record.hostname || record.agent_id || 'Unknown'}</td>
                    <td className="hash-cell" title={record.sha256}>{record.sha256 || 'Not reported'}</td>
                    <td className="time-cell">{formatTime(record.isolated_at) || 'Awaiting isolation'}</td>
                    <td><QuarantineStatus status={record.status} /></td>
                    <td className="quarantine-actions">
                      {record.status === 'isolated' ? (
                        <>
                          <button className="quarantine-restore-button" disabled={actioning?.quarantineId === record.quarantine_id} onClick={() => { setConfirmationError(''); setConfirmation({ record, action: 'restore' }) }}>
                            <RotateCcw size={13} /> Restore
                          </button>
                          <button className="quarantine-purge-button" disabled={actioning?.quarantineId === record.quarantine_id} onClick={() => { setConfirmationError(''); setConfirmation({ record, action: 'purge' }) }}>
                            <Trash2 size={13} /> Purge
                          </button>
                        </>
                      ) : (
                        <span className="quarantine-no-action">—</span>
                      )}
                    </td>
                  </tr>
                  {expandedId === record.quarantine_id && (
                    <tr className="quarantine-audit-row">
                      <td colSpan={6}>
                        <div className="quarantine-audit">
                          <h3>Audit history <span>{record.audit_history.length} {record.audit_history.length === 1 ? 'entry' : 'entries'}</span></h3>
                          {record.audit_history.length ? (
                            <ol>
                              {record.audit_history.map((entry) => (
                                <li key={entry.id}>
                                  <span className="audit-marker" />
                                  <div>
                                    <strong>{entry.action.replace(/_/g, ' ')}</strong>
                                    <small>{entry.actor} · {formatTime(entry.timestamp)}</small>
                                    {entry.details && <code>{JSON.stringify(entry.details)}</code>}
                                  </div>
                                </li>
                              ))}
                            </ol>
                          ) : (
                            <p>No audit entries recorded.</p>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
          <div>Isolated files remain encrypted at rest until restored or purged</div>
        </footer>
      </section>
      {confirmation && (
        <QuarantineActionModal
          record={confirmation.record}
          action={confirmation.action}
          busy={actioning?.quarantineId === confirmation.record.quarantine_id}
          error={confirmationError}
          onCancel={() => setConfirmation(null)}
          onConfirm={() => void submitAction()}
        />
      )}
    </>
  )
}

function QuarantineStatus({ status }: { status: string }) {
  const formatted = status.replace(/_/g, ' ')
  return (
    <span className={`quarantine-status quarantine-status-${status}`}>
      {formatted.charAt(0).toUpperCase() + formatted.slice(1)}
    </span>
  )
}

function QuarantineActionModal({
  record,
  action,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  record: QuarantineRecord
  action: 'restore' | 'purge'
  busy: boolean
  error: string
  onCancel: () => void
  onConfirm: () => void
}) {
  const restoring = action === 'restore'
  useEscape(onCancel, busy)
  return (
    <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onCancel() }}>
      <section className="quarantine-modal" role="dialog" aria-modal="true" aria-labelledby="quarantine-action-title">
        <header className="modal-header">
          <span className={`modal-icon ${restoring ? 'quarantine-restore-icon' : 'quarantine-purge-icon'}`}>
            {restoring ? <RotateCcw size={18} /> : <Trash2 size={18} />}
          </span>
          <div>
            <span className="modal-kicker">Quarantine vault</span>
            <h2 id="quarantine-action-title">{restoring ? 'Restore file' : 'Purge permanently'}</h2>
          </div>
          <button className="modal-close" onClick={onCancel} disabled={busy} aria-label="Close dialog"><X size={18} /></button>
        </header>
        <div className="modal-content">
          <p>{restoring
            ? 'The encrypted artifact will be decrypted and written back to its original path on the endpoint filesystem.'
            : 'This permanently deletes the encrypted artifact and its metadata from the endpoint vault. This action cannot be undone.'}</p>
          <div className="modal-target">
            <span>Target file</span>
            <strong>{record.file_name}</strong>
            <code>{record.original_path}</code>
          </div>
          <ModalError message={error} />
        </div>
        <footer className="modal-actions">
          <button className="modal-cancel" onClick={onCancel} disabled={busy}>Cancel</button>
          <button className={restoring ? 'quarantine-confirm-restore' : 'quarantine-confirm-purge'} onClick={onConfirm} disabled={busy}>
            {busy ? <LoaderCircle size={15} className="spin" /> : restoring ? <RotateCcw size={15} /> : <Trash2 size={15} />}
            <span>{busy ? 'Queueing…' : restoring ? 'Queue restore' : 'Queue purge'}</span>
          </button>
        </footer>
      </section>
    </div>
  )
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
      if (!response.ok) throw new Error(`Server returned HTTP ${response.status}`)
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
      <section className="metric-grid" aria-label="Response summary">
        <div className="metric-card">
          <div className="metric-card-top">
            <span className="metric-label">Total actions</span>
            <span className="metric-icon"><History size={16} /></span>
          </div>
          <div className="metric-value">{records.length}</div>
          <div className="metric-hint">Issued response commands</div>
        </div>
        <div className="metric-card metric-card-danger">
          <div className="metric-card-top">
            <span className="metric-label">Malicious targets</span>
            <span className="metric-icon"><ShieldAlert size={16} /></span>
          </div>
          <div className="metric-value">{threatCount}</div>
          <div className="metric-hint">Confirmed threat files</div>
        </div>
        <div className="metric-card metric-card-warning">
          <div className="metric-card-top">
            <span className="metric-label">Queued</span>
            <span className="metric-icon"><Clock3 size={16} /></span>
          </div>
          <div className="metric-value">{pendingCount}</div>
          <div className="metric-hint">Awaiting agent pickup</div>
        </div>
        <div className="metric-card metric-card-success">
          <div className="metric-card-top">
            <span className="metric-label">Completed</span>
            <span className="metric-icon"><Check size={16} /></span>
          </div>
          <div className="metric-value">{completedCount}</div>
          <div className="metric-hint">Successfully executed</div>
        </div>
      </section>

      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Response history unavailable: {error}</span>
        </div>
      )}

      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Audit trail</h2>
            <span className="result-count">{filteredRecords.length}</span>
          </div>
          <div className="panel-tools">
            <label className="search-control">
              <Search size={15} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search target, hash, analyst…" aria-label="Search response history" />
              <kbd>/</kbd>
            </label>
            <label className="filter-control">
              <Filter size={14} />
              <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} aria-label="Filter response status">
                <option value="all">All statuses</option>
                <option value="pending">Queued</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
              </select>
            </label>
            <label className="filter-control">
              <ShieldAlert size={14} />
              <select value={verdictFilter} onChange={(event) => setVerdictFilter(event.target.value)} aria-label="Filter threat verdict">
                <option value="all">All verdicts</option>
                <option value="malicious">Malicious</option>
                <option value="suspicious">Suspicious</option>
                <option value="new">New</option>
                <option value="unknown">Unknown</option>
              </select>
            </label>
            <button className="icon-button" onClick={() => void loadHistory()} title="Refresh response history" aria-label="Refresh response history">
              <RefreshCw size={15} />
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="history-table">
            <thead>
              <tr>
                <th>Command</th>
                <th>Outcome</th>
                <th>Verdict</th>
                <th>File / target</th>
                <th>SHA-256</th>
                <th>Requested by</th>
                <th>Queued at</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="table-message"><LoaderCircle className="spin" size={17} /> Loading response actions…</td></tr>
              ) : filteredRecords.length === 0 ? (
                <tr><td colSpan={7} className="table-message"><ListFilter size={17} /> {error ? 'Waiting for Brain connection' : 'No response actions match these filters'}</td></tr>
              ) : filteredRecords.map((record) => (
                <tr key={record.id}>
                  <td className="event-id">
                    <span>RC-{record.id.toString().padStart(5, '0')}</span>
                    <span className="file-path action-subtitle">{record.action.replace(/_/g, ' ')}</span>
                  </td>
                  <td title={record.details || ''}><ResponseStatus status={record.status} /></td>
                  <td><VerdictBadge verdict={record.verdict} /></td>
                  <td className="file-cell">
                    <span className="file-name">{record.filename || record.filepath}</span>
                    <span className="file-path" title={record.details || record.filepath}>
                      {record.status === 'failed' && record.details ? record.details : record.filename ? record.filepath : record.hostname}
                    </span>
                  </td>
                  <td className="hash-cell" title={record.filehash || ''}>{record.filehash || '—'}</td>
                  <td className="user-cell">{record.requested_by_name || record.requested_by_email || 'Legacy command'}</td>
                  <td className="time-cell">{formatTime(record.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
          <div>Showing {filteredRecords.length} of {records.length} actions</div>
        </footer>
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
      if (!response.ok) throw new Error(body.detail || `Server returned HTTP ${response.status}`)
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

  return (
    <div className="event-details" onClick={(clickEvent) => clickEvent.stopPropagation()}>
      <section className="detail-section endpoint-section">
        <div className="detail-section-heading">
          <UserRound size={15} />
          <h3>Endpoint &amp; file</h3>
          <span>Observed entity</span>
        </div>
        <dl className="detail-grid">
          <DetailField label="Device name" value={event.device_name || 'Not reported'} />
          <DetailField label="User" value={event.username || 'Not reported'} />
          <DetailField label="File type" value={event.filetype || 'Unknown'} />
          <DetailField label="Observed at" value={`${formatTime(event.observed_at || event.datecreated) || 'Unknown'}${event.occurrences > 1 ? ` (seen ${event.occurrences}×)` : ''}`} />
          <div className="detail-field detail-field-wide">
            <dt>MITRE ATT&amp;CK</dt>
            <dd className="mitre-detail">
              <div className="mitre-detail-heading">
                <span className={`mitre-source mitre-source-${event.mitre_context.source}`}>
                  {event.mitre_context.source === 'virustotal_sandbox' ? 'VT Sandbox behavior' : 'Local heuristic'}
                </span>
                <button className="mitre-enrich-button" onClick={onEnrich} disabled={enriching}>
                  {enriching ? <LoaderCircle size={13} className="spin" /> : <RefreshCw size={13} />}
                  {enriching ? 'Enriching…' : 'Enrich MITRE'}
                </button>
              </div>
              <MitreBadges context={event.mitre_context} />
            </dd>
          </div>
          <DetailField label="File path" value={event.filepath || 'Not available'} mono wide />
          <DetailField label="SHA-256" value={event.filehash || 'Not available'} mono wide />
        </dl>
      </section>

      <section className="detail-section cti-section">
        <div className="detail-section-heading">
          <ShieldCheck size={15} />
          <h3>Threat intelligence</h3>
          <span>Stored provider checks</span>
        </div>
        <div className="provider-grid">
          <ProviderCheck name="VirusTotal" serializedResult={event.virustotal_result} />
          <ProviderCheck name="Abuse.ch / MalwareBazaar" serializedResult={event.abuse_ch_result} />
        </div>
      </section>

      {event.rule_matches?.length > 0 && (
        <section className="detail-section rule-match-section detail-span-full">
          <div className="detail-section-heading">
            <FileCode2 size={15} />
            <h3>Matched detection rules</h3>
            <span>{event.rule_matches.length} {event.rule_matches.length === 1 ? 'rule' : 'rules'}</span>
          </div>
          <RuleMatchList matches={event.rule_matches} />
        </section>
      )}

      <section className="detail-section ecs-section detail-span-full">
        <div className="detail-section-heading">
          <Radio size={15} />
          <h3>SIEM / ECS document</h3>
          <span>Elastic Common Schema 8.11.0</span>
        </div>
        <div className="ecs-toolbar">
          <button className="ecs-toggle" onClick={() => void toggleEcsPayload()} disabled={ecsLoading}>
            {ecsLoading ? <LoaderCircle size={13} className="spin" /> : <Radio size={13} />}
            {ecsLoading ? 'Loading ECS…' : showEcs ? 'Hide ECS JSON' : 'View SIEM payload'}
          </button>
          {showEcs && (
            <button className="ecs-copy" onClick={() => void copyEcsPayload()}>
              {copied ? <Check size={13} /> : <Copy size={13} />}
              {copied ? 'Copied' : 'Copy JSON'}
            </button>
          )}
        </div>
        {ecsError && <p className="ecs-error" role="alert">{ecsError}</p>}
        {showEcs && ecsPayload && <pre className="ecs-document"><code>{JSON.stringify(ecsPayload, null, 2)}</code></pre>}
      </section>
    </div>
  )
}

function DetailField({ label, value, mono = false, wide = false }: { label: string; value: string; mono?: boolean; wide?: boolean }) {
  return (
    <div className={`detail-field ${wide ? 'detail-field-wide' : ''}`}>
      <dt>{label}</dt>
      <dd className={mono ? 'detail-mono' : ''} title={value}>{value}</dd>
    </div>
  )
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
  const state = !result ? 'No snapshot' : !available ? 'Unavailable' : malicious ? 'Malicious' : suspicious ? 'Suspicious' : 'Clean'

  return (
    <article className="provider-card">
      <div className="provider-card-heading">
        <span className="provider-name">{name}</span>
        <span className={`provider-state ${malicious ? 'provider-state-bad' : suspicious ? 'provider-state-warn' : available ? 'provider-state-clear' : ''}`}>
          {state}
        </span>
      </div>
      {!result ? (
        <p className="provider-note">No stored result for this event.</p>
      ) : (
        <>
          {stats && (
            <div className="provider-stats">
              {Object.entries(stats).map(([key, value]) => (
                <div key={key} className={`provider-stat ${key === 'malicious' && Number(value) > 0 ? 'provider-stat-bad' : key === 'suspicious' && Number(value) > 0 ? 'provider-stat-warn' : ''}`}>
                  <span>{key.replace(/-/g, ' ')}</span>
                  <strong>{String(value)}</strong>
                </div>
              ))}
            </div>
          )}
          {name.startsWith('Abuse') && (
            <>
              <p className="provider-note">{results.length} matching sample{results.length === 1 ? '' : 's'} in stored response</p>
              <div className="abuse-sample-list">
                {results.slice(0, 2).map((item, index) => {
                  const sample = item && typeof item === 'object' ? item as Record<string, unknown> : {}
                  return (
                    <div className="abuse-sample" key={String(sample.sha256_hash || index)}>
                      <strong>{String(sample.signature || sample.file_name || 'MalwareBazaar match')}</strong>
                      <span>{String(sample.first_seen || sample.file_type || sample.sha256_hash || '')}</span>
                    </div>
                  )
                })}
              </div>
            </>
          )}
          {error && <p className="provider-note provider-error">{error}</p>}
          {!available && !error && <p className="provider-note">Provider lookup was unavailable when this event was analyzed.</p>}
        </>
      )}
    </article>
  )
}

function QuarantineModal({ event, busy, error, onCancel, onConfirm }: { event: EventRecord; busy: boolean; error: string; onCancel: () => void; onConfirm: () => void }) {
  useEscape(onCancel, busy)

  return (
    <div className="modal-backdrop" onMouseDown={(mouseEvent) => { if (mouseEvent.target === mouseEvent.currentTarget && !busy) onCancel() }}>
      <section className="quarantine-modal" role="dialog" aria-modal="true" aria-labelledby="quarantine-title" aria-describedby="quarantine-description">
        <header className="modal-header">
          <span className="modal-icon"><ShieldAlert size={18} /></span>
          <div>
            <span className="modal-kicker">Analyst response</span>
            <h2 id="quarantine-title">Quarantine file</h2>
          </div>
          <button className="modal-close" onClick={onCancel} disabled={busy} aria-label="Close dialog"><X size={18} /></button>
        </header>
        <div className="modal-content">
          <p id="quarantine-description">
            Queues an encrypted quarantine action on the endpoint Agent. The file will be isolated from its current location once the Agent processes this command.
          </p>
          <div className="modal-target">
            <span>Target file</span>
            <strong>{event.filename}</strong>
            <code>{event.filepath}</code>
          </div>
          <div className="modal-context">
            <span><b>Verdict</b><VerdictBadge verdict={event.verdict} /></span>
            <span><b>Device</b>{event.device_name || 'Unknown device'}</span>
            <span><b>User</b>{event.username || 'Unknown user'}</span>
          </div>
          <ModalError message={error} />
        </div>
        <footer className="modal-actions">
          <button className="modal-cancel" onClick={onCancel} disabled={busy}>Cancel</button>
          <button className="modal-confirm" onClick={onConfirm} disabled={busy}>
            {busy ? <LoaderCircle size={15} className="spin" /> : <ShieldAlert size={15} />}
            <span>{busy ? 'Queueing…' : 'Queue quarantine'}</span>
          </button>
        </footer>
      </section>
    </div>
  )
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
      <ThemeToggle />
      <section className="login-identity">
        <div className="login-brand">
          <span className="brand-mark"><BrandMark size={22} /></span>
          <span className="brand-name">VectorOne</span>
        </div>

        <div className="identity-content">
          <span className="login-pill">Endpoint Detection &amp; Response</span>
          <h1>Clear telemetry.<br /><span>Confident containment.</span></h1>
          <p className="identity-description">
            Investigate file and process activity across your fleet, inspect explainable YARA and Sigma matches, and execute analyst-approved response actions from one calm workspace.
          </p>
          <ul className="identity-features">
            <li><ShieldCheck size={16} /><span>Explainable detections mapped to MITRE ATT&amp;CK</span></li>
            <li><Cpu size={16} /><span>Interactive process trees and attack timelines</span></li>
            <li><Archive size={16} /><span>Encrypted quarantine vault with full audit trail</span></li>
          </ul>
        </div>

        <div className="login-footnote">
          <span>VectorOne Security Platform</span>
          <span>v1.2.0</span>
        </div>
      </section>

      <section className="login-form-side">
        <div className="login-card">
          <div className="login-card-header">
            <h2>Sign in to console</h2>
            <p className="login-intro">Enter your provisioned analyst credentials to access endpoint telemetry.</p>
          </div>
          <form onSubmit={(event) => void handleSubmit(event)}>
            <label className="login-label" htmlFor="analyst-email">Work email</label>
            <div className="login-input-wrap">
              <Mail size={16} />
              <input
                id="analyst-email"
                type="email"
                autoComplete="username"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="analyst@company.com"
              />
            </div>

            <label className="login-label password-label" htmlFor="analyst-password">Password</label>
            <div className="login-input-wrap">
              <LockKeyhole size={16} />
              <input
                id="analyst-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Enter your password"
              />
            </div>

            {error && <div className="login-error" role="alert"><AlertTriangle size={15} />{error}</div>}

            <button className="login-submit" type="submit" disabled={submitting}>
              {submitting ? <LoaderCircle className="spin" size={16} /> : null}
              <span>{submitting ? 'Signing in…' : 'Sign in'}</span>
            </button>
          </form>
          <div className="login-policy">
            <ShieldCheck size={15} />
            <span>Accounts are provisioned by your VectorOne administrator.</span>
          </div>
        </div>
      </section>
    </main>
  )
}

// TLS verification only means something when the SIEM is reached over HTTPS.
function describeTransport(status: SIEMStatus) {
  if (!status.endpoint_url.toLowerCase().startsWith('https://')) return 'Not encrypted'
  return `TLS verification ${status.verify_tls ? 'on' : 'off'}`
}

const RESPONSE_LABELS: Record<string, string> = {
  completed: 'Removed',
  isolated: 'Isolated',
  restored: 'Restored',
  purged: 'Purged',
  killed: 'Killed',
  already_exited: 'Already exited',
  host_isolated: 'Host isolated',
  host_released: 'Host released',
}

// After these, the file is back on disk or was never moved, so it can be quarantined again.
const RETRYABLE_RESPONSES = new Set(['restored', 'failed'])

function responseOutcome(status: string): 'completed' | 'failed' | 'pending' {
  return status in RESPONSE_LABELS ? 'completed' : status === 'failed' ? 'failed' : 'pending'
}

function ResponseStatus({ status }: { status: string }) {
  const label = RESPONSE_LABELS[status] || (status === 'failed' ? 'Failed' : 'Queued')
  const outcome = responseOutcome(status)
  const failed = outcome === 'failed'
  const completed = outcome === 'completed'
  return (
    <span className={`response-status ${failed ? 'response-failed' : completed ? 'response-completed' : 'response-pending'}`}>
      {failed ? <AlertTriangle size={13} /> : completed ? <Check size={13} /> : <Clock3 size={13} />}
      {label}
    </span>
  )
}

export default App
