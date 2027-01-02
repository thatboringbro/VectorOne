import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  Cpu,
  FileWarning,
  Filter,
  HardDrive,
  ListFilter,
  LoaderCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Skull,
  X,
} from 'lucide-react'
import { apiJson, formatTime } from './api'
import { ConfirmModal, MitreBadges, NoticeBar, RuleMatchList, VerdictBadge, type AgentRecord, type MitreContext, type Notice, type RuleMatch } from './shared'
import { useEscape } from './useEscape'

type ProcessRecord = {
  id: number
  process_guid: string
  parent_guid: string | null
  agent_id: string
  hostname: string
  pid: number
  ppid: number
  name: string
  image_path: string
  command_line: string
  username: string
  started_at: string
  ended_at: string | null
  is_baseline: boolean
  verdict: string
  rule_matches: RuleMatch[]
  mitre_context: MitreContext
  parent_name?: string | null
}

type ProcessTreeData = { selected: string; nodes: ProcessRecord[]; truncated: boolean }

type TimelineEntry = {
  id: string
  kind: 'file' | 'process' | 'antivirus' | 'response'
  timestamp: string
  agent_id: string
  hostname: string
  verdict: string
  title: string
  detail: string | null
  rules: string[]
  process_guid?: string
}

const flagged = (verdict: string) => verdict === 'malicious' || verdict === 'suspicious'

/** Loads data now, every few seconds, and whenever the request changes. */
function usePolling<T>(token: string, path: string | null, seconds: number) {
  const [state, setState] = useState<{ path: string; data: T | null; error: string } | null>(null)

  const load = useCallback(async () => {
    if (!path) return
    try {
      const data = await apiJson<T>(token, path)
      setState({ path, data, error: '' })
    } catch (loadError) {
      const error = loadError instanceof Error ? loadError.message : 'Unable to reach the server'
      // Keep showing the last good data for this request.
      setState((previous) => ({ path, data: previous?.path === path ? previous.data : null, error }))
    }
  }, [token, path])

  useEffect(() => {
    const initial = window.setTimeout(() => void load(), 0)
    const timer = window.setInterval(() => void load(), seconds * 1000)
    return () => {
      window.clearTimeout(initial)
      window.clearInterval(timer)
    }
  }, [load, seconds])

  const current = state?.path === path ? state : null
  return { data: current?.data ?? null, error: current?.error ?? '', loading: Boolean(path) && !current, reload: load }
}

function HostFilter({ token, value, onChange }: { token: string; value: string; onChange: (value: string) => void }) {
  const { data } = usePolling<AgentRecord[]>(token, '/api/agents', 30)
  return (
    <label className="filter-control">
      <HardDrive size={14} />
      <select value={value} onChange={(event) => onChange(event.target.value)} aria-label="Filter by endpoint">
        <option value="">All endpoints</option>
        {data?.map((agent) => <option key={agent.agent_id} value={agent.agent_id}>{agent.hostname}</option>)}
      </select>
    </label>
  )
}

export function ProcessesPanel({ token, selectedGuid, onSelect }: { token: string; selectedGuid: string | null; onSelect: (guid: string | null) => void }) {
  const [host, setHost] = useState('')
  const [verdict, setVerdict] = useState('flagged')
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 300)
    return () => window.clearTimeout(timer)
  }, [query])

  const parameters = new URLSearchParams({ limit: '200' })
  if (host) parameters.set('agent_id', host)
  if (verdict) parameters.set('verdict', verdict)
  if (search) parameters.set('q', search)
  const { data, error, loading, reload } = usePolling<ProcessRecord[]>(token, `/api/processes?${parameters}`, 5)

  return (
    <>
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Process activity unavailable: {error}</span>
        </div>
      )}
      {selectedGuid && <ProcessTreeDrawer key={selectedGuid} token={token} guid={selectedGuid} onClose={() => onSelect(null)} />}
      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Process activity</h2>
            <span className="result-count">{data?.length ?? 0}</span>
          </div>
          <div className="panel-tools">
            <label className="search-control">
              <Search size={15} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search command, path, user…" aria-label="Search processes" />
              <kbd>/</kbd>
            </label>
            <HostFilter token={token} value={host} onChange={setHost} />
            <label className="filter-control">
              <Filter size={14} />
              <select value={verdict} onChange={(event) => setVerdict(event.target.value)} aria-label="Filter by verdict">
                <option value="flagged">Flagged only</option>
                <option value="">All processes</option>
                <option value="malicious">Malicious</option>
                <option value="suspicious">Suspicious</option>
              </select>
            </label>
            <button className="icon-button" onClick={() => void reload()} title="Refresh processes" aria-label="Refresh processes">
              <RefreshCw size={15} />
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="events-table process-table">
            <thead>
              <tr>
                <th className="col-time">Started</th>
                <th className="col-verdict">Severity</th>
                <th>Process &amp; command line</th>
                <th className="col-parent">Started by</th>
                <th className="col-host">Endpoint</th>
                <th className="col-user">User</th>
                <th className="col-state">State</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="table-message"><LoaderCircle className="spin" size={17} /> Loading process activity…</td></tr>
              ) : !data?.length ? (
                <tr>
                  <td colSpan={7} className="table-message">
                    <ListFilter size={17} />
                    {error ? 'Waiting for Brain connection' : verdict === 'flagged' && !search ? 'No suspicious processes found. Switch to “All processes” to browse everything.' : 'No processes match these filters'}
                  </td>
                </tr>
              ) : data.map((process) => (
                <tr key={process.process_guid} className={`event-row ${selectedGuid === process.process_guid ? 'event-row-expanded' : ''}`} onClick={() => onSelect(process.process_guid)}>
                  <td className="time-cell">{formatTime(process.started_at)}</td>
                  <td><VerdictBadge verdict={process.verdict} /></td>
                  <td className="file-cell">
                    <button className="process-link" title="Open process tree">
                      <span className="file-name">{process.name}</span>
                      <span className="file-path" title={process.command_line}>{process.command_line || process.image_path || 'Command line not available'}</span>
                    </button>
                  </td>
                  <td className="user-cell" title={process.parent_name || ''}>{process.parent_name || `PID ${process.ppid}`}</td>
                  <td className="user-cell" title={process.hostname}>{process.hostname}</td>
                  <td className="user-cell" title={process.username}>{process.username || '—'}</td>
                  <td className="user-cell">
                    <span className={`state-pill ${process.ended_at ? 'state-pill-exited' : 'state-pill-running'}`}>
                      {process.ended_at ? 'Exited' : 'Running'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 5s</div>
          <div>Select any process row to inspect its parent-child tree</div>
        </footer>
      </section>
    </>
  )
}

type AntivirusAlert = {
  id: number
  hostname: string
  product: string
  status: string
  threat_name: string
  verdict: string
  resource: string
  username: string
  detected_at: string
}

const ANTIVIRUS_STATUS: Record<string, { label: string; needsReview?: boolean }> = {
  detected: { label: 'No outcome yet', needsReview: true },
  cleaned: { label: 'Cleaned' },
  quarantined: { label: 'Quarantined' },
  removed: { label: 'Removed' },
  blocked: { label: 'Blocked' },
  not_found: { label: 'Already gone' },
  allowed: { label: 'Allowed by user', needsReview: true },
  no_action: { label: 'No action taken', needsReview: true },
  failed: { label: 'Not removed', needsReview: true },
  protection_off: { label: 'Protection off', needsReview: true },
}

export function AntivirusPanel({ token }: { token: string }) {
  const [host, setHost] = useState('')
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(query.trim()), 300)
    return () => window.clearTimeout(timer)
  }, [query])

  const parameters = new URLSearchParams({ limit: '200' })
  if (host) parameters.set('agent_id', host)
  if (search) parameters.set('q', search)
  const { data, error, loading, reload } = usePolling<AntivirusAlert[]>(token, `/api/antivirus?${parameters}`, 10)

  return (
    <>
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Antivirus alerts unavailable: {error}</span>
        </div>
      )}
      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Microsoft Defender</h2>
            <span className="result-count">{data?.length ?? 0}</span>
          </div>
          <div className="panel-tools">
            <label className="search-control">
              <Search size={15} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search threat, path, user…" aria-label="Search antivirus alerts" />
              <kbd>/</kbd>
            </label>
            <HostFilter token={token} value={host} onChange={setHost} />
            <button className="icon-button" onClick={() => void reload()} title="Refresh alerts" aria-label="Refresh alerts">
              <RefreshCw size={15} />
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table className="events-table process-table">
            <thead>
              <tr>
                <th className="col-time">Detected</th>
                <th className="col-verdict">Severity</th>
                <th>Threat &amp; location</th>
                <th className="col-outcome">Outcome</th>
                <th className="col-host">Endpoint</th>
                <th className="col-user">User</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6} className="table-message"><LoaderCircle className="spin" size={17} /> Loading antivirus alerts…</td></tr>
              ) : !data?.length ? (
                <tr>
                  <td colSpan={6} className="table-message">
                    <ListFilter size={17} />
                    {error ? 'Waiting for Brain connection' : search || host ? 'No alerts match these filters' : 'Microsoft Defender has not reported any threats'}
                  </td>
                </tr>
              ) : data.map((alert) => {
                const status = ANTIVIRUS_STATUS[alert.status] ?? { label: alert.status }
                return (
                  <tr key={alert.id} className="event-row antivirus-row">
                    <td className="time-cell">{formatTime(alert.detected_at)}</td>
                    <td><VerdictBadge verdict={alert.verdict} /></td>
                    <td className="file-cell">
                      <span className="file-name" title={alert.threat_name}>{alert.threat_name}</span>
                      <span className="file-path" title={alert.resource}>{alert.resource || '—'}</span>
                    </td>
                    <td className="user-cell">
                      <span className={`state-pill ${status.needsReview ? 'state-pill-review' : 'state-pill-running'}`}>{status.label}</span>
                    </td>
                    <td className="user-cell" title={alert.hostname}>{alert.hostname}</td>
                    <td className="user-cell" title={alert.username}>{alert.username || '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
          <div>Reported by Windows endpoints, including the 7 days before the Agent started</div>
        </footer>
      </section>
    </>
  )
}

function ProcessTreeDrawer({ token, guid, onClose }: { token: string; guid: string; onClose: () => void }) {
  const { data, error, loading, reload } = usePolling<ProcessTreeData>(token, `/api/processes/${guid}/tree`, 5)
  const [focus, setFocus] = useState(guid)
  const [confirming, setConfirming] = useState(false)
  const [includeChildren, setIncludeChildren] = useState(false)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice | null>(null)

  const drawer = useRef<HTMLElement>(null)

  // While the kill dialog is open, Escape should only close that dialog.
  useEscape(onClose, confirming)

  useEffect(() => {
    const opener = document.activeElement
    drawer.current?.focus()
    return () => {
      if (opener instanceof HTMLElement) opener.focus({ preventScroll: true })
    }
  }, [])

  const nodes = data?.nodes || []
  const focused = nodes.find((node) => node.process_guid === focus) || nodes.find((node) => node.process_guid === guid)

  async function kill(process: ProcessRecord) {
    setBusy(true)
    try {
      await apiJson(token, `/api/processes/${process.process_guid}/kill`, { include_children: includeChildren })
      setNotice({ tone: 'success', text: `Kill request queued for ${process.name} (PID ${process.pid}). Track the outcome in Response history.` })
    } catch (killError) {
      setNotice({ tone: 'error', text: killError instanceof Error ? killError.message : 'Unable to queue the request' })
    } finally {
      setBusy(false)
      setConfirming(false)
      void reload()
    }
  }

  return (
    <>
      <div className="tree-drawer-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
        <aside className="tree-drawer" role="dialog" aria-modal="true" aria-labelledby="process-tree-title" tabIndex={-1} ref={drawer}>
          <div className="panel-header">
            <div className="panel-title">
              <Cpu size={16} className="panel-title-icon" />
              <h2 id="process-tree-title">Process tree</h2>
              <span className="result-count">{nodes.length} {nodes.length === 1 ? 'process' : 'processes'}{data?.truncated ? ' · truncated' : ''}</span>
            </div>
            <button className="icon-button" onClick={onClose} title="Close process tree" aria-label="Close process tree">
              <X size={16} />
            </button>
          </div>
          <NoticeBar notice={notice} onDismiss={() => setNotice(null)} className="tree-notice" />
          {error && (
            <div className="error-bar tree-notice" role="alert">
              <AlertTriangle size={16} />
              <span>{error}</span>
            </div>
          )}
          {loading ? (
            <div className="rules-empty"><LoaderCircle size={17} className="spin" /> Loading process tree…</div>
          ) : (
            <div className="tree-layout">
              <div className="tree-scroll"><ProcessTree nodes={nodes} origin={guid} focus={focused?.process_guid || ''} onFocus={setFocus} /></div>
              {focused && (
                <div className="tree-detail">
                  <div className="tree-detail-heading">
                    <h3>{focused.name}</h3>
                    <VerdictBadge verdict={focused.verdict} />
                  </div>
                  <dl>
                    <dt>Command line</dt><dd><code>{focused.command_line || 'Not available'}</code></dd>
                    <dt>Program path</dt><dd><code>{focused.image_path || 'Not available'}</code></dd>
                    <dt>User</dt><dd>{focused.username || 'Not available'}</dd>
                    <dt>Process ID</dt><dd className="detail-mono">{focused.pid} (parent {focused.ppid})</dd>
                    <dt>Started</dt><dd>{focused.is_baseline ? 'Already running when the Agent started' : formatTime(focused.started_at)}</dd>
                    <dt>State</dt><dd>{focused.ended_at ? `Exited ${formatTime(focused.ended_at)}` : 'Running'}</dd>
                  </dl>
                  {focused.rule_matches.length > 0 && (
                    <>
                      <h4>Why this was flagged</h4>
                      <RuleMatchList matches={focused.rule_matches} />
                      <MitreBadges context={focused.mitre_context} />
                    </>
                  )}
                  {!focused.ended_at && (
                    <button className="quarantine-purge-button tree-kill" onClick={() => { setIncludeChildren(false); setConfirming(true) }}>
                      <Skull size={14} /> Kill process
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
      {confirming && focused && (
        <ConfirmModal kicker="Live response" title="Kill process" confirmLabel="Kill process" busy={busy} onCancel={() => setConfirming(false)} onConfirm={() => void kill(focused)}>
          <p>This ends the program on <strong>{focused.hostname}</strong> immediately. Any unsaved work in it will be lost.</p>
          <div className="modal-target">
            <span>Target process</span>
            <strong>{focused.name} (PID {focused.pid})</strong>
            <code>{focused.command_line || focused.image_path}</code>
          </div>
          <label className="modal-check">
            <input type="checkbox" checked={includeChildren} onChange={(event) => setIncludeChildren(event.target.checked)} />
            Also end every child process it started
          </label>
        </ConfirmModal>
      )}
    </>
  )
}

function ProcessTree({ nodes, origin, focus, onFocus }: { nodes: ProcessRecord[]; origin: string; focus: string; onFocus: (guid: string) => void }) {
  const tree = useRef<HTMLDivElement>(null)
  const loaded = nodes.length > 0

  // Large trees can place the chosen process below the fold, so reveal it once.
  useEffect(() => {
    if (loaded) tree.current?.querySelector('[aria-current="true"]')?.scrollIntoView({ block: 'center', inline: 'nearest' })
  }, [loaded])

  const known = new Set(nodes.map((node) => node.process_guid))
  const children = new Map<string, ProcessRecord[]>()
  const roots: ProcessRecord[] = []
  for (const node of nodes) {
    if (node.parent_guid && known.has(node.parent_guid)) {
      children.set(node.parent_guid, [...(children.get(node.parent_guid) || []), node])
    } else {
      roots.push(node)
    }
  }
  const rendered = new Set<string>()

  function renderNodes(level: ProcessRecord[]) {
    return (
      <ul>
        {level.filter((node) => !rendered.has(node.process_guid)).map((node) => {
          rendered.add(node.process_guid)
          const below = children.get(node.process_guid)
          return (
            <li key={node.process_guid}>
              <button
                className={`tree-node ${flagged(node.verdict) ? `tree-node-${node.verdict}` : ''} ${node.process_guid === focus ? 'tree-node-focus' : ''} ${node.ended_at ? 'tree-node-exited' : ''}`}
                onClick={() => onFocus(node.process_guid)}
                aria-current={node.process_guid === focus}
              >
                {flagged(node.verdict) ? <ShieldAlert size={14} /> : <Cpu size={14} />}
                <strong>{node.name}</strong>
                <small>PID {node.pid}</small>
                {node.process_guid === origin && <em>Selected</em>}
              </button>
              {below && renderNodes(below)}
            </li>
          )
        })}
      </ul>
    )
  }

  return <div className="process-tree" ref={tree}>{renderNodes(roots.length ? roots : nodes.slice(0, 1))}</div>
}

const KIND_ICONS = { file: FileWarning, process: Cpu, antivirus: ShieldCheck, response: ShieldAlert }

export function TimelinePanel({ token, onOpenProcess }: { token: string; onOpenProcess: (guid: string) => void }) {
  const [host, setHost] = useState('')
  const [hours, setHours] = useState('24')
  const [notable, setNotable] = useState(true)

  const parameters = new URLSearchParams({ hours, notable: String(notable) })
  if (host) parameters.set('agent_id', host)
  const { data, error, loading, reload } = usePolling<{ entries: TimelineEntry[]; truncated: boolean }>(token, `/api/timeline?${parameters}`, 10)
  const entries = data?.entries || []

  return (
    <>
      {error && (
        <div className="error-bar" role="alert">
          <AlertTriangle size={16} />
          <span>Timeline unavailable: {error}</span>
        </div>
      )}
      <section className="events-panel">
        <div className="panel-header">
          <div className="panel-title">
            <h2>Chronological activity</h2>
            <span className="result-count">{entries.length}</span>
          </div>
          <div className="panel-tools">
            <HostFilter token={token} value={host} onChange={setHost} />
            <label className="filter-control">
              <Filter size={14} />
              <select value={hours} onChange={(event) => setHours(event.target.value)} aria-label="Time range">
                <option value="1">Last hour</option>
                <option value="24">Last 24 hours</option>
                <option value="168">Last 7 days</option>
              </select>
            </label>
            <label className="filter-control">
              <ListFilter size={14} />
              <select value={String(notable)} onChange={(event) => setNotable(event.target.value === 'true')} aria-label="Detail level">
                <option value="true">Alerts only</option>
                <option value="false">Everything</option>
              </select>
            </label>
            <button className="icon-button" onClick={() => void reload()} title="Refresh timeline" aria-label="Refresh timeline">
              <RefreshCw size={15} />
            </button>
          </div>
        </div>
        {loading ? (
          <div className="rules-empty"><LoaderCircle size={17} className="spin" /> Loading timeline…</div>
        ) : !entries.length ? (
          <div className="rules-empty">
            {error ? 'Waiting for Brain connection' : notable ? 'No alerts or responses in this period. Switch to “Everything” to inspect all activity.' : 'No activity in this period.'}
          </div>
        ) : (
          <ol className="timeline">
            {data?.truncated && <li className="timeline-day">Older entries are not shown</li>}
            {entries.map((entry, index) => {
              const [day, time] = formatTime(entry.timestamp).split(' ')
              const newDay = index === 0 || formatTime(entries[index - 1].timestamp).split(' ')[0] !== day
              const Icon = KIND_ICONS[entry.kind]
              return (
                <li key={entry.id} className={`timeline-entry timeline-${entry.verdict}`}>
                  {newDay && <div className="timeline-day">{day}</div>}
                  <div className="timeline-row">
                    <time dateTime={entry.timestamp}>{time}</time>
                    <span className="timeline-icon"><Icon size={14} /></span>
                    <div className="timeline-body">
                      <strong>{entry.title}</strong>
                      {entry.detail && <code>{entry.detail}</code>}
                      <small>{[entry.hostname, ...entry.rules].filter(Boolean).join(' · ')}</small>
                    </div>
                    {flagged(entry.verdict) && <VerdictBadge verdict={entry.verdict} />}
                    {entry.process_guid && (
                      <button className="timeline-open" onClick={() => onOpenProcess(entry.process_guid!)}>
                        View tree
                      </button>
                    )}
                  </div>
                </li>
              )
            })}
          </ol>
        )}
        <footer className="table-footer">
          <div><span className="footer-live-dot" /> Auto-refresh every 10s</div>
          <div>Oldest first · Local time</div>
        </footer>
      </section>
    </>
  )
}
