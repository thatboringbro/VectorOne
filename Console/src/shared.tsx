import { Component, useEffect, useState, type ReactNode } from 'react'
import { AlertTriangle, Check, ChevronDown, LoaderCircle, Moon, ShieldAlert, Sun, X } from 'lucide-react'
import { useEscape } from './useEscape'

export type MitreTechnique = {
  id: string
  name: string
  tactic: string
  description: string
  sandboxes: string[]
}

export type MitreContext = {
  source: 'virustotal_sandbox' | 'local_heuristic'
  techniques: MitreTechnique[]
}

export type RuleMatch = {
  type: 'YARA' | 'SIGMA'
  rule_name?: string
  rule_id?: string
  title?: string
  namespace?: string
  description: string
  author?: string
  severity: string
  level?: string
  tags: string[]
  mitre_techniques: string[]
  matched_strings?: { identifier: string; offset: number; matched_data: string }[]
  matched_fields?: { field: string; modifier: string; expected: unknown; actual_value: unknown }[]
}

export type AgentRecord = {
  agent_id: string
  hostname: string
  ip_address: string
  os_version: string
  status: 'online' | 'offline'
  last_seen: string
  elevated: boolean | null
  process_monitoring: string | null
  isolation_status: 'normal' | 'pending_isolation' | 'isolated' | 'pending_release'
}

const VERDICT_LABELS: Record<string, string> = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  new: 'New',
  duplicate: 'Duplicate',
  unknown: 'Unknown',
  clean: 'Clean',
}

export function BrandMark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4 6v6.1c0 5.05 3.4 9.76 8 11.4 4.6-1.64 8-6.35 8-11.4V6l-8-3.5z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="round"
        fill="rgba(59, 130, 246, 0.16)"
      />
      <path
        d="M8.5 9.2L12 15.6l3.5-6.4"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

/** Switches between the dark and light theme and remembers the choice in this browser. */
export function ThemeToggle() {
  const [theme, setTheme] = useState(() => (document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'))
  const next = theme === 'light' ? 'dark' : 'light'

  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = theme
    // Mobile browsers color their own toolbar with this value.
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', getComputedStyle(root).getPropertyValue('--bg-app').trim())
  }, [theme])

  function toggle() {
    localStorage.setItem('vectorone-theme', next)
    setTheme(next)
  }

  const label = `Switch to ${next} mode`
  return (
    <button className="icon-button theme-toggle" onClick={toggle} title={label} aria-label={label}>
      {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
    </button>
  )
}

export type Notice = { tone: 'success' | 'error'; text: string }

export function NoticeBar({ notice, onDismiss, className = '' }: { notice: Notice | null; onDismiss: () => void; className?: string }) {
  if (!notice) return null
  const failed = notice.tone === 'error'
  return (
    <div className={`notice-bar ${failed ? 'notice-bar-error' : ''} ${className}`} role={failed ? 'alert' : 'status'}>
      {failed ? <AlertTriangle size={15} /> : <Check size={15} />}
      <span>{notice.text}</span>
      <button onClick={onDismiss} aria-label="Dismiss notice">×</button>
    </div>
  )
}

/** Shows a failed request inside the dialog that made it, where the page notice would be covered. */
export function ModalError({ message }: { message: string }) {
  if (!message) return null
  return (
    <div className="modal-error" role="alert">
      <AlertTriangle size={15} />
      <span>{message}</span>
    </div>
  )
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const normalized = verdict.toLowerCase()
  const icon = normalized === 'malicious'
    ? <ShieldAlert size={13} />
    : normalized === 'suspicious'
      ? <AlertTriangle size={13} />
      : <Check size={13} />
  const label = VERDICT_LABELS[normalized] || (verdict.charAt(0).toUpperCase() + verdict.slice(1).toLowerCase())
  return (
    <span className={`verdict-badge verdict-${normalized}`}>
      <span className="verdict-icon">{icon}</span>
      {label}
    </span>
  )
}

const VISIBLE_TECHNIQUES = 8

function techniqueLabel(technique: MitreTechnique) {
  // Older records stored the ID in place of a missing name.
  return technique.name && technique.name !== technique.id ? `${technique.id} · ${technique.name}` : technique.id
}

export function MitreBadges({ context, compact = false }: { context: MitreContext; compact?: boolean }) {
  const [showAll, setShowAll] = useState(false)
  if (!context.techniques.length) return <span className="mitre-unmapped">Unmapped</span>

  if (compact) {
    const [first, ...remaining] = context.techniques
    const everything = context.techniques.map((technique) => `${technique.tactic}: ${techniqueLabel(technique)}`).join('\n')
    return (
      <span className="mitre-badges mitre-badges-compact" title={everything}>
        <span className="mitre-badge mitre-badge-compact">{techniqueLabel(first)}</span>
        {remaining.length > 0 && <span className="mitre-count-badge">+{remaining.length}</span>}
      </span>
    )
  }

  const visible = showAll ? context.techniques : context.techniques.slice(0, VISIBLE_TECHNIQUES)
  const byTactic = new Map<string, MitreTechnique[]>()
  for (const technique of visible) byTactic.set(technique.tactic, [...(byTactic.get(technique.tactic) || []), technique])
  return (
    <div className="mitre-groups">
      {[...byTactic].map(([tactic, techniques]) => (
        <div className="mitre-group" key={tactic}>
          <span className="mitre-group-name">{tactic}</span>
          <span className="mitre-badges">
            {techniques.map((technique) => (
              <span className="mitre-badge" key={technique.id} title={technique.description || technique.name}>
                {techniqueLabel(technique)}
              </span>
            ))}
          </span>
        </div>
      ))}
      {context.techniques.length > VISIBLE_TECHNIQUES && (
        <button className="mitre-more" onClick={() => setShowAll(!showAll)}>
          {showAll ? 'Show fewer' : `Show all ${context.techniques.length}`}
        </button>
      )}
    </div>
  )
}

export function RuleMatchList({ matches }: { matches: RuleMatch[] }) {
  return (
    <div className="matched-rule-list">
      {matches.map((match, index) => (
        <details className="matched-rule" key={`${match.type}-${match.rule_id || match.rule_name || match.title}-${index}`}>
          <summary>
            <span className={`rule-type-badge rule-type-${match.type.toLowerCase()}`}>{match.type}</span>
            <strong>{match.title || match.rule_name || match.rule_id}</strong>
            <span className={`rule-severity rule-severity-${match.severity.toLowerCase()}`}>{match.severity}</span>
            <ChevronDown size={14} className="matched-rule-chevron" />
          </summary>
          <div className="matched-rule-evidence">
            {match.description && <p>{match.description}</p>}
            {match.author && <p className="matched-rule-author">Rule by {match.author}</p>}
            {match.matched_strings?.map((evidence, evidenceIndex) => (
              <div className="rule-evidence-row" key={`${evidence.identifier}-${evidence.offset}-${evidenceIndex}`}>
                <span>{evidence.identifier} <b>@ {evidence.offset}</b></span>
                <code>{evidence.matched_data || '[non-text bytes]'}</code>
              </div>
            ))}
            {match.matched_fields?.map((evidence, evidenceIndex) => (
              <div className="rule-evidence-row" key={`${evidence.field}-${evidenceIndex}`}>
                <span>{evidence.field} <b>{evidence.modifier}</b> {JSON.stringify(evidence.expected)}</span>
                <code>{JSON.stringify(evidence.actual_value)}</code>
              </div>
            ))}
          </div>
        </details>
      ))}
    </div>
  )
}

export function ConfirmModal({ kicker, title, confirmLabel, busy, onCancel, onConfirm, children }: {
  kicker: string
  title: string
  confirmLabel: string
  busy: boolean
  onCancel: () => void
  onConfirm: () => void
  children: ReactNode
}) {
  useEscape(onCancel, busy)
  return (
    <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onCancel() }}>
      <section className="quarantine-modal" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
        <header className="modal-header">
          <span className="modal-icon quarantine-purge-icon"><ShieldAlert size={18} /></span>
          <div>
            <span className="modal-kicker">{kicker}</span>
            <h2 id="confirm-title">{title}</h2>
          </div>
          <button className="modal-close" onClick={onCancel} disabled={busy} aria-label="Close dialog"><X size={18} /></button>
        </header>
        <div className="modal-content">{children}</div>
        <footer className="modal-actions">
          <button className="modal-cancel" onClick={onCancel} disabled={busy}>Cancel</button>
          <button className="quarantine-confirm-purge" onClick={onConfirm} disabled={busy}>
            {busy ? <LoaderCircle size={15} className="spin" /> : <ShieldAlert size={15} />}
            <span>{busy ? 'Queueing…' : confirmLabel}</span>
          </button>
        </footer>
      </section>
    </div>
  )
}

/** Keeps one broken view from blanking the whole Console. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { message: string }> {
  state = { message: '' }

  static getDerivedStateFromError(error: unknown) {
    return { message: error instanceof Error ? error.message : 'Unknown error' }
  }

  render() {
    if (!this.state.message) return this.props.children
    return (
      <div className="error-bar" role="alert">
        <AlertTriangle size={16} />
        <span>This view could not be displayed: {this.state.message}</span>
      </div>
    )
  }
}
