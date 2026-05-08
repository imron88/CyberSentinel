import { useCallback, useEffect, useRef, useState } from 'react'

const SEVERITY_MAP = {
  CRITICAL: { cls: 'critical', label: 'CRIT', icon: '🔴' },
  HIGH:     { cls: 'high',     label: 'HIGH', icon: '🟠' },
  MEDIUM:   { cls: 'medium',   label: 'MED',  icon: '🟡' },
  LOW:      { cls: 'low',      label: 'LOW',  icon: '🔵' },
}

function fmtTime(ts) {
  if (!ts) return '—'
  try {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch { return ts }
}

function ThreatRow({ event }) {
  const sev = SEVERITY_MAP[event.severity] ?? SEVERITY_MAP.LOW
  const score = typeof event.anomaly_score === 'number'
    ? event.anomaly_score.toFixed(4)
    : '—'

  return (
    <div
      className={`feed-item ${sev.cls}`}
      role="listitem"
      aria-label={`${event.severity} threat from ${event.source_ip}`}
    >
      <span className={`badge badge-${sev.cls}`}>{sev.label}</span>

      <div>
        <div className="feed-ip">{event.source_ip}</div>
        <div className="feed-type">
          {event.label || event.event_type?.replace(/_/g, ' ')}
          {event.country && (
            <span style={{ marginLeft: '0.4rem', opacity: 0.65 }}>
              · {event.country}
            </span>
          )}
        </div>
      </div>

      <div style={{ textAlign: 'right' }}>
        <div className="feed-score">Score: {score}</div>
        <div className="feed-time">{fmtTime(event.timestamp)}</div>
      </div>
    </div>
  )
}

export function ThreatFeed({ wsAlerts }) {
  const [threats, setThreats] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [filter, setFilter] = useState('ALL')
  const intervalRef = useRef(null)
  const feedRef = useRef(null)
  const [autoScroll, setAutoScroll] = useState(true)

  const fetchThreats = useCallback(async () => {
    try {
      const url = filter === 'ALL' ? '/api/threats?limit=100' : `/api/threats?severity=${filter}&limit=100`
      const res = await fetch(url)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setThreats(data)
      setError(null)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }, [filter])

  // Merge live WS alerts at the top
  useEffect(() => {
    if (wsAlerts && wsAlerts.length > 0) {
      const latest = wsAlerts[0]
      setThreats(prev => {
        const already = prev.find(t => t.source_ip === latest.source_ip && t.event_type === latest.event_type)
        if (already) return prev
        return [latest, ...prev].slice(0, 200)
      })
    }
  }, [wsAlerts])

  useEffect(() => {
    fetchThreats()
    intervalRef.current = setInterval(fetchThreats, 5000)
    return () => clearInterval(intervalRef.current)
  }, [fetchThreats])

  // Auto scroll to top when new items appear
  useEffect(() => {
    if (autoScroll && feedRef.current) {
      feedRef.current.scrollTop = 0
    }
  }, [threats, autoScroll])

  const filters = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

  return (
    <div className="card threat-feed" id="threat-feed-panel">
      <div className="card-header">
        <div className="card-title">
          <span className="icon">⚡</span> Live Threat Feed
          {loading && <div className="loading-spinner" style={{ marginLeft: 8 }} />}
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          {/* Severity filter pills */}
          <div style={{ display: 'flex', gap: '0.3rem' }}>
            {filters.map(f => (
              <button
                key={f}
                id={`filter-${f.toLowerCase()}`}
                onClick={() => setFilter(f)}
                style={{
                  background: filter === f ? 'rgba(0,212,255,0.12)' : 'transparent',
                  border: `1px solid ${filter === f ? 'var(--neon-cyan)' : 'var(--border)'}`,
                  color: filter === f ? 'var(--neon-cyan)' : 'var(--text-muted)',
                  padding: '0.2rem 0.5rem',
                  borderRadius: 99,
                  fontSize: '0.68rem',
                  fontFamily: 'var(--font-mono)',
                  cursor: 'pointer',
                  transition: 'var(--transition)',
                }}
              >
                {f}
              </button>
            ))}
          </div>
          <button
            className="refresh-btn"
            onClick={fetchThreats}
            title="Refresh now"
          >
            ↺ Refresh
          </button>
        </div>
      </div>

      {error && (
        <div style={{
          padding: '0.75rem', background: 'rgba(255,45,91,0.1)',
          border: '1px solid rgba(255,45,91,0.3)', borderRadius: 8,
          fontSize: '0.78rem', color: 'var(--sev-critical)', marginBottom: '1rem',
        }}>
          ⚠ API Error: {error}. Backend may be starting up.
        </div>
      )}

      <div
        ref={feedRef}
        className="feed-list"
        role="list"
        onScroll={e => setAutoScroll(e.target.scrollTop < 40)}
      >
        {loading && threats.length === 0 ? (
          Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="skeleton" style={{ height: 64, borderRadius: 8 }} />
          ))
        ) : threats.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem', fontSize: '0.85rem' }}>
            No threats detected matching this filter
          </div>
        ) : (
          threats.map((t, i) => (
            <ThreatRow key={t.id ?? `${t.source_ip}-${i}`} event={t} />
          ))
        )}
      </div>

      <div style={{
        marginTop: '0.75rem',
        fontSize: '0.68rem',
        color: 'var(--text-muted)',
        fontFamily: 'var(--font-mono)',
        display: 'flex',
        justifyContent: 'space-between',
      }}>
        <span>{threats.length} events loaded</span>
        <span>Auto-refresh every 5s</span>
      </div>
    </div>
  )
}
