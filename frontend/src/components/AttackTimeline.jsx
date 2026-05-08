import { useCallback, useEffect, useState } from 'react'

const SEV_COLORS = {
  CRITICAL: 'var(--sev-critical)',
  HIGH:     'var(--sev-high)',
  MEDIUM:   'var(--sev-medium)',
  LOW:      'var(--sev-low)',
}

function fmtDateTime(ts) {
  if (!ts) return '—'
  try {
    return new Date(ts).toLocaleString([], {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit',
    })
  } catch { return ts }
}

function TimelineEntry({ event, index }) {
  const sev = (event.severity || 'LOW').toLowerCase()
  const color = SEV_COLORS[event.severity] || SEV_COLORS.LOW

  return (
    <div
      className="timeline-item"
      role="listitem"
      style={{ animationDelay: `${index * 0.04}s` }}
    >
      <div
        className={`timeline-dot ${sev}`}
        aria-label={`${event.severity} severity`}
      />
      <div className="timeline-content">
        <div className="timeline-label">
          {event.label || event.event_type?.replace(/_/g, ' ')}
          <span style={{
            marginLeft: '0.5rem',
            fontSize: '0.65rem',
            fontFamily: 'var(--font-mono)',
            color,
            opacity: 0.85,
          }}>
            [{event.severity}]
          </span>
        </div>
        <div className="timeline-ip">
          {event.source_ip}
          {event.country && (
            <span style={{ marginLeft: '0.5rem', opacity: 0.65, fontFamily: 'var(--font-sans)', fontSize: '0.7rem' }}>
              · {event.country}
            </span>
          )}
        </div>
        <div className="timeline-ts">{fmtDateTime(event.timestamp)}</div>
        {event.recommendation && (
          <div style={{
            marginTop: '0.3rem',
            fontSize: '0.68rem',
            color: 'var(--text-muted)',
            lineHeight: 1.4,
            borderLeft: `2px solid ${color}`,
            paddingLeft: '0.5rem',
            opacity: 0.8,
          }}>
            💡 {event.recommendation.slice(0, 100)}{event.recommendation.length > 100 ? '…' : ''}
          </div>
        )}
      </div>
    </div>
  )
}

export function AttackTimeline() {
  const [threats, setThreats] = useState([])
  const [loading, setLoading] = useState(true)

  const fetch_threats = useCallback(async () => {
    try {
      const res = await fetch('/api/threats?severity=CRITICAL&limit=30')
      if (!res.ok) return
      const critical = await res.json()
      const res2 = await fetch('/api/threats?severity=HIGH&limit=20')
      const high = res2.ok ? await res2.json() : []
      const combined = [...critical, ...high]
        .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
      setThreats(combined)
    } catch { /* silent */ } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetch_threats()
    const id = setInterval(fetch_threats, 8000)
    return () => clearInterval(id)
  }, [fetch_threats])

  return (
    <div className="card timeline-panel" id="attack-timeline-panel">
      <div className="card-header">
        <div className="card-title">
          <span className="icon">📋</span> Attack Timeline
        </div>
        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
          CRIT + HIGH
        </span>
      </div>

      {loading ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} style={{ display: 'flex', gap: '1rem', alignItems: 'flex-start' }}>
              <div className="skeleton" style={{ width: 10, height: 10, borderRadius: '50%', flexShrink: 0, marginTop: 4 }} />
              <div style={{ flex: 1 }}>
                <div className="skeleton" style={{ height: 14, marginBottom: 6, width: '70%' }} />
                <div className="skeleton" style={{ height: 11, width: '50%' }} />
              </div>
            </div>
          ))}
        </div>
      ) : threats.length === 0 ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem', fontSize: '0.85rem' }}>
          No critical/high incidents recorded
        </div>
      ) : (
        <div className="timeline-list" role="list">
          {threats.map((t, i) => (
            <TimelineEntry key={t.id ?? `${t.source_ip}-${i}`} event={t} index={i} />
          ))}
        </div>
      )}
    </div>
  )
}
