import { useCallback, useEffect, useState } from 'react'

const SEV_COLORS = {
  CRITICAL: 'var(--sev-critical)',
  HIGH:     'var(--sev-high)',
  MEDIUM:   'var(--sev-medium)',
  LOW:      'var(--sev-low)',
}

const FLAG_MAP = {
  US:'🇺🇸',CN:'🇨🇳',RU:'🇷🇺',DE:'🇩🇪',FR:'🇫🇷',GB:'🇬🇧',
  BR:'🇧🇷',IN:'🇮🇳',JP:'🇯🇵',KR:'🇰🇷',NL:'🇳🇱',CA:'🇨🇦',
  AU:'🇦🇺',SG:'🇸🇬',HK:'🇭🇰',UA:'🇺🇦',TR:'🇹🇷',IR:'🇮🇷',
  VN:'🇻🇳',ID:'🇮🇩',PK:'🇵🇰',
}

function getFlag(cc) {
  if (!cc || cc === 'LAN') return '🏠'
  return FLAG_MAP[cc?.toUpperCase()] || '🌐'
}

function fmtRelative(ts) {
  if (!ts) return '—'
  try {
    const diff = Date.now() - new Date(ts).getTime()
    const mins = Math.floor(diff / 60000)
    if (mins < 1)  return 'just now'
    if (mins < 60) return `${mins}m ago`
    const hrs = Math.floor(mins / 60)
    if (hrs < 24)  return `${hrs}h ago`
    return `${Math.floor(hrs / 24)}d ago`
  } catch { return ts }
}

const RANK_CLASSES = ['rank-1', 'rank-2', 'rank-3', 'rank-4', 'rank-5']

export function TopAttackers() {
  const [attackers, setAttackers] = useState([])
  const [loading, setLoading] = useState(true)

  const fetchAttackers = useCallback(async () => {
    try {
      const res = await fetch('/api/top-attackers')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setAttackers(data)
    } catch { /* silent */ } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchAttackers()
    const id = setInterval(fetchAttackers, 10000)
    return () => clearInterval(id)
  }, [fetchAttackers])

  const maxCount = Math.max(...attackers.map(a => a.threat_count || 0), 1)

  return (
    <div className="card attackers-panel" id="top-attackers-panel">
      <div className="card-header">
        <div className="card-title">
          <span className="icon">🎯</span> Top Attackers
        </div>
        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
          by threat count
        </span>
      </div>

      {loading ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton" style={{ height: 52, borderRadius: 8 }} />
          ))}
        </div>
      ) : attackers.length === 0 ? (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem', fontSize: '0.85rem' }}>
          No attacker data available
        </div>
      ) : (
        <table className="attackers-table" aria-label="Top attackers table">
          <thead>
            <tr>
              <th>#</th>
              <th>IP Address</th>
              <th>Origin</th>
              <th>Threats</th>
              <th>Severity</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {attackers.slice(0, 5).map((attacker, i) => {
              const sev = attacker.severity || 'LOW'
              const color = SEV_COLORS[sev] || SEV_COLORS.LOW
              const pct = Math.round((attacker.threat_count / maxCount) * 100)
              return (
                <tr
                  key={attacker.ip || attacker.source_ip}
                  id={`attacker-row-${i + 1}`}
                  style={{ cursor: 'default' }}
                >
                  <td>
                    <span className={`rank-badge ${RANK_CLASSES[i]}`}>{i + 1}</span>
                  </td>
                  <td>
                    <div className="attacker-ip">{attacker.ip || attacker.source_ip}</div>
                    {attacker.city && attacker.city !== 'Unknown' && (
                      <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: 1 }}>
                        {attacker.city}
                      </div>
                    )}
                  </td>
                  <td className="attacker-country">
                    <span style={{ fontSize: '1.1rem', marginRight: '0.3rem' }}>
                      {getFlag(attacker.country_code)}
                    </span>
                    {attacker.country || '—'}
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                      <span className="attacker-count" style={{ color }}>{attacker.threat_count}</span>
                      {/* mini threat bar */}
                      <div style={{ height: 3, borderRadius: 99, background: 'var(--border)', width: 60 }}>
                        <div style={{ height: '100%', borderRadius: 99, background: color, width: `${pct}%`, transition: 'width 0.5s ease' }} />
                      </div>
                    </div>
                  </td>
                  <td>
                    <span className={`badge badge-${sev.toLowerCase()}`}>{sev}</span>
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}>
                    {fmtRelative(attacker.last_seen)}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </div>
  )
}
