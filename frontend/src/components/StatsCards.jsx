import { useEffect, useState } from 'react'

const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

function AnimatedNumber({ value }) {
  const [display, setDisplay] = useState(0)

  useEffect(() => {
    if (value === 0) { setDisplay(0); return }
    let start = 0
    const end = value
    const duration = 800
    const step = (end - start) / (duration / 16)
    let current = start
    const timer = setInterval(() => {
      current += step
      if (current >= end) {
        setDisplay(end)
        clearInterval(timer)
      } else {
        setDisplay(Math.floor(current))
      }
    }, 16)
    return () => clearInterval(timer)
  }, [value])

  return <>{display.toLocaleString()}</>
}

export function StatsCards({ stats, loading }) {
  const cards = [
    {
      id: 'total-events',
      icon: '📡',
      label: 'Total Events',
      value: stats?.total_events ?? 0,
      colorClass: 'blue',
      trend: 'Ingested log entries',
    },
    {
      id: 'threats-detected',
      icon: '⚠️',
      label: 'Threats Detected',
      value: stats?.threat_count ?? 0,
      colorClass: 'orange',
      trend: `${stats?.high_count ?? 0} HIGH · ${stats?.medium_count ?? 0} MED`,
    },
    {
      id: 'critical-alerts',
      icon: '🔴',
      label: 'Critical Alerts',
      value: stats?.critical_count ?? 0,
      colorClass: 'red',
      trend: 'Immediate action required',
    },
    {
      id: 'ips-monitored',
      icon: '🌐',
      label: 'IPs Monitored',
      value: stats?.ips_monitored ?? 0,
      colorClass: 'green',
      trend: `${(stats?.top_ips ?? []).length} top attackers tracked`,
    },
  ]

  const critPct = stats?.threat_count
    ? Math.round((stats.critical_count / stats.threat_count) * 100)
    : 0

  return (
    <div className="stats-grid">
      {cards.map(card => (
        <div key={card.id} id={card.id} className={`stat-card ${card.colorClass}`}>
          {loading ? (
            <>
              <div className="skeleton" style={{ width: 44, height: 44, borderRadius: 10, marginBottom: 16 }} />
              <div className="skeleton" style={{ width: '60%', height: 40, marginBottom: 8 }} />
              <div className="skeleton" style={{ width: '80%', height: 14 }} />
            </>
          ) : (
            <>
              <div className={`stat-icon ${card.colorClass}`}>{card.icon}</div>
              <div className="stat-value">
                <AnimatedNumber value={card.value} />
              </div>
              <div className="stat-label">{card.label}</div>
              <div className="stat-change">{card.trend}</div>
            </>
          )}
        </div>
      ))}
    </div>
  )
}
