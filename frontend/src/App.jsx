import { useCallback, useEffect, useState } from 'react'
import { AlertToast } from './components/AlertToast.jsx'
import { AttackTimeline } from './components/AttackTimeline.jsx'
import { SeverityChart } from './components/SeverityChart.jsx'
import { StatsCards } from './components/StatsCards.jsx'
import { ThreatFeed } from './components/ThreatFeed.jsx'
import { TopAttackers } from './components/TopAttackers.jsx'
import { useWebSocket } from './hooks/useWebSocket.js'

export default function App() {
  const [stats, setStats] = useState(null)
  const [statsLoading, setStatsLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)

  const { alerts, connected, dismissAlert } = useWebSocket()

  const fetchStats = useCallback(async () => {
    try {
      const res = await fetch('/api/stats')
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const data = await res.json()
      setStats(data)
      setLastUpdated(new Date())
    } catch {
      /* backend may still be bootstrapping */
    } finally {
      setStatsLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchStats()
    const id = setInterval(fetchStats, 8000)
    return () => clearInterval(id)
  }, [fetchStats])

  // Update stats whenever a new WS alert arrives
  useEffect(() => {
    if (alerts.length > 0) fetchStats()
  }, [alerts, fetchStats])

  const fmtTime = (d) =>
    d ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : ''

  const threatLevel = () => {
    const crit = stats?.critical_count ?? 0
    if (crit > 5)  return { label: 'CRITICAL', color: 'var(--sev-critical)' }
    if (crit > 0)  return { label: 'HIGH',     color: 'var(--sev-high)' }
    if ((stats?.threat_count ?? 0) > 0) return { label: 'MEDIUM', color: 'var(--sev-medium)' }
    return { label: 'NORMAL',   color: 'var(--neon-green)' }
  }

  const tl = threatLevel()

  return (
    <div className="app-wrapper">
      {/* ── Header ──────────────────────────────────────────── */}
      <header className="app-header" role="banner">
        <div className="header-logo">
          <div className="logo-icon">🛡️</div>
          <div>
            <h1>CyberSentinel</h1>
            <span className="tagline">AI-Powered Threat Detection</span>
          </div>
        </div>

        <div className="header-status">
          {/* WebSocket status */}
          <div className="status-badge">
            <div className="status-dot" style={{ background: connected ? 'var(--neon-green)' : 'var(--sev-critical)', boxShadow: `0 0 8px ${connected ? 'var(--neon-green)' : 'var(--sev-critical)'}` }} />
            {connected ? 'LIVE' : 'RECONNECTING'}
          </div>

          {/* Threat level */}
          <div className="status-badge">
            <div style={{ width: 8, height: 8, borderRadius: 2, background: tl.color }} />
            <span style={{ color: tl.color, fontWeight: 600 }}>THREAT: {tl.label}</span>
          </div>

          {/* Last updated */}
          {lastUpdated && (
            <div className="status-badge">
              🕐 {fmtTime(lastUpdated)}
            </div>
          )}

          {/* WS alert count badge */}
          {alerts.length > 0 && (
            <div style={{
              background: 'rgba(255,45,91,0.15)',
              border: '1px solid rgba(255,45,91,0.4)',
              color: 'var(--sev-critical)',
              padding: '0.25rem 0.6rem',
              borderRadius: 99,
              fontSize: '0.72rem',
              fontFamily: 'var(--font-mono)',
              fontWeight: 700,
              animation: 'pulse-dot 1s infinite',
            }}>
              🚨 {alerts.length} live
            </div>
          )}
        </div>
      </header>

      {/* ── Dashboard grid ──────────────────────────────────── */}
      <main className="main-grid" role="main">
        {/* Row 1: Stats */}
        <StatsCards stats={stats} loading={statsLoading} />

        {/* Row 2: Threat Feed + Chart */}
        <ThreatFeed wsAlerts={alerts} />
        <SeverityChart />

        {/* Row 3: Timeline + Top Attackers */}
        <AttackTimeline />
        <TopAttackers />
      </main>

      {/* ── Toast alerts (WS) ───────────────────────────────── */}
      <AlertToast alerts={alerts} onDismiss={dismissAlert} />
    </div>
  )
}
