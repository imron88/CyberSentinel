import { useEffect, useState, useCallback } from 'react'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Legend, BarChart, Bar
} from 'recharts'

const SEV_COLORS = {
  CRITICAL: '#ff2d5b',
  HIGH:     '#ff6b35',
  MEDIUM:   '#ffd60a',
  LOW:      '#00d4ff',
}

function buildChartData(threats) {
  // Group by hour bucket
  const buckets = {}
  threats.forEach(t => {
    try {
      const d = new Date(t.timestamp)
      const key = `${d.getMonth()+1}/${d.getDate()} ${String(d.getHours()).padStart(2,'0')}:00`
      if (!buckets[key]) {
        buckets[key] = { time: key, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 }
      }
      const sev = t.severity || 'LOW'
      buckets[key][sev] = (buckets[key][sev] || 0) + 1
      buckets[key].total += 1
    } catch { /* skip malformed */ }
  })
  return Object.values(buckets)
    .sort((a, b) => a.time.localeCompare(b.time))
    .slice(-24)
}

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div style={{
      background: 'rgba(11,17,32,0.96)',
      border: '1px solid rgba(99,179,237,0.2)',
      borderRadius: 8,
      padding: '0.75rem 1rem',
      fontSize: '0.78rem',
    }}>
      <div style={{ color: 'var(--text-secondary)', marginBottom: '0.5rem', fontFamily: 'var(--font-mono)' }}>
        {label}
      </div>
      {payload.map(p => (
        <div key={p.dataKey} style={{ color: p.color, display: 'flex', gap: '0.75rem', justifyContent: 'space-between' }}>
          <span>{p.dataKey}</span>
          <span style={{ fontWeight: 700 }}>{p.value}</span>
        </div>
      ))}
    </div>
  )
}

export function SeverityChart() {
  const [threats, setThreats] = useState([])
  const [chartData, setChartData] = useState([])
  const [chartType, setChartType] = useState('area')
  const [loading, setLoading] = useState(true)

  const fetchData = useCallback(async () => {
    try {
      const res = await fetch('/api/threats?limit=500')
      if (!res.ok) return
      const data = await res.json()
      setThreats(data)
      setChartData(buildChartData(data))
    } catch { /* silent */ } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchData()
    const id = setInterval(fetchData, 10000)
    return () => clearInterval(id)
  }, [fetchData])

  // Severity distribution pie-like data
  const distData = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => ({
    name: sev,
    value: threats.filter(t => t.severity === sev).length,
  })).filter(d => d.value > 0)

  return (
    <div className="card chart-panel" id="severity-chart-panel">
      <div className="card-header">
        <div className="card-title">
          <span className="icon">📊</span> Threat Timeline
        </div>
        <div style={{ display: 'flex', gap: '0.4rem' }}>
          {['area', 'bar'].map(t => (
            <button
              key={t}
              id={`chart-type-${t}`}
              onClick={() => setChartType(t)}
              style={{
                background: chartType === t ? 'rgba(0,212,255,0.12)' : 'transparent',
                border: `1px solid ${chartType === t ? 'var(--neon-cyan)' : 'var(--border)'}`,
                color: chartType === t ? 'var(--neon-cyan)' : 'var(--text-muted)',
                padding: '0.2rem 0.6rem',
                borderRadius: 6,
                fontSize: '0.68rem',
                fontFamily: 'var(--font-mono)',
                cursor: 'pointer',
                transition: 'var(--transition)',
                textTransform: 'uppercase',
              }}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="skeleton" style={{ height: 200, borderRadius: 8 }} />
      ) : chartData.length === 0 ? (
        <div style={{ height: 200, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
          No timeline data yet
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={200}>
          {chartType === 'area' ? (
            <AreaChart data={chartData} margin={{ top: 5, right: 5, bottom: 5, left: -20 }}>
              <defs>
                {Object.entries(SEV_COLORS).map(([sev, color]) => (
                  <linearGradient key={sev} id={`grad-${sev}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={color} stopOpacity={0.4} />
                    <stop offset="95%" stopColor={color} stopOpacity={0} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(99,179,237,0.06)" />
              <XAxis dataKey="time" tick={{ fill: 'var(--text-muted)', fontSize: 10, fontFamily: 'var(--font-mono)' }} tickLine={false} axisLine={false} />
              <YAxis tick={{ fill: 'var(--text-muted)', fontSize: 10 }} tickLine={false} axisLine={false} />
              <Tooltip content={<CustomTooltip />} />
              {Object.entries(SEV_COLORS).map(([sev, color]) => (
                <Area
                  key={sev}
                  type="monotone"
                  dataKey={sev}
                  stroke={color}
                  strokeWidth={1.5}
                  fill={`url(#grad-${sev})`}
                  stackId="1"
                />
              ))}
            </AreaChart>
          ) : (
            <BarChart data={chartData} margin={{ top: 5, right: 5, bottom: 5, left: -20 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(99,179,237,0.06)" />
              <XAxis dataKey="time" tick={{ fill: 'var(--text-muted)', fontSize: 10, fontFamily: 'var(--font-mono)' }} tickLine={false} axisLine={false} />
              <YAxis tick={{ fill: 'var(--text-muted)', fontSize: 10 }} tickLine={false} axisLine={false} />
              <Tooltip content={<CustomTooltip />} />
              {Object.entries(SEV_COLORS).map(([sev, color]) => (
                <Bar key={sev} dataKey={sev} fill={color} stackId="a" radius={sev === 'LOW' ? [4,4,0,0] : [0,0,0,0]} />
              ))}
            </BarChart>
          )}
        </ResponsiveContainer>
      )}

      {/* Severity distribution mini-legend */}
      <div style={{ display: 'flex', gap: '1rem', marginTop: '1rem', flexWrap: 'wrap' }}>
        {distData.map(d => (
          <div key={d.name} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <div style={{ width: 8, height: 8, borderRadius: 2, background: SEV_COLORS[d.name] }} />
            <span style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
              {d.name}: <strong style={{ color: 'var(--text-primary)' }}>{d.value}</strong>
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
