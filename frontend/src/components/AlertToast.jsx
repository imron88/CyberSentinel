import { useEffect, useRef, useState } from 'react'

export function AlertToast({ alerts, onDismiss }) {
  return (
    <div className="toast-container">
      {alerts.map(alert => (
        <ToastItem key={alert.id} alert={alert} onDismiss={onDismiss} />
      ))}
    </div>
  )
}

function ToastItem({ alert, onDismiss }) {
  const [exiting, setExiting] = useState(false)
  const timerRef = useRef(null)

  useEffect(() => {
    timerRef.current = setTimeout(() => {
      setExiting(true)
      setTimeout(() => onDismiss(alert.id), 320)
    }, 5000)
    return () => clearTimeout(timerRef.current)
  }, [alert.id, onDismiss])

  const handleClose = () => {
    clearTimeout(timerRef.current)
    setExiting(true)
    setTimeout(() => onDismiss(alert.id), 320)
  }

  const sev = (alert.severity || 'HIGH').toLowerCase()
  const sevColors = {
    critical: 'var(--sev-critical)',
    high:     'var(--sev-high)',
    medium:   'var(--sev-medium)',
    low:      'var(--sev-low)',
  }
  const color = sevColors[sev] || sevColors.high

  return (
    <div
      className={`toast ${exiting ? 'exiting' : ''}`}
      style={{ borderColor: color, cursor: 'pointer' }}
      onClick={handleClose}
      role="alert"
      aria-live="assertive"
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: '2px', background: `linear-gradient(90deg, ${color}, transparent)` }} />

      <div className="toast-header">
        <span className="toast-siren">🚨</span>
        <span className="toast-title" style={{ color }}>
          {alert.severity || 'HIGH'} ALERT
        </span>
        <span style={{ marginLeft: 'auto', fontSize: '0.7rem', color: 'var(--text-muted)' }}>✕</span>
      </div>

      <div className="toast-ip">{alert.source_ip}</div>

      <div className="toast-body" style={{ marginTop: '0.35rem' }}>
        <strong style={{ color: 'var(--text-primary)' }}>{alert.label || alert.event_type}</strong>
        {alert.country && (
          <span style={{ marginLeft: '0.5rem', opacity: 0.7 }}>
            {getFlag(alert.country_code)} {alert.country}
          </span>
        )}
        <div style={{ marginTop: '0.2rem' }}>
          Score: <span style={{ fontFamily: 'var(--font-mono)', color }}>{alert.anomaly_score?.toFixed(4)}</span>
        </div>
      </div>

      <div className="toast-progress" style={{ background: color }} />
    </div>
  )
}

function getFlag(cc) {
  if (!cc || cc === 'LAN') return '🏠'
  const flags = {
    US:'🇺🇸',CN:'🇨🇳',RU:'🇷🇺',DE:'🇩🇪',FR:'🇫🇷',GB:'🇬🇧',BR:'🇧🇷',
    IN:'🇮🇳',JP:'🇯🇵',KR:'🇰🇷',NL:'🇳🇱',CA:'🇨🇦',AU:'🇦🇺',SG:'🇸🇬',
    HK:'🇭🇰',UA:'🇺🇦',TR:'🇹🇷',IR:'🇮🇷',VN:'🇻🇳',
  }
  return flags[cc?.toUpperCase()] || '🌐'
}
