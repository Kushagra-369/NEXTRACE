import { useEffect, useState } from 'react'
import {
  Activity, Shield, ShieldCheck, ShieldAlert, Globe,
  Terminal, Download, RefreshCw, Lock, Server,
  CheckCircle2, XCircle, AlertTriangle, Zap
} from 'lucide-react'

const API = 'http://127.0.0.1:8001'

function App() {
  const [target, setTarget] = useState('http://127.0.0.1:3000')
  const [authorized, setAuthorized] = useState(false)
  const [health, setHealth] = useState('checking')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [reports, setReports] = useState([])
  const [showReports, setShowReports] = useState(false)
  const [tlsTarget, setTlsTarget] = useState('https://example.com')
  const [tlsResult, setTlsResult] = useState(null)
  const [tlsLoading, setTlsLoading] = useState(false)
  async function checkHealth() {
    try {
      const response = await fetch(`${API}/health`)
      if (!response.ok) throw new Error()
      setHealth('online')
    } catch {
      setHealth('offline')
    }
  }

  useEffect(() => {
    checkHealth()
  }, [])

  async function loadReports() {
    try {
      const response = await fetch(`${API}/api/reports`)
      if (!response.ok) throw new Error('Could not load reports')
      const data = await response.json()
      setReports(data.reports || [])
      setShowReports(true)
    } catch (err) {
      setError(err.message)
    }
  }

  async function runScan(event) {
    event.preventDefault()
    setLoading(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch(`${API}/api/web/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, authorized })
      })

      const data = await response.json()
      if (!response.ok) {
        throw new Error(data.detail || 'Analysis failed')
      }
      setResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'Could not connect to NEXTRACE API')
    } finally {
      setLoading(false)
    }
  }

  async function runTLSScan(event) {
    event.preventDefault()
    setTlsLoading(true)
    setError('')
    setTlsResult(null)

    try {
      const response = await fetch(`${API}/api/tls/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: tlsTarget,
          authorized
        })
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'TLS analysis failed')
      }

      setTlsResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'TLS analysis failed')
    } finally {
      setTlsLoading(false)
    }
  }

  function downloadReport() {
    if (!result) return
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-report.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  function downloadTLSReport() {
    if (!tlsResult) return
    const blob = new Blob([JSON.stringify(tlsResult, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-tls-report.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const present = result?.headers.filter(h => h.status === 'present').length || 0
  const missing = result?.headers.filter(h => h.status === 'missing').length || 0
  const notApplicable = result?.headers.filter(h => h.status === 'not_applicable').length || 0

  return (
    <main className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Shield size={23} /></div>
          <div>
            <h2>NEXTRACE<span>.</span></h2>
            <small>SECURITY INTELLIGENCE</small>
          </div>
        </div>

        <div className="side-label">WORKSPACE</div>
        <div className="nav-item active"><Activity size={17} /> Dashboard</div>
        <div className="nav-item"><Globe size={17} /> Web Analyzer</div>
        <button className={`nav-item ${showReports ? "active" : ""}`} onClick={loadReports}><Terminal size={17} /> Reports</button>

        <div className="sidebar-bottom">
          <div className="version">NEXTRACE v1.1.0</div>
          <div className="local-note"><Lock size={13} /> Local environment</div>
        </div>
      </aside>

      <section className="main-area">
        <header className="topbar">
          <div className="breadcrumb">Workspace / <span>Dashboard</span></div>
          <div className="api-status">
            <span className={`status-dot ${health}`} />
            API {health.toUpperCase()}
            <button className="icon-button" onClick={checkHealth} title="Refresh API status">
              <RefreshCw size={15} />
            </button>
          </div>
        </header>

        <div className="content">
          <div className="welcome">
            <div>
              <div className="eyebrow"><Zap size={14} /> SECURITY OPERATIONS CENTER</div>
              <h1>Security <span>Dashboard</span></h1>
              <p>Monitor, analyze and assess your authorized web assets.</p>
            </div>
            <div className="live-tag"><span className="status-dot online" /> SYSTEM READY</div>
          </div>

          <div className="stats-grid">
            <div className="stat-card">
              <div className="stat-top"><span>API STATUS</span><Activity size={17} /></div>
              <strong className={health === 'online' ? 'green' : 'red'}>{health.toUpperCase()}</strong>
              <small>Backend connection</small>
            </div>
            <div className="stat-card">
              <div className="stat-top"><span>HEADERS CHECKED</span><Shield size={17} /></div>
              <strong>{result ? result.headers.length : '—'}</strong>
              <small>Security response headers</small>
            </div>
            <div className="stat-card">
              <div className="stat-top"><span>PROTECTIONS PRESENT</span><ShieldCheck size={17} /></div>
              <strong className="green">{result ? present : '—'}</strong>
              <small>Headers detected</small>
            </div>
            <div className="stat-card">
              <div className="stat-top"><span>MISSING HEADERS</span><ShieldAlert size={17} /></div>
              <strong className="amber">{result ? missing : '—'}</strong>
              <small>Require review</small>
            </div>
          </div>

          <div className="section-heading">
            <div><h2>Web Security Analyzer</h2><p>Passive HTTP response-header assessment</p></div>
            <span className="passive-badge">PASSIVE SCAN</span>
          </div>

          <form className="scan-panel" onSubmit={runScan}>
            <label htmlFor="target">TARGET URL</label>
            <div className="target-input">
              <Globe size={18} />
              <input id="target" value={target} onChange={e => setTarget(e.target.value)}
                placeholder="https://your-authorized-domain.com" required />
            </div>
            <label className="authorization">
              <input type="checkbox" checked={authorized}
                onChange={e => setAuthorized(e.target.checked)} />
              I own this target or have explicit permission to assess it.
            </label>
            <button className="scan-button" disabled={loading || !authorized || health !== 'online'}>
              {loading ? <><RefreshCw className="spin" size={17} /> ANALYZING...</> :
                <><Activity size={17} /> RUN SECURITY ANALYSIS</>}
            </button>
            {error && <div className="error-message"><AlertTriangle size={16} />{error}</div>}
            {!authorized && <div className="hint">Confirm authorization to enable analysis.</div>}
          </form>

          <section className="section-heading">
            <div>
              <h2>TLS Certificate Analyzer</h2>
              <p>Inspect HTTPS certificate and connection details</p>
            </div>
            <span className="passive-badge">TLS CHECK</span>
          </section>

          <form className="scan-panel" onSubmit={runTLSScan}>
            <label htmlFor="tls-target">HTTPS TARGET</label>

            <div className="target-input">
              <Lock size={18} />
              <input
                id="tls-target"
                type="url"
                value={tlsTarget}
                onChange={e => setTlsTarget(e.target.value)}
                placeholder="https://your-authorized-domain.com"
                required
              />
            </div>

            <button
              className="scan-button"
              disabled={tlsLoading || !authorized || health !== 'online'}
            >
              {tlsLoading ? 'ANALYZING TLS...' : 'RUN TLS ANALYSIS'}
            </button>
          </form>

          {result && (
            <>
              <div className="result-heading">
                <div><h2>Analysis Results</h2><p>{result.final_url}</p></div>
                <button className="download-button" onClick={downloadReport}>
                  <Download size={16} /> Export JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>HTTP STATUS</span><strong>{result.status_code}</strong></div>
                <div><span>SERVER</span><strong>{result.server}</strong></div>
                <div><span>CONTENT TYPE</span><strong>{result.content_type}</strong></div>
                <div><span>NOT APPLICABLE</span><strong>{notApplicable}</strong></div>
              </div>

              <div className="headers-grid">
                {result.headers.map(item => (
                  <div className="header-card" key={item.header}>
                    <div className="header-icon">
                      {item.status === 'present' ? <CheckCircle2 className="green" /> :
                        item.status === 'missing' ? <XCircle className="amber" /> :
                          <AlertTriangle className="muted" />}
                    </div>
                    <div className="header-info">
                      <strong>{item.description}</strong>
                      <small>{item.header}</small>
                    </div>
                    <span className={`header-status ${item.status}`}>
                      {item.status.replace('_', ' ').toUpperCase()}
                    </span>
                  </div>
                ))}
              </div>
              <p className="disclaimer">Missing headers are configuration observations, not proof of an exploitable vulnerability.</p>
            </>
          )}

          {tlsResult && (
            <section className="reports-section">
              <div className="result-heading">
                <div>
                  <h2>TLS Analysis Results</h2>
                  <p>{tlsResult.target || tlsTarget}</p>
                </div>
                <button className="download-button" onClick={downloadTLSReport}>
                  <Download size={16} /> Export TLS JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>TLS VERSION</span><strong>{tlsResult.tls_version || '—'}</strong></div>
                <div><span>CIPHER</span><strong>{tlsResult.cipher || '—'}</strong></div>
                <div><span>CERTIFICATE</span><strong>{tlsResult.certificate_valid ? 'VALID' : 'CHECK'}</strong></div>
                <div><span>DAYS REMAINING</span><strong>{tlsResult.days_remaining ?? '—'}</strong></div>
              </div>

              <div className="header-card">
                <div className="header-icon">
                  {tlsResult.certificate_valid
                    ? <CheckCircle2 className="green" />
                    : <AlertTriangle className="amber" />}
                </div>
                <div className="header-info">
                  <strong>Certificate issuer</strong>
                  <small>{tlsResult.issuer || 'Not available'}</small>
                </div>
              </div>

              <div className="header-card">
                <div className="header-icon"><Lock className="green" /></div>
                <div className="header-info">
                  <strong>Certificate subject</strong>
                  <small>{tlsResult.subject || 'Not available'}</small>
                </div>
              </div>

              <div className="header-card">
                <div className="header-icon"><Activity className="muted" /></div>
                <div className="header-info">
                  <strong>Certificate expiry</strong>
                  <small>{tlsResult.expiry || 'Not available'}</small>
                </div>
              </div>
            </section>
          )}

          {!result && (
            <div className="empty-state">
              <div className="empty-icon"><Server size={25} /></div>
              <h3>Awaiting analysis</h3>
              <p>Submit an authorized target to view security findings here.</p>
            </div>
          )}

          {showReports && (
            <section className="reports-section">
              <div className="result-heading">
                <div>
                  <h2>Scan History</h2>
                  <p>{reports.length} saved reports</p>
                </div>
                <button className="download-button" onClick={loadReports}>
                  <RefreshCw size={15} /> Refresh
                </button>
              </div>
              <div className="history-table">
                {reports.length === 0 ? (
                  <p>No saved reports yet.</p>
                ) : reports.map(report => (
                  <div className="history-row" key={report.filename}>
                    <div>
                      <strong>{report.target}</strong>
                      <small>{report.filename}</small>
                    </div>
                    <span>{report.type === 'TLS' ? 'TLS Certificate' : `HTTP ${report.status_code ?? '—'}`}</span>
                    <span>{report.headers_checked} headers</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          <footer> NEXTRACE <span>•</span> Built for authorized security assessment <span>•</span> v1.1.0 </footer>
        </div>
      </section>
    </main>
  )
}

export default App
