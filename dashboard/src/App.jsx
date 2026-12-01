import { useEffect, useState } from 'react'
import {
  Activity, Shield, ShieldCheck, ShieldAlert, Globe,
  Terminal, Download, RefreshCw, Lock, Server,
  CheckCircle2, XCircle, AlertTriangle, Zap
} from 'lucide-react'

const API = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8001'

function App() {
  const [target, setTarget] = useState('http://127.0.0.1:3000')
  const [authorized, setAuthorized] = useState(false)
  const [adminUser, setAdminUser] = useState('')
  const [adminPass, setAdminPass] = useState('')
  const [adminAuth, setAdminAuth] = useState('')
  const [adminError, setAdminError] = useState('')

  function adminFetch(url, options = {}) {
    return fetch(url, {
      ...options,
      headers: {
        ...options.headers,
        Authorization: `Basic ${adminAuth}`,
      },
    })
  }

  async function loginAdmin(event) {
    event.preventDefault()
    setAdminError('')
    const token = btoa(`${adminUser}:${adminPass}`)
    try {
      const response = await fetch(`${API}/api/reports`, {
        headers: { Authorization: `Basic ${token}` },
      })
      if (!response.ok) throw new Error('Invalid admin credentials')
      const data = await response.json()
      setAdminAuth(token)
      setAdminPass('')
      setReports(data.reports || [])
    } catch (err) {
      setAdminError(err.message)
    }
  }

  function logoutAdmin() {
    setAdminAuth('')
    setAdminUser('')
    setReports([])
    setShowReports(false)
  }

  const [health, setHealth] = useState('checking')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [reports, setReports] = useState([])
  const [showReports, setShowReports] = useState(false)
  const [activePage, setActivePage] = useState('dashboard')
  const [tlsTarget, setTlsTarget] = useState('https://example.com')
  const [tlsResult, setTlsResult] = useState(null)
  const [tlsLoading, setTlsLoading] = useState(false)
  async function checkHealth() {
    try {
      const response = await fetch(`${API}/api/health`)
      if (!response.ok) throw new Error()
      setHealth('online')
    } catch {
      setHealth('offline')
    }
  }

  useEffect(() => {
    checkHealth()
  }, [])

  useEffect(() => {
    if (showReports) {
      document.getElementById('reports')?.scrollIntoView({ behavior: 'smooth' })
    }
  }, [showReports])

  function navigateTo(page) {
    setActivePage(page)
    if (page === 'reports') loadReports()
    else {
      setShowReports(false)
      document.getElementById(page === 'web' ? 'web-analyzer' : 'dashboard-top')?.scrollIntoView({ behavior: 'smooth' })
    }
  }

  async function loadReports() {
    try {
      const response = await adminFetch(`${API}/api/reports`)
      if (!response.ok) throw new Error('Could not load reports')
      const data = await response.json()
      setReports(data.reports || [])
      setShowReports(true)
      setActivePage('reports')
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
    } catch (err) {
      setError(err.message || 'TLS analysis failed')
    } finally {
      setTlsLoading(false)
    }
  }

  const [linuxResult, setLinuxResult] = useState(null)
  const [linuxLoading, setLinuxLoading] = useState(false)

  async function runLinuxAudit() {
    setLinuxLoading(true)
    setError('')
    setLinuxResult(null)
    try {
      const response = await adminFetch(`${API}/api/linux/audit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authorized })
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Linux audit failed')
      setLinuxResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'Linux audit failed')
    } finally {
      setLinuxLoading(false)
    }
  }

  function downloadLinuxReport() {
    if (!linuxResult) return
    const blob = new Blob([JSON.stringify(linuxResult, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-linux-audit.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const [hostResult, setHostResult] = useState(null)
  const [hostLoading, setHostLoading] = useState(false)

  async function runHostAudit() {
    setHostLoading(true)
    setError('')
    setHostResult(null)

    try {
      const response = await adminFetch(`${API}/api/host/audit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authorized })
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Host audit failed')
      setHostResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'Host audit failed')
    } finally {
      setHostLoading(false)
    }
  }

  function downloadHostReport() {
    if (!hostResult) return
    const blob = new Blob([JSON.stringify(hostResult, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-host-network-report.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const [processResult, setProcessResult] = useState(null)
  const [processLoading, setProcessLoading] = useState(false)

  const [intelligenceResult, setIntelligenceResult] = useState(null)
  const [intelligenceLoading, setIntelligenceLoading] = useState(false)

  async function runIntelligenceAnalysis() {
    setIntelligenceLoading(true)
    setError('')
    setIntelligenceResult(null)

    try {
      const response = await adminFetch(`${API}/api/intelligence/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authorized })
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Intelligence analysis failed')
      setIntelligenceResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'Intelligence analysis failed')
    } finally {
      setIntelligenceLoading(false)
    }
  }

  function downloadIntelligenceReport() {
    if (!intelligenceResult) return
    const blob = new Blob([JSON.stringify(intelligenceResult, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-security-intelligence.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  async function runProcessAudit() {
    setProcessLoading(true)
    setError('')
    setProcessResult(null)

    try {
      const response = await adminFetch(`${API}/api/process/audit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ authorized })
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Process audit failed')
      setProcessResult(data)
      loadReports()
    } catch (err) {
      setError(err.message || 'Process audit failed')
    } finally {
      setProcessLoading(false)
    }
  }

  function downloadProcessReport() {
    if (!processResult) return
    const blob = new Blob([JSON.stringify(processResult, null, 2)], {
      type: 'application/json'
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'nextrace-process-service-report.json'
    link.click()
    URL.revokeObjectURL(url)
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
        <button className={`nav-item ${activePage === "dashboard" ? "active" : ""}`} onClick={() => navigateTo("dashboard")}><Activity size={17} /> Dashboard</button>
        <button className={`nav-item ${activePage === "web" ? "active" : ""}`} onClick={() => navigateTo("web")}><Globe size={17} /> Web Analyzer</button>
        <button className={`nav-item ${activePage === "reports" ? "active" : ""}`} onClick={() => adminAuth && navigateTo("reports")}><Terminal size={17} /> Reports</button>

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
          <div className="welcome" id="dashboard-top">
            <div>
              <div className="eyebrow"><Zap size={14} /> SECURITY OPERATIONS CENTER</div>
              <h1>Security <span>Dashboard</span></h1>
              <p>Monitor, analyze and assess your authorized web assets.</p>
            </div>
            <div className="live-tag"><span className="status-dot online" /> SYSTEM READY</div>
          </div>


          <section className="scan-panel">
            <div className="section-heading">
              <div>
                <h2>Administrator Access</h2>
                <p>Private audits and saved report history</p>
              </div>
              <span className="passive-badge">{adminAuth ? 'ADMIN CONNECTED' : 'PUBLIC DEMO'}</span>
            </div>
            {adminAuth ? (
              <button className="scan-button" onClick={logoutAdmin}>LOG OUT ADMIN</button>
            ) : (
              <form onSubmit={loginAdmin}>
                <label htmlFor="admin-user">ADMIN USERNAME</label>
                <input id="admin-user" value={adminUser}
                  onChange={e => setAdminUser(e.target.value)} required />
                <label htmlFor="admin-pass">ADMIN PASSWORD</label>
                <input id="admin-pass" type="password" value={adminPass}
                  onChange={e => setAdminPass(e.target.value)} required />
                <button className="scan-button" type="submit">ADMIN LOGIN</button>
                {adminError && <div className="error-message">{adminError}</div>}
              </form>
            )}
          </section>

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

          <div className="section-heading" id="web-analyzer">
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
              <section className="section-heading">
            <div>
              <h2>Linux Security Auditor</h2>
              <p>Read-only local host security assessment</p>
            </div>
            <span className="passive-badge">LOCAL AUDIT</span>
          </section>

          <div className="scan-panel">
            <p>Inspect SUID binaries, Linux capabilities, SSH configuration and cron permissions.</p>
            <button className="scan-button"
              onClick={runLinuxAudit}
              disabled={!adminAuth || linuxLoading || !authorized || health !== 'online'}>
              {linuxLoading ? 'AUDITING...' : 'RUN LINUX SECURITY AUDIT'}
            </button>

            {linuxResult && <>
              <div className="result-heading">
                <div>
                  <h2>Linux Audit Results</h2>
                  <p>{linuxResult.target}</p>
                </div>
                <button className="download-button" onClick={downloadLinuxReport}>
                  <Download size={16} /> Export JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>RISK SCORE</span><strong>{linuxResult.risk_score}/100</strong></div>
                <div><span>FINDINGS</span><strong>{linuxResult.finding_count}</strong></div>
                <div><span>CHECKS</span><strong>{linuxResult.checks_run?.length || 0}</strong></div>
                <div><span>HOST</span><strong>LOCAL</strong></div>
              </div>

              <div className="headers-grid">
                {linuxResult.findings.map((item, index) => (
                  <div className="header-card" key={`${item.check}-${index}`}>
                    <div className="header-icon">
                      {item.severity === 'high' || item.severity === 'critical'
                        ? <AlertTriangle className="amber" />
                        : <Shield size={19} />}
                    </div>
                    <div className="header-info">
                      <strong>{item.title}</strong>
                      <small>{item.check} · {item.evidence}</small>
                      <small>{item.recommendation}</small>
                    </div>
                    <span className={`header-status ${item.severity === 'info' ? 'present' : 'missing'}`}>
                      {item.severity.toUpperCase()}
                    </span>
                  </div>
                ))}
                {linuxResult.findings.length === 0 && <p>No findings returned.</p>}
              </div>
              <p className="disclaimer">{linuxResult.disclaimer}</p>
            </>}
          </div>

          <section className="section-heading">
            <div>
              <h2>Host Network Exposure Auditor</h2>
              <p>Inspect local TCP/UDP listening ports and bind exposure</p>
            </div>
            <span className="passive-badge">LOCAL NETWORK</span>
          </section>

          <div className="scan-panel">
            <p>Identify services bound to localhost, specific interfaces or all network interfaces.</p>
            <button className="scan-button"
              onClick={runHostAudit}
              disabled={!adminAuth || hostLoading || !authorized || health !== 'online'}>
              {hostLoading ? 'AUDITING HOST...' : 'RUN HOST NETWORK AUDIT'}
            </button>

            {hostResult && <>
              <div className="result-heading">
                <div>
                  <h2>Host Network Results</h2>
                  <p>{hostResult.target}</p>
                </div>
                <button className="download-button" onClick={downloadHostReport}>
                  <Download size={16} /> Export JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>TOTAL LISTENERS</span><strong>{hostResult.summary?.total ?? 0}</strong></div>
                <div><span>ALL INTERFACES</span><strong>{hostResult.summary?.all_interfaces ?? 0}</strong></div>
                <div><span>LOCALHOST ONLY</span><strong>{hostResult.summary?.localhost_only ?? 0}</strong></div>
                <div><span>SPECIFIC BIND</span><strong>{hostResult.summary?.specific_interface ?? 0}</strong></div>
              </div>

              <div className="headers-grid">
                {hostResult.listeners?.map((item, index) => (
                  <div className="header-card" key={`${item.protocol}-${item.local_address}-${index}`}>
                    <div className="header-icon">
                      {item.exposure === 'all_interfaces'
                        ? <AlertTriangle className="amber" />
                        : <Server className="muted" />}
                    </div>
                    <div className="header-info">
                      <strong>{item.protocol.toUpperCase()} · Port {item.port}</strong>
                      <small>{item.local_address} · {item.exposure.replaceAll('_', ' ')}</small>
                      <small>{item.process}</small>
                    </div>
                    <span className={`header-status ${item.severity === 'info' ? 'present' : 'missing'}`}>
                      {item.severity.toUpperCase()}
                    </span>
                  </div>
                ))}
                {hostResult.listeners?.length === 0 && <p>No listening sockets detected.</p>}
              </div>
              <p className="disclaimer">{hostResult.disclaimer}</p>
            </>}
          </div>

          <section className="section-heading">
            <div>
              <h2>Process &amp; Service Security Auditor</h2>
              <p>Read-only process inventory and systemd service review</p>
            </div>
            <span className="passive-badge">LOCAL AUDIT</span>
          </section>

          <div className="scan-panel">
            <p>Inspect running processes, privileged process executables and systemd unit-file permissions. Command-line arguments are intentionally excluded.</p>
            <button className="scan-button"
              onClick={runProcessAudit}
              disabled={!adminAuth || processLoading || !authorized || health !== 'online'}>
              {processLoading ? 'AUDITING PROCESSES...' : 'RUN PROCESS & SERVICE AUDIT'}
            </button>

            {processResult && <>
              <div className="result-heading">
                <div>
                  <h2>Process &amp; Service Results</h2>
                  <p>{processResult.target}</p>
                </div>
                <button className="download-button" onClick={downloadProcessReport}>
                  <Download size={16} /> Export JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>PROCESSES</span><strong>{processResult.summary?.total_processes ?? 0}</strong></div>
                <div><span>ROOT PROCESSES</span><strong>{processResult.summary?.root_processes ?? 0}</strong></div>
                <div><span>SERVICES</span><strong>{processResult.summary?.total_services ?? 0}</strong></div>
                <div><span>RISK SCORE</span><strong>{processResult.risk_score}/100</strong></div>
              </div>

              <div className="result-heading">
                <div>
                  <h2>Security Findings ({processResult.finding_count})</h2>
                </div>
              </div>
              <div className="headers-grid">
                {processResult.findings?.map((item, index) => (
                  <div className="header-card" key={`${item.check}-${index}`}>
                    <div className="header-icon">
                      {item.severity === 'high' || item.severity === 'critical'
                        ? <AlertTriangle className="amber" />
                        : <Shield size={19} />}
                    </div>
                    <div className="header-info">
                      <strong>{item.title}</strong>
                      <small>{item.check} · {item.evidence}</small>
                      <small>{item.recommendation}</small>
                    </div>
                    <span className={`header-status ${item.severity === 'info' ? 'present' : 'missing'}`}>
                      {item.severity.toUpperCase()}
                    </span>
                  </div>
                ))}
                {processResult.findings?.length === 0 && <p>No security findings returned.</p>}
              </div>

              <div className="result-heading">
                <h2>Systemd Services ({processResult.services?.length ?? 0})</h2>
              </div>
              <div className="headers-grid">
                {processResult.services?.slice(0, 40).map((item) => (
                  <div className="header-card" key={item.name}>
                    <div className="header-icon"><Server size={19} /></div>
                    <div className="header-info">
                      <strong>{item.name}</strong>
                      <small>State: {item.active_state} · Unit: {item.unit_file_state}</small>
                      <small>Run as: {item.run_as}</small>
                    </div>
                    <span className={`header-status ${item.active_state === 'active' ? 'present' : 'missing'}`}>
                      {item.active_state.toUpperCase()}
                    </span>
                  </div>
                ))}
                {(processResult.services?.length ?? 0) > 40 &&
                  <p>Showing first 40 services. Export JSON for the complete inventory.</p>}
                {processResult.systemd_available === false &&
                  <p>Systemd inventory unavailable on this host.</p>}
              </div>

              <p className="disclaimer">{processResult.disclaimer}</p>
            </>}
          </div>

          <section className="section-heading">
            <div>
              <h2>Security Intelligence Center</h2>
              <p>Correlate saved Linux, Host, Process, Web and TLS reports</p>
            </div>
            <span className="passive-badge">RISK CORRELATION</span>
          </section>

          <div className="scan-panel">
            <p>Generate a unified security overview from the latest saved reports. Missing reports are shown as unavailable, not as clean results.</p>
            <button
              className="scan-button"
              onClick={runIntelligenceAnalysis}
              disabled={!adminAuth || intelligenceLoading || !authorized || health !== 'online'}
            >
              {intelligenceLoading ? 'CORRELATING REPORTS...' : 'GENERATE SECURITY INTELLIGENCE'}
            </button>

            {intelligenceResult && <>
              <div className="result-heading">
                <div>
                  <h2>Unified Security Overview</h2>
                  <p>{intelligenceResult.source_count} of 5 report sources available</p>
                </div>
                <button className="download-button" onClick={downloadIntelligenceReport}>
                  <Download size={16} /> Export JSON
                </button>
              </div>

              <div className="result-summary">
                <div><span>RISK SCORE</span><strong>{intelligenceResult.risk_score}/100</strong></div>
                <div><span>RISK LEVEL</span><strong>{intelligenceResult.risk_level?.toUpperCase()}</strong></div>
                <div><span>FINDINGS</span><strong>{intelligenceResult.finding_count}</strong></div>
                <div><span>DUPLICATES MERGED</span><strong>{intelligenceResult.duplicate_count}</strong></div>
              </div>

              <div className="result-summary">
                {Object.entries(intelligenceResult.severity_counts || {}).map(([severity, count]) => (
                  <div key={severity}>
                    <span>{severity.toUpperCase()}</span>
                    <strong>{count}</strong>
                  </div>
                ))}
              </div>

              <div className="result-heading">
                <h2>Report Sources</h2>
              </div>
              <div className="headers-grid">
                {Object.entries(intelligenceResult.sources || {}).map(([source, item]) => (
                  <div className="header-card" key={source}>
                    <div className="header-icon">
                      {item.available
                        ? <CheckCircle2 className="green" />
                        : <AlertTriangle className="muted" />}
                    </div>
                    <div className="header-info">
                      <strong>{source}</strong>
                      <small>{item.available ? item.filename : 'No saved report available'}</small>
                      <small>{item.timestamp || 'Not available'}</small>
                    </div>
                    <span className={`header-status ${item.available ? 'present' : 'missing'}`}>
                      {item.available ? 'AVAILABLE' : 'MISSING'}
                    </span>
                  </div>
                ))}
              </div>

              <div className="result-heading">
                <h2>Correlated Findings ({intelligenceResult.finding_count})</h2>
              </div>
              <div className="headers-grid">
                {intelligenceResult.findings?.map((item, index) => (
                  <div className="header-card" key={`${item.category}-${item.title}-${index}`}>
                    <div className="header-icon">
                      {item.severity === 'critical' || item.severity === 'high'
                        ? <AlertTriangle className="amber" />
                        : <Shield size={19} />}
                    </div>
                    <div className="header-info">
                      <strong>{item.title}</strong>
                      <small>{item.evidence}</small>
                      <small>Source: {item.sources?.join(', ')}</small>
                      <small>{item.recommendation}</small>
                    </div>
                    <span className={`header-status ${item.severity === 'info' ? 'present' : 'missing'}`}>
                      {item.severity.toUpperCase()}
                    </span>
                  </div>
                ))}
                {intelligenceResult.findings?.length === 0 && (
                  <p>No scored observations in the available reports. This does not mean all checks passed.</p>
                )}
              </div>

              <p className="disclaimer">{intelligenceResult.disclaimer}</p>
            </>}
          </div>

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
                  <small>{typeof tlsResult.issuer === 'string' ? tlsResult.issuer : [tlsResult.issuer?.commonName, tlsResult.issuer?.organizationName, tlsResult.issuer?.countryName].filter(Boolean).join(', ') || 'Not available'}</small>
                </div>
              </div>

              <div className="header-card">
                <div className="header-icon"><Lock className="green" /></div>
                <div className="header-info">
                  <strong>Certificate subject</strong>
                  <small>{typeof tlsResult.subject === 'string' ? tlsResult.subject : [tlsResult.subject?.commonName, tlsResult.subject?.organizationName, tlsResult.subject?.countryName].filter(Boolean).join(', ') || 'Not available'}</small>
                </div>
              </div>

              <div className="header-card">
                <div className="header-icon"><Activity className="muted" /></div>
                <div className="header-info">
                  <strong>Certificate expiry</strong>
                  <small>{tlsResult.expires_at || tlsResult.expiry || 'Not available'}</small>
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
            <section className="reports-section" id="reports">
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
                    <div className="history-meta">
                      <span className={`report-type report-${report.type?.toLowerCase() || 'unknown'}`}>
                        {{
                          WEB: 'Web Security',
                          TLS: 'TLS Certificate',
                          LINUX: 'Linux Audit',
                          HOST: 'Host Exposure',
                          PROCESS: 'Process & Services',
                          INTELLIGENCE: 'Security Intelligence'
                        }[report.type] || report.type || 'Report'}
                      </span>
                      <small>
                        {report.type === 'WEB'
                          ? `HTTP ${report.status_code ?? '—'} · ${report.headers_checked ?? 0} headers`
                          : report.risk_score !== null && report.risk_score !== undefined
                            ? `Risk ${report.risk_score}/100 · ${report.finding_count ?? 0} findings`
                            : `${report.finding_count ?? 0} findings`}
                      </small>
                    </div>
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
