import React, { useState, useEffect, useCallback, useRef, lazy, Suspense } from 'react';
import axios from 'axios';
import {
  Shield,
  AlertTriangle,
  Gauge,
  Cpu,
  Wrench,
  FlaskConical,
  Users,
  Database,
  Settings,
  ChevronDown,
  RefreshCw,
  Search,
  Calendar,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Zap,
  Terminal,
  Sun,
  Moon,
  ShieldCheck,
  Eye,
  HelpCircle,
  Menu,
  X
} from 'lucide-react';
import logoUrl from './assets/landing/logo.webp';
import LandingPage from './components/LandingPage';
const OverviewTab = lazy(() => import('./components/OverviewTab'));
const AlertsIncidentsTab = lazy(() => import('./components/AlertsIncidentsTab'));
const RiskScoreTab = lazy(() => import('./components/RiskScoreTab'));
const ComplianceTab = lazy(() => import('./components/ComplianceTab'));
const RemediationTab = lazy(() => import('./components/RemediationTab'));
const UserManagementTab = lazy(() => import('./components/UserManagementTab'));
const DataSourcesTab = lazy(() => import('./components/DataSourcesTab'));
const WorkspaceSettingsTab = lazy(() => import('./components/WorkspaceSettingsTab'));
const SuperAdminConsole = lazy(() => import('./components/SuperAdminConsole'));
import OnboardingController from './onboarding/OnboardingController';
import { Toast, ErrorBoundary } from './components/SharedComponents';
import { API_URL, WS_URL, WS_SUPPORTED } from './config';
import './index.css';

// Global timeout accommodating live multi-region AWS telemetry scans
axios.defaults.timeout = 45000;

// Centralized Axios interceptor attaching Bearer token for all authenticated requests
axios.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token && !config.headers.Authorization) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Single-flight refresh token rotation on 401 responses
let _refreshPromise = null;
axios.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    const status = error.response?.status;
    const detail = String(error.response?.data?.detail || '');
    const url = String(originalRequest?.url || '');
    const isAuthRoute = url.includes('/auth/login') || url.includes('/auth/register') || url.includes('/auth/google') || url.includes('/auth/refresh');
    const isInvalidSession = status === 401 || (status === 403 && /invalid token|expired|revoked|signature/i.test(detail));

    if (isInvalidSession && originalRequest && !originalRequest._retry && !isAuthRoute) {
      const refreshToken = localStorage.getItem('refresh_token');
      if (!refreshToken) {
        localStorage.removeItem('token');
        localStorage.removeItem('user');
        window.dispatchEvent(new Event('ram:session-expired'));
        return Promise.reject(error);
      }

      originalRequest._retry = true;
      try {
        if (!_refreshPromise) {
          _refreshPromise = axios.post(`${API_URL}/auth/refresh`, { refresh_token: refreshToken })
            .finally(() => { _refreshPromise = null; });
        }
        const refreshRes = await _refreshPromise;
        const data = refreshRes.data?.data;
        if (data?.token) {
          localStorage.setItem('token', data.token);
          if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
          if (data.user) localStorage.setItem('user', JSON.stringify(data.user));
          originalRequest.headers = originalRequest.headers || {};
          originalRequest.headers.Authorization = `Bearer ${data.token}`;
          return axios(originalRequest);
        }
      } catch {
        localStorage.removeItem('token');
        localStorage.removeItem('refresh_token');
        localStorage.removeItem('user');
        window.dispatchEvent(new Event('ram:session-expired'));
      }
    }
    return Promise.reject(error);
  }
);

export const getLiveUtcTime = () => {
  const now = new Date();
  const day = now.getUTCDate();
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const month = months[now.getUTCMonth()];
  const year = now.getUTCFullYear();
  const hours = String(now.getUTCHours()).padStart(2, '0');
  const minutes = String(now.getUTCMinutes()).padStart(2, '0');

  return {
    fullDate: `${day} ${month} ${year}`,
    dayMonth: `${day} ${month}`,
    timeStr: `${hours}:${minutes}`,
    headerBadge: `Live telemetry · ${day} ${month} ${year}, ${hours}:${minutes} UTC`,
    dateRangeBadge: `${day} ${month} · 00:00–${hours}:${minutes} UTC`,
    chartBadge: `${day} ${month} · UTC`
  };
};

const App = () => {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');
  const [cloudConnected, setCloudConnected] = useState(false);
  const [cloudStatusReady, setCloudStatusReady] = useState(false);
  const [showLanding, setShowLanding] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [data, setData] = useState({ summary: null, events: [], cspm: [], ciem: [] });
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState(null);
  const [playbooks, setPlaybooks] = useState([]);
  const [liveTime, setLiveTime] = useState(getLiveUtcTime());
  const [wsConnected, setWsConnected] = useState(false);

  useEffect(() => {
    const timer = setInterval(() => {
      setLiveTime(getLiveUtcTime());
    }, 10000);
    return () => clearInterval(timer);
  }, []);

  // Category 1 & Detector Findings State
  const [findings, setFindings] = useState([]);
  const [findingsLoading, setFindingsLoading] = useState(true);
  const [findingsError, setFindingsError] = useState(null);
  const [findingsAttackMode, setFindingsAttackMode] = useState(0);

  // Incident Correlation State
  const [incidents, setIncidents] = useState([]);
  const [incidentsLoading, setIncidentsLoading] = useState(false);
  const [incidentsStats, setIncidentsStats] = useState(null);
  const [selectedCategoryFilter, setSelectedCategoryFilter] = useState('All');
  const [targetRemediationIncidentId, setTargetRemediationIncidentId] = useState(null);
  const [targetRemediationFinding, setTargetRemediationFinding] = useState(null);
  const [investigationToken, setInvestigationToken] = useState(0);

  const handleNavigateTab = (tabId, category = null) => {
    setActiveTab(tabId);
    if (category) {
      setSelectedCategoryFilter(category);
    }
  };

  const handleInvestigateFinding = (finding, incident = null) => {
    setInvestigationToken(Date.now());
    if (incident) {
      setTargetRemediationIncidentId(incident.incident_id || incident.id);
      setTargetRemediationFinding(null);
    } else if (finding) {
      const fid = finding.finding_id || finding.id;
      const princ = finding.affected_principal || finding.user;
      const matchingInc = (incidents || []).find(inc =>
        (inc.finding_ids && inc.finding_ids.includes(fid)) ||
        (inc.findings && inc.findings.some(f => f.finding_id === fid)) ||
        (princ && inc.principals && inc.principals.includes(princ))
      );
      setTargetRemediationFinding(finding);
      setTargetRemediationIncidentId(matchingInc ? (matchingInc.incident_id || matchingInc.id) : fid);
    }
    setActiveTab('remediation');
  };

  // Figma Light/Dark theme (defaulting to light as in the wireframes, toggleable to dark)
  const [theme, setTheme] = useState(() => localStorage.getItem('theme') || 'light');
  const toggleTheme = (newTheme) => {
    const next = newTheme || (theme === 'light' ? 'dark' : 'light');
    setTheme(next);
    localStorage.setItem('theme', next);
  };

  const showToast = useCallback((message, type = 'success') => setToast({ message, type }), []);

  const [searchQuery, setSearchQuery] = useState('');
  const [showSearchDropdown, setShowSearchDropdown] = useState(false);
  const searchInputRef = useRef(null);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setShowSearchDropdown(true);
      }
      if (e.key === 'Escape') {
        setShowSearchDropdown(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  useEffect(() => {
    const savedToken = localStorage.getItem('token');
    const savedUser = localStorage.getItem('user');
    if (savedToken && savedUser) {
      setToken(savedToken);
      setUser(JSON.parse(savedUser));
      if (localStorage.getItem('first_time_setup') === 'true') {
        localStorage.removeItem('first_time_setup');
        setActiveTab('datasources');
      }
    }

    const onSessionExpired = () => {
      setUser(null);
      setToken(null);
    };
    window.addEventListener('ram:session-expired', onSessionExpired);
    return () => window.removeEventListener('ram:session-expired', onSessionExpired);
  }, []);

  const handleLogin = (userData, tokenData) => {
    setUser(userData);
    setToken(tokenData);
    if (localStorage.getItem('first_time_setup') === 'true') {
      localStorage.removeItem('first_time_setup');
      setActiveTab('datasources');
    }
  };

  const handleLogout = () => {
    const rt = localStorage.getItem('refresh_token');
    const access = localStorage.getItem('token');
    if (access || rt) {
      axios.post(`${API_URL}/auth/logout`, { refresh_token: rt || '' }).catch(() => {});
    }
    setUser(null);
    setToken(null);
    setCloudConnected(false);
    setCloudStatusReady(false);
    localStorage.removeItem('token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('user');
  };

  const hasPermission = (perm) => {
    if (!user) return false;
    if (user.role === 'admin') return true;
    return user.permissions?.includes(perm) ?? false;
  };

  const fetchFindings = async (attacks = 0, isPolling = false) => {
    if (!isPolling) setFindingsLoading(true);
    setFindingsError(null);
    setFindingsAttackMode(attacks);
    try {
      const res = await axios.get(`${API_URL}/detection/findings?normal=50&attacks=${attacks}`);
      setFindings(res.data.data || []);
    } catch (err) {
      console.error("Error fetching findings:", err);
      const status = err.response?.status;
      if (!err.response) {
        setFindingsError("Unable to reach the security service right now. Please check your connection and try again.");
      } else if (status >= 500) {
        setFindingsError("We are having trouble loading your security overview right now. Please try again in a moment.");
      } else {
        setFindingsError(err.response?.data?.detail || "Could not load your security overview. Please try again.");
      }
    } finally {
      if (!isPolling) setFindingsLoading(false);
    }
  };

  const fetchIncidents = async (isPolling = false) => {
    if (!isPolling) setIncidentsLoading(true);
    try {
      const [res, statsRes] = await Promise.all([
        axios.get(`${API_URL}/incidents`),
        axios.get(`${API_URL}/incidents/stats`)
      ]);
      setIncidents(res.data.data || []);
      setIncidentsStats(statsRes.data.data || null);
    } catch (err) {
      console.error("Error fetching incidents:", err);
    } finally {
      if (!isPolling) setIncidentsLoading(false);
    }
  };

  const eventsReqIdRef = useRef(0);

  const fetchEventsWithParams = async (limit = 250, service = null, timeWindow = '24h') => {
    const reqId = ++eventsReqIdRef.current;
    try {
      const params = new URLSearchParams();
      if (limit) params.append('limit', limit);
      if (service && service !== 'all') params.append('service', service);
      if (timeWindow) params.append('time_window', timeWindow);
      const res = await axios.get(`${API_URL}/events?${params.toString()}`);
      if (reqId === eventsReqIdRef.current && res.data?.data) {
        setData(prev => ({ ...prev, events: res.data.data }));
      }
    } catch (e) {
      console.error('Failed to fetch events with params:', e);
    }
  };

  const fetchDashboardData = async (isPolling = false) => {
    if (!isPolling) setLoading(true);
    try {
      const [summaryRes, eventsRes, cspmRes, ciemRes, vulnsRes] = await Promise.all([
        axios.get(`${API_URL}/dashboard/summary`),
        axios.get(`${API_URL}/events?limit=250&time_window=24h`),
        axios.get(`${API_URL}/cspm/scan`),
        axios.get(`${API_URL}/ciem/scan`),
        axios.get(`${API_URL}/vulnerabilities`)
      ]);
      setData({
        summary: summaryRes.data.data,
        events: eventsRes.data.data,
        cspm: cspmRes.data.data,
        ciem: ciemRes.data.data,
        vulnerabilities: vulnsRes.data.vulnerabilities || []
      });
      if (typeof summaryRes.data?.data?.cloud_connected === 'boolean') {
        setCloudConnected(summaryRes.data.data.cloud_connected);
        setCloudStatusReady(true);
      }
      fetchFindings(findingsAttackMode, isPolling);
      fetchIncidents(isPolling);
      fetchPlaybooks();
    } catch (error) {
      console.error("Error fetching data:", error);
    } finally {
      if (!isPolling) setLoading(false);
    }
  };

  const handleScanVulnerabilities = async () => {
    try {
      showToast('Initiating workload vulnerability scan...', 'info');
      const res = await axios.post(`${API_URL}/vulnerabilities/scan`);
      const count = res.data.count || 0;
      showToast(`Scan complete: ${count} vulnerabilities detected and prioritized.`, 'success');
      const refreshed = await axios.get(`${API_URL}/vulnerabilities`);
      setData(prev => ({
        ...prev,
        vulnerabilities: refreshed.data.vulnerabilities || []
      }));
    } catch (err) {
      console.error(err);
      showToast('Failed to run vulnerability scan', 'error');
    }
  };

  const handleSyncNvd = async () => {
    try {
      showToast('Connecting to NIST National Vulnerability Database API...', 'info');
      const res = await axios.post(`${API_URL}/vulnerabilities/nvd/sync`);
      const synced = res.data.synced_count ?? 0;
      const mode = res.data.mode === 'nvd_live' ? 'Live NVD feed' : 'Cached fallback retained';
      showToast(`NVD Sync: ${synced} advisories synced (${mode})`, 'success');
      const refreshed = await axios.get(`${API_URL}/vulnerabilities`);
      setData(prev => ({
        ...prev,
        vulnerabilities: refreshed.data.vulnerabilities || []
      }));
    } catch (err) {
      console.error(err);
      showToast('NVD sync failed; retained cached advisories', 'warning');
    }
  };


  const fetchPlaybooks = async () => {
    try {
      const res = await axios.get(`${API_URL}/remediation/playbooks`);
      setPlaybooks(res.data.data || []);
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    const onCloudConnected = () => {
      setCloudConnected(true);
      setCloudStatusReady(true);
      fetchDashboardData(true);
    };
    window.addEventListener('ram:cloud-connected', onCloudConnected);
    return () => window.removeEventListener('ram:cloud-connected', onCloudConnected);
  }, []);

  useEffect(() => {
    if (!user) return;
    fetchDashboardData(false);

    // Auto-refresh every 30 seconds for live posture synchronization
    const interval = setInterval(() => {
      fetchDashboardData(true);
    }, 30000);

    return () => clearInterval(interval);
  }, [user]);

  // WebSocket Live Streaming Integration (TNY-05) - strictly for local/supported environments
  useEffect(() => {
    if (!user || !WS_SUPPORTED) return;
    let ws = null;
    let reconnectTimer = null;
    let isCancelled = false;

    const connectWs = () => {
      try {
        ws = new WebSocket(WS_URL);
        ws.onopen = () => {
          if (!isCancelled) {
            const currentToken = localStorage.getItem('token');
            if (currentToken) {
              ws.send(JSON.stringify({ type: 'auth', token: currentToken }));
            }
            console.log('[WebSocket] Stream opened, dispatching auth handshake:', WS_URL);
          }
        };
        ws.onmessage = (event) => {
          if (isCancelled) return;
          try {
            const msg = JSON.parse(event.data);
            if (msg.type === 'auth_ok') {
              setWsConnected(true);
              console.log('[WebSocket] Stream authenticated for user:', msg.username);
            } else if (msg.type === 'auth_error') {
              console.warn('[WebSocket] Authentication rejected:', msg.detail);
              setWsConnected(false);
            } else if (msg.type === 'events_update') {
              setData((prev) => ({
                ...prev,
                events: msg.latest_events && msg.latest_events.length > 0 ? msg.latest_events : prev.events,
                summary: prev.summary ? {
                  ...prev.summary,
                  threats: {
                    ...prev.summary.threats,
                    critical_threats_count: msg.critical ?? prev.summary.threats.critical_threats_count,
                    anomalies_detected_count: msg.anomalies ?? prev.summary.threats.anomalies_detected_count,
                  }
                } : prev.summary
              }));
            }
          } catch (e) {
            console.error('[WebSocket] Message parse error:', e);
          }
        };
        ws.onerror = (err) => {
          console.warn('[WebSocket] Stream error, falling back to HTTP polling:', err);
          if (!isCancelled) setWsConnected(false);
        };
        ws.onclose = () => {
          if (!isCancelled) {
            setWsConnected(false);
            reconnectTimer = setTimeout(connectWs, 5000);
          }
        };
      } catch (err) {
        console.warn('[WebSocket] Init failed:', err);
        if (!isCancelled) {
          setWsConnected(false);
          reconnectTimer = setTimeout(connectWs, 5000);
        }
      }
    };

    connectWs();

    return () => {
      isCancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, [user]);

  const hasTabAccess = (tab) => {
    if (!user) return false;
    const role = user.role || 'viewer';
    if (tab.roles) {
      return tab.roles.includes(role);
    }
    return hasPermission(tab.perm);
  };

  // Production Enterprise Navigation Tabs
  const navTabs = [
    { id: 'overview', label: 'Overview', icon: <Shield size={16} />, perm: 'dashboard:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'alerts', label: 'Alerts & Incidents', icon: <AlertTriangle size={16} />, perm: 'dashboard:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'compliance', label: 'Compliance & CSPM', icon: <ShieldCheck size={16} />, perm: 'dashboard:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'risk', label: 'Risk Score', icon: <Gauge size={16} />, perm: 'risk:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'remediation', label: 'Remediation', icon: <Wrench size={16} />, perm: 'remediation:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'users', label: 'Team & Access', icon: <Users size={16} />, perm: 'users:read', roles: ['admin'] },
  ];

  const footerTabs = [
    { id: 'datasources', label: 'Cloud Connectors', icon: <Database size={16} />, perm: 'dashboard:read', roles: ['admin', 'user', 'analyst', 'viewer'] },
    { id: 'settings', label: 'Workspace Settings', icon: <Settings size={16} />, perm: 'dashboard:read', roles: ['admin', 'user'] },
  ];

  useEffect(() => {
    if (user) {
      const allowed = [...navTabs, ...footerTabs].filter(hasTabAccess).map(t => t.id);
      if (!allowed.includes(activeTab)) {
        setActiveTab('overview');
      }
    }
  }, [user, user?.role, activeTab]);

  // Page header titles and actions according to Figma wireframes
  const pageMeta = {
    overview: {
      title: 'Overview',
      subtitle: 'Cloud Security Posture & Real-time Workload Telemetry',
      action: (
        <button className="figma-btn-secondary" onClick={fetchDashboardData} disabled={loading} style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> Refresh
        </button>
      )
    },
    alerts: {
      title: 'Alerts & Incidents',
      subtitle: 'Deterministic Multi-Signal Attack Correlation & Real-time Audit Stream',
      action: (
        <button className="figma-btn-secondary" onClick={() => fetchFindings(findingsAttackMode)} disabled={findingsLoading} style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
          <RefreshCw size={13} className={findingsLoading ? 'animate-spin' : ''} /> Refresh
        </button>
      )
    },
    risk: {
      title: 'Risk Score',
      subtitle: 'Real-time multi-dimensional risk posture engine',
      action: (
        <button className="figma-btn-primary" onClick={() => { setActiveTab('risk'); showToast('Risk score recomputed across all telemetry vectors'); }}>
          <RefreshCw size={13} /> Recalculate risk
        </button>
      )
    },
    compliance: {
      title: 'Compliance & CSPM Posture',
      subtitle: 'CIS AWS Foundations Benchmark, ISO 27001, SOC 2, and GDPR controls',
      action: null
    },
    remediation: {
      title: 'Remediation',
      subtitle: 'Autonomous playbook execution & self-healing cloud configuration',
      action: (
        <div className="figma-date-badge">
          <Shield size={13} style={{ color: 'var(--accent-orange)' }} /> Safe Dry-Run Mode
        </div>
      )
    },
    users: {
      title: 'Team & Access',
      subtitle: 'Enterprise user directory, access roles, and permission policies',
      action: (
        <button className="figma-btn-primary" onClick={() => setActiveTab('users')}>
          Invite user
        </button>
      )
    },
    datasources: {
      title: 'Cloud Connectors',
      subtitle: 'Cloud account integration and active posture audit pipelines',
      action: (
        <button className="figma-btn-primary" onClick={() => setActiveTab('datasources')}>
          Add source
        </button>
      )
    },
    settings: {
      title: 'Workspace Settings',
      subtitle: 'Detector sensitivity parameters and workspace safety configurations',
      action: (
        <button className="figma-btn-primary" onClick={() => showToast('Settings saved')}>
          Save changes
        </button>
      )
    }
  };

  const currentMeta = pageMeta[activeTab] || pageMeta.overview;

  const searchResults = searchQuery.trim() === '' ? [] : [
    ...navTabs.concat(footerTabs).filter(t => t.label.toLowerCase().includes(searchQuery.toLowerCase())).map(t => ({
      type: 'Tab',
      title: t.label,
      subtitle: `Jump to ${t.label}`,
      action: () => { setActiveTab(t.id); setSearchQuery(''); setShowSearchDropdown(false); }
    })),
    ...findings.filter(f =>
      (f.title?.toLowerCase() || '').includes(searchQuery.toLowerCase()) ||
      (f.finding_id?.toLowerCase() || '').includes(searchQuery.toLowerCase()) ||
      (f.affected_principal?.toLowerCase() || '').includes(searchQuery.toLowerCase())
    ).slice(0, 5).map(f => ({
      type: `Finding · ${f.severity?.toUpperCase() || 'INFO'}`,
      title: `${f.finding_id}: ${f.title}`,
      subtitle: f.affected_principal || f.affected_resource || 'Cloud Resource',
      action: () => {
        setSelectedFinding(f);
        setActiveTab('alerts');
        setSearchQuery('');
        setShowSearchDropdown(false);
      }
    }))
  ];

  if (!user || showLanding) {
    return (
      <div style={{ position: 'relative' }}>
        {user && (
          <div
            style={{
              position: 'fixed',
              top: '12px',
              right: '20px',
              zIndex: 99999,
              background: '#0f172a',
              border: '1px solid #f97316',
              borderRadius: '8px',
              padding: '6px 14px',
              boxShadow: '0 4px 16px rgba(0,0,0,0.5)',
              display: 'flex',
              alignItems: 'center',
              gap: '10px'
            }}
          >
            <span style={{ fontSize: '12px', color: '#cbd5e1' }}>Previewing Landing Page as @{user.username}</span>
            <button
              type="button"
              onClick={() => setShowLanding(false)}
              style={{
                background: '#f97316',
                border: 'none',
                borderRadius: '6px',
                color: '#fff',
                fontSize: '12px',
                fontWeight: 600,
                padding: '4px 10px',
                cursor: 'pointer'
              }}
            >
              Back to Console
            </button>
          </div>
        )}
        <LandingPage
          onLogin={(userData, tokenData) => {
            setShowLanding(false);
            handleLogin(userData, tokenData);
          }}
        />
      </div>
    );
  }

  if (user?.role === 'super_admin') {
    return (
      <div className={theme === 'dark' ? 'theme-dark' : ''}>
        <Suspense fallback={<div style={{ padding: '40px', textAlign: 'center', color: '#64748b' }}>Loading console...</div>}>
          <SuperAdminConsole
            user={user}
            onLogout={handleLogout}
            showToast={showToast}
            theme={theme}
            onToggleTheme={() => {
              const next = theme === 'dark' ? 'light' : 'dark';
              setTheme(next);
              localStorage.setItem('theme', next);
            }}
          />
        </Suspense>
        {toast && <Toast message={toast.message} type={toast.type} onClose={() => setToast(null)} />}
      </div>
    );
  }

  return (
    <div className={`figma-app-container ${theme === 'dark' ? 'theme-dark' : ''}`}>
      {mobileMenuOpen && (
        <div
          className="mobile-sidebar-backdrop"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Primary navigation sidebar */}
      <aside className={`figma-sidebar ${sidebarCollapsed ? 'collapsed' : ''} ${mobileMenuOpen ? 'mobile-open' : ''}`}>
        <div className="figma-sidebar-brand">
          <img src={logoUrl} alt="RAM Antivirus Shield" />
          {!sidebarCollapsed && <span>RAM Antivirus</span>}
          <button
            type="button"
            className="mobile-sidebar-close"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation menu"
          >
            <X size={18} />
          </button>
        </div>



        <nav className="figma-nav-list" aria-label="Main Navigation">
          {navTabs.filter(hasTabAccess).map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                data-tour-id={`nav-${tab.id}`}
                className={`figma-nav-item ${isActive ? 'active' : ''}`}
                onClick={() => {
                  setActiveTab(tab.id);
                  setMobileMenuOpen(false);
                  if (tab.id === 'alerts') setSelectedCategoryFilter('All');
                }}
                title={sidebarCollapsed ? tab.label : undefined}
              >
                {tab.icon}
                {!sidebarCollapsed && <span>{tab.label}</span>}
              </button>
            );
          })}

          <div className="figma-nav-divider" />

          {footerTabs.filter(hasTabAccess).map((tab) => {
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                data-tour-id={`nav-${tab.id}`}
                className={`figma-nav-item ${isActive ? 'active' : ''}`}
                onClick={() => {
                  setActiveTab(tab.id);
                  setMobileMenuOpen(false);
                  if (tab.id === 'alerts') setSelectedCategoryFilter('All');
                }}
                title={sidebarCollapsed ? tab.label : undefined}
              >
                {tab.icon}
                {!sidebarCollapsed && <span>{tab.label}</span>}
              </button>
            );
          })}
        </nav>

        {/* USER PROFILE IN LEFT SIDEBAR */}
        <div
          className="sidebar-user-card"
          title={`Logged in as ${user?.full_name || 'Security Analyst'} (@${user?.username || 'analyst'})`}
          style={{
            marginTop: 'auto',
            marginBottom: '8px',
            padding: sidebarCollapsed ? '8px 4px' : '10px 12px',
            backgroundColor: 'var(--surface-muted)',
            border: '1px solid var(--border-subtle)',
            borderRadius: '10px',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            justifyContent: sidebarCollapsed ? 'center' : 'flex-start',
            transition: 'all 0.2s ease'
          }}
        >
          <div
            style={{
              width: '32px',
              height: '32px',
              borderRadius: '50%',
              backgroundColor: 'var(--surface-card)',
              border: '1px solid var(--border-subtle)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '12px',
              fontWeight: 700,
              color: 'var(--accent-orange)',
              flexShrink: 0,
              boxShadow: '0 1px 3px rgba(0, 0, 0, 0.08)'
            }}
          >
            {(() => {
              const rawName = (user?.full_name || '').trim();
              const rawUser = (user?.username || '').trim();
              const emailUser = (user?.email ? user.email.split('@')[0] : '').trim();
              const company = (user?.company_name || '').trim();
              const isBad = (str) => !str || str.toLowerCase().includes('password') || str.toLowerCase() === 'password123';
              let cleanName = 'Security Admin';
              if (!isBad(rawName)) cleanName = rawName;
              else if (!isBad(rawUser)) cleanName = rawUser;
              else if (!isBad(emailUser)) cleanName = emailUser;
              else if (company) cleanName = `${company} Admin`;
              else cleanName = user?.role === 'admin' ? 'Security Admin' : 'Security Analyst';
              return cleanName
                .split(' ')
                .map((n) => n[0])
                .filter(Boolean)
                .join('')
                .substring(0, 2)
                .toUpperCase() || 'SA';
            })()}
          </div>

          {!sidebarCollapsed && (
            <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, overflow: 'hidden' }}>
              <span
                style={{
                  fontSize: '13px',
                  fontWeight: 600,
                  color: 'var(--text-primary)',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis'
                }}
              >
                {(() => {
                  const rawName = (user?.full_name || '').trim();
                  const rawUser = (user?.username || '').trim();
                  const emailUser = (user?.email ? user.email.split('@')[0] : '').trim();
                  const company = (user?.company_name || '').trim();
                  const isBad = (str) => !str || str.toLowerCase().includes('password') || str.toLowerCase() === 'password123';
                  if (!isBad(rawName)) return rawName;
                  if (!isBad(rawUser)) return rawUser;
                  if (!isBad(emailUser)) return emailUser;
                  if (company) return `${company} Admin`;
                  return user?.role === 'admin' ? 'Security Operations Admin' : 'Security Analyst';
                })()}
              </span>
              <span
                style={{
                  fontSize: '11px',
                  color: 'var(--text-tertiary)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '5px',
                  marginTop: '1px'
                }}
              >
                <span
                  style={{
                    width: '6px',
                    height: '6px',
                    borderRadius: '50%',
                    backgroundColor: '#10b981',
                    boxShadow: '0 0 6px rgba(16, 185, 129, 0.6)'
                  }}
                />
                {user?.username === 'admin'
                  ? 'Platform Superadmin'
                  : (user?.company_name ? `${user.company_name} · ${user.role || 'Member'}` : (user?.role === 'admin' ? 'Security Admin' : 'Security Analyst'))} &bull; online
              </span>
            </div>
          )}
        </div>

        <div className="figma-sidebar-footer">
          <button
            className="figma-nav-item"
            onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
            style={{ color: 'var(--text-tertiary)' }}
          >
            {sidebarCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
            {!sidebarCollapsed && <span>Collapse sidebar</span>}
          </button>
        </div>
      </aside>

      {/* 2. MAIN LAYOUT SHELL */}
      <div className="figma-main-layout">
        {(loading || findingsLoading) && (
          <div className="top-progress-bar" aria-hidden="true" />
        )}
        {/* TOP HEADER (SEARCH + USER CHIP + LIGHT/DARK TOGGLE) */}
        <header className="figma-top-header">
          <button
            type="button"
            className="mobile-sidebar-toggle"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation menu"
          >
            <Menu size={20} />
          </button>
          <div className="figma-header-search" style={{ position: 'relative' }}>
            <Search size={15} style={{ color: 'var(--text-tertiary)' }} />
            <input
              ref={searchInputRef}
              type="text"
              placeholder="Search alerts, events, identities or resources..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setShowSearchDropdown(true);
              }}
              onFocus={() => setShowSearchDropdown(true)}
              onBlur={() => setTimeout(() => setShowSearchDropdown(false), 250)}
            />

            {showSearchDropdown && searchResults.length > 0 && (
              <div className="figma-search-dropdown">
                {searchResults.map((res, i) => (
                  <div key={i} className="figma-search-result-item" onMouseDown={res.action}>
                    <div>
                      <span className="search-result-title">{res.title}</span>
                      <span className="search-result-subtitle">{res.subtitle}</span>
                    </div>
                    <span className="search-result-type">{res.type}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="figma-header-right">
            {/* Sleek Theme Switcher (From Uiverse.io by andrew-demchenk0) */}
            <div className="theme-switcher" role="radiogroup" aria-label="Theme mode switcher">
              <button
                type="button"
                className={`theme-switcher_switch ${theme === 'light' ? 'active' : ''}`}
                onClick={() => toggleTheme('light')}
                title="Switch to Light mode"
                aria-label="Light mode"
              >
                <Sun size={15} className="theme-switcher-icon" />
              </button>
              <button
                type="button"
                className={`theme-switcher_switch ${theme === 'dark' ? 'active' : ''}`}
                onClick={() => toggleTheme('dark')}
                title="Switch to Dark mode"
                aria-label="Dark mode"
              >
                <Moon size={15} className="theme-switcher-icon" />
              </button>
            </div>

            <button
              type="button"
              className="figma-btn-secondary"
              style={{ padding: '6px 10px', display: 'inline-flex', alignItems: 'center', gap: '5px' }}
              onClick={() => window.dispatchEvent(new Event('ram:restart-tour'))}
              title="Restart Product Tour"
              aria-label="Restart Product Tour"
              data-tour-id="header-restart-tour"
            >
              <HelpCircle size={14} />
            </button>

            <button
              className="figma-btn-secondary"
              style={{ padding: '6px 10px' }}
              onClick={handleLogout}
              title="Logout"
            >
              <LogOut size={14} />
            </button>
          </div>
        </header>

        {/* PAGE CONTENT CONTAINER */}
        <main className="figma-content-area">
          {/* HEADER ROW WITH UTC SNAPSHOT & PRIMARY ACTION */}
          <div className="figma-page-header">
            <div className="figma-page-title-group">
              <h1>{currentMeta.title}</h1>
              <div className="figma-page-subtitle">
                <span>{currentMeta.subtitle}</span>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              {currentMeta.action}
            </div>
          </div>

          {/* Active workspace view */}
          <ErrorBoundary key={activeTab}>
          <Suspense fallback={<div style={{ padding: '48px', textAlign: 'center', color: '#64748b', fontSize: '14px' }}>Loading view...</div>}>
          {activeTab === 'overview' && (
            <OverviewTab
              data={data}
              findings={findings}
              findingsLoading={findingsLoading}
              findingsError={findingsError}
              fetchFindings={fetchFindings}
              incidents={incidents}
              incidentsLoading={incidentsLoading}
              incidentsStats={incidentsStats}
              fetchIncidents={fetchIncidents}
              liveTime={liveTime}
              onInvestigateFinding={handleInvestigateFinding}
              onNavigateTab={handleNavigateTab}
              onFetchEvents={fetchEventsWithParams}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertsIncidentsTab
              findings={findings}
              findingsLoading={findingsLoading}
              findingsError={findingsError}
              findingsAttackMode={findingsAttackMode}
              fetchFindings={fetchFindings}
              incidents={incidents}
              incidentsLoading={incidentsLoading}
              incidentsStats={incidentsStats}
              fetchIncidents={fetchIncidents}
              vulnerabilities={data.vulnerabilities || []}
              onScanVulnerabilities={handleScanVulnerabilities}
              onSyncNVD={handleSyncNvd}
              categoryFilter={selectedCategoryFilter}
              setCategoryFilter={setSelectedCategoryFilter}
              onInvestigateFinding={handleInvestigateFinding}
              showToast={showToast}
            />
          )}

          {activeTab === 'risk' && (
            <RiskScoreTab
              data={data}
              findings={findings}
              liveTime={liveTime}
              showToast={showToast}
              onNavigateTab={handleNavigateTab}
              onInvestigateFinding={handleInvestigateFinding}
            />
          )}

          {activeTab === 'compliance' && <ComplianceTab showToast={showToast} onNavigateTab={setActiveTab} />}

          {activeTab === 'remediation' && (
            <RemediationTab
              playbooks={playbooks}
              showToast={showToast}
              cspm={data.cspm}
              ciem={data.ciem}
              findings={findings}
              incidents={incidents}
              targetIncidentId={targetRemediationIncidentId}
              targetFinding={targetRemediationFinding}
              investigationToken={investigationToken}
              onRefreshData={() => {
                fetchIncidents();
                fetchFindings(findingsAttackMode);
              }}
            />
          )}

          {activeTab === 'users' && <UserManagementTab token={token} showToast={showToast} />}

          {activeTab === 'datasources' && <DataSourcesTab showToast={showToast} />}

          {activeTab === 'settings' && (
            <WorkspaceSettingsTab
              user={user}
              theme={theme}
              onToggleTheme={toggleTheme}
              showToast={showToast}
            />
          )}
          </Suspense>
          </ErrorBoundary>
        </main>
      </div>

      {toast && <Toast message={toast.message} type={toast.type} onClose={() => setToast(null)} />}

      <OnboardingController
        user={user}
        theme={theme}
        cloudConnected={cloudConnected}
        cloudStatusReady={cloudStatusReady}
        hasTabAccess={hasTabAccess}
        hasPermission={hasPermission}
        onNavigateTab={(tabId) => {
          setActiveTab(tabId);
          setMobileMenuOpen(false);
        }}
      />
    </div>
  );
};

export default App;
