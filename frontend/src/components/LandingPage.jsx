import React, { useEffect, useState } from 'react';
import axios from 'axios';
import {
  ArrowRight,
  Check,
  ChevronDown,
  FileCheck,
  GitMerge,
  KeyRound,
  Lock,
  Menu,
  Radio,
  RotateCcw,
  Server,
  ShieldCheck,
  Users,
  X
} from 'lucide-react';
import logoUrl from '../assets/landing/logo.webp';
import heroDashboardUrl from '../assets/landing/hero-dashboard.webp';
import heroDotGridUrl from '../assets/hero-accents/hero-dot-grid.svg';
import awsIconUrl from '../assets/connectors/aws-icon.svg';
import gcpIconUrl from '../assets/connectors/gcp-icon.svg';
import azureIconUrl from '../assets/connectors/azure-icon.svg';
import bentoCspmUrl from '../assets/landing/bento-cspm.webp';
import bentoThreatUrl from '../assets/landing/bento-threat.webp';
import bentoMlUrl from '../assets/landing/bento-ml.webp';
import workflowPipelineUrl from '../assets/landing/workflow-pipeline.webp';
import iconRealtimeTriage from '../assets/bento/realtime-triage.svg';
import iconAutoRemediation from '../assets/bento/auto-remediation.svg';
import iconPostureTrend from '../assets/bento/posture-trend.svg';
import iconZeroAgentScan from '../assets/bento/zero-agent-scan.svg';
import iconMultiCloudSync from '../assets/bento/multi-cloud-sync.svg';
import iconSignalFilter from '../assets/bento/signal-filter.svg';
import iconIamLeastPriv from '../assets/bento/iam-least-privilege.svg';
import iconDriftDetection from '../assets/bento/drift-detection.svg';
import badgeCis from '../assets/compliance/cis-benchmarks.svg';
import badgeIso from '../assets/compliance/iso-27001.svg';
import badgeSoc2 from '../assets/compliance/soc2-type2.svg';
import badgeGdpr from '../assets/compliance/gdpr-hipaa.svg';
import relReadOnlyIam from '../assets/reliability/read-only-iam.svg';
import relZeroImpactApi from '../assets/reliability/zero-impact-api.svg';
import relSlaHealth from '../assets/reliability/sla-health.svg';
import LoginPage from './LoginPage';
import ThreatsPage, { THREATS, THREAT_CATEGORIES } from './ThreatsPage';
import { API_URL } from '../config';
import './LandingPage.css';

const METRICS = [
  { value: '16', label: 'Cloud Threats Covered' },
  { value: '24/7', label: 'Live Cloud Monitoring' },
  { value: '4', label: 'Compliance Standards' },
  { value: '1-Click', label: 'Safe Fix & Rollback' }
];

const MODULES = [
  {
    iconUrl: iconRealtimeTriage,
    title: 'Connected Incident View',
    desc: 'Groups related login warnings, permission changes, and unusual requests into one clear timeline.'
  },
  {
    iconUrl: iconAutoRemediation,
    title: 'Safe Remediation & Rollback',
    desc: 'Preview the exact change before applying any fix, with instant one-click rollback if needed.'
  },
  {
    iconUrl: iconPostureTrend,
    title: 'Unified Risk Score',
    desc: 'Tracks your overall cloud, identity, and threat health in one clear 0–100 score over time.'
  },
  {
    iconUrl: iconZeroAgentScan,
    title: 'Audit-Ready PDF & CSV Reports',
    desc: 'Maps findings to ISO 27001, SOC 2, CIS, and GDPR with instant executive PDF and CSV exports.'
  },
  {
    iconUrl: iconMultiCloudSync,
    title: 'Full Cloud Asset Inventory',
    desc: 'Automatically lists storage buckets, servers, databases, security groups, and IAM accounts.'
  },
  {
    iconUrl: iconSignalFilter,
    title: 'Live Activity & Alert Stream',
    desc: 'Watch security events, posture changes, and email alerts update in real time.'
  },
  {
    iconUrl: iconIamLeastPriv,
    title: 'Role-Based Team Access',
    desc: 'Give admins, security analysts, and auditors only the exact permissions each role needs.'
  },
  {
    iconUrl: iconDriftDetection,
    title: 'Complete Change History',
    desc: 'Every previewed check, applied fix, and rollback stays recorded for security reviews.'
  }
];

const SAFETY_PILLARS = [
  {
    iconUrl: relReadOnlyIam,
    title: 'Read-Only by Default',
    desc: 'Connects with read-only cloud permissions. Zero agents installed on your servers and zero impact on live traffic.'
  },
  {
    iconUrl: relZeroImpactApi,
    title: 'Preview Before Every Fix',
    desc: 'Every remediation shows the exact resource and change first so your team never makes blind production edits.'
  },
  {
    iconUrl: relSlaHealth,
    title: 'Instant Rollback & Audit Trail',
    desc: 'Undo any applied change in one step, with every action logged for compliance and leadership reviews.'
  }
];

const PREVIEW_THREAT_IDS = [
  'brute-force',
  'account-takeover',
  'privilege-escalation',
  'data-exfiltration',
  'database-attacks',
  'malware-ransomware'
];

const FEATURED_THREATS = PREVIEW_THREAT_IDS
  .map((id) => THREATS.find((t) => t.id === id))
  .filter(Boolean);

const WORKFLOW_STEPS = [
  {
    num: '1',
    title: 'Connect your cloud safely',
    desc: 'Start with read-only access in minutes — zero disruption to running apps or data.'
  },
  {
    num: '2',
    title: 'Find hidden risks fast',
    desc: 'Automatically surface public buckets, weak login protection, and risky admin permissions.'
  },
  {
    num: '3',
    title: 'Prioritize real threats',
    desc: 'See clear risk scores and connected incident timelines instead of noisy raw logs.'
  },
  {
    num: '4',
    title: 'Fix with confidence',
    desc: 'Preview every change first, apply approved fixes, and roll back anytime if needed.'
  }
];

const COMPLIANCE_STANDARDS = [
  {
    code: 'CIS',
    iconUrl: badgeCis,
    coverage: 'AWS Checklist',
    name: 'AWS Safety Checklist',
    desc: 'Checks private storage, login protection, root account safety, and activity logging.'
  },
  {
    code: 'ISO 27001',
    iconUrl: badgeIso,
    coverage: 'Global Standard',
    name: 'Global Security Standard',
    desc: 'Tracks access controls, encryption settings, and incident history in one place.'
  },
  {
    code: 'SOC 2',
    iconUrl: badgeSoc2,
    coverage: 'Enterprise Audits',
    name: 'Enterprise Audit Readiness',
    desc: 'Keeps security and availability checks ready whenever customers ask for proof.'
  },
  {
    code: 'GDPR',
    iconUrl: badgeGdpr,
    coverage: 'Data Privacy',
    name: 'Data Privacy & Encryption',
    desc: 'Verifies that sensitive storage is encrypted and unauthorized access is monitored.'
  }
];

const FAQ_ITEMS = [
  {
    q: 'Do you need write access to my cloud account?',
    a: 'No. Monitoring, risk scoring, and compliance checks run with read-only access. Write permissions are only used if you decide to run guided fixes.'
  },
  {
    q: 'Will setup slow down or affect my live servers?',
    a: 'Not at all. Nothing is installed on your production servers. RAM Antivirus reviews your cloud configuration and activity logs externally.'
  },
  {
    q: 'What happens if a security fix affects an app?',
    a: 'Every fix shows a preview before it runs so you can confirm the impact first. If anything changes unexpectedly, you can revert it in one step.'
  },
  {
    q: 'Can I explore the platform before connecting my own account?',
    a: 'Yes. Click Open Console to explore the live demo workspace right away, or sign in with your team credentials.'
  }
];

function getViewFromHash() {
  const h = window.location.hash;
  if (h === '#threats') return 'threats';
  if (h === '#login') return 'login';
  if (h === '#signup') return 'signup';
  return 'home';
}

export default function LandingPage({ onLogin }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [openFaq, setOpenFaq] = useState(0);
  const [loadingDemo, setLoadingDemo] = useState(null);
  const [threatsMenuOpen, setThreatsMenuOpen] = useState(false);
  const [enquiryForm, setEnquiryForm] = useState({
    name: '',
    email: '',
    phone: '',
    topic: 'Cloud Security Demo',
    message: '',
    website: ''
  });
  const [enquirySending, setEnquirySending] = useState(false);
  const [enquiryResult, setEnquiryResult] = useState(null);

  const handleEnquirySubmit = async (e) => {
    e.preventDefault();
    setEnquirySending(true);
    setEnquiryResult(null);
    try {
      const res = await axios.post(`${API_URL}/public/enquiry`, enquiryForm);
      setEnquiryResult({
        type: 'success',
        text: res.data?.message || 'Thanks! Your enquiry has been received.'
      });
      setEnquiryForm({
        name: '',
        email: '',
        phone: '',
        topic: 'Cloud Security Demo',
        message: '',
        website: ''
      });
    } catch (err) {
      const status = err.response?.status;
      const detail = err.response?.data?.detail;
      let friendly = 'Could not send your enquiry right now. Please try again or message us on WhatsApp.';
      if (status === 429) {
        friendly = (typeof detail === 'string' && !detail.toLowerCase().includes('rate limit exceeded'))
          ? detail
          : 'You have sent a few requests recently. Please wait a minute or chat with us on WhatsApp.';
      } else if (status === 400 && typeof detail === 'string') {
        friendly = detail;
      } else if (!err.response) {
        friendly = 'We could not reach the server right now. Please try again in a moment or chat on WhatsApp.';
      }
      setEnquiryResult({
        type: 'error',
        text: friendly
      });
    } finally {
      setEnquirySending(false);
    }
  };
  const [selectedThreatCategory, setSelectedThreatCategory] = useState('All');
  const [activeView, setActiveView] = useState(getViewFromHash);

  useEffect(() => {
    const syncHash = () => {
      setActiveView(getViewFromHash());
    };
    window.addEventListener('hashchange', syncHash);
    return () => window.removeEventListener('hashchange', syncHash);
  }, []);

  const navigateToAuth = (mode = 'login') => {
    setMobileMenuOpen(false);
    setThreatsMenuOpen(false);
    const next = mode === 'register' ? 'signup' : 'login';
    setActiveView(next);
    window.location.hash = next;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateToThreats = (category = 'All') => {
    setMobileMenuOpen(false);
    setThreatsMenuOpen(false);
    setSelectedThreatCategory(category);
    setActiveView('threats');
    window.location.hash = 'threats';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateToHome = (sectionId = null) => {
    setMobileMenuOpen(false);
    setActiveView('home');
    if (['#threats', '#login', '#signup'].includes(window.location.hash)) {
      window.history.pushState(null, '', window.location.pathname + window.location.search);
    }
    if (sectionId) {
      setTimeout(() => {
        const el = document.getElementById(sectionId);
        if (el) el.scrollIntoView({ behavior: 'smooth' });
      }, 40);
    } else {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleQuickDemoLogin = async (role = 'demo') => {
    setLoadingDemo(role);
    try {
      const credentials =
        role === 'admin'
          ? { username: 'admin', password: 'admin123' }
          : { username: 'demo', password: 'demo123' };

      const res = await axios.post(`${API_URL}/auth/login`, credentials);
      const data = res.data.data;
      localStorage.setItem('token', data.token);
      if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
      localStorage.setItem('user', JSON.stringify(data.user));
      onLogin(data.user, data.token);
    } catch (err) {
      console.error('Demo authentication error:', err);
      navigateToAuth('login');
    } finally {
      setLoadingDemo(null);
    }
  };

  const scrollToSection = (id) => {
    if (activeView !== 'home') {
      navigateToHome(id);
      return;
    }
    setMobileMenuOpen(false);
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  if (activeView === 'login' || activeView === 'signup') {
    return (
      <LoginPage
        initialMode={activeView === 'signup' ? 'register' : 'login'}
        onModeChange={(nextMode) => navigateToAuth(nextMode)}
        onBack={() => navigateToHome()}
        onLogin={onLogin}
      />
    );
  }

  return (
    <div className="lp-page">
      {/* Navigation */}
      <header className="lp-nav">
        <div className="lp-nav-inner">
          <a
            href="#hero"
            className="lp-brand"
            onClick={(e) => {
              e.preventDefault();
              scrollToSection('hero');
            }}
          >
            <img
              src={logoUrl}
              alt="RAM Antivirus"
              width="36"
              height="24"
              className="lp-brand-logo"
            />
            <span className="lp-brand-name">RAM Antivirus</span>
          </a>

          <nav className="lp-nav-links" aria-label="Primary">
            <button type="button" onClick={() => scrollToSection('features')}>
              Features
            </button>
            <div
              className="lp-nav-dropdown-wrap"
              onMouseEnter={() => setThreatsMenuOpen(true)}
              onMouseLeave={() => setThreatsMenuOpen(false)}
            >
              <button
                type="button"
                className={`lp-nav-dropdown-trigger ${activeView === 'threats' ? 'is-active' : ''}`}
                aria-expanded={threatsMenuOpen}
                aria-haspopup="menu"
                onClick={() => navigateToThreats('All')}
              >
                <span>Threats</span>
                <ChevronDown size={14} className={`lp-nav-chevron ${threatsMenuOpen ? 'is-open' : ''}`} />
              </button>

              {threatsMenuOpen && (
                <div className="lp-mega-menu" role="menu">
                  <div className="lp-mega-grid">
                    {THREAT_CATEGORIES.filter((c) => c !== 'All').map((cat) => (
                      <div key={cat} className="lp-mega-col">
                        <button
                          type="button"
                          className="lp-mega-cat"
                          onClick={() => navigateToThreats(cat)}
                        >
                          {cat}
                        </button>
                        <ul className="lp-mega-list">
                          {THREATS.filter((t) => t.category === cat).map((t) => (
                            <li key={t.id}>
                              <button
                                type="button"
                                className="lp-mega-item"
                                onClick={() => navigateToThreats(cat)}
                              >
                                {t.title}
                              </button>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                  <div className="lp-mega-footer">
                    <span>16 cloud threat protections monitored continuously</span>
                    <button
                      type="button"
                      className="lp-mega-view-all"
                      onClick={() => navigateToThreats('All')}
                    >
                      <span>View all 16 threats</span>
                      <ArrowRight size={14} />
                    </button>
                  </div>
                </div>
              )}
            </div>
            <button type="button" onClick={() => scrollToSection('workflow')}>
              How It Works
            </button>
            <button type="button" onClick={() => scrollToSection('compliance')}>
              Compliance
            </button>
            <button type="button" onClick={() => scrollToSection('faq')}>
              FAQ
            </button>
            <button type="button" onClick={() => scrollToSection('contact')}>
              Contact
            </button>
          </nav>

          <div className="lp-nav-actions">
            <button
              type="button"
              className="lp-btn lp-btn-ghost lp-hide-mobile"
              onClick={() => navigateToAuth('login')}
            >
              Sign In
            </button>
            <button
              type="button"
              className="lp-btn lp-btn-primary lp-nav-cta"
              onClick={() => navigateToAuth('register')}
            >
              Sign Up
            </button>
            <button
              type="button"
              className="lp-menu-toggle"
              aria-label={mobileMenuOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              {mobileMenuOpen ? <X size={20} /> : <Menu size={20} />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <div className="lp-mobile-drawer">
            <button type="button" onClick={() => scrollToSection('features')}>
              Features
            </button>
            <button type="button" onClick={navigateToThreats}>
              Threats (16 Covered)
            </button>
            <button type="button" onClick={() => scrollToSection('workflow')}>
              How It Works
            </button>
            <button type="button" onClick={() => scrollToSection('compliance')}>
              Compliance
            </button>
            <button type="button" onClick={() => scrollToSection('faq')}>
              FAQ
            </button>
            <button type="button" onClick={() => scrollToSection('contact')}>
              Contact
            </button>
            <div className="lp-mobile-drawer-divider" />
            <button
              type="button"
              className="lp-btn lp-btn-outline lp-btn-block"
              onClick={() => navigateToAuth('login')}
            >
              Sign In
            </button>
          </div>
        )}
      </header>

      {activeView === 'threats' ? (
        <ThreatsPage
          onBack={() => navigateToHome()}
          onOpenConsole={() => handleQuickDemoLogin('demo')}
          loadingDemo={loadingDemo}
          initialCategory={selectedThreatCategory}
        />
      ) : (
        <>
      {/* Hero Section */}
      <section
        id="hero"
        className="lp-hero"
        style={{
          backgroundImage: `url(${heroDotGridUrl})`,
          backgroundRepeat: 'repeat',
          backgroundSize: '28px 28px'
        }}
      >
        <div className="lp-container lp-hero-centered">
          <div className="lp-hero-pill">
            <ShieldCheck size={15} className="lp-hero-pill-icon" />
            <span>Cloud Security &amp; Threat Protection</span>
          </div>

          <h1 className="lp-hero-title">
            Protect Your Cloud <br />
            <span className="lp-hero-title-accent">Before Threats Become Breaches</span>
          </h1>

          <p className="lp-hero-subtitle">
            RAM Antivirus continuously watches your cloud accounts, catches risky settings and
            suspicious logins early, and helps your team fix issues safely from one clear dashboard.
          </p>

          <div className="lp-hero-ctas">
            <button
              type="button"
              className="lp-btn lp-btn-primary lp-btn-lg"
              onClick={() => handleQuickDemoLogin('demo')}
              disabled={loadingDemo !== null}
            >
              <span>{loadingDemo === 'demo' ? 'Opening Console...' : 'Try Live Console'}</span>
              <ArrowRight size={16} />
            </button>
            <button
              type="button"
              className="lp-btn lp-btn-outline lp-btn-lg"
              onClick={() => navigateToAuth('login')}
            >
              Sign In
            </button>
          </div>

          <div className="lp-cloud-badges" aria-label="Supported cloud platforms">
            {[
              { name: 'Amazon Web Services', icon: awsIconUrl },
              { name: 'Google Cloud Platform', icon: gcpIconUrl },
              { name: 'Microsoft Azure', icon: azureIconUrl }
            ].map((cloud) => (
              <div key={cloud.name} className="lp-cloud-badge" tabIndex={0} aria-label={cloud.name}>
                <img src={cloud.icon} alt={cloud.name} className="lp-cloud-badge-icon" />
                <span className="lp-cloud-badge-pop">{cloud.name}</span>
              </div>
            ))}
          </div>

          {/* Floating Metrics Card */}
          <div className="lp-metrics-card" aria-label="Platform Highlights">
            {METRICS.map((m, idx) => (
              <div key={m.label} className={`lp-metric-cell ${idx > 0 ? 'lp-metric-bordered' : ''}`}>
                <span className="lp-metric-value">{m.value}</span>
                <span className="lp-metric-label">{m.label}</span>
              </div>
            ))}
          </div>

          {/* Centered Product Preview */}
          <div className="lp-hero-showcase">
            <img
              src={heroDashboardUrl}
              alt="RAM Antivirus cloud security dashboard on a laptop"
              width="1152"
              height="864"
              fetchPriority="high"
              decoding="async"
              className="lp-hero-showcase-img"
            />
          </div>
        </div>
      </section>

      {/* Bento Feature Grid */}
      <section id="features" className="lp-section">
        <div className="lp-container">
          <div className="lp-section-head">
            <p className="lp-eyebrow">Key Features</p>
            <h2 className="lp-section-title">Clear protection for every layer of your cloud</h2>
            <p className="lp-section-sub">
              Spot risks fast, understand what happened in plain language, and secure your resources without guesswork.
            </p>
          </div>

          <div className="lp-bento">
            {/* Tall Left Card: Cloud Security Checks */}
            <article className="lp-bento-card lp-bento-cspm">
              <div className="lp-bento-copy">
                <h3 className="lp-bento-title">Stop Accidental Cloud Exposure</h3>
                <p className="lp-bento-desc">
                  Automatically flags public storage, open network ports, unencrypted databases, and missing activity logs before attackers find them.
                </p>
              </div>
              <div className="lp-bento-photo-wrap">
                <img
                  src={bentoCspmUrl}
                  alt="Security lead reviewing cloud protection status on a laptop"
                  width="960"
                  height="720"
                  loading="lazy"
                  decoding="async"
                  className="lp-bento-photo"
                />
              </div>
            </article>

            {/* Top Right Card: Account Access Safety */}
            <article className="lp-bento-card lp-bento-ciem">
              <div className="lp-bento-copy">
                <h3 className="lp-bento-title">Keep Account Access Tight</h3>
                <p className="lp-bento-desc">
                  Quickly spot overly broad admin permissions, old unused access keys, and users without multi-factor login.
                </p>
              </div>
              <div className="lp-mini-ui" aria-hidden="true">
                <div className="lp-mini-row">
                  <span className="lp-mini-key">
                    <KeyRound size={14} />
                    <span>deploy-service</span>
                  </span>
                  <span className="lp-pill lp-pill-high">Full Admin Access</span>
                </div>
                <div className="lp-mini-row">
                  <span className="lp-mini-key">
                    <Lock size={14} />
                    <span>ops-team-user</span>
                  </span>
                  <span className="lp-pill lp-pill-warn">MFA Off</span>
                </div>
                <div className="lp-mini-row">
                  <span className="lp-mini-key">
                    <ShieldCheck size={14} />
                    <span>audit-viewer</span>
                  </span>
                  <span className="lp-pill lp-pill-ok">Protected</span>
                </div>
              </div>
            </article>

            {/* Middle Right Orange Accent Card: Active Threat Alerts */}
            <article className="lp-bento-card lp-bento-threat">
              <img
                src={bentoThreatUrl}
                alt="Security specialist reviewing active alerts"
                width="1080"
                height="607"
                loading="lazy"
                decoding="async"
                className="lp-bento-threat-img"
              />
              <div className="lp-bento-threat-scrim" />
              <div className="lp-bento-threat-copy">
                <h3 className="lp-bento-title lp-text-white">Catch Suspicious Activity Early</h3>
                <p className="lp-bento-desc lp-text-white-soft">
                  Detects repeated login attempts, unauthorized privilege changes, and unusual account behavior in real time.
                </p>
              </div>
            </article>

            {/* Bottom Left Card: Smart Early Warnings */}
            <article className="lp-bento-card lp-bento-ml">
              <div className="lp-bento-copy">
                <h3 className="lp-bento-title">Smart Early-Warning Monitoring</h3>
                <p className="lp-bento-desc">
                  Learns what normal cloud traffic looks like so unusual spikes and unfamiliar attacks stand out right away.
                </p>
              </div>
              <div className="lp-bento-illus-wrap">
                <img
                  src={bentoMlUrl}
                  alt="Illustration representing continuous cloud server monitoring"
                  width="880"
                  height="660"
                  loading="lazy"
                  decoding="async"
                  className="lp-bento-illus"
                />
              </div>
            </article>

            {/* Bottom Right Wide Card: Guided Safe Fixes */}
            <article className="lp-bento-card lp-bento-remediation">
              <div className="lp-bento-copy">
                <h3 className="lp-bento-title">Fix Issues Safely in Minutes</h3>
                <p className="lp-bento-desc">
                  Review the exact change before applying a fix, keep a full history of what changed, and roll back in one click.
                </p>
              </div>
              <div className="lp-dryrun-card" aria-hidden="true">
                <div className="lp-dryrun-head">
                  <span className="lp-dryrun-title">Fix Preview</span>
                  <span className="lp-pill lp-pill-ok">Ready to Apply</span>
                </div>
                <div className="lp-dryrun-line">
                  <Check size={14} className="lp-check-ok" />
                  <span>Close public storage access</span>
                </div>
                <div className="lp-dryrun-line">
                  <Check size={14} className="lp-check-ok" />
                  <span>Save backup for instant undo</span>
                </div>
                <div className="lp-dryrun-line">
                  <Check size={14} className="lp-check-ok" />
                  <span>Log action for audit review</span>
                </div>
              </div>
            </article>
          </div>
        </div>
      </section>

      {/* Featured Threat Protections (6 of 16 + View All CTA) */}
      <section className="lp-section lp-section-muted">
        <div className="lp-container">
          <div className="lp-section-head">
            <p className="lp-eyebrow">16 Threats Covered</p>
            <h2 className="lp-section-title">Protection across every cloud attack path</h2>
            <p className="lp-section-sub">
              From stolen logins and exposed databases to ransomware and traffic floods — here are six of the 16 threats we monitor continuously.
            </p>
          </div>

          <div className="lp-threat-preview-grid">
            {FEATURED_THREATS.map((item) => (
              <article key={item.id} className="lp-threat-preview-card">
                <div className="lp-threat-preview-media">
                  <img
                    src={item.image}
                    alt={item.title}
                    width="640"
                    height="480"
                    loading="lazy"
                    decoding="async"
                  />
                </div>
                <div className="lp-threat-preview-body">
                  <p className="lp-threat-preview-cat">{item.category}</p>
                  <h3 className="lp-threat-preview-title">{item.title}</h3>
                  <p className="lp-threat-preview-desc">{item.summary}</p>
                </div>
              </article>
            ))}
          </div>

          <div className="lp-threat-preview-more">
            <button
              type="button"
              className="lp-btn lp-btn-outline lp-btn-lg"
              onClick={() => navigateToThreats('All')}
            >
              <span>View all 16 threats covered</span>
              <ArrowRight size={16} />
            </button>
          </div>
        </div>
      </section>

      {/* Dark Contrast Band: Operational Modules */}
      <section className="lp-dark-band">
        <div className="lp-container">
          <div className="lp-section-head lp-head-center">
            <p className="lp-eyebrow lp-eyebrow-dark">Everything Included</p>
            <h2 className="lp-section-title lp-text-white">Built for teams that want clarity, not noise</h2>
            <p className="lp-section-sub lp-text-slate-light">
              Every tool you need to monitor, investigate, prove compliance, and respond from one place.
            </p>
          </div>

          <div className="lp-modules-grid">
            {MODULES.map((mod) => (
              <div key={mod.title} className="lp-module-card">
                <div className="lp-module-icon">
                  <img src={mod.iconUrl} alt="" style={{ width: '20px', height: '20px', objectFit: 'contain' }} />
                </div>
                <div>
                  <h3 className="lp-module-title">{mod.title}</h3>
                  <p className="lp-module-desc">{mod.desc}</p>
                </div>
              </div>
            ))}
          </div>

          <div className="lp-dark-cta-wrap">
            <button
              type="button"
              className="lp-btn lp-btn-primary lp-btn-lg"
              onClick={() => handleQuickDemoLogin('demo')}
              disabled={loadingDemo !== null}
            >
              <span>Try Live Console</span>
              <ArrowRight size={16} />
            </button>
            <button
              type="button"
              className="lp-btn lp-btn-link-light"
              onClick={() => navigateToThreats('All')}
            >
              View all 16 threats covered →
            </button>
          </div>
        </div>
      </section>

      {/* Workflow Section */}
      <section id="workflow" className="lp-section">
        <div className="lp-container lp-workflow-grid">
          <div className="lp-workflow-visual">
            <img
              src={workflowPipelineUrl}
              alt="Cloud security setup and monitoring workflow"
              width="960"
              height="720"
              loading="lazy"
              decoding="async"
              className="lp-workflow-img"
            />
          </div>

          <div className="lp-workflow-content">
            <p className="lp-eyebrow">How It Works</p>
            <h2 className="lp-section-title">Up and running in four simple steps</h2>
            <div className="lp-steps-list">
              {WORKFLOW_STEPS.map((step) => (
                <div key={step.num} className="lp-step-card">
                  <span className="lp-step-num">{step.num}</span>
                  <div>
                    <h3 className="lp-step-title">{step.title}</h3>
                    <p className="lp-step-desc">{step.desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Compliance Section */}
      <section id="compliance" className="lp-section lp-section-muted">
        <div className="lp-container">
          <div className="lp-section-head">
            <p className="lp-eyebrow">Compliance Ready</p>
            <h2 className="lp-section-title">Stay ready for security reviews and audits</h2>
            <p className="lp-section-sub">
              Automatically check your cloud against trusted industry standards and export clean reports anytime.
            </p>
          </div>

          <div className="lp-compliance-grid">
            {COMPLIANCE_STANDARDS.map((std) => (
              <div key={std.code} className="lp-compliance-card">
                <div className="lp-compliance-top">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <img src={std.iconUrl} alt="" style={{ width: '22px', height: '22px', objectFit: 'contain' }} />
                    <span className="lp-compliance-code">{std.code}</span>
                  </div>
                  <span className="lp-compliance-cov">{std.coverage}</span>
                </div>
                <h3 className="lp-compliance-name">{std.name}</h3>
                <p className="lp-compliance-desc">{std.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Safety & Reliability Strip */}
      <section className="lp-section">
        <div className="lp-container">
          <div className="lp-section-head">
            <p className="lp-eyebrow">Built for Production Safety</p>
            <h2 className="lp-section-title">Reliable protection without risking uptime</h2>
            <p className="lp-section-sub">
              Designed so security teams can monitor continuously and fix issues without breaking live apps.
            </p>
          </div>

          <div className="lp-safety-grid">
            {SAFETY_PILLARS.map((item) => (
              <div key={item.title} className="lp-safety-card">
                <div className="lp-safety-icon">
                  <img src={item.iconUrl} alt="" style={{ width: '20px', height: '20px', objectFit: 'contain' }} />
                </div>
                <h3 className="lp-safety-title">{item.title}</h3>
                <p className="lp-safety-desc">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* FAQ Section */}
      <section id="faq" className="lp-section">
        <div className="lp-container lp-faq-wrap">
          <div className="lp-section-head lp-head-center">
            <p className="lp-eyebrow">Questions &amp; Answers</p>
            <h2 className="lp-section-title">Simple, safe onboarding</h2>
          </div>

          <div className="lp-faq-list">
            {FAQ_ITEMS.map((item, idx) => {
              const isOpen = openFaq === idx;
              return (
                <div key={item.q} className={`lp-faq-item ${isOpen ? 'is-open' : ''}`}>
                  <button
                    type="button"
                    className="lp-faq-trigger"
                    aria-expanded={isOpen}
                    onClick={() => setOpenFaq(isOpen ? -1 : idx)}
                  >
                    <span>{item.q}</span>
                    <ChevronDown size={18} className="lp-faq-chevron" />
                  </button>
                  {isOpen && <p className="lp-faq-answer">{item.a}</p>}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Contact & Enquiry Section */}
      <section id="contact" className="lp-section lp-section-muted">
        <div className="lp-container lp-enquiry-grid">
          <div className="lp-enquiry-copy">
            <p className="lp-eyebrow">Questions or Demo</p>
            <h2 className="lp-section-title">Have a question or want to see a live demo?</h2>
            <p className="lp-section-sub">
              Send us a quick message and we will reply to your email — or chat with us directly on WhatsApp.
            </p>
            <ul className="lp-enquiry-points">
              <li><Check size={16} className="lp-check-ok" /><span>Instant demo access sent straight to your inbox</span></li>
              <li><Check size={16} className="lp-check-ok" /><span>Simple read-only setup for AWS, Google Cloud, and Azure</span></li>
              <li><Check size={16} className="lp-check-ok" /><span>Direct help from our team with zero pressure</span></li>
            </ul>

            <div style={{ marginTop: '22px' }}>
              <a
                href="https://wa.me/917276741762?text=Hi%2C%20I%27d%20like%20to%20know%20more%20about%20RAM%20Antivirus%20and%20request%20a%20demo."
                target="_blank"
                rel="noopener noreferrer"
                className="lp-whatsapp-btn"
              >
                <span>Chat on WhatsApp</span>
                <ArrowRight size={15} />
              </a>
            </div>
          </div>

          <form className="lp-enquiry-card" onSubmit={handleEnquirySubmit}>
            {/* Honeypot field hidden from real users */}
            <input
              type="text"
              name="website"
              tabIndex={-1}
              autoComplete="off"
              aria-hidden="true"
              value={enquiryForm.website}
              onChange={(e) => setEnquiryForm((f) => ({ ...f, website: e.target.value }))}
              style={{ position: 'absolute', left: '-9999px', width: '1px', height: '1px', opacity: 0 }}
            />
            <div className="lp-enquiry-tabs" role="tablist" aria-label="Enquiry type">
              {[
                { label: 'Request a Demo', value: 'Cloud Security Demo' },
                { label: 'Ask a Question', value: 'General Question' }
              ].map((tab) => {
                const isActive = (tab.value === 'Cloud Security Demo' && enquiryForm.topic === 'Cloud Security Demo') ||
                  (tab.value === 'General Question' && enquiryForm.topic !== 'Cloud Security Demo');
                return (
                  <button
                    key={tab.label}
                    type="button"
                    className={`lp-enquiry-tab ${isActive ? 'is-active' : ''}`}
                    onClick={() => setEnquiryForm((f) => ({ ...f, topic: tab.value }))}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="lp-enquiry-row">
              <div className="lp-enquiry-field">
                <label htmlFor="lp-enq-name">Your Name</label>
                <input
                  id="lp-enq-name"
                  type="text"
                  required
                  value={enquiryForm.name}
                  onChange={(e) => setEnquiryForm((f) => ({ ...f, name: e.target.value }))}
                  placeholder="Alex Sharma"
                />
              </div>
              <div className="lp-enquiry-field">
                <label htmlFor="lp-enq-email">Email Address</label>
                <input
                  id="lp-enq-email"
                  type="email"
                  required
                  value={enquiryForm.email}
                  onChange={(e) => setEnquiryForm((f) => ({ ...f, email: e.target.value }))}
                  placeholder="alex@company.com"
                />
              </div>
            </div>

            <div className="lp-enquiry-row">
              <div className="lp-enquiry-field">
                <label htmlFor="lp-enq-phone">Phone / WhatsApp (optional)</label>
                <input
                  id="lp-enq-phone"
                  type="tel"
                  value={enquiryForm.phone}
                  onChange={(e) => setEnquiryForm((f) => ({ ...f, phone: e.target.value }))}
                  placeholder="+91 98765 43210"
                />
              </div>
              <div className="lp-enquiry-field">
                <label htmlFor="lp-enq-topic">Topic</label>
                <select
                  id="lp-enq-topic"
                  value={enquiryForm.topic}
                  onChange={(e) => setEnquiryForm((f) => ({ ...f, topic: e.target.value }))}
                >
                  <option value="Cloud Security Demo">Request Live Demo</option>
                  <option value="Connect AWS / GCP / Azure">Connect AWS / GCP / Azure</option>
                  <option value="Compliance & Audit Setup">Compliance &amp; Audit Reports</option>
                  <option value="Enterprise Pilot">Team / Business Pilot</option>
                  <option value="General Question">General Question</option>
                </select>
              </div>
            </div>

            <div className="lp-enquiry-field">
              <label htmlFor="lp-enq-msg">Message (optional)</label>
              <textarea
                id="lp-enq-msg"
                rows={3}
                value={enquiryForm.message}
                onChange={(e) => setEnquiryForm((f) => ({ ...f, message: e.target.value }))}
                placeholder={
                  enquiryForm.topic === 'Cloud Security Demo'
                    ? 'Tell us what you would like to see in the demo (optional)...'
                    : 'Ask anything about how RAM Antivirus works...'
                }
              />
            </div>

            {enquiryResult && (
              <div className={`lp-enquiry-status ${enquiryResult.type === 'success' ? 'is-ok' : 'is-err'}`}>
                {enquiryResult.text}
              </div>
            )}

            <button
              type="submit"
              className="lp-btn lp-btn-primary lp-btn-lg"
              disabled={enquirySending}
              style={{ width: '100%', justifyContent: 'center' }}
            >
              <span>
                {enquirySending
                  ? 'Sending...'
                  : enquiryForm.topic === 'Cloud Security Demo'
                    ? 'Request Demo & Get Access'
                    : 'Send Enquiry'}
              </span>
              <ArrowRight size={16} />
            </button>
          </form>
        </div>
      </section>

      {/* Final CTA */}
      <section className="lp-section lp-cta-section">
        <div className="lp-container">
          <div className="lp-final-cta">
            <h2 className="lp-final-title">See how your cloud security looks in one view</h2>
            <p className="lp-final-sub">
              Open the interactive demo console in one click, or sign in to monitor your own AWS account.
            </p>
            <div className="lp-final-actions">
              <button
                type="button"
                className="lp-btn lp-btn-primary lp-btn-lg"
                onClick={() => handleQuickDemoLogin('demo')}
                disabled={loadingDemo !== null}
              >
                <span>Try Live Console</span>
                <ArrowRight size={16} />
              </button>
              <button
                type="button"
                className="lp-btn lp-btn-link-light"
                onClick={() => navigateToAuth('login')}
              >
                Sign In with Credentials
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
        </>
      )}

      <footer className="lp-footer">
        <div className="lp-container lp-footer-grid">
          <div>
            <div className="lp-brand">
              <img src={logoUrl} alt="RAM Antivirus" width="32" height="21" className="lp-brand-logo" />
              <span className="lp-brand-name">RAM Antivirus</span>
            </div>
            <p className="lp-footer-desc">
              Simple, reliable cloud security monitoring, threat protection, and compliance reporting.
            </p>
          </div>

          <div className="lp-footer-col">
            <p className="lp-footer-heading">Product</p>
            <button type="button" onClick={() => scrollToSection('features')}>Features</button>
            <button type="button" onClick={navigateToThreats}>16 Threats Covered</button>
            <button type="button" onClick={() => scrollToSection('workflow')}>How It Works</button>
            <button type="button" onClick={() => scrollToSection('compliance')}>Compliance</button>
          </div>

          <div className="lp-footer-col">
            <p className="lp-footer-heading">Account</p>
            <button type="button" onClick={() => navigateToAuth('login')}>Sign In</button>
            <button type="button" onClick={() => navigateToAuth('register')}>Create Account</button>
            <button type="button" onClick={() => handleQuickDemoLogin('demo')}>Live Demo</button>
            <button type="button" onClick={() => scrollToSection('hero')}>Back to Top</button>
          </div>
        </div>

        <div className="lp-container lp-footer-bottom">
          <span>&copy; {new Date().getFullYear()} RAM Antivirus. All rights reserved.</span>
        </div>
      </footer>
    </div>
  );
}
