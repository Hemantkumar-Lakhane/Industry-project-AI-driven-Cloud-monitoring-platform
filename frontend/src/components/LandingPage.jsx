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
import bentoCspmUrl from '../assets/landing/bento-cspm.webp';
import bentoThreatUrl from '../assets/landing/bento-threat.webp';
import bentoMlUrl from '../assets/landing/bento-ml.webp';
import workflowPipelineUrl from '../assets/landing/workflow-pipeline.webp';
import LoginPage from './LoginPage';
import ThreatsPage, { THREATS, THREAT_CATEGORIES } from './ThreatsPage';
import { API_URL } from '../config';
import './LandingPage.css';

const METRICS = [
  { value: '24/7', label: 'Cloud Activity Monitoring' },
  { value: '4', label: 'Major Security Standards' },
  { value: 'Read-Only', label: 'Safe Account Setup' },
  { value: '1-Click', label: 'Rollback Protection' }
];

const MODULES = [
  {
    icon: GitMerge,
    title: 'Connected Incident View',
    desc: 'Brings related login warnings, permission changes, and unusual requests together in one timeline.'
  },
  {
    icon: FileCheck,
    title: 'Audit-Ready Reports',
    desc: 'Track compliance status for ISO 27001, SOC 2, CIS, and GDPR with downloadable PDF and CSV reports.'
  },
  {
    icon: Users,
    title: 'Team Access Controls',
    desc: 'Give admins, security analysts, and auditors only the exact permissions each role needs.'
  },
  {
    icon: Radio,
    title: 'Live Activity Feed',
    desc: 'Watch security events and posture changes appear in your dashboard the moment they happen.'
  },
  {
    icon: Server,
    title: 'Full Cloud Inventory',
    desc: 'Automatically lists storage buckets, servers, databases, firewall rules, and user accounts.'
  },
  {
    icon: RotateCcw,
    title: 'Complete Change History',
    desc: 'Every previewed check, applied fix, and rollback stays recorded for reviews and audits.'
  }
];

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
    code: 'CIS v3.0',
    coverage: 'Cloud Baseline',
    name: 'CIS AWS Foundations Benchmark',
    desc: 'Covers public storage protection, login hygiene, root account safety, and activity logging.'
  },
  {
    code: 'ISO 27001',
    coverage: 'Security Controls',
    name: 'ISO/IEC 27001:2022',
    desc: 'Helps track access controls, encryption posture, and security incident records.'
  },
  {
    code: 'SOC 2',
    coverage: 'Type II',
    name: 'SOC 2 Trust Criteria',
    desc: 'Keeps security, availability, and confidentiality checks ready for customer audits.'
  },
  {
    code: 'GDPR',
    coverage: 'Article 32',
    name: 'GDPR Data Protection',
    desc: 'Verifies sensitive storage encryption and continuous monitoring of data access.'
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
      <section id="hero" className="lp-hero">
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
            {MODULES.map((mod) => {
              const Icon = mod.icon;
              return (
                <div key={mod.title} className="lp-module-card">
                  <div className="lp-module-icon">
                    <Icon size={20} />
                  </div>
                  <div>
                    <h3 className="lp-module-title">{mod.title}</h3>
                    <p className="lp-module-desc">{mod.desc}</p>
                  </div>
                </div>
              );
            })}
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
                  <span className="lp-compliance-code">{std.code}</span>
                  <span className="lp-compliance-cov">{std.coverage}</span>
                </div>
                <h3 className="lp-compliance-name">{std.name}</h3>
                <p className="lp-compliance-desc">{std.desc}</p>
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
