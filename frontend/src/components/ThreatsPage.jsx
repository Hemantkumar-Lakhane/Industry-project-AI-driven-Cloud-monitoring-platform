import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Box,
  Cpu,
  Database,
  FileWarning,
  GlobeLock,
  HardDriveDownload,
  KeyRound,
  PackageX,
  Radar,
  Search,
  ShieldAlert,
  ShieldOff,
  UserCheck,
  Workflow
} from 'lucide-react';
import bruteForceImg from '../assets/threats/brute-force.webp';
import accountTakeoverImg from '../assets/threats/account-takeover.webp';
import privilegeEscalationImg from '../assets/threats/privilege-escalation.webp';
import suspiciousApiImg from '../assets/threats/suspicious-api.webp';
import cloudMisconfigImg from '../assets/threats/cloud-misconfig.webp';
import dataExfiltrationImg from '../assets/threats/data-exfiltration.webp';
import databaseAttacksImg from '../assets/threats/database-attacks.webp';
import defenseTamperingImg from '../assets/threats/defense-tampering.webp';
import bolaSsrfImg from '../assets/threats/bola-ssrf.webp';
import containerK8sImg from '../assets/threats/container-k8s.webp';
import serverlessAbuseImg from '../assets/threats/serverless-abuse.webp';
import supplyChainImg from '../assets/threats/supply-chain.webp';
import networkScanningImg from '../assets/threats/network-scanning.webp';
import ddosImg from '../assets/threats/ddos.webp';
import cryptominingImg from '../assets/threats/cryptomining.webp';
import malwareRansomwareImg from '../assets/threats/malware-ransomware.webp';

export const THREAT_CATEGORIES = [
  'All',
  'Account & Identity',
  'Data & Infrastructure',
  'Apps & Supply Chain',
  'Network & Malware'
];

export const THREATS = [
  {
    id: 'brute-force',
    title: 'Brute-Force Sign-In Attacks',
    category: 'Account & Identity',
    risk: 'High',
    icon: KeyRound,
    image: bruteForceImg,
    summary: 'Repeated failed password attempts designed to break into cloud consoles or SSH servers.',
    protection: 'Flags rapid login bursts by source IP and user, then guides you to lock down access.'
  },
  {
    id: 'account-takeover',
    title: 'Account Takeover',
    category: 'Account & Identity',
    risk: 'Critical',
    icon: UserCheck,
    image: accountTakeoverImg,
    summary: 'Legitimate credentials used from an unfamiliar location, device, or unexpected behavior pattern.',
    protection: 'Spots abnormal sign-in sequences and highlights active sessions for immediate review.'
  },
  {
    id: 'privilege-escalation',
    title: 'Privilege Escalation',
    category: 'Account & Identity',
    risk: 'Critical',
    icon: ShieldAlert,
    image: privilegeEscalationImg,
    summary: 'Users or automated roles attempting to grant themselves admin-level cloud permissions.',
    protection: 'Catches risky policy attachments, role changes, and new access keys as they happen.'
  },
  {
    id: 'suspicious-api',
    title: 'Suspicious API Activity',
    category: 'Account & Identity',
    risk: 'High',
    icon: Activity,
    image: suspiciousApiImg,
    summary: 'Unusual spikes or sequences of cloud API calls that differ from normal day-to-day operations.',
    protection: 'Groups abnormal API calls into a single clear incident timeline for fast investigation.'
  },
  {
    id: 'cloud-misconfig',
    title: 'Cloud Misconfigurations',
    category: 'Data & Infrastructure',
    risk: 'High',
    icon: AlertTriangle,
    image: cloudMisconfigImg,
    summary: 'Publicly exposed storage buckets, wide-open firewall ports, unencrypted disks, and unsafe defaults.',
    protection: 'Continuously checks resource settings and offers previewed fixes with one-click rollback.'
  },
  {
    id: 'data-exfiltration',
    title: 'Data Exfiltration',
    category: 'Data & Infrastructure',
    risk: 'Critical',
    icon: HardDriveDownload,
    image: dataExfiltrationImg,
    summary: 'Large or unexpected downloads and outbound transfers moving sensitive data out of your cloud.',
    protection: 'Monitors unusual read volumes and external transfers so leaks are caught early.'
  },
  {
    id: 'database-attacks',
    title: 'Database Attacks',
    category: 'Data & Infrastructure',
    risk: 'Critical',
    icon: Database,
    image: databaseAttacksImg,
    summary: 'Unauthorized access attempts, public database exposure, and suspicious query activity.',
    protection: 'Alerts on exposed database endpoints, weak encryption, and abnormal access patterns.'
  },
  {
    id: 'defense-tampering',
    title: 'Security Defense Tampering',
    category: 'Data & Infrastructure',
    risk: 'Critical',
    icon: ShieldOff,
    image: defenseTamperingImg,
    summary: 'Attempts to disable cloud logging, stop monitoring trails, or hide attacker tracks.',
    protection: 'Immediately raises high-priority alerts whenever audit trails or guardrails are altered.'
  },
  {
    id: 'bola-ssrf',
    title: 'Unauthorized App Access',
    category: 'Apps & Supply Chain',
    risk: 'High',
    icon: GlobeLock,
    image: bolaSsrfImg,
    summary: 'Requests trying to access another user’s records or trick cloud apps into hitting internal services.',
    protection: 'Detects suspicious request targets, metadata probes, and repeated unauthorized resource lookups.'
  },
  {
    id: 'container-k8s',
    title: 'Container & Kubernetes Risks',
    category: 'Apps & Supply Chain',
    risk: 'High',
    icon: Box,
    image: containerK8sImg,
    summary: 'Privileged containers, exposed cluster controls, and unexpected changes inside running pods.',
    protection: 'Flags risky container permissions and unusual cluster actions before they spread.'
  },
  {
    id: 'serverless-abuse',
    title: 'Serverless Function Abuse',
    category: 'Apps & Supply Chain',
    risk: 'Medium',
    icon: Workflow,
    image: serverlessAbuseImg,
    summary: 'Compromised cloud functions abused to run hidden scripts, proxy traffic, or inflate cloud bills.',
    protection: 'Tracks sudden execution spikes, permission changes, and unexpected outbound behavior.'
  },
  {
    id: 'supply-chain',
    title: 'Supply Chain Risks',
    category: 'Apps & Supply Chain',
    risk: 'High',
    icon: PackageX,
    image: supplyChainImg,
    summary: 'Tampered build steps, vulnerable third-party packages, or leaked tokens in deployment pipelines.',
    protection: 'Monitors dependency vulnerabilities and suspicious pipeline changes across your apps.'
  },
  {
    id: 'network-scanning',
    title: 'Network & Port Scanning',
    category: 'Network & Malware',
    risk: 'Medium',
    icon: Radar,
    image: networkScanningImg,
    summary: 'Automated probes mapping open ports, services, and weak entry points across your cloud.',
    protection: 'Identifies systematic sweep patterns early before scanners escalate into active attacks.'
  },
  {
    id: 'ddos',
    title: 'Traffic Floods & DDoS',
    category: 'Network & Malware',
    risk: 'High',
    icon: Activity,
    image: ddosImg,
    summary: 'Overwhelming bursts of incoming traffic designed to slow down or knock services offline.',
    protection: 'Spots abnormal request surges quickly so your team can throttle or block offending sources.'
  },
  {
    id: 'cryptomining',
    title: 'Cryptomining Abuse',
    category: 'Network & Malware',
    risk: 'High',
    icon: Cpu,
    image: cryptominingImg,
    summary: 'Hijacked cloud servers secretly running mining software, draining performance and budgets.',
    protection: 'Flags abnormal compute bursts and known mining-related activity across workloads.'
  },
  {
    id: 'malware-ransomware',
    title: 'Malware & Ransomware',
    category: 'Network & Malware',
    risk: 'Critical',
    icon: FileWarning,
    image: malwareRansomwareImg,
    summary: 'Suspicious executables, rapid unauthorized file changes, or ransomware encryption behavior.',
    protection: 'Surfaces malicious file and process indicators early so affected workloads can be isolated.'
  }
];

export default function ThreatsPage({
  onBack,
  onOpenConsole,
  loadingDemo,
  initialCategory = 'All'
}) {
  const [activeCategory, setActiveCategory] = useState(initialCategory);
  const [query, setQuery] = useState('');

  useEffect(() => {
    setActiveCategory(initialCategory || 'All');
  }, [initialCategory]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return THREATS.filter((t) => {
      const catMatch = activeCategory === 'All' || t.category === activeCategory;
      const textMatch =
        !q ||
        t.title.toLowerCase().includes(q) ||
        t.summary.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q);
      return catMatch && textMatch;
    });
  }, [activeCategory, query]);

  return (
    <main className="tp-page">
      <section className="tp-hero">
        <div className="lp-container">
          <button type="button" className="tp-back-link" onClick={onBack}>
            <ArrowLeft size={16} />
            <span>Back to Home</span>
          </button>

          <div className="tp-hero-head">
            <p className="lp-eyebrow">Threat Protection Coverage</p>
            <h1 className="tp-title">
              16 Cloud Threats We <span className="lp-hero-title-accent">Watch &amp; Stop</span>
            </h1>
            <p className="tp-subtitle">
              From stolen passwords and exposed storage to ransomware and traffic floods,
              RAM Antivirus continuously monitors every major risk facing modern cloud teams.
            </p>
          </div>

          <div className="tp-controls">
            <div className="tp-filter-row" role="tablist" aria-label="Filter threats by category">
              {THREAT_CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  role="tab"
                  aria-selected={activeCategory === cat}
                  className={`tp-filter-pill ${activeCategory === cat ? 'is-active' : ''}`}
                  onClick={() => setActiveCategory(cat)}
                >
                  {cat}
                </button>
              ))}
            </div>

            <div className="tp-search-wrap">
              <Search size={16} className="tp-search-icon" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search threats..."
                aria-label="Search covered threats"
                className="tp-search-input"
              />
            </div>
          </div>
        </div>
      </section>

      <section className="lp-section tp-grid-section">
        <div className="lp-container">
          <p className="tp-count">
            Showing <strong>{filtered.length}</strong> of {THREATS.length} threat protections
          </p>

          {filtered.length === 0 ? (
            <div className="tp-empty">
              <p>No threats match &ldquo;{query}&rdquo;. Try clearing your filter or search term.</p>
              <button
                type="button"
                className="lp-btn lp-btn-outline"
                onClick={() => {
                  setQuery('');
                  setActiveCategory('All');
                }}
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <div className="tp-grid">
              {filtered.map((item) => {
                const Icon = item.icon;
                return (
                  <article key={item.id} className="tp-card">
                    <div className="tp-card-media">
                      {item.image ? (
                        <img
                          src={item.image}
                          alt={item.title}
                          width="640"
                          height="480"
                          loading="lazy"
                          decoding="async"
                          className="tp-card-img"
                        />
                      ) : (
                        <div className="tp-card-wash" aria-hidden="true">
                          <div className="tp-card-wash-circle">
                            <div className="tp-card-wash-badge">
                              <Icon size={30} strokeWidth={1.7} />
                            </div>
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="tp-card-body">
                      <p className="tp-card-category">{item.category}</p>
                      <h2 className="tp-card-title">{item.title}</h2>
                      <p className="tp-card-summary">{item.summary}</p>

                      <div className="tp-card-protect">
                        <span className="tp-card-protect-label">How we protect you</span>
                        <p>{item.protection}</p>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </section>

      <section className="lp-section lp-cta-section">
        <div className="lp-container">
          <div className="lp-final-cta">
            <h2 className="lp-final-title">See these protections working live</h2>
            <p className="lp-final-sub">
              Open the interactive demo console to explore alerts, risk scores, and safe fix previews.
            </p>
            <div className="lp-final-actions">
              <button
                type="button"
                className="lp-btn lp-btn-primary lp-btn-lg"
                onClick={onOpenConsole}
                disabled={loadingDemo !== null}
              >
                <span>{loadingDemo === 'demo' ? 'Opening Console...' : 'Try Live Console'}</span>
                <ArrowRight size={16} />
              </button>
              <button type="button" className="lp-btn lp-btn-link-light" onClick={onBack}>
                Back to Home
              </button>
            </div>
          </div>
        </div>
      </section>
    </main>
  );
}
