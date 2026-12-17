import React, { useEffect, useMemo, useState } from 'react';
import axios from 'axios';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  FileText,
  KeyRound,
  Network,
  ShieldCheck
} from 'lucide-react';
import iso27001Icon from '../assets/compliance/iso-27001.svg';
import soc2Icon from '../assets/compliance/soc2-type2.svg';
import gdprIcon from '../assets/compliance/gdpr-hipaa.svg';
import { API_URL } from '../config';
import WaveLoader from './ui/WaveLoader';

const CHECK_CATEGORIES = [
  {
    key: 'storage',
    title: 'Storage Privacy',
    question: 'Are cloud storage buckets private and encrypted?',
    icon: Database,
    keywords: ['s3', 'bucket', 'storage', 'encryption', 'public access']
  },
  {
    key: 'identity',
    title: 'Account Login Safety',
    question: 'Is multi-factor login enabled and admin access limited?',
    icon: KeyRound,
    keywords: ['mfa', 'iam', 'root', 'password', 'credential', 'privilege', 'admin']
  },
  {
    key: 'network',
    title: 'Network & Firewall',
    question: 'Are database ports and server access rules locked down?',
    icon: Network,
    keywords: ['port', 'security group', 'firewall', '0.0.0.0', 'ingress', 'database', 'rds']
  },
  {
    key: 'logging',
    title: 'Activity Logging',
    question: 'Is cloud activity recording turned on for all accounts?',
    icon: FileText,
    keywords: ['cloudtrail', 'logging', 'trail', 'audit', 'tamper']
  }
];

const ComplianceTab = ({ showToast, onNavigateTab }) => {
  const [dashboardData, setDashboardData] = useState(null);
  const [isCloudConnected, setIsCloudConnected] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [showStandards, setShowStandards] = useState(false);

  const fetchComplianceDashboard = async () => {
    setLoading(true);
    setError(null);
    try {
      const [compRes, cloudRes] = await Promise.all([
        axios.get(`${API_URL}/compliance/dashboard`),
        axios.get(`${API_URL}/cloud/status`).catch(() => ({ data: {} }))
      ]);
      setDashboardData(compRes.data?.data || null);
      const providers = cloudRes.data?.providers;
      const probe = cloudRes.data?.probe;
      const anyConnected = providers
        ? Object.values(providers).some((p) => p?.status === 'CONNECTED')
        : probe?.status === 'CONNECTED';
      setIsCloudConnected(Boolean(anyConnected));
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Failed to load security checks';
      setError(msg);
      if (showToast) showToast(`Could not load security checks: ${msg}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchComplianceDashboard();
  }, []);

  const downloadCSVReport = async () => {
    try {
      const res = await axios.get(`${API_URL}/compliance/report?format=csv`, {
        responseType: 'blob'
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'security_checklist_report.csv');
      document.body.appendChild(link);
      link.click();
      link.remove();
      if (showToast) showToast('Security checklist CSV downloaded.');
    } catch (err) {
      if (showToast) showToast('Download failed', 'error');
    }
  };

  // Collect any active gaps reported across frameworks
  const allGaps = useMemo(() => {
    const fws = dashboardData?.frameworks || {};
    const seen = new Set();
    const list = [];
    Object.values(fws).forEach((fw) => {
      (fw?.critical_gaps || []).forEach((g) => {
        const key = g.finding_id || g.title || g.control_id;
        if (!seen.has(key)) {
          seen.add(key);
          list.push(g);
        }
      });
    });
    return list;
  }, [dashboardData]);

  const checklist = useMemo(() => {
    return CHECK_CATEGORIES.map((cat) => {
      const matched = allGaps.filter((g) => {
        const text = `${g.title || ''} ${g.description || ''} ${g.requirement || ''} ${g.control_name || ''}`.toLowerCase();
        return cat.keywords.some((kw) => text.includes(kw));
      });
      return {
        ...cat,
        issues: matched,
        passed: matched.length === 0
      };
    });
  }, [allGaps]);

  const passedCount = checklist.filter((c) => c.passed).length;
  const scorePct = Math.round((passedCount / checklist.length) * 100);

  if (loading && !dashboardData) {
    return (
      <div className="figma-card" style={{ padding: '24px' }}>
        <WaveLoader size="sm" label="Checking cloud safety settings..." />
      </div>
    );
  }

  return (
    <div className="animate-fade-in">
      {/* Top Summary Banner */}
      <div
        className="figma-card"
        style={{
          padding: '18px 22px',
          marginBottom: '20px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '14px'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div
            style={{
              width: '42px',
              height: '42px',
              borderRadius: '10px',
              backgroundColor: !isCloudConnected
                ? 'var(--accent-orange-subtle)'
                : passedCount === checklist.length
                  ? 'var(--success-bg)'
                  : 'var(--sev-high-bg)',
              color: !isCloudConnected
                ? 'var(--accent-orange)'
                : passedCount === checklist.length
                  ? 'var(--success-color)'
                  : 'var(--sev-high)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0
            }}
          >
            {!isCloudConnected || passedCount === checklist.length ? <ShieldCheck size={22} /> : <AlertTriangle size={22} />}
          </div>
          <div>
            <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
              {!isCloudConnected
                ? 'Connect a Cloud Account to Run Safety Checks'
                : passedCount === checklist.length
                  ? 'All 4 Cloud Safety Checks Passing'
                  : `${checklist.length - passedCount} Area${checklist.length - passedCount > 1 ? 's' : ''} Need Attention`}
            </div>
            <div style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '2px' }}>
              {!isCloudConnected
                ? 'No cloud environment is connected yet. Link AWS, Google Cloud, or Azure to evaluate these checks.'
                : `${scorePct}% healthy · ${passedCount} of ${checklist.length} core checks passing`}
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {!isCloudConnected && onNavigateTab && (
            <button
              type="button"
              className="figma-btn-primary"
              onClick={() => onNavigateTab('datasources')}
              style={{ fontSize: '12.5px', padding: '8px 14px' }}
            >
              Connect Cloud Account
            </button>
          )}
          <button
            type="button"
            className="figma-btn-secondary"
            onClick={() => setShowStandards((v) => !v)}
            style={{ fontSize: '12.5px', padding: '8px 14px' }}
          >
            {showStandards ? 'Hide Standards' : 'Audit Standards'}
          </button>
          <button
            type="button"
            className="figma-btn-secondary"
            onClick={downloadCSVReport}
            style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px', padding: '8px 14px' }}
          >
            <Download size={14} />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {error && (
        <div
          className="figma-card"
          style={{
            padding: '14px 18px',
            marginBottom: '18px',
            color: 'var(--sev-critical)',
            fontSize: '13px'
          }}
        >
          {error}
        </div>
      )}

      {/* 4 Plain-English Safety Cards */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
          gap: '16px'
        }}
      >
        {checklist.map((item) => {
          const Icon = item.icon;
          return (
            <div
              key={item.key}
              className="figma-card"
              style={{
                padding: '18px 20px',
                display: 'flex',
                flexDirection: 'column',
                gap: '12px'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <div
                    style={{
                      width: '36px',
                      height: '36px',
                      borderRadius: '9px',
                      backgroundColor: 'var(--surface-muted)',
                      color: 'var(--text-primary)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      flexShrink: 0
                    }}
                  >
                    <Icon size={18} />
                  </div>
                  <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)' }}>
                    {item.title}
                  </h3>
                </div>

                {!isCloudConnected ? (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '5px',
                      fontSize: '11.5px',
                      fontWeight: 600,
                      padding: '3px 9px',
                      borderRadius: '999px',
                      backgroundColor: 'var(--surface-muted)',
                      color: 'var(--text-secondary)'
                    }}
                  >
                    Not Checked
                  </span>
                ) : item.passed ? (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '5px',
                      fontSize: '11.5px',
                      fontWeight: 600,
                      padding: '3px 9px',
                      borderRadius: '999px',
                      backgroundColor: 'var(--success-bg)',
                      color: 'var(--success-color)'
                    }}
                  >
                    <CheckCircle2 size={13} />
                    Passing
                  </span>
                ) : (
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '5px',
                      fontSize: '11.5px',
                      fontWeight: 600,
                      padding: '3px 9px',
                      borderRadius: '999px',
                      backgroundColor: 'var(--sev-critical-bg)',
                      color: 'var(--sev-critical)'
                    }}
                  >
                    <AlertTriangle size={13} />
                    {item.issues.length} Issue{item.issues.length > 1 ? 's' : ''}
                  </span>
                )}
              </div>

              <p style={{ margin: 0, fontSize: '13px', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {item.question}
              </p>

              {!item.passed && (
                <div
                  style={{
                    marginTop: 'auto',
                    paddingTop: '10px',
                    borderTop: '1px solid var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '6px'
                  }}
                >
                  {item.issues.slice(0, 2).map((iss, idx) => (
                    <div
                      key={idx}
                      style={{
                        fontSize: '12px',
                        color: 'var(--text-primary)',
                        backgroundColor: 'var(--surface-muted)',
                        padding: '6px 10px',
                        borderRadius: '6px'
                      }}
                    >
                      {iss.title || iss.requirement || iss.control_name}
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Optional Audit Standards Mapping (hidden by default) */}
      {showStandards && (
        <div className="figma-card" style={{ marginTop: '18px', padding: '18px 20px' }}>
          <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)', marginBottom: '12px' }}>
            Mapped Audit Standards
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px' }}>
            {[
              { key: 'ISO27001', name: 'ISO 27001:2022', icon: iso27001Icon },
              { key: 'SOC2', name: 'SOC 2 Type II', icon: soc2Icon },
              { key: 'GDPR', name: 'GDPR Article 32', icon: gdprIcon }
            ].map((fw) => {
              const data = dashboardData?.frameworks?.[fw.key];
              const pct = data?.compliance_percentage ?? 100;
              const passed = data?.passed_controls ?? 0;
              const failed = data?.failed_controls ?? 0;
              return (
                <div
                  key={fw.key}
                  style={{
                    padding: '12px 14px',
                    borderRadius: '8px',
                    backgroundColor: 'var(--surface-muted)',
                    border: '1px solid var(--border-subtle)'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <img src={fw.icon} alt="" style={{ width: '20px', height: '20px', objectFit: 'contain' }} />
                    <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>{fw.name}</div>
                  </div>
                  <div style={{ fontSize: '20px', fontWeight: 700, color: 'var(--text-primary)', margin: '4px 0' }}>{pct}%</div>
                  <div style={{ fontSize: '11.5px', color: 'var(--text-tertiary)' }}>
                    {passed} passed &middot; {failed} gaps
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};

export default ComplianceTab;
