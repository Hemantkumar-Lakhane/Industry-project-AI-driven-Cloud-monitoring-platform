import React, { useState } from 'react';
import {
  Bell,
  Building2,
  CheckCircle2,
  Moon,
  ShieldCheck,
  Sun
} from 'lucide-react';

const SENSITIVITY_PRESETS = [
  {
    id: 'strict',
    title: 'Strict',
    desc: 'Flag more early warnings and minor anomalies.'
  },
  {
    id: 'balanced',
    title: 'Balanced',
    desc: 'Recommended. Catches real threats with low noise.'
  },
  {
    id: 'quiet',
    title: 'Quiet',
    desc: 'Alert only on high-confidence critical incidents.'
  }
];

const WorkspaceSettingsTab = ({ user, theme, onToggleTheme, showToast }) => {
  const storageKey = `ram_workspace_prefs_${user?.username || 'default'}`;

  const [prefs, setPrefs] = useState(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      if (saved) return JSON.parse(saved);
    } catch {
      // ignore storage read error
    }
    return {
      sensitivity: 'balanced',
      emailAlerts: true,
      alertEmail: user?.email || '',
      previewBeforeFix: true
    };
  });

  const handleSave = () => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(prefs));
    } catch {
      // ignore storage write error
    }
    if (showToast) showToast('Workspace preferences saved.', 'success');
  };

  return (
    <div className="animate-fade-in" style={{ maxWidth: '1040px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* 1. Workspace & Account Summary */}
      <div className="figma-card" style={{ padding: '18px 22px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div style={{
            width: '44px',
            height: '44px',
            borderRadius: '10px',
            backgroundColor: 'var(--accent-orange-subtle)',
            color: 'var(--accent-orange)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0
          }}>
            <Building2 size={22} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
              <h3 style={{ fontSize: '16.5px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                {user?.company_name || 'Security Workspace'}
              </h3>
              <span style={{
                fontSize: '11px',
                fontWeight: 600,
                padding: '2px 8px',
                borderRadius: '999px',
                backgroundColor: 'var(--success-bg)',
                color: 'var(--success-color)'
              }}>
                Active
              </span>
            </div>
            <p style={{ fontSize: '13px', color: 'var(--text-secondary)', margin: '3px 0 0' }}>
              Signed in as <strong>{user?.full_name || user?.username || 'User'}</strong>
              {user?.email ? ` (${user.email})` : ''}
            </p>
          </div>
        </div>
      </div>

      {/* 2. Main 2-Column Settings Grid */}
      <div className="figma-grid-2col" style={{ gap: '20px' }}>
        {/* Left: Alert Sensitivity & Fix Safety */}
        <div className="figma-card" style={{ padding: '20px 22px', display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <div>
            <h3 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
              Alert Sensitivity
            </h3>
            <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: '4px 0 0' }}>
              Choose how sensitive threat monitoring should be for your workspace.
            </p>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' }}>
            {SENSITIVITY_PRESETS.map((preset) => {
              const selected = prefs.sensitivity === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => setPrefs((p) => ({ ...p, sensitivity: preset.id }))}
                  style={{
                    textAlign: 'left',
                    padding: '12px 14px',
                    borderRadius: '10px',
                    backgroundColor: selected ? 'var(--accent-orange-subtle)' : 'var(--surface-muted)',
                    border: selected ? '1.5px solid var(--accent-orange)' : '1px solid var(--border-subtle)',
                    cursor: 'pointer',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '4px'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                    <span style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)' }}>
                      {preset.title}
                    </span>
                    {selected && <CheckCircle2 size={14} style={{ color: 'var(--accent-orange)' }} />}
                  </div>
                  <span style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
                    {preset.desc}
                  </span>
                </button>
              );
            })}
          </div>

          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '16px' }}>
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={prefs.previewBeforeFix}
                onChange={(e) => setPrefs((p) => ({ ...p, previewBeforeFix: e.target.checked }))}
                style={{ width: '16px', height: '16px', marginTop: '2px', accentColor: 'var(--accent-orange)', cursor: 'pointer' }}
              />
              <div>
                <div style={{ fontSize: '13.5px', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <ShieldCheck size={14} style={{ color: 'var(--success-color)' }} />
                  Always preview changes before applying a fix
                </div>
                <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Shows the exact resource and change first so nothing is modified unexpectedly.
                </div>
              </div>
            </label>
          </div>
        </div>

        {/* Right: Notifications & Appearance */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div className="figma-card" style={{ padding: '20px 22px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Bell size={16} style={{ color: 'var(--accent-orange)' }} />
              <h3 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Notifications
              </h3>
            </div>

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={prefs.emailAlerts}
                onChange={(e) => setPrefs((p) => ({ ...p, emailAlerts: e.target.checked }))}
                style={{ width: '16px', height: '16px', marginTop: '2px', accentColor: 'var(--accent-orange)', cursor: 'pointer' }}
              />
              <div>
                <div style={{ fontSize: '13.5px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  Email me on critical incidents
                </div>
                <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                  Receive an immediate alert when high-risk activity is detected.
                </div>
              </div>
            </label>

            {prefs.emailAlerts && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label htmlFor="ws-alert-email" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                  Alert recipient email
                </label>
                <input
                  id="ws-alert-email"
                  type="email"
                  value={prefs.alertEmail}
                  onChange={(e) => setPrefs((p) => ({ ...p, alertEmail: e.target.value }))}
                  placeholder="you@company.com"
                  style={{
                    minHeight: '38px',
                    padding: '0 12px',
                    borderRadius: '8px',
                    border: '1px solid var(--border-strong)',
                    backgroundColor: 'var(--surface-card)',
                    color: 'var(--text-primary)',
                    fontSize: '13.5px'
                  }}
                />
              </div>
            )}
          </div>

          <div className="figma-card" style={{ padding: '20px 22px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div>
              <h3 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Appearance
              </h3>
              <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: '4px 0 0' }}>
                Switch between light and dark console themes.
              </p>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
              <button
                type="button"
                onClick={() => theme !== 'light' && onToggleTheme && onToggleTheme()}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  backgroundColor: theme === 'light' ? 'var(--accent-orange-subtle)' : 'var(--surface-muted)',
                  border: theme === 'light' ? '1.5px solid var(--accent-orange)' : '1px solid var(--border-subtle)',
                  textAlign: 'left',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                  fontSize: '13.5px',
                  fontWeight: 600,
                  color: 'var(--text-primary)'
                }}
              >
                <Sun size={16} style={{ color: theme === 'light' ? 'var(--accent-orange)' : 'var(--text-tertiary)' }} />
                <span>Light</span>
              </button>

              <button
                type="button"
                onClick={() => theme !== 'dark' && onToggleTheme && onToggleTheme()}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  backgroundColor: theme === 'dark' ? 'var(--accent-orange-subtle)' : 'var(--surface-muted)',
                  border: theme === 'dark' ? '1.5px solid var(--accent-orange)' : '1px solid var(--border-subtle)',
                  textAlign: 'left',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                  fontSize: '13.5px',
                  fontWeight: 600,
                  color: 'var(--text-primary)'
                }}
              >
                <Moon size={16} style={{ color: theme === 'dark' ? 'var(--accent-orange)' : 'var(--text-tertiary)' }} />
                <span>Dark</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Single Bottom Save Action */}
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <button
          type="button"
          className="figma-btn-primary"
          onClick={handleSave}
          style={{ padding: '9px 20px', fontSize: '13.5px', fontWeight: 600 }}
        >
          Save preferences
        </button>
      </div>
    </div>
  );
};

export default WorkspaceSettingsTab;
