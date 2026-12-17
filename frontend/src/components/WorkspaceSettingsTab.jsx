import React, { useEffect, useState } from 'react';
import axios from 'axios';
import {
  Bell,
  Building2,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Eye,
  EyeOff,
  Mail,
  Moon,
  RotateCcw,
  Send,
  ShieldCheck,
  Sun
} from 'lucide-react';
import { API_URL } from '../config';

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

  const [notifyCfg, setNotifyCfg] = useState({
    email_enabled: true,
    email_to: user?.email || '',
    smtp_from: '',
    smtp_app_password: '',
    has_smtp_password: false,
    server_smtp_configured: false,
    webhook_url: '',
    telegram_bot_token: '',
    has_telegram_token: false,
    telegram_chat_id: ''
  });
  const [notifyChannel, setNotifyChannel] = useState('email');
  const [savingNotify, setSavingNotify] = useState(false);
  const [testingNotify, setTestingNotify] = useState(false);
  const [testAlertStatus, setTestAlertStatus] = useState(null);

  useEffect(() => {
    let active = true;
    axios.get(`${API_URL}/notifications/settings`)
      .then((res) => {
        if (!active || !res.data?.data) return;
        const d = res.data.data;
        setNotifyCfg((prev) => ({
          ...prev,
          email_enabled: d.email_enabled ?? true,
          email_to: d.email_to || prev.email_to,
          smtp_from: d.smtp_from || '',
          has_smtp_password: Boolean(d.has_smtp_password),
          server_smtp_configured: Boolean(d.server_smtp_configured),
          webhook_url: d.webhook_url || '',
          has_telegram_token: Boolean(d.has_telegram_token),
          telegram_chat_id: d.telegram_chat_id || ''
        }));
      })
      .catch(() => {
        // Keep local defaults if settings endpoint is unavailable
      });
    return () => { active = false; };
  }, []);

  const saveBackendNotifications = async () => {
    await axios.post(`${API_URL}/notifications/settings`, {
      email_enabled: prefs.emailAlerts,
      email_to: notifyCfg.email_to || prefs.alertEmail,
      smtp_from: notifyCfg.smtp_from,
      smtp_app_password: notifyCfg.smtp_app_password || undefined,
      webhook_url: notifyCfg.webhook_url,
      telegram_bot_token: notifyCfg.telegram_bot_token || undefined,
      telegram_chat_id: notifyCfg.telegram_chat_id
    });
  };

  const handleSave = async () => {
    try {
      localStorage.setItem(storageKey, JSON.stringify({
        ...prefs,
        alertEmail: notifyCfg.email_to || prefs.alertEmail
      }));
    } catch {
      // ignore storage write error
    }
    setSavingNotify(true);
    try {
      await saveBackendNotifications();
      if (showToast) showToast('Workspace preferences & alert channels saved.', 'success');
    } catch (err) {
      if (showToast) {
        const msg = err.response?.data?.detail || 'Saved locally (admin access required for workspace-wide alerts).';
        showToast(msg, 'info');
      }
    } finally {
      setSavingNotify(false);
    }
  };

  const handleSendTestAlert = async () => {
    setTestingNotify(true);
    setTestAlertStatus(null);
    try {
      await saveBackendNotifications();
      const res = await axios.post(`${API_URL}/alerts/test`, {
        recipient: notifyCfg.email_to || prefs.alertEmail
      });
      const d = res.data?.data || {};
      const sentChannels = [];
      if (d.email?.sent) sentChannels.push(`Email (${d.email.recipient})`);
      if (d.webhook?.sent) sentChannels.push('Discord/Slack Webhook');
      if (d.telegram?.sent) sentChannels.push('Telegram');

      if (sentChannels.length > 0) {
        setTestAlertStatus({
          type: 'success',
          text: `Test alert delivered via: ${sentChannels.join(', ')}.`
        });
        if (showToast) showToast('Test alert delivered!', 'success');
      } else {
        setTestAlertStatus({
          type: 'warning',
          text: d.email?.reason || 'No delivery channel configured yet. Add a Gmail App Password or a free Discord/Slack webhook URL.'
        });
      }
    } catch (err) {
      setTestAlertStatus({
        type: 'warning',
        text: err.response?.data?.detail || err.message || 'Could not send test alert.'
      });
    } finally {
      setTestingNotify(false);
    }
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
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                {/* Clean Channel Tabs */}
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, 1fr)',
                  gap: '4px',
                  padding: '4px',
                  borderRadius: '9px',
                  backgroundColor: 'var(--surface-muted)'
                }}>
                  {[
                    { id: 'email', label: 'Email', active: Boolean(notifyCfg.email_to) },
                    { id: 'chat', label: 'Discord / Slack', active: Boolean(notifyCfg.webhook_url) },
                    { id: 'telegram', label: 'Telegram', active: Boolean(notifyCfg.has_telegram_token && notifyCfg.telegram_chat_id) }
                  ].map((ch) => (
                    <button
                      key={ch.id}
                      type="button"
                      onClick={() => setNotifyChannel(ch.id)}
                      style={{
                        padding: '7px 6px',
                        borderRadius: '6px',
                        border: 'none',
                        cursor: 'pointer',
                        fontSize: '12px',
                        fontWeight: 600,
                        whiteSpace: 'nowrap',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        gap: '5px',
                        backgroundColor: notifyChannel === ch.id ? 'var(--surface-card)' : 'transparent',
                        color: notifyChannel === ch.id ? 'var(--text-primary)' : 'var(--text-secondary)',
                        boxShadow: notifyChannel === ch.id ? '0 1px 3px rgba(0,0,0,0.08)' : 'none'
                      }}
                    >
                      <span>{ch.label}</span>
                      {ch.active && (
                        <span style={{ width: '6px', height: '6px', borderRadius: '999px', backgroundColor: 'var(--success-color)' }} />
                      )}
                    </button>
                  ))}
                </div>

                {/* 1. Email Tab (User only enters their email — sender is handled by platform server) */}
                {notifyChannel === 'email' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    <label htmlFor="ws-alert-email" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                      Alert recipient email
                    </label>
                    <input
                      id="ws-alert-email"
                      type="email"
                      name="alert-recipient-email"
                      autoComplete="off"
                      value={notifyCfg.email_to}
                      onChange={(e) => {
                        const val = e.target.value;
                        setNotifyCfg((c) => ({ ...c, email_to: val }));
                        setPrefs((p) => ({ ...p, alertEmail: val }));
                      }}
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
                    <span style={{ fontSize: '11.5px', color: 'var(--text-tertiary)', lineHeight: 1.45 }}>
                      Critical security alerts and remediation updates will be sent directly to this inbox.
                    </span>
                  </div>
                )}

                {/* 2. Discord / Slack Tab */}
                {notifyChannel === 'chat' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    <label htmlFor="ws-webhook-url" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                      Channel Webhook Link
                    </label>
                    <input
                      id="ws-webhook-url"
                      type="url"
                      name="chat-webhook-url"
                      autoComplete="off"
                      value={notifyCfg.webhook_url}
                      onChange={(e) => setNotifyCfg((c) => ({ ...c, webhook_url: e.target.value }))}
                      placeholder="https://discord.com/api/webhooks/..."
                      style={{
                        minHeight: '38px',
                        padding: '0 12px',
                        borderRadius: '8px',
                        border: '1px solid var(--border-strong)',
                        backgroundColor: 'var(--surface-card)',
                        color: 'var(--text-primary)',
                        fontSize: '13px'
                      }}
                    />
                    <span style={{ fontSize: '11.5px', color: 'var(--text-tertiary)', lineHeight: 1.45 }}>
                      Paste a Discord or Slack webhook link to receive instant alerts on your phone and desktop.
                    </span>
                  </div>
                )}

                {/* 3. Telegram Tab */}
                {notifyChannel === 'telegram' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                      <label htmlFor="ws-tg-token" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                        Telegram Bot Token
                      </label>
                      <input
                        id="ws-tg-token"
                        type="password"
                        name="telegram-bot-token"
                        autoComplete="new-password"
                        value={notifyCfg.telegram_bot_token}
                        onChange={(e) => setNotifyCfg((c) => ({ ...c, telegram_bot_token: e.target.value }))}
                        placeholder={notifyCfg.has_telegram_token ? 'Saved — paste new to update' : 'Paste token from @BotFather'}
                        style={{
                          minHeight: '38px',
                          padding: '0 12px',
                          borderRadius: '8px',
                          border: '1px solid var(--border-strong)',
                          backgroundColor: 'var(--surface-card)',
                          color: 'var(--text-primary)',
                          fontSize: '13px'
                        }}
                      />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                      <label htmlFor="ws-tg-chat-id" style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                        Your Chat ID
                      </label>
                      <input
                        id="ws-tg-chat-id"
                        type="text"
                        name="telegram-chat-id"
                        autoComplete="off"
                        value={notifyCfg.telegram_chat_id}
                        onChange={(e) => setNotifyCfg((c) => ({ ...c, telegram_chat_id: e.target.value }))}
                        placeholder="e.g. 987654321"
                        style={{
                          minHeight: '38px',
                          padding: '0 12px',
                          borderRadius: '8px',
                          border: '1px solid var(--border-strong)',
                          backgroundColor: 'var(--surface-card)',
                          color: 'var(--text-primary)',
                          fontSize: '13px'
                        }}
                      />
                    </div>
                    <span style={{ fontSize: '11.5px', color: 'var(--text-tertiary)', lineHeight: 1.45 }}>
                      Message @BotFather to create a bot and @userinfobot to get your Chat ID.
                    </span>
                  </div>
                )}

                {testAlertStatus && (
                  <div style={{
                    padding: '9px 12px',
                    borderRadius: '8px',
                    fontSize: '12px',
                    lineHeight: 1.45,
                    backgroundColor: testAlertStatus.type === 'success' ? 'rgba(46, 160, 67, 0.1)' : 'rgba(234, 179, 8, 0.1)',
                    border: `1px solid ${testAlertStatus.type === 'success' ? 'rgba(46, 160, 67, 0.3)' : 'rgba(234, 179, 8, 0.3)'}`,
                    color: 'var(--text-primary)'
                  }}>
                    {testAlertStatus.text}
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: '2px' }}>
                  <button
                    type="button"
                    className="figma-btn-secondary"
                    onClick={handleSendTestAlert}
                    disabled={testingNotify}
                    style={{ fontSize: '12.5px', padding: '7px 14px', gap: '6px' }}
                  >
                    <Send size={13} />
                    {testingNotify ? 'Sending...' : 'Send Test Alert'}
                  </button>
                </div>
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

      {/* Product Tour & Guided Help */}
      <div className="figma-card" style={{ padding: '20px 22px', marginBottom: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)' }}>
              Guided Product Tour
            </h3>
            <p style={{ margin: '4px 0 0', fontSize: '13px', color: 'var(--text-secondary)' }}>
              Replay the interactive onboarding walkthrough. Restarting the tour will not affect your cloud connections or security settings.
            </p>
          </div>
          <button
            type="button"
            className="figma-btn-secondary"
            data-tour-id="restart-product-tour"
            onClick={() => window.dispatchEvent(new Event('ram:restart-tour'))}
            style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '8px 14px', fontSize: '13px', fontWeight: 600 }}
          >
            <RotateCcw size={14} />
            <span>Restart Product Tour</span>
          </button>
        </div>
      </div>

      {/* Single Bottom Save Action */}
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <button
          type="button"
          className="figma-btn-primary"
          onClick={handleSave}
          disabled={savingNotify}
          style={{ padding: '9px 20px', fontSize: '13.5px', fontWeight: 600 }}
        >
          {savingNotify ? 'Saving...' : 'Save preferences'}
        </button>
      </div>
    </div>
  );
};

export default WorkspaceSettingsTab;
