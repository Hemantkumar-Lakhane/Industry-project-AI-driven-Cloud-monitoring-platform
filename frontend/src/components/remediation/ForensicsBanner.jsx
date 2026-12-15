import React from 'react';
import { Globe, User, Server, ShieldCheck } from 'lucide-react';

const shortArn = (val) => {
  if (!val) return '';
  const s = String(val);
  if (s.startsWith('arn:aws:')) {
    const parts = s.split(':');
    return parts[parts.length - 1] || s;
  }
  return s;
};

export const ForensicsBanner = ({ incident, explainable }) => {
  if (!incident) return null;

  const rawIp = explainable?.attackerIp || incident.attacker_ip || '';
  const isConfigOnly =
    !rawIp || rawIp.toLowerCase().includes('control plane') || rawIp.toLowerCase().includes('audit');
  const looksLikeIp = /^[\d.:a-fA-F]+$/.test(rawIp.trim()) && rawIp.includes('.');
  const displayIp = isConfigOnly ? 'Not applicable' : rawIp;
  const sourceSubLabel = isConfigOnly
    ? 'Configuration finding'
    : looksLikeIp
    ? 'External IP address'
    : 'Exposure scope';
  const fullPrincipal = explainable?.principal || incident.principal || '—';
  const fullTarget = explainable?.target || incident.target || '—';

  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(185px, 1fr))',
        gap: '12px',
        padding: '14px 16px',
        borderRadius: '10px',
        backgroundColor: 'var(--surface-muted)',
        marginBottom: '20px',
        border: '1px solid var(--border-subtle)',
        boxSizing: 'border-box'
      }}
    >
      <div style={{ minWidth: 0 }}>
        <span style={{ fontSize: '11px', color: 'var(--text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.04em', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '5px' }}>
          <Globe size={12} style={{ color: 'var(--text-tertiary)' }} />
          Source
        </span>
        <div style={{ fontSize: '13px', fontWeight: 600, color: isConfigOnly ? 'var(--text-tertiary)' : 'var(--text-primary)', marginTop: '4px', overflowWrap: 'anywhere' }}>
          {isConfigOnly ? displayIp : <code>{displayIp}</code>}
        </div>
        <span style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>
          {sourceSubLabel}
        </span>
      </div>

      <div style={{ minWidth: 0 }}>
        <span style={{ fontSize: '11px', color: 'var(--text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.04em', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '5px' }}>
          <User size={12} style={{ color: 'var(--text-tertiary)' }} />
          Identity
        </span>
        <div title={fullPrincipal} style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px', overflowWrap: 'anywhere' }}>
          <code>{shortArn(fullPrincipal)}</code>
        </div>
        <span style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>Account or role</span>
      </div>

      <div style={{ minWidth: 0 }}>
        <span style={{ fontSize: '11px', color: 'var(--text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.04em', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '5px' }}>
          <Server size={12} style={{ color: 'var(--text-tertiary)' }} />
          Target Resource
        </span>
        <div title={fullTarget} style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)', marginTop: '4px', overflowWrap: 'anywhere' }}>
          <code>{shortArn(fullTarget)}</code>
        </div>
        <span style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>Affected cloud asset</span>
      </div>

      <div style={{ minWidth: 0 }}>
        <span style={{ fontSize: '11px', color: 'var(--text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.04em', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '5px' }}>
          <ShieldCheck size={12} style={{ color: 'var(--success-color)' }} />
          Confidence
        </span>
        <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--success-color)', marginTop: '4px' }}>
          {Math.round((incident.correlation_score || 0.85) * 100)}%
        </div>
        <span style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>Cloud activity match</span>
      </div>
    </div>
  );
};

export default ForensicsBanner;
