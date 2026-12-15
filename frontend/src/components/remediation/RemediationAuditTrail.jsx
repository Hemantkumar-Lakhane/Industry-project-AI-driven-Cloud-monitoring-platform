import React from 'react';
import { FileText, Info } from 'lucide-react';

export const RemediationAuditTrail = ({ auditLogs = [] }) => {
  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', flexWrap: 'wrap', gap: '8px' }}>
        <span style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '7px' }}>
          <FileText size={15} style={{ color: 'var(--text-tertiary)' }} />
          Audit History
        </span>
        <span style={{ fontSize: '12px', color: 'var(--text-tertiary)' }}>
          Records preview checks, applied fixes, and rollbacks
        </span>
      </div>

      {auditLogs.length === 0 ? (
        <div style={{
          padding: '28px 18px',
          textAlign: 'center',
          borderRadius: '8px',
          border: '1px dashed var(--border-subtle)',
          background: 'var(--surface-muted)',
          color: 'var(--text-secondary)',
          fontSize: '13px'
        }}>
          No remediation actions recorded yet. Preview or apply a fix to log it here.
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', maxHeight: '360px', overflowY: 'auto' }}>
          {auditLogs.map((log) => (
            <div
              key={log.id}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '12px',
                flexWrap: 'wrap',
                padding: '10px 12px',
                background: 'var(--surface-muted)',
                border: '1px solid var(--border-subtle)',
                borderRadius: '8px',
                fontSize: '12.5px'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap', minWidth: 0 }}>
                <span style={{ color: 'var(--text-tertiary)', fontSize: '11.5px', fontFamily: 'monospace' }}>{log.time}</span>
                <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{log.action}</span>
                <code style={{ color: 'var(--text-secondary)', fontSize: '11.5px' }}>{log.target}</code>
              </div>
              <span style={{ color: 'var(--success-color)', fontSize: '11.5px', fontWeight: 600, whiteSpace: 'nowrap' }}>{log.status}</span>
            </div>
          ))}
        </div>
      )}

      <div style={{ marginTop: '14px', fontSize: '12px', color: 'var(--text-tertiary)', display: 'flex', alignItems: 'flex-start', gap: '7px', lineHeight: 1.5 }}>
        <Info size={14} style={{ flexShrink: 0, marginTop: '2px' }} />
        <span>
          When write credentials are not connected, fixes run in preview mode so you can safely review the planned change first.
        </span>
      </div>
    </div>
  );
};

export default RemediationAuditTrail;
