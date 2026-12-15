import React, { useRef } from 'react';
import { Check, ChevronLeft, ChevronRight } from 'lucide-react';

const shortArn = (val) => {
  if (!val) return 'Workload';
  const s = String(val);
  if (s.startsWith('arn:aws:')) {
    const parts = s.split(':');
    return parts[parts.length - 1] || s;
  }
  return s;
};

export const IncidentSelector = ({
  incidents = [],
  selectedIncidentId,
  onSelectIncident,
  healedIncidents = new Set()
}) => {
  const scrollContainerRef = useRef(null);

  const scroll = (direction) => {
    if (scrollContainerRef.current) {
      const scrollAmount = 300;
      scrollContainerRef.current.scrollBy({
        left: direction === 'left' ? -scrollAmount : scrollAmount,
        behavior: 'smooth'
      });
    }
  };

  return (
    <div
      className="figma-card"
      style={{
        marginBottom: '20px',
        padding: '16px 20px',
        width: '100%',
        minWidth: 0,
        maxWidth: '100%',
        boxSizing: 'border-box'
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '12.5px', fontWeight: 700, color: 'var(--text-primary)', letterSpacing: '-0.01em' }}>
            Open Incidents ({incidents.length})
          </span>
          <span style={{ fontSize: '12px', color: 'var(--text-tertiary)' }}>
            Select an incident to review details and apply a fix
          </span>
        </div>

        {incidents.length > 2 && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <button
              type="button"
              onClick={() => scroll('left')}
              className="figma-btn-secondary"
              style={{
                padding: '5px 8px',
                borderRadius: '6px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: 'none'
              }}
              title="Previous incidents"
              aria-label="Previous incidents"
            >
              <ChevronLeft size={14} />
            </button>
            <button
              type="button"
              onClick={() => scroll('right')}
              className="figma-btn-secondary"
              style={{
                padding: '5px 8px',
                borderRadius: '6px',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: 'none'
              }}
              title="Next incidents"
              aria-label="Next incidents"
            >
              <ChevronRight size={14} />
            </button>
          </div>
        )}
      </div>

      <div
        ref={scrollContainerRef}
        style={{
          display: 'flex',
          gap: '12px',
          overflowX: 'auto',
          padding: '4px 2px 8px 2px',
          width: '100%',
          minWidth: 0,
          maxWidth: '100%',
          WebkitOverflowScrolling: 'touch',
          boxSizing: 'border-box',
          scrollbarWidth: 'thin',
          scrollbarColor: 'var(--border-subtle) transparent'
        }}
      >
        {incidents.map((inc) => {
          const isSelected = inc.id === selectedIncidentId;
          const incHealed = healedIncidents.has(inc.id);
          const sev = (inc.severity || 'high').toLowerCase();

          return (
            <div
              key={inc.id}
              role="button"
              tabIndex={0}
              onClick={() => onSelectIncident && onSelectIncident(inc.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectIncident && onSelectIncident(inc.id);
                }
              }}
              style={{
                flex: '0 0 280px',
                padding: '13px 15px',
                borderRadius: '10px',
                backgroundColor: isSelected ? 'var(--surface-card)' : 'var(--surface-muted)',
                border: isSelected
                  ? '1.5px solid var(--accent-orange)'
                  : incHealed
                  ? '1px solid var(--success-color)'
                  : '1px solid var(--border-subtle)',
                boxShadow: isSelected
                  ? '0 4px 12px rgba(240, 106, 26, 0.12)'
                  : 'none',
                cursor: 'pointer',
                transition: 'background-color 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease',
                display: 'flex',
                flexDirection: 'column',
                gap: '8px',
                boxSizing: 'border-box'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <span className={`figma-dot-badge ${sev}`}>
                  {sev.toUpperCase()}
                </span>

                {incHealed ? (
                  <span style={{ fontSize: '11px', fontWeight: 600, color: 'var(--success-color)', display: 'inline-flex', alignItems: 'center', gap: '3px' }}>
                    <Check size={12} /> Resolved
                  </span>
                ) : isSelected ? (
                  <span style={{ fontSize: '10.5px', fontWeight: 700, color: 'var(--accent-orange)', letterSpacing: '0.3px', textTransform: 'uppercase' }}>
                    Selected
                  </span>
                ) : (
                  <span style={{ fontSize: '11px', fontWeight: 500, color: 'var(--text-tertiary)' }}>
                    Open
                  </span>
                )}
              </div>

              <div
                title={inc.name || inc.title}
                style={{
                  fontSize: '13px',
                  fontWeight: 600,
                  color: 'var(--text-primary)',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis'
                }}
              >
                {inc.name || inc.title}
              </div>

              <div
                title={inc.target || 'Workload'}
                style={{
                  fontSize: '11.5px',
                  color: 'var(--text-tertiary)',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis'
                }}
              >
                Resource: <code style={{ color: 'var(--text-secondary)' }}>{shortArn(inc.target)}</code>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default IncidentSelector;
