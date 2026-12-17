import React, { useEffect, useState } from 'react';
import { ArrowRight, X } from 'lucide-react';

const TOUR_STEPS = [
  {
    id: 'datasources',
    targetSelector: '[data-tour-id="nav-datasources"]',
    title: 'Connect your cloud first',
    desc: 'Link AWS, Google Cloud, or Azure with read-only access to start scanning.',
    cta: 'Open Connectors'
  },
  {
    id: 'settings',
    targetSelector: '[data-tour-id="nav-settings"]',
    title: 'Choose where alerts go',
    desc: 'Add your email, Discord, Slack, or Telegram for instant notifications.',
    cta: 'Open Settings'
  },
  {
    id: 'alerts',
    targetSelector: '[data-tour-id="nav-alerts"]',
    title: 'Review & fix threats safely',
    desc: 'Inspect flagged risks and preview every fix before applying changes.',
    cta: 'Got it'
  }
];

const OnboardingTour = ({ active, onClose, onNavigateTab }) => {
  const [stepIndex, setStepIndex] = useState(0);
  const [targetRect, setTargetRect] = useState(null);

  const step = TOUR_STEPS[stepIndex];

  useEffect(() => {
    if (!active) return;

    const updateRect = () => {
      const el = document.querySelector(step.targetSelector);
      if (el) {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          setTargetRect(rect);
          return;
        }
      }
      setTargetRect(null);
    };

    updateRect();
    window.addEventListener('resize', updateRect);
    window.addEventListener('scroll', updateRect, true);
    return () => {
      window.removeEventListener('resize', updateRect);
      window.removeEventListener('scroll', updateRect, true);
    };
  }, [active, stepIndex, step.targetSelector]);

  if (!active || !step) return null;

  const isDesktopAnchored = Boolean(targetRect && window.innerWidth > 768);
  const cardTop = isDesktopAnchored
    ? Math.max(16, Math.min(targetRect.top - 12, window.innerHeight - 210))
    : undefined;
  const cardLeft = isDesktopAnchored ? targetRect.right + 18 : undefined;
  const arrowTop = isDesktopAnchored
    ? Math.max(18, Math.min(targetRect.top + targetRect.height / 2 - cardTop - 7, 130))
    : 20;

  const handlePrimary = () => {
    if (stepIndex < TOUR_STEPS.length - 1) {
      if (onNavigateTab) onNavigateTab(step.id);
      setStepIndex((i) => i + 1);
    } else {
      onClose();
    }
  };

  const handleNext = () => {
    if (stepIndex < TOUR_STEPS.length - 1) {
      setStepIndex((i) => i + 1);
    } else {
      onClose();
    }
  };

  return (
    <>
      {/* Highlight ring around the target sidebar button */}
      {isDesktopAnchored && targetRect && (
        <div
          aria-hidden="true"
          style={{
            position: 'fixed',
            top: targetRect.top - 3,
            left: targetRect.left - 3,
            width: targetRect.width + 6,
            height: targetRect.height + 6,
            borderRadius: '10px',
            border: '2px solid #f06a1a',
            boxShadow: '0 0 0 4px rgba(240, 106, 26, 0.22)',
            pointerEvents: 'none',
            zIndex: 1190,
            transition: 'all 0.22s ease'
          }}
        />
      )}

      {/* Floating Coachmark Card with Pointing Arrow */}
      <div
        role="dialog"
        aria-label={step.title}
        style={{
          position: 'fixed',
          top: isDesktopAnchored ? `${cardTop}px` : 'auto',
          left: isDesktopAnchored ? `${cardLeft}px` : '50%',
          bottom: isDesktopAnchored ? 'auto' : '20px',
          transform: isDesktopAnchored ? 'none' : 'translateX(-50%)',
          width: isDesktopAnchored ? '300px' : 'calc(100vw - 32px)',
          maxWidth: '340px',
          backgroundColor: '#1e293b',
          color: '#f8fafc',
          borderRadius: '12px',
          padding: '16px 18px',
          boxShadow: '0 16px 36px rgba(15, 23, 42, 0.35)',
          border: '1px solid rgba(255, 255, 255, 0.12)',
          zIndex: 1200,
          transition: 'top 0.22s ease, left 0.22s ease'
        }}
      >
        {/* Left-pointing arrow */}
        {isDesktopAnchored && (
          <div
            aria-hidden="true"
            style={{
              position: 'absolute',
              left: '-7px',
              top: `${arrowTop}px`,
              width: '14px',
              height: '14px',
              backgroundColor: '#1e293b',
              borderLeft: '1px solid rgba(255, 255, 255, 0.12)',
              borderBottom: '1px solid rgba(255, 255, 255, 0.12)',
              transform: 'rotate(45deg)'
            }}
          />
        )}

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px' }}>
          <span style={{ fontSize: '11px', fontWeight: 700, color: '#fb923c', letterSpacing: '0.04em' }}>
            STEP {stepIndex + 1} OF {TOUR_STEPS.length}
          </span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Skip guide"
            style={{
              background: 'transparent',
              border: 'none',
              color: '#94a3b8',
              cursor: 'pointer',
              padding: '2px',
              display: 'flex',
              alignItems: 'center'
            }}
          >
            <X size={15} />
          </button>
        </div>

        <h4 style={{ margin: '0 0 6px', fontSize: '15px', fontWeight: 700, color: '#ffffff' }}>
          {step.title}
        </h4>
        <p style={{ margin: '0 0 14px', fontSize: '12.5px', lineHeight: 1.5, color: '#cbd5e1' }}>
          {step.desc}
        </p>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
          <button
            type="button"
            onClick={handleNext}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#94a3b8',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
              padding: '4px 2px'
            }}
          >
            {stepIndex < TOUR_STEPS.length - 1 ? 'Next tip' : 'Skip'}
          </button>

          <button
            type="button"
            onClick={handlePrimary}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '7px 14px',
              borderRadius: '8px',
              border: 'none',
              backgroundColor: '#f06a1a',
              color: '#ffffff',
              fontSize: '12.5px',
              fontWeight: 600,
              cursor: 'pointer'
            }}
          >
            <span>{step.cta}</span>
            {stepIndex < TOUR_STEPS.length - 1 && <ArrowRight size={13} />}
          </button>
        </div>
      </div>
    </>
  );
};

export default OnboardingTour;
