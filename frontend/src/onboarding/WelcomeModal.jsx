import React, { useEffect, useRef } from 'react';
import { Cloud, ShieldCheck, Sparkles, X, ArrowRight } from 'lucide-react';

const WelcomeModal = ({ open, cloudConnected, onGetStarted, onSkip }) => {
  const modalRef = useRef(null);
  const previousFocusRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    previousFocusRef.current = document.activeElement;
    modalRef.current?.focus();

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onSkip();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      if (previousFocusRef.current && typeof previousFocusRef.current.focus === 'function') {
        previousFocusRef.current.focus();
      }
    };
  }, [open, onSkip]);

  if (!open) return null;

  return (
    <div
      className="ram-onboarding-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onSkip();
      }}
    >
      <div
        ref={modalRef}
        className="ram-onboarding-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ram-welcome-title"
        tabIndex={-1}
      >
        <button
          type="button"
          className="ram-onboarding-modal-close"
          onClick={onSkip}
          aria-label="Skip Tour"
        >
          <X size={17} />
        </button>

        <div className="ram-onboarding-badge">
          <ShieldCheck size={14} />
          <span>Guided Product Tour</span>
        </div>

        <h2 id="ram-welcome-title" className="ram-onboarding-title">
          Welcome to RAM Antivirus
        </h2>

        <p className="ram-onboarding-desc">
          Let&apos;s connect your cloud environment and explore how RAM Antivirus helps you monitor,
          detect and manage potential security threats.
        </p>

        <div className="ram-onboarding-highlights">
          {!cloudConnected && (
            <div className="ram-onboarding-highlight-item">
              <Cloud size={15} style={{ color: 'var(--accent-orange)', flexShrink: 0 }} />
              <span>Link AWS, Google Cloud, or Azure with read-only access</span>
            </div>
          )}
          <div className="ram-onboarding-highlight-item">
            <Sparkles size={15} style={{ color: 'var(--accent-orange)', flexShrink: 0 }} />
            <span>Explore live threat detection, compliance, risk scoring, and safe remediation</span>
          </div>
        </div>

        <div className="ram-onboarding-actions">
          <button
            type="button"
            className="figma-btn-secondary"
            onClick={onSkip}
            data-tour-id="welcome-skip"
          >
            Skip Tour
          </button>
          <button
            type="button"
            className="figma-btn-primary"
            onClick={onGetStarted}
            data-tour-id="welcome-get-started"
            style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
          >
            <span>Get Started</span>
            <ArrowRight size={15} />
          </button>
        </div>
      </div>
    </div>
  );
};

export default WelcomeModal;
