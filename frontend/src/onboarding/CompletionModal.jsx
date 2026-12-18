import React, { useEffect, useRef } from 'react';
import { AlertTriangle, CheckCircle2, X } from 'lucide-react';

const CompletionModal = ({ open, cloudConnected, onFinish }) => {
  const modalRef = useRef(null);
  const previousFocusRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    previousFocusRef.current = document.activeElement;
    modalRef.current?.focus();

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onFinish();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      if (previousFocusRef.current && typeof previousFocusRef.current.focus === 'function') {
        previousFocusRef.current.focus();
      }
    };
  }, [open, onFinish]);

  if (!open) return null;

  return (
    <div
      className="ram-onboarding-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onFinish();
      }}
    >
      <div
        ref={modalRef}
        className="ram-onboarding-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ram-complete-title"
        tabIndex={-1}
      >
        <button
          type="button"
          className="ram-onboarding-modal-close"
          onClick={onFinish}
          aria-label="Close completion dialog"
        >
          <X size={17} />
        </button>

        <div className="ram-onboarding-badge success">
          <CheckCircle2 size={14} />
          <span>Tour Complete</span>
        </div>

        <h2 id="ram-complete-title" className="ram-onboarding-title">
          You&apos;re All Set!
        </h2>

        <p className="ram-onboarding-desc">
          You&apos;ve completed the guided tour. Explore your dashboard and start managing your
          cloud security.
        </p>

        {!cloudConnected && (
          <div className="ram-onboarding-notice" role="status">
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: '2px' }} />
            <span>
              Cloud connection is still pending. Connect AWS, Google Cloud, or Azure under{' '}
              <strong>Cloud Connectors</strong> to enable live monitoring.
            </span>
          </div>
        )}

        <div className="ram-onboarding-actions">
          <button
            type="button"
            className="figma-btn-primary"
            onClick={onFinish}
            data-tour-id="tour-explore-dashboard"
          >
            Explore Dashboard
          </button>
        </div>
      </div>
    </div>
  );
};

export default CompletionModal;
