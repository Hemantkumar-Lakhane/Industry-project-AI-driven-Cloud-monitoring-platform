import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { driver } from 'driver.js';
import 'driver.js/dist/driver.css';
import './onboarding.css';
import { Cloud, Play } from 'lucide-react';
import WelcomeModal from './WelcomeModal';
import CompletionModal from './CompletionModal';
import { getCloudConnectionStep, getFeatureTourSteps } from './tourSteps';
import {
  ONBOARDING_STATUS,
  getOnboardingState,
  resetOnboardingState,
  saveOnboardingState,
  shouldAutoStartOnboarding
} from './onboardingPersistence';

function isElementVisible(el) {
  if (!el) return false;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function waitForVisibleElement(selectors, timeoutMs = 4000) {
  const list = Array.isArray(selectors) ? selectors.filter(Boolean) : [selectors].filter(Boolean);

  const findNow = () => {
    for (const sel of list) {
      const el = document.querySelector(sel);
      if (isElementVisible(el)) return el;
    }
    return null;
  };

  const immediate = findNow();
  if (immediate) return Promise.resolve(immediate);

  return new Promise((resolve) => {
    let settled = false;
    let rafId = null;

    const cleanup = (observer, timer) => {
      if (observer) observer.disconnect();
      if (timer) clearTimeout(timer);
      if (rafId) cancelAnimationFrame(rafId);
    };

    const observer = new MutationObserver(() => {
      if (settled) return;
      rafId = requestAnimationFrame(() => {
        const found = findNow();
        if (found && !settled) {
          settled = true;
          cleanup(observer, timer);
          resolve(found);
        }
      });
    });

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup(observer, null);
        resolve(findNow());
      }
    }, timeoutMs);

    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true
    });
  });
}

const OnboardingController = ({
  user,
  theme = 'light',
  cloudConnected,
  cloudStatusReady,
  hasTabAccess,
  hasPermission,
  onNavigateTab
}) => {
  const [phase, setPhase] = useState('idle');
  const driverRef = useRef(null);
  const initializedUserRef = useRef(null);
  const phaseRef = useRef(phase);
  const startFeatureStepRef = useRef(null);
  const transitionSeqRef = useRef(0);
  const popoverThemeClass = theme === 'dark' ? 'ram-driver-popover theme-dark' : 'ram-driver-popover';

  useEffect(() => {
    phaseRef.current = phase;
  }, [phase]);

  const canConfigureCloud = useMemo(
    () => (hasPermission ? hasPermission('cloud:configure') : user?.role === 'admin' || user?.role === 'user'),
    [hasPermission, user?.role]
  );

  const featureSteps = useMemo(
    () => getFeatureTourSteps({ hasTabAccess, hasPermission }),
    [hasTabAccess, hasPermission]
  );

  const destroyDriver = useCallback(() => {
    if (driverRef.current) {
      try {
        driverRef.current.destroy();
      } catch {
        // Ignore teardown errors
      }
      driverRef.current = null;
    }
  }, []);

  const skipTour = useCallback(() => {
    transitionSeqRef.current += 1;
    destroyDriver();
    saveOnboardingState(user, { status: ONBOARDING_STATUS.SKIPPED });
    setPhase('idle');
  }, [destroyDriver, user]);

  const completeTour = useCallback(() => {
    transitionSeqRef.current += 1;
    destroyDriver();
    saveOnboardingState(user, {
      status: ONBOARDING_STATUS.COMPLETED,
      completedAt: new Date().toISOString()
    });
    setPhase('idle');
    onNavigateTab?.('overview');
  }, [destroyDriver, onNavigateTab, user]);

  const startFeatureStep = useCallback(
    async (index) => {
      const seq = ++transitionSeqRef.current;
      destroyDriver();

      if (index < 0) {
        if (!cloudConnected) {
          setPhase('cloud_connect');
          saveOnboardingState(user, { status: ONBOARDING_STATUS.CLOUD_CONNECT });
        } else {
          setPhase('welcome');
          saveOnboardingState(user, { status: ONBOARDING_STATUS.WELCOME });
        }
        return;
      }

      if (index >= featureSteps.length) {
        setPhase('complete');
        return;
      }

      const step = featureSteps[index];
      setPhase('tour');
      phaseRef.current = 'tour';
      saveOnboardingState(user, {
        status: ONBOARDING_STATUS.TOUR,
        currentStepIndex: index
      });

      onNavigateTab?.(step.tabId);

      const isMobile = window.innerWidth <= 768;
      const selectors = isMobile
        ? [step.mobileSelector, step.selector]
        : [step.selector, step.mobileSelector];

      const el = await waitForVisibleElement(selectors, 4000);

      // Abort if user logged out, skipped, or a newer step transition started
      if (phaseRef.current !== 'tour' || transitionSeqRef.current !== seq) return;

      if (!el) {
        // Safely skip missing element without blocking
        startFeatureStepRef.current?.(index + 1);
        return;
      }

      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      el.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'nearest' });

      const instance = driver({
        animate: !reducedMotion,
        overlayColor: 'rgba(15, 23, 42, 0.62)',
        stagePadding: 6,
        stageRadius: 10,
        popoverClass: popoverThemeClass,
        allowClose: true,
        showProgress: true,
        progressText: `Step ${index + 1} of ${featureSteps.length}`,
        nextBtnText: index === featureSteps.length - 1 ? 'Finish' : 'Next',
        prevBtnText: 'Back',
        onCloseClick: () => {
          skipTour();
        },
        onDestroyStarted: () => {
          // Handle Escape key or overlay click dismissal
          if (phaseRef.current === 'tour' && driverRef.current === instance) {
            skipTour();
          }
        },
        onPopoverRender: (popover) => {
          if (popover?.progress) {
            popover.progress.textContent = `Step ${index + 1} of ${featureSteps.length}`;
            popover.progress.style.display = 'block';
          }
          if (popover?.footer) {
            popover.footer.style.display = 'flex';
          }
          if (!popover?.footerButtons) return;
          const existingSkip = popover.footerButtons.querySelector('.driver-popover-skip-btn');
          if (!existingSkip) {
            const skipBtn = document.createElement('button');
            skipBtn.type = 'button';
            skipBtn.className = 'driver-popover-skip-btn';
            skipBtn.textContent = 'Skip Tour';
            skipBtn.onclick = () => skipTour();
            popover.footerButtons.prepend(skipBtn);
          }
        }
      });

      driverRef.current = instance;
      instance.highlight({
        element: el,
        popover: {
          title: step.title,
          description: step.description,
          side: isMobile ? 'bottom' : step.side,
          align: step.align,
          showButtons: ['previous', 'next', 'close'],
          onNextClick: () => {
            if (index === featureSteps.length - 1) {
              driverRef.current = null;
              instance.destroy();
              setPhase('complete');
            } else {
              driverRef.current = null;
              instance.destroy();
              startFeatureStepRef.current?.(index + 1);
            }
          },
          onPrevClick: () => {
            driverRef.current = null;
            instance.destroy();
            startFeatureStepRef.current?.(index - 1);
          }
        }
      });
    },
    [cloudConnected, destroyDriver, featureSteps, onNavigateTab, popoverThemeClass, skipTour, user]
  );

  useEffect(() => {
    startFeatureStepRef.current = startFeatureStep;
  }, [startFeatureStep]);

  const startCloudConnectStep = useCallback(async () => {
    const seq = ++transitionSeqRef.current;
    destroyDriver();

    if (cloudConnected) {
      startFeatureStep(0);
      return;
    }

    setPhase('cloud_connect');
    phaseRef.current = 'cloud_connect';
    saveOnboardingState(user, { status: ONBOARDING_STATUS.CLOUD_CONNECT });
    onNavigateTab?.('datasources');

    const step = getCloudConnectionStep({ canConfigureCloud });
    const el = await waitForVisibleElement([step.selector, step.fallbackSelector], 4000);

    if (phaseRef.current !== 'cloud_connect' || transitionSeqRef.current !== seq) return;

    if (!el) {
      startFeatureStep(0);
      return;
    }

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'center' });

    const instance = driver({
      animate: !reducedMotion,
      overlayColor: 'rgba(15, 23, 42, 0.62)',
      stagePadding: 6,
      stageRadius: 10,
      popoverClass: popoverThemeClass,
      allowClose: true,
      showProgress: true,
      progressText: 'Cloud Setup · Priority Step',
      prevBtnText: 'Back',
      nextBtnText: step.canConfigureCloud ? 'Connect Cloud' : 'Continue Tour',
      onCloseClick: () => skipTour(),
      onDestroyStarted: () => {
        if (phaseRef.current === 'cloud_connect' && driverRef.current === instance) {
          skipTour();
        }
      },
      onPopoverRender: (popover) => {
        if (popover?.progress) {
          popover.progress.textContent = 'Cloud Setup · Priority Step';
          popover.progress.style.display = 'block';
        }
        if (popover?.footer) {
          popover.footer.style.display = 'flex';
        }
        if (!popover?.footerButtons) return;
        if (step.canConfigureCloud) {
          const existingLater = popover.footerButtons.querySelector('.driver-popover-skip-btn');
          if (!existingLater) {
            const laterBtn = document.createElement('button');
            laterBtn.type = 'button';
            laterBtn.className = 'driver-popover-skip-btn';
            laterBtn.textContent = 'Set Up Later';
            laterBtn.onclick = () => {
              driverRef.current = null;
              instance.destroy();
              saveOnboardingState(user, { cloudSetupDeferred: true });
              startFeatureStep(0);
            };
            const nextBtn = popover.footerButtons.querySelector('.driver-popover-next-btn');
            if (nextBtn) {
              popover.footerButtons.insertBefore(laterBtn, nextBtn);
            } else {
              popover.footerButtons.appendChild(laterBtn);
            }
          }
        }
      }
    });

    driverRef.current = instance;
    instance.highlight({
      element: el,
      popover: {
        title: step.title,
        description: step.description,
        side: window.innerWidth <= 768 ? 'bottom' : step.side,
        align: step.align,
        showButtons: ['previous', 'next', 'close'],
        onPrevClick: () => {
          driverRef.current = null;
          instance.destroy();
          setPhase('welcome');
          saveOnboardingState(user, { status: ONBOARDING_STATUS.WELCOME });
        },
        onNextClick: () => {
          driverRef.current = null;
          instance.destroy();
          if (step.canConfigureCloud) {
            setPhase('paused_cloud');
            phaseRef.current = 'paused_cloud';
            saveOnboardingState(user, { status: ONBOARDING_STATUS.PAUSED_CLOUD });
            const grid = document.querySelector('[data-tour-id="cloud-providers-grid"]');
            if (grid) {
              grid.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'center' });
            }
            const firstBtn = document.querySelector('[data-tour-id="cloud-connect-aws"]');
            if (firstBtn) firstBtn.focus();
          } else {
            saveOnboardingState(user, { cloudSetupDeferred: true });
            startFeatureStep(0);
          }
        }
      }
    });
  }, [canConfigureCloud, cloudConnected, destroyDriver, onNavigateTab, popoverThemeClass, skipTour, startFeatureStep, user]);

  // Trigger cloud_connect when phase enters cloud_connect from welcome/refresh
  useEffect(() => {
    if (phase === 'cloud_connect' && !driverRef.current) {
      const id = requestAnimationFrame(() => startCloudConnectStep());
      return () => cancelAnimationFrame(id);
    }
    return undefined;
  }, [phase, startCloudConnectStep]);

  // Auto-start or resume onboarding once auth + cloud status are ready
  useEffect(() => {
    if (!user) {
      transitionSeqRef.current += 1;
      destroyDriver();
      initializedUserRef.current = null;
      const id = requestAnimationFrame(() => setPhase('idle'));
      return () => cancelAnimationFrame(id);
    }

    if (!cloudStatusReady) return undefined;

    const userKey = user.user_id || user.username || user.email;
    if (initializedUserRef.current === userKey) return undefined;
    initializedUserRef.current = userKey;

    if (!shouldAutoStartOnboarding(user)) {
      const id = requestAnimationFrame(() => setPhase('idle'));
      return () => cancelAnimationFrame(id);
    }

    const saved = getOnboardingState(user);
    const id = requestAnimationFrame(() => {
      if (saved.status === ONBOARDING_STATUS.TOUR) {
        startFeatureStep(saved.currentStepIndex || 0);
      } else if (saved.status === ONBOARDING_STATUS.PAUSED_CLOUD && !cloudConnected) {
        setPhase('paused_cloud');
        onNavigateTab?.('datasources');
      } else if (saved.status === ONBOARDING_STATUS.CLOUD_CONNECT && !cloudConnected) {
        setPhase('cloud_connect');
      } else {
        setPhase('welcome');
        saveOnboardingState(user, { status: ONBOARDING_STATUS.WELCOME });
      }
    });
    return () => cancelAnimationFrame(id);
  }, [user, cloudStatusReady, cloudConnected, destroyDriver, onNavigateTab, startFeatureStep]);

  // Resume automatically when cloud connection succeeds during paused_cloud
  useEffect(() => {
    const handleCloudConnected = () => {
      if (phaseRef.current === 'paused_cloud' || phaseRef.current === 'cloud_connect') {
        startFeatureStep(0);
      }
    };

    let id = null;
    if (cloudConnected && (phase === 'paused_cloud' || phase === 'cloud_connect')) {
      id = requestAnimationFrame(handleCloudConnected);
    }

    window.addEventListener('ram:cloud-connected', handleCloudConnected);
    return () => {
      if (id) cancelAnimationFrame(id);
      window.removeEventListener('ram:cloud-connected', handleCloudConnected);
    };
  }, [cloudConnected, phase, startFeatureStep]);

  // Pause tour immediately if user clicks Connect directly on the highlighted card
  useEffect(() => {
    const handleCloudModalOpened = () => {
      if (phaseRef.current === 'cloud_connect') {
        phaseRef.current = 'paused_cloud';
        const activeDriver = driverRef.current;
        driverRef.current = null;
        if (activeDriver) {
          try {
            activeDriver.destroy();
          } catch {
            // Ignore teardown errors
          }
        }
        setPhase('paused_cloud');
        saveOnboardingState(user, { status: ONBOARDING_STATUS.PAUSED_CLOUD });
      }
    };
    window.addEventListener('ram:cloud-modal-opened', handleCloudModalOpened);
    return () => window.removeEventListener('ram:cloud-modal-opened', handleCloudModalOpened);
  }, [user]);

  // Listen for manual "Restart Product Tour" events
  useEffect(() => {
    const handleRestart = () => {
      if (!user) return;
      destroyDriver();
      resetOnboardingState(user);
      setPhase('welcome');
    };

    window.addEventListener('ram:restart-tour', handleRestart);
    return () => window.removeEventListener('ram:restart-tour', handleRestart);
  }, [destroyDriver, user]);

  // Cleanup on unmount
  useEffect(() => () => destroyDriver(), [destroyDriver]);

  return (
    <>
      <WelcomeModal
        open={phase === 'welcome'}
        cloudConnected={cloudConnected}
        onGetStarted={() => {
          if (cloudConnected) {
            startFeatureStep(0);
          } else {
            setPhase('cloud_connect');
          }
        }}
        onSkip={skipTour}
      />

      {phase === 'paused_cloud' && (
        <div className="ram-tour-paused-pill" role="status" aria-live="polite">
          <Cloud size={17} style={{ color: 'var(--accent-orange)', flexShrink: 0 }} />
          <div style={{ fontSize: '12.5px', lineHeight: 1.4 }}>
            <strong style={{ display: 'block', color: 'var(--text-primary)' }}>
              Waiting for cloud connection
            </strong>
            <span style={{ color: 'var(--text-secondary)' }}>
              Complete setup above to resume the tour, or continue now.
            </span>
          </div>
          <div style={{ display: 'flex', gap: '8px', marginLeft: 'auto' }}>
            <button
              type="button"
              className="figma-btn-secondary"
              style={{ padding: '6px 10px', fontSize: '12px' }}
              onClick={() => {
                saveOnboardingState(user, { cloudSetupDeferred: true });
                startFeatureStep(0);
              }}
            >
              Set Up Later
            </button>
            <button
              type="button"
              className="figma-btn-primary"
              style={{ padding: '6px 10px', fontSize: '12px', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
              onClick={() => startFeatureStep(0)}
            >
              <Play size={12} />
              <span>Resume Tour</span>
            </button>
          </div>
        </div>
      )}

      <CompletionModal
        open={phase === 'complete'}
        cloudConnected={cloudConnected}
        onFinish={completeTour}
      />
    </>
  );
};

export default OnboardingController;
