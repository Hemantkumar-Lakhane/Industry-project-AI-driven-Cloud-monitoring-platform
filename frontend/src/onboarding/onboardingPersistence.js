/**
 * User-scoped onboarding persistence.
 *
 * Stores tour progress and completion per authenticated user in localStorage
 * (keyed by user_id / username) so multiple accounts on the same browser remain
 * isolated and cloud setup status stays independent from tour completion.
 *
 * Limitation: Because the backend user schema does not currently expose a
 * cross-device onboarding preference endpoint, persistence is browser-local
 * per user account.
 */

const STORAGE_PREFIX = 'ram_onboarding_v1_';
const LEGACY_PREFIX = 'ram_tour_done_';

export const ONBOARDING_STATUS = {
  NOT_STARTED: 'not_started',
  WELCOME: 'welcome',
  CLOUD_CONNECT: 'cloud_connect',
  PAUSED_CLOUD: 'paused_cloud',
  TOUR: 'tour',
  COMPLETED: 'completed',
  SKIPPED: 'skipped'
};

const DEFAULT_STATE = {
  status: ONBOARDING_STATUS.NOT_STARTED,
  currentStepIndex: 0,
  cloudSetupDeferred: false,
  updatedAt: null,
  completedAt: null
};

export function getUserOnboardingKey(user) {
  if (!user) return null;
  const raw = user.user_id || user.username || user.email;
  if (!raw) return null;
  return `${STORAGE_PREFIX}${String(raw).trim().toLowerCase()}`;
}

export function getOnboardingState(user) {
  const key = getUserOnboardingKey(user);
  if (!key) return { ...DEFAULT_STATE };

  try {
    const raw = localStorage.getItem(key);
    if (raw) {
      const parsed = JSON.parse(raw);
      return { ...DEFAULT_STATE, ...parsed };
    }

    // Respect legacy completion flag if present for this username
    if (user?.username) {
      const legacyDone = localStorage.getItem(`${LEGACY_PREFIX}${user.username}`);
      if (legacyDone === 'true') {
        return {
          ...DEFAULT_STATE,
          status: ONBOARDING_STATUS.COMPLETED,
          completedAt: new Date().toISOString()
        };
      }
    }
  } catch {
    // Ignore storage read/parse errors and fall back to default state
  }

  return { ...DEFAULT_STATE };
}

export function saveOnboardingState(user, patch) {
  const key = getUserOnboardingKey(user);
  if (!key) return { ...DEFAULT_STATE };

  const current = getOnboardingState(user);
  const next = {
    ...current,
    ...patch,
    updatedAt: new Date().toISOString()
  };

  try {
    localStorage.setItem(key, JSON.stringify(next));
    if (
      user?.username &&
      (next.status === ONBOARDING_STATUS.COMPLETED || next.status === ONBOARDING_STATUS.SKIPPED)
    ) {
      localStorage.setItem(`${LEGACY_PREFIX}${user.username}`, 'true');
    }
  } catch {
    // Ignore storage quota/security errors
  }

  return next;
}

export function resetOnboardingState(user) {
  const key = getUserOnboardingKey(user);
  if (!key) return { ...DEFAULT_STATE };

  const next = {
    ...DEFAULT_STATE,
    status: ONBOARDING_STATUS.WELCOME,
    updatedAt: new Date().toISOString()
  };

  try {
    localStorage.setItem(key, JSON.stringify(next));
    if (user?.username) {
      localStorage.removeItem(`${LEGACY_PREFIX}${user.username}`);
    }
  } catch {
    // Ignore storage errors
  }

  return next;
}

export function shouldAutoStartOnboarding(user, cloudConnected = false) {
  if (!user) return false;
  if (user.role === 'super_admin') return false;
  if (user.org_id === 'org_demo') return false;

  const state = getOnboardingState(user);
  if (
    state.status === ONBOARDING_STATUS.COMPLETED ||
    state.status === ONBOARDING_STATUS.SKIPPED
  ) {
    return false;
  }

  // Existing users who already connected a cloud account (e.g. from another browser/domain)
  // should not be forced through the first-time welcome modal again.
  if (cloudConnected && state.status === ONBOARDING_STATUS.NOT_STARTED) {
    return false;
  }

  return true;
}
