import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ONBOARDING_STATUS,
  getOnboardingState,
  getUserOnboardingKey,
  resetOnboardingState,
  saveOnboardingState,
  shouldAutoStartOnboarding
} from './onboardingPersistence.js';
import { getCloudConnectionStep, getFeatureTourSteps } from './tourSteps.js';

function installMockLocalStorage() {
  const store = new Map();
  globalThis.localStorage = {
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      store.set(key, String(value));
    },
    removeItem(key) {
      store.delete(key);
    },
    clear() {
      store.clear();
    }
  };
  return store;
}

test('per-user persistence isolates multiple accounts in same browser', () => {
  installMockLocalStorage();
  const alice = { user_id: 'u-alice', username: 'alice', role: 'admin', org_id: 'org_1' };
  const bob = { user_id: 'u-bob', username: 'bob', role: 'analyst', org_id: 'org_1' };

  assert.notEqual(getUserOnboardingKey(alice), getUserOnboardingKey(bob));
  assert.equal(shouldAutoStartOnboarding(alice), true);
  assert.equal(shouldAutoStartOnboarding(bob), true);

  saveOnboardingState(alice, { status: ONBOARDING_STATUS.COMPLETED });
  assert.equal(shouldAutoStartOnboarding(alice), false);
  assert.equal(shouldAutoStartOnboarding(bob), true);

  saveOnboardingState(bob, { status: ONBOARDING_STATUS.SKIPPED });
  assert.equal(shouldAutoStartOnboarding(bob), false);

  resetOnboardingState(alice);
  assert.equal(shouldAutoStartOnboarding(alice), true);
  assert.equal(getOnboardingState(bob).status, ONBOARDING_STATUS.SKIPPED);
});

test('demo and super_admin accounts do not auto-start onboarding', () => {
  installMockLocalStorage();
  assert.equal(shouldAutoStartOnboarding({ username: 'demo', role: 'admin', org_id: 'org_demo' }), false);
  assert.equal(shouldAutoStartOnboarding({ username: 'root', role: 'super_admin', org_id: 'org_master_admin' }), false);
  assert.equal(shouldAutoStartOnboarding(null), false);
});

test('legacy ram_tour_done flag prevents re-prompting existing users', () => {
  installMockLocalStorage();
  const existing = { username: 'legacy_user', role: 'admin', org_id: 'org_1' };
  globalThis.localStorage.setItem('ram_tour_done_legacy_user', 'true');
  assert.equal(shouldAutoStartOnboarding(existing), false);
  assert.equal(getOnboardingState(existing).status, ONBOARDING_STATUS.COMPLETED);

  resetOnboardingState(existing);
  assert.equal(shouldAutoStartOnboarding(existing), true);
});

test('cloud connection step respects cloud:configure permission and multi-cloud selector', () => {
  const adminStep = getCloudConnectionStep({ canConfigureCloud: true });
  assert.equal(adminStep.selector, '[data-tour-id="cloud-providers-grid"]');
  assert.equal(adminStep.canConfigureCloud, true);

  const viewerStep = getCloudConnectionStep({ canConfigureCloud: false });
  assert.equal(viewerStep.canConfigureCloud, false);
  assert.match(viewerStep.description, /Administrator/i);
});

test('feature tour steps filter accurately by role and permissions', () => {
  const roleTabs = {
    admin: ['overview', 'alerts', 'compliance', 'risk', 'remediation', 'users', 'datasources', 'settings'],
    user: ['overview', 'alerts', 'compliance', 'risk', 'remediation', 'datasources', 'settings'],
    analyst: ['overview', 'alerts', 'compliance', 'risk', 'remediation', 'datasources'],
    viewer: ['overview', 'alerts', 'compliance', 'risk', 'remediation', 'datasources']
  };

  const adminSteps = getFeatureTourSteps({
    hasTabAccess: (t) => roleTabs.admin.includes(t.id),
    hasPermission: () => true
  });
  assert.equal(adminSteps.length, 7);
  assert.ok(adminSteps.some((s) => s.id === 'users'));
  assert.ok(adminSteps.some((s) => s.id === 'settings'));

  const userSteps = getFeatureTourSteps({
    hasTabAccess: (t) => roleTabs.user.includes(t.id),
    hasPermission: (p) => p !== 'users:read'
  });
  assert.equal(userSteps.length, 6);
  assert.ok(!userSteps.some((s) => s.id === 'users'));
  assert.ok(userSteps.some((s) => s.id === 'settings'));

  const viewerSteps = getFeatureTourSteps({
    hasTabAccess: (t) => roleTabs.viewer.includes(t.id),
    hasPermission: () => false
  });
  assert.equal(viewerSteps.length, 5);
  assert.ok(!viewerSteps.some((s) => s.id === 'users'));
  assert.ok(!viewerSteps.some((s) => s.id === 'settings'));
});
