/**
 * Declarative step configuration for the RAM Antivirus guided product tour.
 * Steps are filtered dynamically by the authenticated user's role/permissions
 * and current cloud connection state so only real, accessible features appear.
 */

export function getCloudConnectionStep({ canConfigureCloud }) {
  if (canConfigureCloud) {
    return {
      id: 'cloud-connect',
      tabId: 'datasources',
      selector: '[data-tour-id="cloud-providers-grid"]',
      fallbackSelector: '[data-tour-id="cloud-connectors-banner"]',
      title: 'Connect Your Cloud Environment',
      description:
        'Start by connecting AWS, Google Cloud Platform, or Microsoft Azure with read-only access so RAM Antivirus can monitor your infrastructure and identify potential security risks.',
      side: 'bottom',
      align: 'center',
      canConfigureCloud: true
    };
  }

  return {
    id: 'cloud-connect-readonly',
    tabId: 'datasources',
    selector: '[data-tour-id="cloud-connectors-banner"]',
    fallbackSelector: '[data-tour-id="nav-datasources"]',
    title: 'Cloud Environment Setup',
    description:
      'Live monitoring requires an Administrator to link an AWS, Google Cloud, or Microsoft Azure account. You can inspect connection status here or ask your workspace admin to configure a connector.',
    side: 'bottom',
    align: 'start',
    canConfigureCloud: false
  };
}

export function getFeatureTourSteps({ hasTabAccess, hasPermission }) {
  const candidateSteps = [
    {
      id: 'overview',
      tabId: 'overview',
      roles: ['admin', 'user', 'analyst', 'viewer'],
      perm: 'dashboard:read',
      selector: '[data-tour-id="nav-overview"]',
      mobileSelector: '.figma-page-header',
      title: 'Security Overview',
      description:
        'Monitor your cloud security posture, critical threat counts, and real-time workload telemetry from one executive view.',
      side: 'right',
      align: 'start'
    },
    {
      id: 'alerts',
      tabId: 'alerts',
      roles: ['admin', 'user', 'analyst', 'viewer'],
      perm: 'dashboard:read',
      selector: '[data-tour-id="nav-alerts"]',
      mobileSelector: '.figma-page-header',
      title: 'Alerts & Incidents',
      description:
        'Inspect correlated multi-signal attack incidents, 16-detector findings, and prioritized workload vulnerabilities.',
      side: 'right',
      align: 'start'
    },
    {
      id: 'compliance',
      tabId: 'compliance',
      roles: ['admin', 'user', 'analyst', 'viewer'],
      perm: 'dashboard:read',
      selector: '[data-tour-id="nav-compliance"]',
      mobileSelector: '.figma-page-header',
      title: 'Compliance & CSPM',
      description:
        'Track posture controls against CIS AWS Foundations, ISO 27001, SOC 2 Type II, and GDPR benchmarks.',
      side: 'right',
      align: 'start'
    },
    {
      id: 'risk',
      tabId: 'risk',
      roles: ['admin', 'user', 'analyst', 'viewer'],
      perm: 'risk:read',
      selector: '[data-tour-id="nav-risk"]',
      mobileSelector: '.figma-page-header',
      title: 'Risk Score Engine',
      description:
        'Review your organization’s multi-dimensional risk score across identity, network, and cloud configuration vectors.',
      side: 'right',
      align: 'start'
    },
    {
      id: 'remediation',
      tabId: 'remediation',
      roles: ['admin', 'user', 'analyst', 'viewer'],
      perm: 'remediation:read',
      selector: '[data-tour-id="nav-remediation"]',
      mobileSelector: '.figma-page-header',
      title: 'Safe Remediation',
      description:
        'Preview dry-run security playbooks and inspect exact configuration changes before applying any fix.',
      side: 'right',
      align: 'start'
    },
    {
      id: 'users',
      tabId: 'users',
      roles: ['admin'],
      perm: 'users:read',
      selector: '[data-tour-id="nav-users"]',
      mobileSelector: '.figma-page-header',
      title: 'Team & Access',
      description:
        'Manage team members, RBAC roles (Admin, Analyst, Viewer), and workspace access permissions.',
      side: 'right',
      align: 'start',
      requiredPerm: 'users:read'
    },
    {
      id: 'settings',
      tabId: 'settings',
      roles: ['admin', 'user'],
      perm: 'dashboard:read',
      selector: '[data-tour-id="nav-settings"]',
      mobileSelector: '.figma-page-header',
      title: 'Alerts & Workspace Settings',
      description:
        'Configure email, Slack, Discord, or Telegram alert notifications, detector sensitivity, and restart this tour anytime.',
      side: 'right',
      align: 'start'
    }
  ];

  return candidateSteps.filter((step) => {
    if (hasTabAccess && !hasTabAccess({ id: step.tabId, roles: step.roles, perm: step.perm })) {
      return false;
    }
    if (step.requiredPerm && hasPermission && !hasPermission(step.requiredPerm)) return false;
    return true;
  });
}
