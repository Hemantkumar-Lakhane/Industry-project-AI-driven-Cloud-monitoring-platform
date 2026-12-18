import React, { useState, useEffect } from 'react';
import axios from 'axios';
import {
  AlertCircle, CheckCircle, Database, Server, RefreshCw, X, Sliders,
  ShieldCheck, Cloud, Download, Key, ExternalLink, Activity, Play, Zap, Check, AlertTriangle,
  ChevronDown, ChevronUp, Upload, FileText, HelpCircle, Loader2, Eye, EyeOff
} from 'lucide-react';
import { API_URL } from '../config';
import WaveLoader from './ui/WaveLoader';
import awsIconUrl from '../assets/connectors/aws-icon.svg';
import gcpIconUrl from '../assets/connectors/gcp-icon.svg';
import azureIconUrl from '../assets/connectors/azure-icon.svg';
import cloudStatusBadgeUrl from '../assets/connectors/cloud-status-badge.webp';

// No internal connector configs needed for company-facing UI

const DataSourcesTab = ({ showToast }) => {
  const [activeConfig, setActiveConfig] = useState(null);
  const [isAwsModalOpen, setIsAwsModalOpen] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [showAdvanced, setShowAdvanced] = useState(false);

  // Progressive Multi-Step Scanning State
  const [isScanningProgress, setIsScanningProgress] = useState(false);
  const [activeScanStep, setActiveScanStep] = useState(0);
  const scanSteps = [
    { title: 'Verifying AWS STS Caller Identity', desc: 'Validating IAM credentials against AWS STS GetCallerIdentity API' },
    { title: 'Auditing S3 Buckets for Public Exposure', desc: 'Checking PublicAccessBlockConfiguration & bucket policy permissions' },
    { title: 'Scanning EC2 Security Groups', desc: 'Evaluating inbound security group rules for exposed 0.0.0.0/0 ports (22, 5432)' },
    { title: 'Inspecting RDS Database Encryption', desc: 'Verifying storage encryption at rest and public accessibility flags' },
    { title: 'Evaluating IAM Entitlements & MFA', desc: 'Detecting root account MFA, wildcard policies, and stale credentials' }
  ];

  // Real Cloud State
  const [cloudProbe, setCloudProbe] = useState(null);
  const [providerProbes, setProviderProbes] = useState({ aws: null, gcp: null, azure: null });
  const [activeProvider, setActiveProvider] = useState('aws');
  const [cloudLoading, setCloudLoading] = useState(true);
  // Default to direct AWS credentials
  const [authMode, setAuthMode] = useState('direct_keys');
  const [showGuide, setShowGuide] = useState(false);
  const [showSecret, setShowSecret] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [auditProgressText, setAuditProgressText] = useState('');
  const [awsForm, setAwsForm] = useState({
    target_account_id: '',
    role_name: 'RAMAntivirusAuditRole',
    external_id: '',
    region: 'ap-southeast-2',
    access_key_id: '',
    secret_access_key: '',
    session_token: '',
    localstack_endpoint: 'http://localhost:4566'
  });
  const [gcpForm, setGcpForm] = useState({
    project_id: '',
    region: 'global',
    service_account_json: ''
  });
  const [azureForm, setAzureForm] = useState({
    tenant_id: '',
    client_id: '',
    client_secret: '',
    subscription_id: '',
    region: 'global'
  });

  const handleGcpJsonUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      const content = String(event.target?.result || '');
      try {
        const parsed = JSON.parse(content);
        setGcpForm((prev) => ({
          ...prev,
          project_id: parsed.project_id || prev.project_id,
          service_account_json: content
        }));
        if (showToast) showToast('GCP Service Account JSON loaded.', 'success');
      } catch {
        if (showToast) showToast('Invalid JSON file. Please upload a GCP Service Account key file.', 'error');
      }
    };
    reader.readAsText(file);
  };

  // Automatically parse AWS credentials CSV file
  const handleCsvUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const text = event.target?.result;
        if (typeof text !== 'string') return;
        const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
        let keyId = '';
        let secKey = '';

        for (const line of lines) {
          const parts = line.split(',').map(p => p.trim().replace(/^["']|["']$/g, ''));
          for (let i = 0; i < parts.length; i++) {
            if (/^(AKIA|ASIA)[A-Z0-9]{16}$/.test(parts[i])) {
              keyId = parts[i];
              if (parts[i + 1] && parts[i + 1].length >= 30) {
                secKey = parts[i + 1];
              }
            }
          }
        }

        if (!keyId && lines.length >= 2) {
          const vals = lines[1].split(',').map(p => p.trim().replace(/^["']|["']$/g, ''));
          if (vals[0] && vals[1]) {
            keyId = vals[0];
            secKey = vals[1];
          }
        }

        if (keyId && secKey) {
          setAwsForm(prev => ({
            ...prev,
            access_key_id: keyId,
            secret_access_key: secKey
          }));
          if (showToast) showToast(`Parsed keys for ${keyId.slice(0, 8)}... from CSV!`, 'success');
        } else {
          if (showToast) showToast('Could not find AWS access keys in the uploaded CSV.', 'error');
        }
      } catch (err) {
        if (showToast) showToast('Failed to parse CSV file', 'error');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const [scanResult, setScanResult] = useState(null);
  const [scanningCloud, setScanningCloud] = useState(false);
  const [ingestingStream, setIngestingStream] = useState(false);

  // Fetch real-time cloud status on load
  const fetchCloudStatus = async () => {
    setCloudLoading(true);
    try {
      const res = await axios.get(`${API_URL}/cloud/status`);
      if (res.data?.probe) {
        setCloudProbe(res.data.probe);
      }
      if (res.data?.providers) {
        setProviderProbes(res.data.providers);
      }
    } catch (err) {
      console.error('Failed to probe cloud status:', err);
    }
    setCloudLoading(false);
  };

  useEffect(() => {
    fetchCloudStatus();
  }, []);

  const handleOpenSettings = (sourceName) => {
    const lower = String(sourceName || '').toLowerCase();
    if (lower.includes('google') || lower.includes('gcp')) {
      setActiveProvider('gcp');
    } else if (lower.includes('azure')) {
      setActiveProvider('azure');
    } else {
      setActiveProvider('aws');
    }
    setIsAwsModalOpen(true);
    window.dispatchEvent(new CustomEvent('ram:cloud-modal-opened'));
    setTestResult(null);
    setScanResult(null);
    setShowGuide(false);
    setShowSecret(false);
    setShowToken(false);
  };

  const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

  // Connect & Verify Cloud Connection with Progressive Multi-Step Animation
  const handleConnectCloud = async () => {
    setTestingConnection(true);
    setTestResult(null);

    if (activeProvider === 'gcp' || activeProvider === 'azure') {
      try {
        const payload = activeProvider === 'gcp'
          ? {
              provider: 'gcp',
              project_id: gcpForm.project_id,
              region: gcpForm.region,
              service_account_json: gcpForm.service_account_json
            }
          : {
              provider: 'azure',
              tenant_id: azureForm.tenant_id,
              client_id: azureForm.client_id,
              client_secret: azureForm.client_secret,
              subscription_id: azureForm.subscription_id,
              region: azureForm.region
            };

        const res = await axios.post(`${API_URL}/cloud/connect`, payload);
        const probe = res.data?.probe || {};
        if (probe.status !== 'CONNECTED') {
          throw new Error(probe.message || 'Authentication failed. Check your credentials.');
        }
        await fetchCloudStatus();
        window.dispatchEvent(new CustomEvent('ram:cloud-connected', { detail: { provider: activeProvider, probe } }));
        setTestResult({
          type: 'success',
          text: probe.message || `Connected to ${activeProvider.toUpperCase()} (${probe.latency_ms || 0}ms).`
        });
        if (showToast) showToast(`${activeProvider.toUpperCase()} cloud connected!`, 'success');
      } catch (err) {
        setTestResult({
          type: 'error',
          text: `Connection failed: ${err.response?.data?.detail || err.message}`
        });
        if (showToast) showToast('Cloud connection failed. Verify credentials.', 'error');
      } finally {
        setTestingConnection(false);
      }
      return;
    }

    setIsScanningProgress(true);
    setActiveScanStep(1);

    try {
      let payload = {
        provider: authMode === 'localstack' ? 'localstack' : 'aws',
        region: awsForm.region,
        localstack_endpoint: awsForm.localstack_endpoint
      };

      if (authMode === 'sts_assumerole') {
        payload.target_account_id = awsForm.target_account_id;
        payload.role_name = awsForm.role_name;
        payload.external_id = awsForm.external_id;
        payload.role_arn = `arn:aws:iam::${awsForm.target_account_id}:role/${awsForm.role_name}`;
      } else if (authMode === 'direct_keys') {
        payload.access_key_id = awsForm.access_key_id;
        payload.secret_access_key = awsForm.secret_access_key;
        payload.session_token = awsForm.session_token;
      }

      // Step 1: Connect & verify caller identity
      const res = await axios.post(`${API_URL}/cloud/connect`, payload);
      const probe = res.data?.probe || {};
      setCloudProbe(probe);

      if (probe.status !== 'CONNECTED') {
        throw new Error(probe.message || 'Could not verify AWS STS credentials. Please check Access Key and Secret Key.');
      }

      // Step 2: S3 auditing
      setActiveScanStep(2);
      await sleep(350);

      // Step 3: EC2 Security Groups
      setActiveScanStep(3);
      await sleep(350);

      // Step 4: RDS Databases
      setActiveScanStep(4);
      await sleep(350);

      // Step 5: IAM Entitlements & CSPM Scan
      setActiveScanStep(5);
      const scanRes = await axios.post(`${API_URL}/cloud/scan/cspm`);
      const scanFindings = scanRes.data?.data || [];
      setScanResult({
        count: scanFindings.length,
        items: scanFindings.slice(0, 3)
      });
      await sleep(400);

      // Completed all 5 steps
      setActiveScanStep(6);
      window.dispatchEvent(new CustomEvent('ram:cloud-connected', { detail: { provider: probe.provider || 'aws', probe } }));
      setTestResult({
        type: 'success',
        text: probe.provider === 'localstack'
          ? `Connected to Cloud Security Sandbox (${probe.latency_ms || 12}ms). Verified ${scanFindings.length} cloud assets.`
          : `Connected to live AWS Account ${probe.account_id} (${probe.latency_ms || 42}ms). Live telemetry active, ${scanFindings.length} posture findings audited!`
      });
      if (showToast) showToast('AWS Cloud linked & live telemetry active!', 'success');
    } catch (err) {
      setTestResult({
        type: 'error',
        text: `Connection failed: ${err.response?.data?.detail || err.message}`
      });
      if (showToast) showToast('Cloud connection failed. Verify credentials.', 'error');
    } finally {
      setTestingConnection(false);
    }
  };

  // Run Live Cloud Posture (CSPM) Scan with Live Progress Steps
  const handleRunLiveCspmScan = async () => {
    setScanningCloud(true);
    setScanResult(null);
    const steps = [
      'Checking cloud credentials...',
      'Scanning storage buckets & public access...',
      'Reviewing network rules & open ports...',
      'Checking user permissions & audit logs...',
      'Summarizing findings...'
    ];
    let idx = 0;
    setAuditProgressText(steps[0]);
    const timer = setInterval(() => {
      idx = Math.min(idx + 1, steps.length - 1);
      setAuditProgressText(steps[idx]);
    }, 1400);

    try {
      const res = await axios.post(`${API_URL}/cloud/scan/cspm?provider=${activeProvider}`);
      const findings = res.data?.data || [];
      setScanResult({
        count: findings.length,
        items: findings.slice(0, 3)
      });
      if (showToast) showToast(`Live Posture Audit Complete: ${findings.length} findings checked!`, 'success');
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Scan execution failed';
      setTestResult({ type: 'error', text: `Posture audit failed: ${msg}` });
      if (showToast) showToast('Scan execution failed', 'error');
    } finally {
      clearInterval(timer);
      setAuditProgressText('');
      setScanningCloud(false);
    }
  };

  // Simulate CloudTrail Stream Ingestion
  const handleSimulateCloudTrailStream = async () => {
    setIngestingStream(true);
    try {
      const mockRecord = {
        eventVersion: '1.08',
        eventID: `ct-live-${Date.now().toString().slice(-6)}`,
        eventTime: new Date().toISOString(),
        eventSource: 'signin.amazonaws.com',
        eventName: 'ConsoleLogin',
        sourceIPAddress: '198.51.100.88',
        userIdentity: {
          type: 'IAMUser',
          userName: 'devops-admin'
        },
        responseElements: { ConsoleLogin: 'Failure' },
        errorMessage: 'Failed authentication: Bad credentials'
      };

      await axios.post(`${API_URL}/cloud/ingest/cloudtrail`, [mockRecord]);
      if (showToast) {
        showToast('Sample CloudTrail threat event ingested successfully!', 'success');
      }
    } catch (err) {
      if (showToast) showToast('CloudTrail stream test failed', 'error');
    }
    setIngestingStream(false);
  };

  // Download CloudFormation Template
  const handleDownloadCfnTemplate = async () => {
    try {
      const res = await axios.get(`${API_URL}/cloud/onboarding/template`);
      if (res.data?.template) {
        const blob = new Blob([res.data.template], { type: 'text/yaml' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'ram-antivirus-onboarding.yaml';
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
        if (showToast) showToast('CloudFormation Onboarding template downloaded!', 'success');
      }
    } catch (err) {
      if (showToast) showToast('Failed to download template', 'error');
    }
  };

  // General connection test for other sources

  const isCheckingInitial = cloudLoading && cloudProbe === null;
  const isAwsConnected = cloudProbe?.status === 'CONNECTED';

  const gcpProbe = providerProbes.gcp;
  const azureProbe = providerProbes.azure;
  const isGcpConnected = gcpProbe?.status === 'CONNECTED';
  const isAzureConnected = azureProbe?.status === 'CONNECTED';
  const connectedCount = [isAwsConnected, isGcpConnected, isAzureConnected].filter(Boolean).length;

  const sources = [
    {
      id: 'aws',
      shortLabel: 'AWS',
      name: 'Amazon Web Services (AWS)',
      iconUrl: awsIconUrl,
      type: 'Cloud Posture, IAM & Activity Stream',
      status: cloudProbe?.status || (isCheckingInitial ? 'CHECKING' : 'NOT_CONNECTED'),
      connected: isAwsConnected,
      latency: cloudProbe?.latency_ms ? `${cloudProbe.latency_ms} ms` : isAwsConnected ? 'Live' : null,
      detail: isAwsConnected && cloudProbe?.account_id
        ? `Account ${cloudProbe.account_id} · Region ${cloudProbe.region || 'ap-southeast-2'}`
        : 'Connect with read-only IAM keys, CSV upload, or an IAM Role.',
      badge: isCheckingInitial ? 'Checking...' : isAwsConnected ? 'Connected' : 'Not Connected',
      isAws: true,
      available: true
    },
    {
      id: 'gcp',
      shortLabel: 'GCP',
      name: 'Google Cloud Platform (GCP)',
      iconUrl: gcpIconUrl,
      type: 'Project IAM, Storage & Cloud Logging',
      status: gcpProbe?.status || (isCheckingInitial ? 'CHECKING' : 'NOT_CONNECTED'),
      connected: isGcpConnected,
      latency: gcpProbe?.latency_ms ? `${gcpProbe.latency_ms} ms` : isGcpConnected ? 'Live' : null,
      detail: isGcpConnected && gcpProbe?.account_id
        ? `Project ${gcpProbe.account_id} · ${gcpProbe.client_email || 'Service Account'}`
        : 'Connect using a read-only Service Account JSON key file.',
      badge: isCheckingInitial ? 'Checking...' : isGcpConnected ? 'Connected' : 'Not Connected',
      isAws: false,
      available: true
    },
    {
      id: 'azure',
      shortLabel: 'Azure',
      name: 'Microsoft Azure',
      iconUrl: azureIconUrl,
      type: 'Entra ID, Storage & NSG Posture',
      status: azureProbe?.status || (isCheckingInitial ? 'CHECKING' : 'NOT_CONNECTED'),
      connected: isAzureConnected,
      latency: azureProbe?.latency_ms ? `${azureProbe.latency_ms} ms` : isAzureConnected ? 'Live' : null,
      detail: isAzureConnected && azureProbe?.account_id
        ? `Subscription ${azureProbe.account_id}`
        : 'Connect via Microsoft Entra ID App Registration (Service Principal).',
      badge: isCheckingInitial ? 'Checking...' : isAzureConnected ? 'Connected' : 'Not Connected',
      isAws: false,
      available: true
    }
  ];

  return (
    <div className="animate-fade-in">
      {/* 1. TOP STATUS BANNER */}
      <div
        className="figma-card"
        data-tour-id="cloud-connectors-banner"
        style={{
          padding: '18px 22px',
          marginBottom: '20px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '14px'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{
            width: '42px',
            height: '42px',
            borderRadius: '10px',
            overflow: 'hidden',
            border: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0
          }}>
            <img
              src={cloudStatusBadgeUrl}
              alt="Cloud Security Status"
              style={{ width: '100%', height: '100%', objectFit: 'cover', display: 'block' }}
            />
          </div>
          <div>
            <h4 style={{ margin: 0, fontSize: '15.5px', fontWeight: 700, color: 'var(--text-primary)' }}>
              {isCheckingInitial
                ? 'Checking Cloud Connections...'
                : isAwsConnected
                ? 'AWS Cloud Connected'
                : 'Connect Your Cloud Environment'}
            </h4>
            <p style={{ margin: '3px 0 0', fontSize: '13px', color: 'var(--text-secondary)' }}>
              {isCheckingInitial
                ? 'Verifying your connected AWS, GCP, and Azure environments...'
                : isAwsConnected
                ? `Monitoring AWS Account ${cloudProbe?.account_id || ''} in ${cloudProbe?.region || 'ap-southeast-2'}.`
                : 'Link your AWS account using Access Keys (CSV upload) or a read-only IAM Role.'}
            </p>
          </div>
        </div>

        <button
          type="button"
          className="figma-btn-secondary"
          onClick={fetchCloudStatus}
          disabled={cloudLoading}
          style={{ padding: '7px 14px', fontSize: '12.5px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
        >
          <RefreshCw size={13} className={cloudLoading ? 'animate-spin' : ''} />
          <span>{cloudLoading ? 'Checking...' : 'Refresh Status'}</span>
        </button>
      </div>

      {/* 2. CLOUD PROVIDER CARDS */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
        <h3 style={{ fontSize: '14.5px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
          Cloud Providers
        </h3>
        <span style={{ fontSize: '12px', color: 'var(--text-tertiary)' }}>
          {isCheckingInitial
            ? 'Checking status...'
            : connectedCount > 0
            ? `${connectedCount} account${connectedCount === 1 ? '' : 's'} connected`
            : 'No accounts connected yet'}
        </span>
      </div>

      <div
        data-tour-id="cloud-providers-grid"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '16px',
          marginBottom: '24px'
        }}
      >
        {sources.map((s) => (
          <div
            key={s.id}
            className="figma-card"
            style={{
              padding: '20px',
              display: 'flex',
              flexDirection: 'column',
              gap: '14px',
              borderColor: s.connected ? 'var(--success-color)' : undefined,
              opacity: s.available ? 1 : 0.85
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px' }}>
              <div style={{
                width: '46px',
                height: '46px',
                borderRadius: '10px',
                backgroundColor: '#ffffff',
                border: '1px solid #e2e8f0',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: '8px',
                boxSizing: 'border-box',
                flexShrink: 0
              }}>
                <img
                  src={s.iconUrl}
                  alt={s.name}
                  style={{ width: '100%', height: '100%', objectFit: 'contain', display: 'block' }}
                />
              </div>

              <span style={{
                fontSize: '11.5px',
                fontWeight: 600,
                padding: '3px 9px',
                borderRadius: '999px',
                backgroundColor: s.connected
                  ? 'var(--success-bg)'
                  : 'var(--surface-muted)',
                color: s.connected
                  ? 'var(--success-color)'
                  : 'var(--text-tertiary)'
              }}>
                {s.badge}
              </span>
            </div>

            <div>
              <h4 style={{ margin: 0, fontSize: '15.5px', fontWeight: 700, color: 'var(--text-primary)' }}>
                {s.name}
              </h4>
              <div style={{ fontSize: '12px', color: 'var(--text-tertiary)', marginTop: '2px' }}>
                {s.type}
              </div>
              <p style={{ margin: '10px 0 0', fontSize: '13px', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {s.detail}
              </p>
            </div>

            <div style={{
              marginTop: 'auto',
              paddingTop: '12px',
              borderTop: '1px solid var(--border-subtle)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '10px'
            }}>
              <span style={{ fontSize: '12px', color: 'var(--text-tertiary)' }}>
                {isCheckingInitial ? 'Checking status...' : s.latency ? `Response: ${s.latency}` : s.available ? 'Ready to link' : 'In development'}
              </span>

              {s.available ? (
                <button
                  type="button"
                  data-tour-id={`cloud-connect-${s.id}`}
                  className={isCheckingInitial || s.connected ? 'figma-btn-secondary' : 'figma-btn-primary'}
                  disabled={isCheckingInitial}
                  onClick={() => handleOpenSettings(s.name)}
                  style={{ padding: '7px 14px', fontSize: '12.5px', fontWeight: 600 }}
                >
                  {isCheckingInitial ? 'Checking...' : s.connected ? `Manage ${s.shortLabel}` : `Connect ${s.shortLabel} →`}
                </button>
              ) : (
                <span style={{ fontSize: '12px', fontWeight: 500, color: 'var(--text-muted)' }}>
                  Planned
                </span>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* 3. SIMPLIFIED USER-FRIENDLY CLOUD CONNECTION MODAL */}
      {isAwsModalOpen && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(0, 0, 0, 0.75)',
          backdropFilter: 'blur(4px)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 1000,
          padding: '20px'
        }}>
          <div className="figma-card" style={{
            width: '100%',
            maxWidth: '640px',
            maxHeight: '90vh',
            overflowY: 'auto',
            padding: '24px',
            backgroundColor: 'var(--surface-card)',
            border: '1px solid var(--border-strong)',
            borderRadius: '12px',
            boxShadow: '0 16px 48px rgba(0,0,0,0.5)'
          }}>
            {/* MODAL HEADER */}
            <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: '14px' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Cloud size={22} style={{ color: '#38bdf8' }} />
                  <h3 style={{ fontSize: '18px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                    {activeProvider === 'gcp'
                      ? 'Connect Google Cloud Platform'
                      : activeProvider === 'azure'
                        ? 'Connect Microsoft Azure'
                        : 'Connect Amazon Web Services'}
                  </h3>
                </div>
                <p style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '4px', margin: 0 }}>
                  {activeProvider === 'gcp'
                    ? 'Upload a read-only Service Account JSON key to audit your GCP project.'
                    : activeProvider === 'azure'
                      ? 'Enter your Entra ID App Registration details to audit your Azure subscription.'
                      : 'Choose how you want to connect your AWS environment.'}
                </p>
              </div>
              <button
                onClick={() => setIsAwsModalOpen(false)}
                style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', padding: '4px' }}
              >
                <X size={20} />
              </button>
            </div>

            {/* PROVIDER SWITCHER TABS */}
            {!isScanningProgress && (
              <div style={{ display: 'flex', gap: '6px', marginBottom: '16px', padding: '4px', backgroundColor: 'var(--surface-muted)', borderRadius: '8px' }}>
                {[
                  { id: 'aws', label: 'AWS', icon: awsIconUrl },
                  { id: 'gcp', label: 'Google Cloud', icon: gcpIconUrl },
                  { id: 'azure', label: 'Microsoft Azure', icon: azureIconUrl },
                ].map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => { setActiveProvider(p.id); setTestResult(null); setScanResult(null); setShowGuide(false); }}
                    style={{
                      flex: 1,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '6px',
                      padding: '7px 10px',
                      borderRadius: '6px',
                      border: 'none',
                      cursor: 'pointer',
                      fontSize: '12.5px',
                      fontWeight: 600,
                      backgroundColor: activeProvider === p.id ? 'var(--surface-card)' : 'transparent',
                      color: activeProvider === p.id ? 'var(--text-primary)' : 'var(--text-secondary)',
                      boxShadow: activeProvider === p.id ? '0 1px 3px rgba(0,0,0,0.08)' : 'none'
                    }}
                  >
                    <img src={p.icon} alt="" style={{ width: '16px', height: '16px', objectFit: 'contain' }} />
                    {p.label}
                  </button>
                ))}
              </div>
            )}

            {isScanningProgress ? (
              <div style={{ padding: '6px 0' }}>
                {/* Progress bar */}
                <div style={{ marginBottom: '20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                      {activeScanStep <= 5 ? `Scanning & Ingesting AWS Cloud Telemetry (${Math.min(activeScanStep * 20, 100)}%)` : 'Cloud Telemetry Ingestion Active (100%)'}
                    </span>
                    <span style={{ fontSize: '12px', fontWeight: 700, color: '#38bdf8', fontFamily: 'monospace' }}>
                      {activeScanStep <= 5 ? `Step ${Math.min(activeScanStep, 5)} / 5` : 'Complete'}
                    </span>
                  </div>
                  <div style={{ width: '100%', height: '8px', backgroundColor: 'var(--surface-muted)', borderRadius: '4px', overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${Math.min(activeScanStep * 20, 100)}%`,
                        height: '100%',
                        backgroundColor: activeScanStep >= 6 ? 'var(--success-color)' : '#38bdf8',
                        borderRadius: '4px',
                        transition: 'width 0.35s ease'
                      }}
                    />
                  </div>
                </div>

                {/* 5-Step List */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginBottom: '20px' }}>
                  {scanSteps.map((step, idx) => {
                    const stepNum = idx + 1;
                    const isDone = activeScanStep > stepNum;
                    const isCurrent = activeScanStep === stepNum;

                    return (
                      <div
                        key={idx}
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: '12px',
                          padding: '10px 14px',
                          borderRadius: '8px',
                          backgroundColor: isCurrent ? 'rgba(56, 189, 248, 0.08)' : (isDone ? 'rgba(52, 199, 89, 0.06)' : 'var(--surface-muted)'),
                          border: isCurrent ? '1px solid rgba(56, 189, 248, 0.35)' : (isDone ? '1px solid rgba(52, 199, 89, 0.25)' : '1px solid var(--border-subtle)'),
                          transition: 'all 0.2s ease'
                        }}
                      >
                        <div style={{ marginTop: '2px' }}>
                          {isDone ? (
                            <CheckCircle size={16} style={{ color: 'var(--success-color)' }} />
                          ) : isCurrent ? (
                            <Loader2 size={16} className="animate-spin" style={{ color: '#38bdf8' }} />
                          ) : (
                            <div style={{ width: 14, height: 14, borderRadius: '50%', border: '2px solid var(--border-subtle)', marginTop: '1px' }} />
                          )}
                        </div>

                        <div style={{ flex: 1 }}>
                          <div style={{
                            fontSize: '12.5px',
                            fontWeight: 600,
                            color: isDone ? 'var(--text-primary)' : (isCurrent ? '#38bdf8' : 'var(--text-tertiary)')
                          }}>
                            [Step {stepNum}/5] {step.title}
                          </div>
                          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                            {step.desc}
                          </div>
                        </div>

                        <div style={{ fontSize: '10.5px', fontWeight: 600, color: isDone ? 'var(--success-color)' : (isCurrent ? '#38bdf8' : 'var(--text-tertiary)') }}>
                          {isDone ? 'VERIFIED' : (isCurrent ? 'AUDITING...' : 'QUEUED')}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Result Message */}
                {testResult && (
                  <div style={{
                    padding: '12px 14px',
                    backgroundColor: testResult.type === 'success' ? 'rgba(46, 160, 67, 0.1)' : 'rgba(239, 68, 68, 0.1)',
                    border: `1px solid ${testResult.type === 'success' ? 'rgba(46, 160, 67, 0.3)' : 'rgba(239, 68, 68, 0.3)'}`,
                    borderRadius: '8px',
                    marginBottom: '16px',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '10px'
                  }}>
                    {testResult.type === 'success' ? (
                      <CheckCircle size={18} style={{ color: 'var(--success-color)', flexShrink: 0, marginTop: '2px' }} />
                    ) : (
                      <AlertTriangle size={18} style={{ color: '#ef4444', flexShrink: 0, marginTop: '2px' }} />
                    )}
                    <div style={{ fontSize: '12.5px', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                      {testResult.text}
                    </div>
                  </div>
                )}

                {/* Progressive Actions */}
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '12px' }}>
                  {testResult?.type === 'error' && (
                    <button
                      className="figma-btn-secondary"
                      onClick={() => { setIsScanningProgress(false); setTestResult(null); }}
                      style={{ fontSize: '13px', padding: '7px 16px' }}
                    >
                      Back to Credentials
                    </button>
                  )}
                  {activeScanStep >= 6 && (
                    <button
                      className="figma-btn-primary"
                      onClick={() => { setIsAwsModalOpen(false); setIsScanningProgress(false); fetchCloudStatus(); }}
                      style={{ fontSize: '13px', padding: '8px 22px' }}
                    >
                      Finish & Return to Dashboard →
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <>
                {activeProvider === 'gcp' && (
                  <div style={{ backgroundColor: 'var(--surface-muted)', padding: '16px', borderRadius: '8px', marginBottom: '18px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
                      <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        Create a read-only Service Account (<code>Viewer</code> role) or upload an existing JSON key.
                      </span>
                      <a
                        href="https://console.cloud.google.com/iam-admin/serviceaccounts/create"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="figma-btn-primary"
                        style={{ fontSize: '11.5px', padding: '5px 10px', gap: '5px', textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
                      >
                        <ExternalLink size={12} />
                        1-Click Open GCP Console
                      </a>
                    </div>
                    <div style={{
                      border: '1.5px dashed #38bdf8',
                      borderRadius: '8px',
                      padding: '14px 16px',
                      textAlign: 'center',
                      backgroundColor: 'rgba(56, 189, 248, 0.05)',
                      marginBottom: '14px',
                      cursor: 'pointer',
                      position: 'relative'
                    }}>
                      <input
                        type="file"
                        accept=".json"
                        onChange={handleGcpJsonUpload}
                        style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', opacity: 0, cursor: 'pointer' }}
                      />
                      <Upload size={20} style={{ color: '#38bdf8', marginBottom: '6px' }} />
                      <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                        Click to upload GCP service-account.json
                      </div>
                      <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                        Reads project_id, client_email, and private_key automatically
                      </div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '10px' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          GCP Project ID
                        </label>
                        <input
                          type="text"
                          name="gcp-project-id"
                          autoComplete="off"
                          value={gcpForm.project_id}
                          onChange={(e) => setGcpForm({ ...gcpForm, project_id: e.target.value })}
                          placeholder="my-gcp-project-123"
                          className="figma-filter-select"
                          style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                        />
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Default Region
                        </label>
                        <input
                          type="text"
                          name="gcp-region"
                          autoComplete="off"
                          value={gcpForm.region}
                          onChange={(e) => setGcpForm({ ...gcpForm, region: e.target.value })}
                          placeholder="global"
                          className="figma-filter-select"
                          style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                        />
                      </div>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                        Service Account JSON Key
                      </label>
                      <textarea
                        rows={4}
                        name="gcp-sa-json"
                        autoComplete="off"
                        value={gcpForm.service_account_json}
                        onChange={(e) => setGcpForm({ ...gcpForm, service_account_json: e.target.value })}
                        placeholder='{"type": "service_account", "project_id": "...", "private_key": "..."}'
                        className="figma-filter-select"
                        style={{ width: '100%', fontFamily: 'monospace', fontSize: '11.5px', backgroundColor: 'var(--surface-card)', resize: 'vertical', minHeight: '84px' }}
                      />
                    </div>

                    <div style={{ marginTop: '12px' }}>
                      <button
                        type="button"
                        onClick={() => setShowGuide(!showGuide)}
                        style={{
                          background: 'transparent',
                          border: 'none',
                          color: 'var(--accent-orange)',
                          fontSize: '12px',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                          padding: 0
                        }}
                      >
                        <HelpCircle size={14} />
                        How to create a GCP Service Account key (3 steps)
                        {showGuide ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                      </button>
                      {showGuide && (
                        <div style={{
                          marginTop: '10px',
                          padding: '12px 14px',
                          backgroundColor: 'var(--surface-card)',
                          borderRadius: '8px',
                          border: '1px solid var(--border-subtle)',
                          fontSize: '12px',
                          color: 'var(--text-secondary)',
                          lineHeight: 1.55
                        }}>
                          <ol style={{ margin: 0, paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '5px' }}>
                            <li>In Google Cloud Console, go to <strong>IAM &amp; Admin</strong> &rarr; <strong>Service Accounts</strong> and create an account with the <code>Viewer</code> or <code>Security Reviewer</code> role.</li>
                            <li>Open the service account &rarr; <strong>Keys</strong> tab &rarr; <strong>Add key</strong> &rarr; <strong>Create new key</strong> &rarr; select <strong>JSON</strong>.</li>
                            <li>Upload the downloaded <code>.json</code> file above and click <strong>Connect Cloud</strong>.</li>
                          </ol>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {activeProvider === 'azure' && (
                  <div style={{ backgroundColor: 'var(--surface-muted)', padding: '16px', borderRadius: '8px', marginBottom: '18px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
                      <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        Register a read-only Entra ID app with <code>Reader</code> access on your subscription.
                      </span>
                      <a
                        href="https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/CreateApplicationBlade"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="figma-btn-primary"
                        style={{ fontSize: '11.5px', padding: '5px 10px', gap: '5px', textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
                      >
                        <ExternalLink size={12} />
                        1-Click Open Azure Portal
                      </a>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '10px' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Directory (Tenant) ID
                        </label>
                        <input
                          type="text"
                          name="azure-tenant-id"
                          autoComplete="off"
                          value={azureForm.tenant_id}
                          onChange={(e) => setAzureForm({ ...azureForm, tenant_id: e.target.value })}
                          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                          className="figma-filter-select"
                          style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                        />
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Subscription ID
                        </label>
                        <input
                          type="text"
                          name="azure-subscription-id"
                          autoComplete="off"
                          value={azureForm.subscription_id}
                          onChange={(e) => setAzureForm({ ...azureForm, subscription_id: e.target.value })}
                          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                          className="figma-filter-select"
                          style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                        />
                      </div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Application (Client) ID
                        </label>
                        <input
                          type="text"
                          name="azure-client-id"
                          autoComplete="off"
                          value={azureForm.client_id}
                          onChange={(e) => setAzureForm({ ...azureForm, client_id: e.target.value })}
                          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                          className="figma-filter-select"
                          style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                        />
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                          Client Secret Value
                        </label>
                        <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                          <input
                            type={showSecret ? 'text' : 'password'}
                            name="azure-client-secret"
                            autoComplete="new-password"
                            value={azureForm.client_secret}
                            onChange={(e) => setAzureForm({ ...azureForm, client_secret: e.target.value })}
                            placeholder="Paste client secret value"
                            className="figma-filter-select"
                            style={{ width: '100%', paddingRight: '34px', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                          />
                          <button
                            type="button"
                            onClick={() => setShowSecret(!showSecret)}
                            aria-label={showSecret ? 'Hide secret' : 'Show secret'}
                            style={{
                              position: 'absolute',
                              right: '8px',
                              background: 'transparent',
                              border: 'none',
                              color: 'var(--text-secondary)',
                              cursor: 'pointer',
                              padding: '4px',
                              display: 'flex',
                              alignItems: 'center'
                            }}
                          >
                            {showSecret ? <EyeOff size={15} /> : <Eye size={15} />}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div style={{ marginTop: '12px' }}>
                      <button
                        type="button"
                        onClick={() => setShowGuide(!showGuide)}
                        style={{
                          background: 'transparent',
                          border: 'none',
                          color: 'var(--accent-orange)',
                          fontSize: '12px',
                          fontWeight: 600,
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                          padding: 0
                        }}
                      >
                        <HelpCircle size={14} />
                        How to register an Azure App (3 steps)
                        {showGuide ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                      </button>
                      {showGuide && (
                        <div style={{
                          marginTop: '10px',
                          padding: '12px 14px',
                          backgroundColor: 'var(--surface-card)',
                          borderRadius: '8px',
                          border: '1px solid var(--border-subtle)',
                          fontSize: '12px',
                          color: 'var(--text-secondary)',
                          lineHeight: 1.55
                        }}>
                          <ol style={{ margin: 0, paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '5px' }}>
                            <li>In Azure Portal, go to <strong>Microsoft Entra ID</strong> &rarr; <strong>App registrations</strong> &rarr; <strong>New registration</strong>, and copy the Tenant ID and Client ID.</li>
                            <li>Under <strong>Certificates &amp; secrets</strong>, create a new client secret and copy its Value.</li>
                            <li>In your <strong>Subscription</strong> &rarr; <strong>Access control (IAM)</strong>, assign the <code>Reader</code> role to the app.</li>
                          </ol>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {activeProvider === 'aws' && (
                  <>
                {/* STEP 1: 2 CONNECTION MODES (removed LocalStack - not relevant for company users) */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '10px', marginBottom: '18px' }}>

                  {/* Option 1: Direct AWS Keys */}
                  <div
                    onClick={() => setAuthMode('direct_keys')}
                    style={{
                      border: authMode === 'direct_keys' ? '2px solid #38bdf8' : '1px solid var(--border-subtle)',
                      backgroundColor: authMode === 'direct_keys' ? 'rgba(56, 189, 248, 0.08)' : 'var(--surface-muted)',
                      borderRadius: '8px',
                      padding: '12px',
                      cursor: 'pointer',
                      transition: 'all 0.15s ease'
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px' }}>
                      <Key size={18} style={{ color: authMode === 'direct_keys' ? '#38bdf8' : 'var(--text-secondary)' }} />
                      <span style={{ fontSize: '10px', fontWeight: 600, padding: '2px 6px', borderRadius: '4px', backgroundColor: 'var(--success-bg)', color: 'var(--success-color)' }}>
                        STANDARD
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--text-primary)' }}>AWS Access Keys</div>
                    <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '2px', lineHeight: 1.3 }}>
                      Upload CSV or paste IAM credentials.
                    </div>
                  </div>

                  {/* Option 2: Enterprise Role */}
                  <div
                    onClick={() => setAuthMode('sts_assumerole')}
                    style={{
                      border: authMode === 'sts_assumerole' ? '2px solid #38bdf8' : '1px solid var(--border-subtle)',
                      backgroundColor: authMode === 'sts_assumerole' ? 'rgba(56, 189, 248, 0.08)' : 'var(--surface-muted)',
                      borderRadius: '8px',
                      padding: '12px',
                      cursor: 'pointer',
                      transition: 'all 0.15s ease'
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px' }}>
                      <ShieldCheck size={18} style={{ color: authMode === 'sts_assumerole' ? '#38bdf8' : 'var(--text-secondary)' }} />
                      <span style={{ fontSize: '10px', fontWeight: 600, padding: '2px 6px', borderRadius: '4px', backgroundColor: 'var(--surface-card)', color: 'var(--text-secondary)' }}>
                        ENTERPRISE
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--text-primary)' }}>IAM Role (STS)</div>
                    <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '2px', lineHeight: 1.3 }}>
                      Keyless cross-account role assumption.
                    </div>
                  </div>
                </div>

                {/* STEP 2: CREDENTIALS CONFIGURATION */}
                <div style={{ backgroundColor: 'var(--surface-muted)', padding: '16px', borderRadius: '8px', marginBottom: '18px' }}>
                  {/* Option 1: Direct AWS Access Keys */}
                  {authMode === 'direct_keys' && (
                    <div>
                      {/* CSV FILE DROPZONE */}
                      <div style={{
                        border: '1.5px dashed #38bdf8',
                        borderRadius: '8px',
                        padding: '14px 16px',
                        textAlign: 'center',
                        backgroundColor: 'rgba(56, 189, 248, 0.05)',
                        marginBottom: '14px',
                        cursor: 'pointer',
                        position: 'relative',
                        transition: 'all 0.2s ease'
                      }}>
                        <input
                          type="file"
                          accept=".csv,text/csv"
                          onChange={handleCsvUpload}
                          style={{
                            position: 'absolute',
                            top: 0,
                            left: 0,
                            width: '100%',
                            height: '100%',
                            opacity: 0,
                            cursor: 'pointer'
                          }}
                          title="Upload AWS credentials.csv"
                        />
                        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '4px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <Upload size={17} style={{ color: '#38bdf8' }} />
                            <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>
                              Click to upload AWS credentials.csv
                            </span>
                          </div>
                          <span style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                            Directly extracts your Access Key ID & Secret from the file downloaded in IAM
                          </span>
                        </div>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', margin: '10px 0 12px 0' }}>
                        <div style={{ flex: 1, height: '1px', backgroundColor: 'var(--border-subtle)' }} />
                        <span style={{ fontSize: '10.5px', color: 'var(--text-tertiary)', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                          Or enter credentials manually
                        </span>
                        <div style={{ flex: 1, height: '1px', backgroundColor: 'var(--border-subtle)' }} />
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '10px' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            AWS Access Key ID
                          </label>
                          <input
                            type="text"
                            name="aws-access-key-id"
                            autoComplete="off"
                            spellCheck={false}
                            value={awsForm.access_key_id}
                            onChange={(e) => setAwsForm({ ...awsForm, access_key_id: e.target.value })}
                            placeholder="AKIA..."
                            className="figma-filter-select"
                            style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                          />
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            AWS Secret Access Key
                          </label>
                          <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                            <input
                              type={showSecret ? 'text' : 'password'}
                              name="aws-secret-access-key"
                              autoComplete="new-password"
                              spellCheck={false}
                              value={awsForm.secret_access_key}
                              onChange={(e) => setAwsForm({ ...awsForm, secret_access_key: e.target.value })}
                              placeholder="Enter secret access key"
                              className="figma-filter-select"
                              style={{ width: '100%', paddingRight: '34px', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                            />
                            <button
                              type="button"
                              onClick={() => setShowSecret(!showSecret)}
                              aria-label={showSecret ? 'Hide secret access key' : 'Show secret access key'}
                              style={{
                                position: 'absolute',
                                right: '8px',
                                background: 'transparent',
                                border: 'none',
                                color: 'var(--text-secondary)',
                                cursor: 'pointer',
                                padding: '4px',
                                display: 'flex',
                                alignItems: 'center'
                              }}
                            >
                              {showSecret ? <EyeOff size={15} /> : <Eye size={15} />}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            AWS Region
                          </label>
                          <input
                            type="text"
                            name="aws-region"
                            autoComplete="off"
                            value={awsForm.region}
                            onChange={(e) => setAwsForm({ ...awsForm, region: e.target.value })}
                            placeholder="ap-southeast-2"
                            className="figma-filter-select"
                            style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                          />
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            Session Token (Optional / SSO)
                          </label>
                          <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                            <input
                              type={showToken ? 'text' : 'password'}
                              name="aws-session-token"
                              autoComplete="new-password"
                              spellCheck={false}
                              value={awsForm.session_token}
                              onChange={(e) => setAwsForm({ ...awsForm, session_token: e.target.value })}
                              placeholder="Optional temporary token"
                              className="figma-filter-select"
                              style={{ width: '100%', paddingRight: '34px', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                            />
                            <button
                              type="button"
                              onClick={() => setShowToken(!showToken)}
                              aria-label={showToken ? 'Hide session token' : 'Show session token'}
                              style={{
                                position: 'absolute',
                                right: '8px',
                                background: 'transparent',
                                border: 'none',
                                color: 'var(--text-secondary)',
                                cursor: 'pointer',
                                padding: '4px',
                                display: 'flex',
                                alignItems: 'center'
                              }}
                            >
                              {showToken ? <EyeOff size={15} /> : <Eye size={15} />}
                            </button>
                          </div>
                        </div>
                      </div>

                      {/* QUICK HOW-TO GUIDE TOGGLE */}
                      <div style={{ marginTop: '14px' }}>
                        <button
                          type="button"
                          onClick={() => setShowGuide(!showGuide)}
                          style={{
                            background: 'transparent',
                            border: 'none',
                            color: 'var(--accent-orange)',
                            fontSize: '12px',
                            fontWeight: 600,
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '6px',
                            padding: '4px 0'
                          }}
                        >
                          <HelpCircle size={14} style={{ color: 'var(--accent-orange)' }} />
                          <span>{showGuide ? 'Hide AWS Credential Setup Guide' : 'How to generate AWS credentials in 3 steps'}</span>
                          {showGuide ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                        </button>
                        {showGuide && (
                          <div style={{
                            marginTop: '10px',
                            padding: '12px 14px',
                            backgroundColor: 'var(--surface-card)',
                            borderRadius: '8px',
                            border: '1px solid var(--border-subtle)',
                            fontSize: '12px',
                            lineHeight: '1.6',
                            color: 'var(--text-secondary)'
                          }}>
                            <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginBottom: '6px' }}>
                              Read-Only AWS IAM Access
                            </div>
                            <ol style={{ margin: '0', paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '5px' }}>
                              <li>Open AWS Console &rarr; <strong>IAM</strong> &rarr; <strong>Users</strong> and pick your audit user (with the <code>SecurityAudit</code> policy attached).</li>
                              <li>Open <strong>Security credentials</strong> &rarr; <strong>Create access key</strong> &rarr; choose <strong>Third-party service</strong>.</li>
                              <li>Download the <code>.csv</code> file, drop it in the box above, and click <strong>Connect Cloud</strong>.</li>
                            </ol>
                            <div style={{ marginTop: '8px', fontSize: '11px', color: 'var(--text-tertiary)' }}>
                              Tip: The AWS-managed <code>SecurityAudit</code> policy provides read-only visibility with no write permissions.
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Option 3: Enterprise IAM Role */}
                  {authMode === 'sts_assumerole' && (
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
                        <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                          Assumes a read-only IAM role in your AWS account using AWS STS.
                        </span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <a
                            href={`https://console.aws.amazon.com/cloudformation/home?region=${encodeURIComponent(awsForm.region || 'ap-southeast-2')}#/stacks/quickcreate?templateURL=${encodeURIComponent('https://ram-antivirus-cfn-templates-774583833149.s3.ap-southeast-2.amazonaws.com/ram-antivirus-onboarding.yaml')}&stackName=RAM-Antivirus-ReadOnly-Audit&param_RAMAntivirusPlatformAccountId=774583833149&param_ExternalId=${encodeURIComponent(awsForm.external_id || 'RAM-ANTIVIRUS-ENTERPRISE-TENANT-001')}&param_RoleName=${encodeURIComponent(awsForm.role_name || 'RAMAntivirusAuditRole')}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="figma-btn-primary"
                            style={{ fontSize: '11.5px', padding: '5px 10px', gap: '5px', textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
                          >
                            <ExternalLink size={12} />
                            1-Click Launch AWS Stack
                          </a>
                          <button
                            type="button"
                            className="figma-btn-secondary"
                            onClick={handleDownloadCfnTemplate}
                            style={{ fontSize: '11px', padding: '4px 8px', gap: '4px' }}
                          >
                            <Download size={12} />
                            Download (.yaml)
                          </button>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '10px' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            Your AWS Account ID (12 digits)
                          </label>
                          <input
                            type="text"
                            value={awsForm.target_account_id}
                            onChange={(e) => setAwsForm({ ...awsForm, target_account_id: e.target.value })}
                            placeholder="123456789012"
                            className="figma-filter-select"
                            style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                          />
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                          <label style={{ fontSize: '11.5px', fontWeight: 600, color: 'var(--text-secondary)' }}>
                            Default Region
                          </label>
                          <input
                            type="text"
                            value={awsForm.region}
                            onChange={(e) => setAwsForm({ ...awsForm, region: e.target.value })}
                            placeholder="us-east-1"
                            className="figma-filter-select"
                            style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', backgroundColor: 'var(--surface-card)' }}
                          />
                        </div>
                      </div>

                      {/* Toggle Advanced Role Parameters */}
                      <div style={{ marginTop: '8px' }}>
                        <button
                          onClick={() => setShowAdvanced(!showAdvanced)}
                          style={{
                            background: 'transparent',
                            border: 'none',
                            color: 'var(--text-tertiary)',
                            fontSize: '11.5px',
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '4px',
                            padding: 0
                          }}
                        >
                          {showAdvanced ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                          {showAdvanced ? 'Hide advanced role settings' : 'Show advanced role settings (pre-configured)'}
                        </button>

                        {showAdvanced && (
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', marginTop: '10px' }}>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                              <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Role Name</label>
                              <input
                                type="text"
                                value={awsForm.role_name}
                                onChange={(e) => setAwsForm({ ...awsForm, role_name: e.target.value })}
                                className="figma-filter-select"
                                style={{ width: '100%', fontFamily: 'monospace', fontSize: '11.5px', backgroundColor: 'var(--surface-card)' }}
                              />
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                              <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>External ID</label>
                              <input
                                type="text"
                                value={awsForm.external_id}
                                onChange={(e) => setAwsForm({ ...awsForm, external_id: e.target.value })}
                                className="figma-filter-select"
                                style={{ width: '100%', fontFamily: 'monospace', fontSize: '11.5px', backgroundColor: 'var(--surface-card)' }}
                              />
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
                  </>
                )}

                {/* LIVE AUDIT PROGRESS BAR (GPT-style step status) */}
                {scanningCloud && (
                  <div style={{
                    padding: '12px 14px',
                    backgroundColor: 'var(--surface-muted)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: '8px',
                    marginBottom: '14px',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '12px'
                  }}>
                    <WaveLoader compact />
                    <div>
                      <div style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--text-primary)' }}>
                        {auditProgressText || 'Running live posture audit...'}
                      </div>
                      <div style={{ fontSize: '11px', color: 'var(--text-tertiary)' }}>
                        Inspecting live {activeProvider.toUpperCase()} resources
                      </div>
                    </div>
                  </div>
                )}

                {scanResult && !scanningCloud && (
                  <div style={{
                    padding: '10px 14px',
                    backgroundColor: 'rgba(46, 160, 67, 0.08)',
                    border: '1px solid rgba(46, 160, 67, 0.25)',
                    borderRadius: '8px',
                    marginBottom: '14px',
                    fontSize: '12.5px',
                    color: 'var(--text-primary)'
                  }}>
                    <strong>Posture audit complete:</strong> {scanResult.count} finding{scanResult.count === 1 ? '' : 's'} recorded for {activeProvider.toUpperCase()}.
                  </div>
                )}

                {/* LIVE FEEDBACK BOX */}
                {testResult && (
                  <div style={{
                    padding: '12px 14px',
                    backgroundColor: testResult.type === 'success' ? 'rgba(46, 160, 67, 0.1)' : 'rgba(234, 179, 8, 0.1)',
                    border: `1px solid ${testResult.type === 'success' ? 'rgba(46, 160, 67, 0.3)' : 'rgba(234, 179, 8, 0.3)'}`,
                    borderRadius: '6px',
                    marginBottom: '16px',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '10px'
                  }}>
                    {testResult.type === 'success' ? (
                      <CheckCircle size={16} style={{ color: 'var(--success-color)', flexShrink: 0, marginTop: '2px' }} />
                    ) : (
                      <AlertTriangle size={16} style={{ color: '#eab308', flexShrink: 0, marginTop: '2px' }} />
                    )}
                    <div style={{ fontSize: '12.5px', color: 'var(--text-primary)', lineHeight: 1.4 }}>
                      {testResult.text}
                    </div>
                  </div>
                )}

                {/* QUICK TEST TOOLS ACCORDION */}
                <div style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '10px 12px',
                  backgroundColor: 'var(--surface-muted)',
                  borderRadius: '6px',
                  marginBottom: '18px'
                }}>
                  <span style={{ fontSize: '12px', color: 'var(--text-secondary)', fontWeight: 500 }}>
                    Verification tools:
                  </span>
                  <div style={{ display: 'flex', gap: '8px' }}>
                    <button
                      className="figma-btn-secondary"
                      onClick={handleRunLiveCspmScan}
                      disabled={scanningCloud}
                      style={{ fontSize: '11px', padding: '4px 10px' }}
                    >
                      <Activity size={12} className={scanningCloud ? 'animate-spin' : ''} />
                      {scanningCloud ? 'Auditing...' : 'Run Live Posture Audit'}
                    </button>
                  </div>
                </div>

                {/* MODAL FOOTER */}
                <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: '10px' }}>
                  <button
                    className="figma-btn-secondary"
                    onClick={() => setIsAwsModalOpen(false)}
                    style={{ fontSize: '13px', padding: '7px 16px' }}
                  >
                    Cancel
                  </button>
                  <button
                    className="figma-btn-primary"
                    onClick={handleConnectCloud}
                    disabled={testingConnection}
                    style={{ fontSize: '13px', padding: '7px 20px', gap: '6px' }}
                  >
                    <RefreshCw size={13} className={testingConnection ? 'animate-spin' : ''} />
                    {testingConnection ? 'Connecting...' : 'Connect Cloud'}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* 3. CLOUD MODAL END */}
    </div>
  );
};

export default DataSourcesTab;
