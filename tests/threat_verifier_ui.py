#!/usr/bin/env python3
"""
RAM Antivirus — Threat Verification Console
Simple, progressive-disclosure UI: enter any RAM Antivirus URL, pick a verification scenario,
and optionally provide extra cloud context only when a cloud-layer scenario needs it.
"""
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
import webbrowser

PORT = 8090
STRATUS_JOBS = {}
STRATUS_LOCK = threading.Lock()


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _run_http_probe(job_id, target_url, mode):
    try:
        base = target_url.rstrip("/")
        if mode == "__real_c1_bruteforce__":
            login_url = f"{base}/api/auth/login"
            for i in range(1, 9):
                req = urllib.request.Request(
                    login_url,
                    data=json.dumps({"username": "cloud_operator", "password": f"WrongPass!{i}"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        code = r.status
                except urllib.error.HTTPError as he:
                    code = he.code
                with STRATUS_LOCK:
                    STRATUS_JOBS[job_id]["logs"].append(f"  [{i}/8] POST {login_url} -> HTTP {code}")
                time.sleep(0.15)
        elif mode == "__real_c8_ratelimit__":
            health_url = f"{base}/healthz"
            for i in range(1, 16):
                req = urllib.request.Request(health_url, method="GET")
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        code = r.status
                except urllib.error.HTTPError as he:
                    code = he.code
                with STRATUS_LOCK:
                    STRATUS_JOBS[job_id]["logs"].append(f"  [{i}/15] GET {health_url} -> HTTP {code}")
        elif mode == "__real_c11_bola_ssrf__":
            for path in ["/api/users", "/api/incidents/nonexistent-id", "/api/cloud/status"]:
                url = f"{base}{path}"
                req = urllib.request.Request(url, method="GET")
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        code = r.status
                except urllib.error.HTTPError as he:
                    code = he.code
                with STRATUS_LOCK:
                    STRATUS_JOBS[job_id]["logs"].append(f"  GET {url} -> HTTP {code} (auth enforced if 401/403)")
    except Exception as e:
        with STRATUS_LOCK:
            STRATUS_JOBS[job_id]["error"] = str(e)
    finally:
        with STRATUS_LOCK:
            STRATUS_JOBS[job_id]["done"] = True


def _run_stratus_job(job_id, stratus_bin, tech_id, env, target_url=""):
    if tech_id in ("__real_c1_bruteforce__", "__real_c8_ratelimit__", "__real_c11_bola_ssrf__"):
        _run_http_probe(job_id, target_url, tech_id)
        return

    aws_cli_map = {
        "__real_c4_suspicious_api__": [
            ["aws", "secretsmanager", "list-secrets", "--output", "json"],
            ["aws", "sts", "get-caller-identity", "--output", "json"],
            ["aws", "organizations", "describe-organization", "--output", "json"],
        ],
        "__real_c7_recon__": [
            ["aws", "iam", "list-users", "--output", "json"],
            ["aws", "iam", "list-roles", "--output", "json"],
            ["aws", "ec2", "describe-instances", "--output", "json"],
            ["aws", "ec2", "describe-security-groups", "--output", "json"],
            ["aws", "s3api", "list-buckets", "--output", "json"],
            ["aws", "cloudtrail", "describe-trails", "--output", "json"],
        ],
        "__real_c9_crypto_probe__": [
            ["aws", "ec2", "describe-instance-types", "--instance-types", "p3.8xlarge", "--output", "json"],
            ["aws", "ec2", "describe-instances", "--output", "json"],
        ],
        "__real_c10_eks_recon__": [
            ["aws", "eks", "list-clusters", "--output", "json"],
            ["aws", "ecs", "list-clusters", "--output", "json"],
            ["aws", "ecr", "describe-repositories", "--output", "json"],
        ],
        "__real_c13_rds_probe__": [
            ["aws", "rds", "describe-db-instances", "--output", "json"],
            ["aws", "rds", "describe-db-snapshots", "--output", "json"],
            ["aws", "dynamodb", "list-tables", "--output", "json"],
        ],
    }

    if tech_id in aws_cli_map:
        cmds = aws_cli_map[tech_id]
    elif tech_id == "__cleanup_all__":
        cmds = [[stratus_bin, "cleanup", "--all"]]
    else:
        cmds = [
            [stratus_bin, "warmup", tech_id],
            [stratus_bin, "detonate", tech_id],
            [stratus_bin, "cleanup", tech_id],
        ]
    try:
        for cmd in cmds:
            with STRATUS_LOCK:
                STRATUS_JOBS[job_id]["logs"].append(f"$ {' '.join(cmd)}")
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                cleaned = line.rstrip()
                if cleaned:
                    with STRATUS_LOCK:
                        STRATUS_JOBS[job_id]["logs"].append(f"  {cleaned}")
            rc = proc.wait(timeout=180)
            with STRATUS_LOCK:
                STRATUS_JOBS[job_id]["logs"].append(f"  [exit {rc}]")
    except Exception as e:
        with STRATUS_LOCK:
            STRATUS_JOBS[job_id]["error"] = str(e)
    finally:
        with STRATUS_LOCK:
            STRATUS_JOBS[job_id]["done"] = True

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RAM Antivirus — Threat Verification Console</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: #090d16;
      color: #e2e8f0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      padding: 24px 20px;
      min-height: 100vh;
    }
    .wrap { max-width: 1040px; margin: 0 auto; display: grid; gap: 18px; }
    .card { background: #0f1623; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; }
    .header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
    h1 { margin: 0; font-size: 18px; font-weight: 700; color: #f8fafc; }
    .sub { margin: 4px 0 0; font-size: 13px; color: #94a3b8; }
    .badge {
      font-size: 11.5px; font-weight: 600; color: #34d399;
      background: rgba(16,185,129,0.1); border: 1px solid rgba(52,211,153,0.3);
      padding: 4px 10px; border-radius: 6px; font-family: ui-monospace, Menlo, monospace;
    }
    .url-row { display: grid; grid-template-columns: 1fr auto; gap: 10px; margin-top: 14px; }
    @media (max-width: 640px) { .url-row { grid-template-columns: 1fr; } }
    .auth-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
    .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    .chip {
      font-size: 11.5px; color: #cbd5e1; background: #131c2e; border: 1px solid #243047;
      padding: 4px 10px; border-radius: 999px; cursor: pointer;
    }
    .chip:hover { border-color: #f97316; color: #fff; }
    label { display: block; font-size: 11.5px; font-weight: 600; color: #cbd5e1; margin-bottom: 5px; }
    input {
      width: 100%; padding: 9px 11px; border-radius: 8px; border: 1px solid #263248;
      background: #070b12; color: #f8fafc; font-size: 13px; font-family: inherit;
    }
    input:focus { outline: none; border-color: #f97316; }
    .primary-btn {
      background: #c2410c; color: #fff; border: none; border-radius: 8px;
      padding: 9px 18px; font-size: 13px; font-weight: 600; cursor: pointer; white-space: nowrap;
    }
    .primary-btn:hover { background: #ea580c; }
    .sec-title {
      margin: 0 0 12px; font-size: 12px; font-weight: 700; color: #94a3b8;
      text-transform: uppercase; letter-spacing: 0.06em;
    }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
    @media (max-width: 860px) { .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media (max-width: 560px) { .grid { grid-template-columns: 1fr; } }
    .atk-btn {
      display: flex; flex-direction: column; justify-content: space-between; text-align: left;
      background: #131c2e; border: 1px solid #243047; border-radius: 10px; padding: 14px;
      color: #f8fafc; cursor: pointer; min-height: 104px; font-family: inherit;
    }
    .atk-btn:hover:not(:disabled) { border-color: #f97316; background: #172238; }
    .atk-btn:disabled { opacity: 0.55; cursor: wait; }
    .atk-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 6px; }
    .atk-title { font-size: 13.5px; font-weight: 700; }
    .atk-code { font-size: 10.5px; color: #fb923c; background: rgba(249,115,22,0.12); padding: 2px 6px; border-radius: 4px; font-family: ui-monospace, Menlo, monospace; }
    .atk-desc { font-size: 12px; color: #94a3b8; line-height: 1.45; margin-bottom: 10px; }
    .atk-cta { font-size: 11.5px; font-weight: 600; color: #fb923c; }
    .term-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
    .mini-btn {
      background: #131c2e; border: 1px solid #263248; color: #cbd5e1;
      padding: 5px 10px; border-radius: 6px; font-size: 11.5px; cursor: pointer;
    }
    .terminal {
      background: #05080f; border: 1px solid #1e293b; border-radius: 8px; padding: 14px;
      min-height: 200px; max-height: 320px; overflow-y: auto;
      font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.6; white-space: pre-wrap;
    }
    .c-green { color: #34d399; } .c-amber { color: #fbbf24; } .c-red { color: #f87171; } .c-dim { color: #64748b; }
    .modal-bg {
      position: fixed; inset: 0; background: rgba(2,6,23,0.75); display: none;
      align-items: center; justify-content: center; padding: 16px; z-index: 50;
    }
    .modal-bg.open { display: flex; }
    .modal { background: #0f1623; border: 1px solid #263248; border-radius: 12px; padding: 20px; width: 100%; max-width: 420px; display: grid; gap: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="header">
        <div>
          <h1>RAM Antivirus — Threat Verification Console</h1>
          <p class="sub">Enter any RAM Antivirus URL to check availability and run detection verification.</p>
        </div>
        <span class="badge" id="targetStatus">Target: Not Checked</span>
      </div>

      <div class="url-row">
        <div>
          <label for="targetUrl">Target Environment URL</label>
          <input id="targetUrl" value="https://d3sa9ma9swl1ef.cloudfront.net" placeholder="https://your-deployment-url..." />
        </div>
        <div style="display:flex; align-items:flex-end;">
          <button class="primary-btn" onclick="probeTarget()">Check Target</button>
        </div>
      </div>

      <div class="chips">
        <span class="chip" onclick="setUrl('https://d3sa9ma9swl1ef.cloudfront.net')">AWS CloudFront</span>
        <span class="chip" onclick="setUrl('https://app.d3hf55z4evyyy4.amplifyapp.com')">AWS Amplify</span>
        <span class="chip" onclick="setUrl('http://localhost:8000')">Localhost (:8000)</span>
      </div>

      <div class="auth-row">
        <div>
          <label for="username">Platform Username</label>
          <input id="username" value="admin" />
        </div>
        <div>
          <label for="password">Platform Password</label>
          <input id="password" type="password" value="admin123" />
        </div>
      </div>
    </div>

    <div class="card">
      <div class="sec-title">1. Instant Verification (No Extra Cloud Details Needed)</div>
      <div class="grid" id="instantGrid"></div>

      <div class="sec-title" style="margin-top:20px;">2. Cloud-Layer Verification (Prompts Only If Needed)</div>
      <div class="grid" id="cloudGrid"></div>

      <div class="sec-title" style="margin-top:22px;">3. Real AWS Sandbox Attacks (Stratus Red Team CLI)</div>
      <p class="sub" style="margin-top:-6px; margin-bottom:12px;">
        Executes real AWS API calls (warmup &rarr; detonate &rarr; cleanup) against your connected sandbox AWS profile. Blocked automatically on production account 774583833149.
      </p>
      <div class="auth-row" style="margin-bottom:12px;">
        <div>
          <label for="stratusProfile">AWS CLI Profile (Sandbox)</label>
          <input id="stratusProfile" value="sandbox-test" />
        </div>
        <div>
          <label for="stratusRegion">AWS Region</label>
          <input id="stratusRegion" value="ap-southeast-2" />
        </div>
      </div>
      <div class="grid" id="stratusGrid"></div>
      <div style="margin-top:10px;">
        <button class="mini-btn" onclick="runStratus('__cleanup_all__', 'Cleanup All Stratus Resources')">Run stratus cleanup --all</button>
      </div>
    </div>

    <div class="card">
      <div class="term-head">
        <span class="sec-title" style="margin:0;">Live Detection Output</span>
        <div style="display:flex; gap:8px;">
          <button class="mini-btn" onclick="toggleRaw()">Show Raw JSON</button>
          <button class="mini-btn" onclick="clearLog()">Clear</button>
        </div>
      </div>
      <div class="terminal" id="term"><span class="c-dim">[ready] Enter a target URL and click Check Target or any scenario below.</span></div>
      <div class="terminal" id="rawBox" style="display:none; margin-top:10px; color:#93c5fd;"></div>
    </div>
  </div>

  <div class="modal-bg" id="paramModal">
    <div class="modal">
      <h3 style="margin:0; font-size:15px;" id="modalTitle">Cloud Scenario Details</h3>
      <p style="margin:0; font-size:12.5px; color:#94a3b8;">Optional: leave defaults if you don't have specific account details.</p>
      <div>
        <label for="mAcct">AWS Account ID (optional)</label>
        <input id="mAcct" value="617711904818" />
      </div>
      <div>
        <label for="mRegion">AWS Region (optional)</label>
        <input id="mRegion" value="ap-southeast-2" />
      </div>
      <div id="mExtraWrap">
        <label id="mExtraLabel" for="mExtra">Target IAM User / Bucket (optional)</label>
        <input id="mExtra" value="ops-audit-user" />
      </div>
      <div style="display:flex; justify-content:flex-end; gap:8px; margin-top:4px;">
        <button class="mini-btn" onclick="closeModal()">Cancel</button>
        <button class="primary-btn" onclick="confirmModal()">Run Verification</button>
      </div>
    </div>
  </div>

  <script>
    const INSTANT_TESTS = [
      { id: 'brute_force', code: 'DET-BF-01', title: 'Brute Force Login', desc: '10 failed sign-in events from your public IP.', cta: 'Run Brute Force Test' },
      { id: 'recon', code: 'DET-NS-04', title: 'Cloud Reconnaissance', desc: 'API & resource enumeration sweep.', cta: 'Run Recon Test' }
    ];
    const CLOUD_TESTS = [
      { id: 'priv_esc', code: 'DET-PE-03', title: 'Privilege Escalation', desc: 'AttachUserPolicy (Admin) + CreateAccessKey.', extraLabel: 'Target IAM User', extraDefault: 'dev-intern', cta: 'Configure & Run' },
      { id: 'tampering', code: 'DET-DT-08', title: 'CloudTrail Tampering', desc: 'StopLogging + DeleteTrail evasion.', extraLabel: 'Target IAM User', extraDefault: 'ops-audit-temp', cta: 'Configure & Run' },
      { id: 'exfil', code: 'DET-EX-02', title: 'S3 Data Exfiltration', desc: '10 rapid GetObject downloads from S3.', extraLabel: 'Target S3 Bucket', extraDefault: 'prod-customer-backups', cta: 'Configure & Run' },
      { id: 'crypto', code: 'DET-CM-12', title: 'EC2 Cryptomining', desc: 'GPU p3.8xlarge RunInstances spike.', extraLabel: 'Target IAM User', extraDefault: 'ci-deploy-bot', cta: 'Configure & Run' }
    ];
    const STRATUS_TESTS = [
      { id: '__real_c1_bruteforce__', code: 'C1 / REAL HTTP', title: 'Brute Force Login', desc: 'Sends 8 real failed POST /api/auth/login attempts to Target URL.', cta: 'Attack Target URL' },
      { id: 'aws.initial-access.console-login-without-mfa', code: 'C2 / STRATUS AWS', title: 'Account Takeover (No MFA)', desc: 'Real AWS ConsoleLogin without MFA (needs write perms).', cta: 'Detonate on AWS' },
      { id: 'aws.persistence.iam-create-admin-user', code: 'C3 / STRATUS AWS', title: 'IAM Privilege Escalation', desc: 'Real AWS CreateUser + AdministratorAccess (needs write perms).', cta: 'Detonate on AWS' },
      { id: '__real_c4_suspicious_api__', code: 'C4 / REAL AWS', title: 'Suspicious API Sweep', desc: 'Real AWS SecretsManager/STS/Organizations API burst.', cta: 'Fire Real AWS Calls' },
      { id: 'aws.exfiltration.ec2-security-group-open-port-22-ingress', code: 'C5 / STRATUS AWS', title: 'Open Port 22 Misconfig', desc: 'Real AWS AuthorizeSecurityGroupIngress 0.0.0.0/0:22.', cta: 'Detonate on AWS' },
      { id: 'aws.exfiltration.s3-backdoor-bucket-policy', code: 'C6 / STRATUS AWS', title: 'S3 Data Exfiltration Policy', desc: 'Real AWS PutBucketPolicy on temporary empty bucket.', cta: 'Detonate on AWS' },
      { id: '__real_c7_recon__', code: 'C7 / REAL AWS', title: 'Cloud Recon Sweep', desc: 'Real AWS IAM/EC2/S3/CloudTrail enumeration calls.', cta: 'Fire Real AWS Calls' },
      { id: '__real_c8_ratelimit__', code: 'C8 / REAL HTTP', title: 'Rate-Limit / Burst Probe', desc: '15 rapid GET /healthz requests to verify live rate limiting.', cta: 'Attack Target URL' },
      { id: '__real_c9_crypto_probe__', code: 'C9 / REAL AWS', title: 'GPU / EC2 Recon Probe', desc: 'Real AWS EC2 p3.8xlarge & instance enumeration (zero cost).', cta: 'Fire Real AWS Calls' },
      { id: '__real_c10_eks_recon__', code: 'C10 / REAL AWS', title: 'Container / EKS / ECS Recon', desc: 'Real AWS EKS, ECS & ECR cluster/repo enumeration.', cta: 'Fire Real AWS Calls' },
      { id: '__real_c11_bola_ssrf__', code: 'C11 / REAL HTTP', title: 'BOLA / Auth Access Probe', desc: 'Real unauthenticated GET probes on protected API routes.', cta: 'Attack Target URL' },
      { id: 'aws.impact.s3-ransomware-batch-deletion', code: 'C12 / STRATUS AWS', title: 'S3 Ransomware Deletion', desc: 'Real AWS batch DeleteObjects on temp empty bucket.', cta: 'Detonate on AWS' },
      { id: '__real_c13_rds_probe__', code: 'C13 / REAL AWS', title: 'Database / RDS / DynamoDB Recon', desc: 'Real AWS RDS instances, snapshots & DynamoDB table sweep.', cta: 'Fire Real AWS Calls' },
      { id: 'aws.persistence.lambda-backdoor-function', code: 'C14 / STRATUS AWS', title: 'Serverless Lambda Backdoor', desc: 'Real AWS AddPermission resource policy on temp Lambda.', cta: 'Detonate on AWS' },
      { id: 'aws.persistence.lambda-layer-extension', code: 'C15 / STRATUS AWS', title: 'Supply Chain Lambda Layer', desc: 'Real AWS PublishLayerVersion + UpdateFunctionConfig.', cta: 'Detonate on AWS' },
      { id: 'aws.defense-evasion.cloudtrail-stop', code: 'C16 / STRATUS AWS', title: 'Defense Tampering (StopTrail)', desc: 'Real AWS StopLogging on a temporary Stratus trail.', cta: 'Detonate on AWS' }
    ];

    let pendingTest = null;
    let showRaw = false;
    const term = document.getElementById('term');
    const rawBox = document.getElementById('rawBox');

    function renderGrid(list, elId, needsModal) {
      const wrap = document.getElementById(elId);
      list.forEach(t => {
        const b = document.createElement('button');
        b.className = 'atk-btn';
        b.innerHTML = `
          <div>
            <div class="atk-head"><span class="atk-title">${t.title}</span><span class="atk-code">${t.code}</span></div>
            <div class="atk-desc">${t.desc}</div>
          </div>
          <span class="atk-cta">${t.cta} &rarr;</span>
        `;
        b.onclick = () => needsModal ? openModal(t) : executeTest(t, {});
        wrap.appendChild(b);
      });
    }

    renderGrid(INSTANT_TESTS, 'instantGrid', false);
    renderGrid(CLOUD_TESTS, 'cloudGrid', true);
    (() => {
      const wrap = document.getElementById('stratusGrid');
      STRATUS_TESTS.forEach(t => {
        const b = document.createElement('button');
        b.className = 'atk-btn';
        b.innerHTML = `
          <div>
            <div class="atk-head"><span class="atk-title">${t.title}</span><span class="atk-code">${t.code}</span></div>
            <div class="atk-desc">${t.desc}</div>
          </div>
          <span class="atk-cta">${t.cta} &rarr;</span>
        `;
        b.onclick = () => runStratus(t.id, t.title);
        wrap.appendChild(b);
      });
    })();

    async function runStratus(techniqueId, label) {
      const profile = document.getElementById('stratusProfile').value.trim() || 'sandbox-test';
      const region = document.getElementById('stratusRegion').value.trim() || 'ap-southeast-2';
      document.querySelectorAll('.atk-btn').forEach(b => b.disabled = true);
      appendLine(`\n[+] Stratus Red Team: ${label} (profile=${profile}, region=${region})`, 'c-amber');
      appendLine('[...] Starting Stratus (first run downloads Terraform provider ~30-60s)...', 'c-dim');
      term.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      try {
        const res = await fetch('/api/stratus', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            technique_id: techniqueId,
            profile,
            region,
            target_url: document.getElementById('targetUrl').value.trim()
          })
        });
        const data = await res.json();
        if (data.error) {
          appendLine(`[!] ${data.error}`, 'c-red');
          rawBox.textContent = JSON.stringify(data, null, 2);
          return;
        }
        appendLine(`[OK] AWS Account: ${data.account_id} (job=${data.job_id})`, 'c-green');
        let seen = 0;
        while (true) {
          await new Promise(r => setTimeout(r, 700));
          const stRes = await fetch('/api/stratus/status?job_id=' + encodeURIComponent(data.job_id));
          const st = await stRes.json();
          const logs = st.logs || [];
          while (seen < logs.length) {
            const ln = logs[seen++];
            appendLine(ln, ln.includes('AccessDenied') || ln.includes('Error') ? 'c-red' : 'c-dim');
          }
          rawBox.textContent = JSON.stringify(st, null, 2);
          if (st.error) {
            appendLine(`[!] ${st.error}`, 'c-red');
            break;
          }
          if (st.done) {
            appendLine('[DONE] CloudTrail delivers real AWS events in ~2-5 min. Refresh RAM Antivirus to inspect.', 'c-green');
            break;
          }
        }
      } catch (e) {
        appendLine(`[!] Request failed: ${e.message}`, 'c-red');
      } finally {
        document.querySelectorAll('.atk-btn').forEach(b => b.disabled = false);
      }
    }

    function setUrl(u) {
      document.getElementById('targetUrl').value = u;
      probeTarget();
    }

    function appendLine(text, cls = '') {
      const d = document.createElement('div');
      if (cls) d.className = cls;
      d.textContent = text;
      term.appendChild(d);
      term.scrollTop = term.scrollHeight;
    }

    function clearLog() { term.innerHTML = ''; }
    function toggleRaw() { showRaw = !showRaw; rawBox.style.display = showRaw ? 'block' : 'none'; }

    async function probeTarget() {
      const url = document.getElementById('targetUrl').value.trim();
      const pill = document.getElementById('targetStatus');
      pill.textContent = 'Checking...';
      try {
        const res = await fetch('/api/probe?url=' + encodeURIComponent(url));
        const d = await res.json();
        if (d.ok) {
          pill.textContent = 'Online (' + d.status + ')';
          appendLine(`[+] Target reachable: ${url} (HTTP ${d.status})`, 'c-green');
        } else {
          pill.textContent = 'Unreachable';
          appendLine(`[!] Target check failed: ${d.error}`, 'c-red');
        }
      } catch (e) {
        pill.textContent = 'Error';
      }
    }

    function openModal(t) {
      pendingTest = t;
      document.getElementById('modalTitle').textContent = `${t.title} (${t.code})`;
      document.getElementById('mExtraLabel').textContent = `${t.extraLabel} (optional)`;
      document.getElementById('mExtra').value = t.extraDefault;
      document.getElementById('paramModal').classList.add('open');
    }

    function closeModal() {
      document.getElementById('paramModal').classList.remove('open');
      pendingTest = null;
    }

    function confirmModal() {
      const t = pendingTest;
      const opts = {
        account_id: document.getElementById('mAcct').value.trim(),
        region: document.getElementById('mRegion').value.trim(),
        principal: t.id === 'exfil' ? 'data-reader' : document.getElementById('mExtra').value.trim(),
        bucket: t.id === 'exfil' ? document.getElementById('mExtra').value.trim() : 'prod-customer-backups'
      };
      closeModal();
      executeTest(t, opts);
    }

    async function executeTest(test, opts) {
      const targetUrl = document.getElementById('targetUrl').value.trim();
      document.querySelectorAll('.atk-btn').forEach(b => b.disabled = true);
      appendLine(`\n[+] Running ${test.title} (${test.code}) on ${targetUrl}`, 'c-amber');
      try {
        const res = await fetch('/api/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            scenario: test.id,
            target_url: targetUrl,
            username: document.getElementById('username').value,
            password: document.getElementById('password').value,
            ...opts
          })
        });
        const data = await res.json();
        if (data.sent_payload) rawBox.textContent = JSON.stringify(data.sent_payload, null, 2);
        if (data.error) {
          appendLine(`[!] Error: ${data.error} ${data.detail || ''}`, 'c-red');
        } else {
          const ing = data.ingest_result || {};
          appendLine(`[OK] Ingested ${ing.processed_records || '?'} CloudTrail v1.08 records`, 'c-green');
          const incs = data.latest_incidents || [];
          if (incs.length > 0) {
            const top = incs[0];
            appendLine(`[DETECTED] ${top.incident_id || ''} | ${top.title} | severity=${top.severity}`, 'c-green');
          } else {
            appendLine(`[INFO] Telemetry accepted. Check Alerts & Incidents on the dashboard.`, 'c-dim');
          }
        }
      } catch (e) {
        appendLine(`[!] Request failed: ${e.message}`, 'c-red');
      } finally {
        document.querySelectorAll('.atk-btn').forEach(b => b.disabled = false);
      }
    }
  </script>
</body>
</html>
"""


def build_records(scenario: str, acct: str = "617711904818", region: str = "ap-southeast-2", principal: str = "ops-audit-user", bucket: str = "prod-customer-backups") -> dict:
    now = time.time()
    ip = "198.51.100.42"
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as r:
            ip = r.read().decode().strip()
    except Exception:
        pass

    def base_rec(user, source, name, offset_sec, params=None, err=None, extra=None):
        rec = {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDA{acct[:8]}AUDIT",
                "arn": f"arn:aws:iam::{acct}:user/{user}",
                "accountId": acct,
                "userName": user,
            },
            "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - offset_sec)),
            "eventSource": source,
            "eventName": name,
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.17.0 Python/3.12.4",
            "requestParameters": params or {},
            "eventID": str(uuid.uuid4()),
            "eventType": "AwsConsoleSignIn" if name == "ConsoleLogin" else "AwsApiCall",
        }
        if err:
            rec["errorMessage"] = err
            rec["responseElements"] = {"ConsoleLogin": "Failure"}
        if extra:
            rec.update(extra)
        return rec

    if scenario == "brute_force":
        return {"Records": [base_rec(principal or "admin", "signin.amazonaws.com", "ConsoleLogin", 20 - i, err="Failed authentication") for i in range(10)]}
    if scenario == "priv_esc":
        u = principal or "dev-intern"
        return {"Records": [
            base_rec(u, "iam.amazonaws.com", "AttachUserPolicy", 6, {"userName": u, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
            base_rec(u, "iam.amazonaws.com", "CreateAccessKey", 2, {"userName": u}),
        ]}
    if scenario == "tampering":
        u = principal or "ops-audit-temp"
        return {"Records": [
            base_rec(u, "cloudtrail.amazonaws.com", "StopLogging", 5, {"name": "org-master-trail"}),
            base_rec(u, "cloudtrail.amazonaws.com", "DeleteTrail", 2, {"name": "org-master-trail"}),
        ]}
    if scenario == "exfil":
        b = bucket or "prod-customer-backups"
        u = principal or "data-reader"
        return {"Records": [
            base_rec(u, "s3.amazonaws.com", "GetObject", 15 - i, {"bucketName": b, "key": f"snapshot_{i+1:02d}.parquet"}, extra={"additionalEventData": {"bytesTransferredOut": 52428800}})
            for i in range(10)
        ]}
    if scenario == "crypto":
        return {"Records": [
            base_rec(principal or "ci-deploy-bot", "ec2.amazonaws.com", "RunInstances", 4, {"instanceType": "p3.8xlarge", "minCount": 4, "maxCount": 4})
        ]}
    return {"Records": [
        base_rec(principal or "probe-user", "ec2.amazonaws.com", act, 10 - i)
        for i, act in enumerate(["DescribeInstances", "DescribeSecurityGroups", "ListUsers", "ListBuckets", "GetAccountAuthorizationDetails", "DescribeVpcs"])
    ]}


class VerifierHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode("utf-8"))
        elif self.path.startswith("/api/probe"):
            import urllib.parse
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            target = q.get("url", [""])[0].rstrip("/")
            try:
                with urllib.request.urlopen(f"{target}/healthz", timeout=6) as r:
                    out = {"ok": True, "status": r.status}
            except Exception as e:
                out = {"ok": False, "error": str(e)}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out).encode("utf-8"))
        elif self.path.startswith("/api/stratus/status"):
            import urllib.parse
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            job_id = q.get("job_id", [""])[0]
            with STRATUS_LOCK:
                job = STRATUS_JOBS.get(job_id)
                out = dict(job) if job else {"error": "Unknown job_id", "done": True}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/run":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            base_url = body["target_url"].rstrip("/")
            payload = build_records(
                body.get("scenario", "brute_force"),
                acct=body.get("account_id") or "617711904818",
                region=body.get("region") or "ap-southeast-2",
                principal=body.get("principal") or "ops-audit-user",
                bucket=body.get("bucket") or "prod-customer-backups",
            )
            try:
                login_req = urllib.request.Request(
                    f"{base_url}/api/auth/login",
                    data=json.dumps({"username": body["username"], "password": body["password"]}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(login_req, timeout=15) as lr:
                    tok = json.loads(lr.read().decode())["data"]["token"]

                ing_req = urllib.request.Request(
                    f"{base_url}/api/cloud/ingest/cloudtrail",
                    data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                    method="POST",
                )
                with urllib.request.urlopen(ing_req, timeout=25) as ir:
                    ingest_res = json.loads(ir.read().decode())

                time.sleep(1.0)
                inc_req = urllib.request.Request(
                    f"{base_url}/api/incidents?limit=5",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                with urllib.request.urlopen(inc_req, timeout=15) as incr:
                    incidents = json.loads(incr.read().decode()).get("data", [])

                out = {"ingest_result": ingest_res, "latest_incidents": incidents[:3], "sent_payload": payload}
            except urllib.error.HTTPError as e:
                out = {"error": f"HTTP {e.code}", "detail": e.read().decode(), "sent_payload": payload}
            except Exception as e:
                out = {"error": str(e), "sent_payload": payload}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out).encode("utf-8"))
        elif self.path == "/api/stratus":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            profile = (body.get("profile") or "sandbox-test").strip()
            region = (body.get("region") or "ap-southeast-2").strip()
            tech_id = (body.get("technique_id") or "").strip()
            target_url = (body.get("target_url") or "").strip()

            stratus_bin = shutil.which("stratus") or os.path.join(
                os.environ.get("LOCALAPPDATA", ""), "Programs", "stratus", "stratus.exe"
            )
            is_real_builtin = tech_id in (
                "__real_c1_bruteforce__",
                "__real_c4_suspicious_api__",
                "__real_c7_recon__",
                "__real_c8_ratelimit__",
                "__real_c9_crypto_probe__",
                "__real_c10_eks_recon__",
                "__real_c11_bola_ssrf__",
                "__real_c13_rds_probe__",
            )
            is_http_only = tech_id in ("__real_c1_bruteforce__", "__real_c8_ratelimit__", "__real_c11_bola_ssrf__")
            if not is_real_builtin and (not stratus_bin or not os.path.exists(stratus_bin)):
                out = {"error": "stratus CLI not found. Follow docs/STRATUS_RED_TEAM_TESTING.md to install it."}
            elif is_http_only:
                if not target_url:
                    out = {"error": "Please enter a Target RAM Antivirus URL at the top."}
                else:
                    job_id = uuid.uuid4().hex[:8]
                    with STRATUS_LOCK:
                        STRATUS_JOBS[job_id] = {"account_id": "HTTP-TARGET", "logs": [], "done": False, "error": None}
                    threading.Thread(
                        target=_run_stratus_job,
                        args=(job_id, stratus_bin, tech_id, os.environ.copy(), target_url),
                        daemon=True,
                    ).start()
                    out = {"job_id": job_id, "account_id": target_url}
            else:
                env = os.environ.copy()
                env["AWS_PROFILE"] = profile
                env["AWS_REGION"] = region
                try:
                    sts = subprocess.run(
                        ["aws", "sts", "get-caller-identity", "--output", "json"],
                        env=env, capture_output=True, text=True, timeout=15
                    )
                    if sts.returncode != 0:
                        out = {"error": f"AWS profile '{profile}' failed sts get-caller-identity: {sts.stderr.strip()}"}
                    else:
                        acct = json.loads(sts.stdout).get("Account", "")
                        if acct == "774583833149":
                            out = {"error": "BLOCKED: Account 774583833149 is the production RAM Antivirus hosting account."}
                        else:
                            job_id = uuid.uuid4().hex[:8]
                            with STRATUS_LOCK:
                                STRATUS_JOBS[job_id] = {"account_id": acct, "logs": [], "done": False, "error": None}
                            threading.Thread(
                                target=_run_stratus_job,
                                args=(job_id, stratus_bin, tech_id, env, target_url),
                                daemon=True,
                            ).start()
                            out = {"job_id": job_id, "account_id": acct}
                except Exception as e:
                    out = {"error": str(e)}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    print(f"[*] RAM Antivirus Verifier UI running at http://localhost:{PORT}")
    threading.Timer(0.8, lambda: webbrowser.open(f"http://localhost:{PORT}")).start()
    with ThreadingTCPServer(("127.0.0.1", PORT), VerifierHandler) as httpd:
        httpd.serve_forever()
