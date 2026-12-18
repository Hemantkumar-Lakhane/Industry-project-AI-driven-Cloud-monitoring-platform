# Testing RAM Antivirus with Datadog Stratus Red Team

This guide explains how to use **[Datadog Stratus Red Team](https://github.com/DataDog/stratus-red-team)** (`stratus`) to safely execute real AWS attack techniques in an **isolated sandbox AWS account** and verify that **RAM Antivirus** detects them from live AWS CloudTrail, CSPM, and CIEM telemetry.

---

## 1. Safety First (Sandbox Account Only)

- **Never** run Stratus Red Team against your production RAM Antivirus hosting account (`774583833149` / `ram-antivirus` profile).
- Always target a **dedicated sandbox AWS account** (e.g. `617711904818`) that you have connected to RAM Antivirus under **Cloud Connectors**.
- Always run `stratus cleanup --all` after testing so temporary IAM users, trails, or bucket policies are removed automatically.

---

## 2. Installation & Teammate Setup

### Prerequisites
- **AWS CLI v2** installed (`aws --version`)
- **Python 3.10+** (for the one-click Threat Verification UI and `tests/cloud_security_tests/`)

### Install Stratus Red Team (`v2.39.0`)

**Windows (PowerShell):**
```powershell
$dir = "$env:LOCALAPPDATA\Programs\stratus"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
curl.exe -sL "https://github.com/DataDog/stratus-red-team/releases/download/v2.39.0/stratus-red-team_Windows_x86_64.tar.gz" -o "$env:TEMP\stratus.tar.gz"
tar -xzf "$env:TEMP\stratus.tar.gz" -C $dir
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir", "User")
}
```
Open a **new** PowerShell terminal and verify:
```powershell
stratus list --platform aws
```

**macOS (Homebrew):**
```bash
brew install datadog/tap/stratus-red-team
stratus list --platform aws
```

**Linux (x86_64):**
```bash
mkdir -p ~/.local/bin
curl -sL "https://github.com/DataDog/stratus-red-team/releases/download/v2.39.0/stratus-red-team_Linux_x86_64.tar.gz" | tar -xz -C ~/.local/bin
stratus list --platform aws
```

### One-Click Local UI (Recommended for Teammates)
Instead of typing commands manually, launch the local Threat Verification Console:
```powershell
python tests/threat_verifier_ui.py
```
This opens `http://localhost:8090` with one-click buttons for:
1. **Instant Website & Recon Tests** (`DET-BF-01`, `DET-NS-04`)
2. **Cloud-Layer Telemetry Tests** (`DET-PE-03`, `DET-DT-08`, `DET-EX-02`, `DET-CM-12`)
3. **Real AWS Sandbox Attacks via Stratus Red Team** (automatically runs `warmup` → `detonate` → `cleanup` and blocks `774583833149`)

---

## 3. Point `stratus` at Your Sandbox AWS Profile

Configure a dedicated sandbox profile (never `ram-antivirus`):

```powershell
aws configure --profile sandbox-test
# Enter your SANDBOX AWS Access Key ID, Secret Access Key, and Region (e.g. ap-southeast-2)

$env:AWS_PROFILE = "sandbox-test"
$env:AWS_REGION = "ap-southeast-2"

# Confirm you are pointing at the sandbox account (NOT 774583833149):
aws sts get-caller-identity
```

Make sure that same sandbox AWS account is connected in **RAM Antivirus → Cloud Connectors**.

---

## 4. Safe AWS Techniques to Test RAM Antivirus

Each Stratus technique has 3 phases: `warmup` (creates temporary test resource) → `detonate` (executes the attack API calls) → `cleanup` (removes everything).

### A. CloudTrail Defense Tampering (`DET-DT-08`)
Creates a temporary CloudTrail trail and calls `StopLogging`:
```powershell
stratus warmup aws.defense-evasion.cloudtrail-stop
stratus detonate aws.defense-evasion.cloudtrail-stop
stratus cleanup aws.defense-evasion.cloudtrail-stop
```

### B. IAM Privilege Escalation / Persistence (`DET-PE-03`)
Creates a temporary IAM user and attaches `AdministratorAccess`:
```powershell
stratus warmup aws.persistence.iam-create-admin-user
stratus detonate aws.persistence.iam-create-admin-user
stratus cleanup aws.persistence.iam-create-admin-user
```

### C. S3 Bucket Exposure / Exfiltration (`DET-EX-02`, `DET-CFG-14`)
Creates a temporary S3 bucket and applies a public/backdoor bucket policy:
```powershell
stratus warmup aws.exfiltration.s3-backdoor-bucket-policy
stratus detonate aws.exfiltration.s3-backdoor-bucket-policy
stratus cleanup aws.exfiltration.s3-backdoor-bucket-policy
```

### D. IAM Access Key Backdoor (`DET-PE-03`)
Creates a temporary IAM user and generates a new access key for persistence:
```powershell
stratus warmup aws.persistence.iam-backdoor-user
stratus detonate aws.persistence.iam-backdoor-user
stratus cleanup aws.persistence.iam-backdoor-user
```

---

## 5. Complete 16-Detector Mapping: Stratus Red Team vs. Verification Console

**Stratus Red Team** executes **AWS control-plane API calls** using your `AWS_PROFILE` (it does **not** accept a website URL and does **not** run HTTP login brute force).  
Use the table below to choose the right tool for each of RAM Antivirus's **16 threat detectors (`C1`–`C16`)**:

| # | Detector Category | How to Test | Exact Command / Technique ID | Cost / Safety |
| :--- | :--- | :--- | :--- | :--- |
| **C1** | **Brute Force** (`DET-BF-01`) | **Verification Console / Script** (Website URL) | `python tests/threat_verifier_ui.py` (`localhost:8090`) or `python tests/cloud_security_tests/test_brute_force.py` | Free |
| **C2** | **Account Takeover** (`DET-ATO-07`) | **Stratus Red Team** or Verification Script | `aws.initial-access.console-login-without-mfa` / `aws.persistence.sts-federation-token` | Free |
| **C3** | **IAM Privilege Escalation** (`DET-PE-03`) | **Stratus Red Team** | `aws.persistence.iam-create-admin-user` / `aws.persistence.iam-backdoor-user` / `aws.persistence.iam-backdoor-role` | Free (temp IAM only) |
| **C4** | **Suspicious API Activity** (`DET-API-09`) | **Stratus Red Team** or Verification Script | `aws.credential-access.secretsmanager-batch-retrieve-secrets` / `aws.discovery.ses-enumerate` | Free |
| **C5** | **Cloud Misconfiguration** | **Stratus Red Team** + CSPM Scan | `aws.exfiltration.ec2-security-group-open-port-22-ingress` / `aws.exfiltration.s3-backdoor-bucket-policy` | Free (temp SG/bucket) |
| **C6** | **Data Exfiltration** (`DET-EX-02`) | **Stratus Red Team** or Verification Console | `aws.exfiltration.s3-backdoor-bucket-policy` (or `localhost:8090` → S3 Data Exfiltration) | Free |
| **C7** | **Network Scanning** (`DET-NS-04`) | **Verification Console / Script** (Website URL) | `python tests/threat_verifier_ui.py` (`localhost:8090`) or `python tests/cloud_security_tests/test_reconnaissance.py` | Free |
| **C8** | **DDoS / High-Volume Flood** | **Backend Unit/Integration Test** | `pytest backend/tests/test_all_16_detectors.py -k ddos` (do not DDoS live URLs) | Free |
| **C9** | **Cryptomining** (`DET-CM-12`) | **Verification Console** (recommended) | `localhost:8090` → EC2 Cryptomining (`aws.execution.ec2-launch-unusual-instances` launches paid EC2s) | Free via Console |
| **C10** | **Container / Kubernetes** | **Stratus Red Team (EKS)** or Backend Test | `stratus list --platform kubernetes` or `pytest backend/tests/test_all_16_detectors.py -k container` | Free via pytest |
| **C11** | **BOLA / SSRF** | **Backend Unit/Integration Test** | `pytest backend/tests/test_all_16_detectors.py -k bola_ssrf` | Free |
| **C12** | **Malware / Ransomware** | **Stratus Red Team** (empty sandbox only) | `aws.impact.s3-ransomware-batch-deletion` (creates & deletes its own temp bucket) | Free (temp bucket only) |
| **C13** | **Database Attacks** | **Stratus Red Team** or Backend Test | `aws.exfiltration.rds-share-snapshot` (requires RDS warmup; slower) or `pytest -k database` | Free via pytest |
| **C14** | **Serverless Abuse** | **Stratus Red Team** | `aws.persistence.lambda-backdoor-function` / `aws.persistence.lambda-overwrite-code` | Free (temp Lambda) |
| **C15** | **Supply Chain** | **Stratus Red Team** or Backend Test | `aws.persistence.lambda-layer-extension` or `pytest backend/tests/test_all_16_detectors.py -k supply_chain` | Free |
| **C16** | **Defense Tampering** (`DET-DT-08`) | **Stratus Red Team** | `aws.defense-evasion.cloudtrail-stop` / `aws.defense-evasion.cloudtrail-delete` | Free (temp trail) |

---

## 6. Copy-Paste Commands for Every Detector (`C1`–`C16`)

> **Before running any `stratus` command:** make sure your PowerShell session is pointing at your sandbox AWS account (`$env:AWS_PROFILE = "sandbox-test"`), **never** `ram-antivirus` (`774583833149`).

### C1. Brute Force (`DET-BF-01`) — Website URL Attack
```powershell
python tests/cloud_security_tests/test_brute_force.py
# Or launch the interactive UI (paste any target URL):
python tests/threat_verifier_ui.py
```

### C2. Account Takeover (`DET-ATO-07`) — Stratus Red Team
```powershell
stratus warmup aws.initial-access.console-login-without-mfa
stratus detonate aws.initial-access.console-login-without-mfa
stratus cleanup aws.initial-access.console-login-without-mfa
```

### C3. IAM Privilege Escalation (`DET-PE-03`) — Stratus Red Team
```powershell
stratus warmup aws.persistence.iam-create-admin-user
stratus detonate aws.persistence.iam-create-admin-user
stratus cleanup aws.persistence.iam-create-admin-user
```
*(Or run `python tests/cloud_security_tests/test_privilege_escalation.py`)*

### C4. Suspicious API Activity (`DET-API-09`) — Stratus Red Team
```powershell
stratus warmup aws.credential-access.secretsmanager-batch-retrieve-secrets
stratus detonate aws.credential-access.secretsmanager-batch-retrieve-secrets
stratus cleanup aws.credential-access.secretsmanager-batch-retrieve-secrets
```

### C5. Cloud Misconfiguration — Stratus Red Team
```powershell
stratus warmup aws.exfiltration.ec2-security-group-open-port-22-ingress
stratus detonate aws.exfiltration.ec2-security-group-open-port-22-ingress
stratus cleanup aws.exfiltration.ec2-security-group-open-port-22-ingress
```

### C6. Data Exfiltration (`DET-EX-02`) — Stratus Red Team / Script
```powershell
stratus warmup aws.exfiltration.s3-backdoor-bucket-policy
stratus detonate aws.exfiltration.s3-backdoor-bucket-policy
stratus cleanup aws.exfiltration.s3-backdoor-bucket-policy
# Or CloudTrail S3 GetObject burst test:
python tests/cloud_security_tests/test_s3_exfiltration.py
```

### C7. Network Scanning (`DET-NS-04`) — Website URL / Cloud Recon
```powershell
python tests/cloud_security_tests/test_reconnaissance.py
```

### C8. DDoS / High-Volume Flood — Backend Test
```powershell
pytest backend/tests/test_all_16_detectors.py -k ddos
```

### C9. Cryptomining (`DET-CM-12`) — Verification Script (Zero AWS Cost)
```powershell
python tests/cloud_security_tests/test_cryptomining.py
```

### C10. Container / Kubernetes — Backend Test
```powershell
pytest backend/tests/test_all_16_detectors.py -k container
```

### C11. BOLA / SSRF — Backend Test
```powershell
pytest backend/tests/test_all_16_detectors.py -k bola_ssrf
```

### C12. Malware / Ransomware — Stratus Red Team (Temp Bucket Only)
```powershell
stratus warmup aws.impact.s3-ransomware-batch-deletion
stratus detonate aws.impact.s3-ransomware-batch-deletion
stratus cleanup aws.impact.s3-ransomware-batch-deletion
```

### C13. Database Attacks — Backend Test
```powershell
pytest backend/tests/test_all_16_detectors.py -k database
```
*(Or via Stratus on a sandbox with RDS enabled: `stratus warmup/detonate/cleanup aws.exfiltration.rds-share-snapshot`)*

### C14. Serverless Abuse — Stratus Red Team
```powershell
stratus warmup aws.persistence.lambda-backdoor-function
stratus detonate aws.persistence.lambda-backdoor-function
stratus cleanup aws.persistence.lambda-backdoor-function
```

### C15. Supply Chain — Stratus Red Team
```powershell
stratus warmup aws.persistence.lambda-layer-extension
stratus detonate aws.persistence.lambda-layer-extension
stratus cleanup aws.persistence.lambda-layer-extension
```

### C16. Defense Tampering (`DET-DT-08`) — Stratus Red Team / Script
```powershell
stratus warmup aws.defense-evasion.cloudtrail-stop
stratus detonate aws.defense-evasion.cloudtrail-stop
stratus cleanup aws.defense-evasion.cloudtrail-stop
# Or direct CloudTrail telemetry check:
python tests/cloud_security_tests/test_defense_tampering.py
```

---

## 7. Verify Detection in RAM Antivirus

1. Wait **~2–5 minutes** for AWS CloudTrail to publish the management events (CloudTrail typically has a short delivery delay), or click **Refresh** in RAM Antivirus **Overview / Alerts & Incidents**.
2. Confirm the live findings and correlated incidents appear with your sandbox account ID, caller ARN, and public IP.
3. Run a final cleanup check to ensure zero leftover resources in AWS:
   ```powershell
   stratus cleanup --all
   ```
