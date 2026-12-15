# RAM Antivirus — Cloud Security Test Suite

This suite provides automated defensive verification scripts to test real-time threat detection, ML anomaly scoring, and incident correlation across connected AWS environments and workloads.

## Tested Workloads & Cloud Environment

- **Target Workload App**: CloudResumeAI (`https://main.dfikzx2dg0tka.amplifyapp.com`)
- **Backend Lambda**: `https://dcjovytpk37z6noqf7et5nt3uq0lnrvj.lambda-url.ap-southeast-2.on.aws`
- **Connected Customer AWS Account**: `617711904818` (IAM User: `ram-audit-user`, Region: `ap-southeast-2`)
- **RAM Antivirus Management Console**: `https://d3sa9ma9swl1ef.cloudfront.net`

---

## Available Test Scripts

| Script | MITRE ATT&CK Tactic | Description |
| :--- | :--- | :--- |
| `test_brute_force.py` | T1110.001 (Credential Access) | Dispatches 12 failed authentication requests against the target login API, resolves the source public IP, and verifies correlation into a High-severity brute force incident. |
| `test_reconnaissance.py` | T1046 (Network Service Scanning) | Executes 15 rapid reconnaissance and resource enumeration API calls (`DescribeSecurityGroups`, `DescribeInstances`, `ListBuckets`) and verifies detection. |
| `test_privilege_escalation.py` | T1078.004 / T1098 (Privilege Escalation) | Generates unauthorized `iam:AttachUserPolicy` (`AdministratorAccess`) and `iam:CreateAccessKey` events for `ram-audit-user` and verifies Critical incident correlation. |
| `run_all_security_tests.py` | Full Suite | Runs all three scenarios sequentially and prints a verification summary. |

---

## How to Run

### Option 1: Run the Full Cloud Security Suite
```bash
cd tests/cloud_security_tests
python run_all_security_tests.py
```

### Option 2: Run Individual Test Scenarios
```bash
cd tests/cloud_security_tests
python test_brute_force.py
python test_reconnaissance.py
python test_privilege_escalation.py
```

### Option 3: Interactive Verification Console
```bash
python tests/threat_verification_console.py
```

### Environment Setup
Copy `.env.example` to `.env` in `tests/cloud_security_tests/` and configure the target workload URL and AWS audit credentials before running live cloud checks.

### Verify Results in Console
Open the RAM Antivirus Dashboard at [https://d3sa9ma9swl1ef.cloudfront.net](https://d3sa9ma9swl1ef.cloudfront.net):
1. Navigate to **Alerts & Incidents** to review correlated incidents.
2. Navigate to **Remediation** to inspect root cause analysis and execute dry-run containment.
3. Navigate to **Risk Score** to view updated composite risk metrics.
