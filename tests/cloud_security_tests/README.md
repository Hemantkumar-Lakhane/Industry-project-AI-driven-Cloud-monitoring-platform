# RAM Antivirus — Cloud Security Test Suite

This suite provides automated defensive verification scripts to test real-time threat detection, ML anomaly scoring, and incident correlation across connected AWS environments and workloads.

## Configuration

All target endpoints, audit account IDs, and credentials are loaded from the project root `.env` file (see `.env.example` at the repository root).

## Available Test Scripts

| Script | MITRE ATT&CK Tactic | Description |
| :--- | :--- | :--- |
| `test_brute_force.py` | T1110.001 (Credential Access) | Dispatches failed authentication requests against the target login API and verifies correlation into a High-severity brute-force incident. |
| `test_reconnaissance.py` | T1046 (Network Service Scanning) | Executes rapid reconnaissance and resource enumeration API calls (`DescribeSecurityGroups`, `DescribeInstances`, `ListBuckets`) and verifies detection. |
| `test_privilege_escalation.py` | T1078.004 / T1098 (Privilege Escalation) | Generates unauthorized `iam:AttachUserPolicy` (`AdministratorAccess`) and `iam:CreateAccessKey` events and verifies Critical incident correlation. |
| `test_defense_tampering.py` | T1562 (Impair Defenses) | Simulates CloudTrail / logging tampering events (`StopLogging`, `DeleteTrail`) and verifies defense-tampering detection. |
| `test_s3_exfiltration.py` | T1530 / T1537 (Exfiltration) | Simulates anomalous S3 bucket policy / data exfiltration telemetry and verifies detection. |
| `test_cryptomining.py` | T1496 (Resource Hijacking) | Simulates unauthorized compute / cryptomining activity telemetry and verifies detection. |
| `run_all_security_tests.py` | Full Suite | Runs all attack scenarios sequentially and prints a verification summary. |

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
python test_defense_tampering.py
python test_s3_exfiltration.py
python test_cryptomining.py
```
