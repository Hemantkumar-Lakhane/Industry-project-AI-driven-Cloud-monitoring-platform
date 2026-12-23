# RAM Antivirus — Cloud Security Verification & Test Tools

This directory contains the standalone verification UI, interactive CLI console, and automated cloud security test scripts.

## Tools

| File / Folder | Purpose |
| :--- | :--- |
| `threat_verifier_ui.py` | Standalone web UI (`http://localhost:8090`) to trigger CloudTrail & HTTP verification scenarios and Stratus Red Team tests |
| `threat_verification_console.py` | Interactive CLI console for simulating and verifying cloud threat vectors |
| `verify_cloud_detection.py` | Core detector verification and telemetry audit engine (reads configuration from `.env`) |
| `cloud_security_tests/` | Individual attack-vector test scripts (`test_brute_force.py`, `test_privilege_escalation.py`, etc.) — see [`cloud_security_tests/README.md`](cloud_security_tests/README.md) |

## Quick Start

1. **Web Verification UI (`http://localhost:8090`):**
   ```bash
   cd tests
   python threat_verifier_ui.py
   ```

2. **Interactive CLI Console:**
   ```bash
   cd tests
   python threat_verification_console.py
   ```

3. **Full Cloud Security Test Suite:**
   ```bash
   cd tests/cloud_security_tests
   python run_all_security_tests.py
   ```

> **Configuration:** All target URLs and audit account settings are loaded from `.env` (or `RAM_PLATFORM_URL` environment variable).
