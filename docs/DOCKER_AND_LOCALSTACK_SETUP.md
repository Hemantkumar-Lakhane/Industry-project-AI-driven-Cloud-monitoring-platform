# Docker & LocalStack AWS Setup Guide

This document provides instructions to run **Docker** and **LocalStack AWS emulation** with the RAM Antivirus Cloud Security Platform.

---

## 1. Is Docker Required?

> **No, Docker is optional.**

The platform supports a dual-mode architecture:
* **LocalStack Emulation Mode (Docker running):**  
  The backend connects to LocalStack on `http://localhost:4566` using `boto3` to audit emulated AWS S3 buckets and IAM roles.
* **Cloud Policy Audit Engine (Docker stopped or cloud deployment):**  
  The backend falls back to the built-in Cloud Policy Audit Engine (`mode: "cloud_policy_engine"`). CSPM posture checks, CIEM identity audits, compliance mapping (ISO 27001 / SOC 2 / GDPR), and unified risk scoring operate without LocalStack.

---

## 2. Setup Steps

To run local AWS emulation:

### Step 1: Start Docker Desktop
Ensure **Docker Desktop** is running:
* Launch **Docker Desktop** from the Start Menu.
* Wait until the status indicator shows `Engine running`.

### Step 2: Start LocalStack Container
Open **PowerShell** or **Command Prompt** and run:

```cmd
docker run -d --name localstack -p 4566:4566 -e SERVICES=s3,iam localstack/localstack
```

* `-d`: Runs the container in the background (detached).
* `--name localstack`: Assigns a container name.
* `-p 4566:4566`: Binds LocalStack's AWS gateway to port `4566`.
* `-e SERVICES=s3,iam`: Enables S3 and IAM services.

### Step 3: Seed Sample Cloud Assets
Run:
```cmd
python backend/seed_localstack.py
```

This script creates:
1. `s3://aegiscloud-compliant-storage`: Encrypted, private storage bucket.
2. `s3://aegiscloud-public-exfil-bucket`: Publicly accessible S3 bucket (triggers CSPM detection).
3. IAM User `cloud-dev-user`: Least-privilege developer user.
4. IAM User `compromised-admin`: Wildcard `*` administrator policy without MFA (triggers CIEM detection).

---

## 3. Verifying the Connection

Open the dashboard at `http://localhost:5173/` or query the backend health endpoint:

```cmd
curl http://localhost:8000/api/status
```

Response when LocalStack is running:
```json
{
  "status": "success",
  "data": {
    "wazuh": {
      "available": true,
      "mode": "real",
      "message": "Reading from .../data/alerts.json"
    },
    "localstack": {
      "available": true,
      "endpoint": "http://localhost:4566",
      "mode": "cloud_connector",
      "message": "Connected to LocalStack AWS at http://localhost:4566"
    },
    "database": "connected"
  }
}
```

---

## 4. Docker Management Commands

| Action | Command |
| :--- | :--- |
| **Check LocalStack logs** | `docker logs -f localstack` |
| **Stop LocalStack** | `docker stop localstack` |
| **Restart LocalStack** | `docker start localstack` |
| **Remove Container** | `docker rm -f localstack` |
| **Check Port 4566** | `curl http://localhost:4566/_localstack/health` |

---

## 5. Cloud Deployment (Render / AWS / GCP)

On cloud hosts like **Render** where Docker-in-Docker is unavailable on standard tiers, the platform uses its built-in Cloud Policy Audit Engine. No Docker daemon is required.

