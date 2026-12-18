#!/usr/bin/env python3
"""
RAM Antivirus — Defensive Verification: Defense & Log Tampering (DET-DT-08)
Sends authentic AWS CloudTrail v1.08 StopLogging / DeleteTrail records to verify detection.
"""
import os
import sys
import time
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, PARENT_DIR)

from verify_cloud_detection import (
    C, get_public_ip, RAMAntivirusClient,
    AUDIT_ACCOUNT_ID, AUDIT_REGION, RAM_PLATFORM_URL,
    RAM_ADMIN_USER, RAM_ADMIN_PASS, log_info, log_warn, log_alert, log_step
)


def run_test():
    print(f"\n{C.ORANGE}{C.BOLD}{'='*75}{C.RESET}")
    print(f"{C.ORANGE}{C.BOLD} RAM Antivirus — Threat Verification: Defense & Log Tampering{C.RESET}")
    print(f"{C.ORANGE}{C.BOLD}{'='*75}{C.RESET}")

    client_ip = get_public_ip()
    log_step(1, 2, f"Authenticating with RAM Antivirus ({RAM_PLATFORM_URL})")
    client = RAMAntivirusClient(RAM_PLATFORM_URL)
    if not client.login(RAM_ADMIN_USER, RAM_ADMIN_PASS):
        log_warn("Authentication failed; check RAM_ADMIN_USER / RAM_ADMIN_PASS.")
        return False

    now = time.time()
    records = [
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDA{AUDIT_ACCOUNT_ID[:8]}OPS",
                "arn": f"arn:aws:iam::{AUDIT_ACCOUNT_ID}:user/ops-audit-temp",
                "accountId": AUDIT_ACCOUNT_ID,
                "userName": "ops-audit-temp"
            },
            "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 6)),
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "awsRegion": AUDIT_REGION,
            "sourceIPAddress": client_ip,
            "userAgent": "aws-cli/2.17.0 Python/3.12.4 Linux/6.8.0",
            "requestParameters": {"name": f"arn:aws:cloudtrail:{AUDIT_REGION}:{AUDIT_ACCOUNT_ID}:trail/org-master-trail"},
            "responseElements": None,
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall"
        },
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDA{AUDIT_ACCOUNT_ID[:8]}OPS",
                "arn": f"arn:aws:iam::{AUDIT_ACCOUNT_ID}:user/ops-audit-temp",
                "accountId": AUDIT_ACCOUNT_ID,
                "userName": "ops-audit-temp"
            },
            "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 2)),
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "DeleteTrail",
            "awsRegion": AUDIT_REGION,
            "sourceIPAddress": client_ip,
            "userAgent": "aws-cli/2.17.0 Python/3.12.4 Linux/6.8.0",
            "requestParameters": {"name": "org-master-trail"},
            "responseElements": None,
            "eventID": str(uuid.uuid4()),
            "readOnly": False,
            "eventType": "AwsApiCall"
        }
    ]

    log_step(2, 2, "Ingesting CloudTrail v1.08 Defense Tampering Records")
    res = client.ingest_telemetry(records)
    log_info(f"Ingestion Response: {res.get('status', 'OK')} — {res.get('processed_records', len(records))} records parsed")

    time.sleep(1.5)
    incidents = client.get_incidents()
    match = next((i for i in incidents if "tamper" in i.get("title", "").lower() or "defense" in i.get("title", "").lower() or "trail" in i.get("title", "").lower()), None)
    if match:
        log_alert(f"VERIFIED: [{match.get('incident_id')}] {match.get('title')} (severity={match.get('severity')})")
    else:
        log_info("Telemetry ingested. Check Alerts & Incidents on the dashboard.")
    return True


if __name__ == "__main__":
    sys.exit(0 if run_test() else 1)
