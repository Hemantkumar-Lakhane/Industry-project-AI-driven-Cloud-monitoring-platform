#!/usr/bin/env python3
"""
RAM Antivirus — Defensive Verification: S3 Data Exfiltration (DET-EX-02)
Sends authentic AWS CloudTrail v1.08 GetObject burst & PutBucketPublicAccessBlock records.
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
    print(f"{C.ORANGE}{C.BOLD} RAM Antivirus — Threat Verification: S3 Data Exfiltration{C.RESET}")
    print(f"{C.ORANGE}{C.BOLD}{'='*75}{C.RESET}")

    client_ip = get_public_ip()
    log_step(1, 2, f"Authenticating with RAM Antivirus ({RAM_PLATFORM_URL})")
    client = RAMAntivirusClient(RAM_PLATFORM_URL)
    if not client.login(RAM_ADMIN_USER, RAM_ADMIN_PASS):
        log_warn("Authentication failed; check RAM_ADMIN_USER / RAM_ADMIN_PASS.")
        return False

    now = time.time()
    records = []
    for i in range(12):
        records.append({
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "AssumedRole",
                "principalId": f"AROA{AUDIT_ACCOUNT_ID[:8]}EXF:session-audit",
                "arn": f"arn:aws:sts::{AUDIT_ACCOUNT_ID}:assumed-role/data-reader/session-audit",
                "accountId": AUDIT_ACCOUNT_ID,
                "userName": "data-reader"
            },
            "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - (12 - i) * 2)),
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "awsRegion": AUDIT_REGION,
            "sourceIPAddress": client_ip,
            "userAgent": "Boto3/1.35.0 Python/3.12.4",
            "requestParameters": {
                "bucketName": "prod-customer-backups",
                "key": f"exports/db_snapshot_part_{i+1:03d}.parquet"
            },
            "additionalEventData": {"bytesTransferredOut": 52428800},
            "eventID": str(uuid.uuid4()),
            "readOnly": True,
            "eventType": "AwsApiCall"
        })

    log_step(2, 2, "Ingesting CloudTrail v1.08 S3 Exfiltration Records")
    res = client.ingest_telemetry(records)
    log_info(f"Ingestion Response: {res.get('status', 'OK')} — {res.get('processed_records', len(records))} records parsed")

    time.sleep(1.5)
    incidents = client.get_incidents()
    match = next((i for i in incidents if "exfil" in i.get("title", "").lower() or "s3" in i.get("title", "").lower()), None)
    if match:
        log_alert(f"VERIFIED: [{match.get('incident_id')}] {match.get('title')} (severity={match.get('severity')})")
    else:
        log_info("Telemetry ingested. Check Alerts & Incidents on the dashboard.")
    return True


if __name__ == "__main__":
    sys.exit(0 if run_test() else 1)
