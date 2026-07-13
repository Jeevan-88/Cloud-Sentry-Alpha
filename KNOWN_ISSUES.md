
# Known Issues

This file tracks known bugs that are documented but not yet fixed. They are scheduled for later phases of the production roadmap.

## 1. EBS Encryption Remediation Fails
**File:** `src/engines/aws_engine.py`
**Error:** `'EC2' object has no attribute 'modify_ebs_default_encryption'`
**Cause:** Incorrect boto3 method name used for enabling EBS default encryption.
**Planned fix:** Phase 3/4 (findings schema + remediation cleanup)

## 2. AWS Config Audit Fails
**File:** `src/engines/aws_engine.py`
**Error:** `Config Audit Failed: 'ConfigurationRecorderStatus'`
**Cause:** Likely incorrect key used when parsing the AWS Config API response.
**Planned fix:** Phase 3/4 (findings schema + remediation cleanup)