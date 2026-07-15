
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

## 3. Module-Level Boto3 Clients Break Test Mocking
**Files:** `src/engines/aws_engine.py` (and similar in gcp/azure engines)
**Issue:** Boto3 clients are created at module import time (top of file), which
means moto's @mock_aws decorator can't properly mock them since they're
instantiated before the decorator activates. Confirmed by writing
test_audit_ebs_encryption_flags_when_disabled — it only passes if the client
is created inside the function.
**Planned fix:** Refactor all top-level client creation into function-level
(or a lazy-loaded client factory) so all future tests can properly mock AWS
calls. Scope: all ~15 clients across aws_engine.py.