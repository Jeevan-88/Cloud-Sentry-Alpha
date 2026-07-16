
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
test_audit_ebs_encryption_flags_when_disabled - it only passes if the client
is created inside the function.
**Planned fix:** Refactor all top-level client creation into function-level
(or a lazy-loaded client factory) so all future tests can properly mock AWS
calls. Scope: all ~15 clients across aws_engine.py.

## 4. Auto-Heal Coverage Is Limited to 3 Checks
**Issue:** --auto-heal only has remediation logic for security groups, S3
public access, and EBS encryption. Checks like IAM_NO_PASSWORD_POLICY and
ACCOUNT_NO_SECURITY_CONTACT are detection-only; typing 'yes' at the
--auto-heal prompt will not fix them.
**Planned fix:** Add remediation functions using iam.update_account_password_policy
and account.put_alternate_contact, following the same dry-run-gated pattern.

## 5. Access-Denied Checks Are Silently Excluded From the Score
**Issue:** When a check fails due to insufficient IAM permissions (AccessDenied),
it is logged as an error but not counted as a finding, making the security
score appear better than it should. Confirmed by testing with a low-privilege
IAM user, where most checks failed with AccessDenied but the score stayed
high (92/100).
**Planned fix:** Add a distinct "COULD_NOT_VERIFY" category, separate from
"pass" and "fail", surface it clearly in the report, and adjust the score
calculation to exclude unverifiable checks from the denominator rather than
silently treating them as passing.