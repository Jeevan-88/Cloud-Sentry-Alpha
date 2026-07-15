import boto3
from moto import mock_aws
from src.engines.aws_engine import remediate_ebs_encryption, audit_ebs_encryption
import queue


@mock_aws
def test_remediate_ebs_encryption_enables_when_disabled():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    findings = queue.Queue()

    result = remediate_ebs_encryption(findings)

    assert result is True
    status = ec2.get_ebs_encryption_by_default()
    assert status["EbsEncryptionByDefault"] is True


@mock_aws
def test_audit_ebs_encryption_flags_when_disabled():
    findings = queue.Queue()

    audit_ebs_encryption(findings)

    results = list(findings.queue)
    assert len(results) == 1
    assert results[0]["check_id"] == "EBS_ENCRYPTION_DISABLED"


@mock_aws
def test_audit_ebs_encryption_no_finding_when_enabled():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    ec2.enable_ebs_encryption_by_default()
    findings = queue.Queue()

    audit_ebs_encryption(findings)

    results = list(findings.queue)
    assert len(results) == 0