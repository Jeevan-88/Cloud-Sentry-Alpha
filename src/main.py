import logging
import os
import queue
from concurrent.futures import ThreadPoolExecutor
from src.handlers.remediator import heal_ebs_encryption, heal_iam_password_policy, heal_access_analyzer
from src.reporter import print_console_report, generate_markdown_report,generate_json_report;

from src.engines.aws_engine import (
    audit_security_groups, 
    audit_s3_buckets, 
    audit_rds_databases, 
    audit_iam_keys,
    audit_cloudtrail,
    audit_vpc_flow_logs,
    audit_guardduty,
    audit_s3_encryption,
    audit_waf_logging,
    audit_config_recorder,
    audit_inspector_coverage,
    audit_ebs_encryption,
    audit_aws_health,
    audit_secrets_rotation,
    audit_lambda_permissions,
    audit_iam_password_policy,
    audit_kms_rotation,
    audit_access_analyzer,
    audit_security_contact,
    audit_route53_lock,
    audit_guardduty_export,
    remediate_ebs_encryption
)

from src.engines.gcp_engine import (
    audit_gcp_storage,
    audit_gcp_sql_public
)
from src.engines.azure_engine import (
    audit_azure_sql_firewall,
    audit_azure_nsg,
    audit_azure_storage
)

logging.basicConfig(
    level=logging.INFO, 
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def run_sentinel(provider="all", dry_run_override=None, output="console"):
    logger.info("Cloud-Sentry-Alpha: Initializing Master Multi-Service Audit...")
    findings_queue = queue.Queue()

    aws_tasks = [
        audit_security_groups, audit_s3_buckets, audit_rds_databases,
        audit_iam_keys, audit_cloudtrail, audit_vpc_flow_logs,
        audit_guardduty, audit_s3_encryption, audit_waf_logging,
        audit_config_recorder, audit_inspector_coverage,
        audit_ebs_encryption, audit_aws_health, audit_secrets_rotation,
        audit_lambda_permissions, audit_iam_password_policy,
        audit_kms_rotation, audit_access_analyzer,
        audit_security_contact, audit_route53_lock, audit_guardduty_export,
        remediate_ebs_encryption,
    ]
    gcp_tasks = [audit_gcp_storage, audit_gcp_sql_public]
    azure_tasks = [audit_azure_storage, audit_azure_sql_firewall, audit_azure_nsg]

    if provider == "aws":
        audit_tasks = aws_tasks
    elif provider == "gcp":
        audit_tasks = gcp_tasks
    elif provider == "azure":
        audit_tasks = azure_tasks
    else:
        audit_tasks = aws_tasks + gcp_tasks + azure_tasks

    # allow CLI to override the dry-run functions specifically
    if dry_run_override is not None:
        import functools
        wrapped_tasks = []
        for task in audit_tasks:
            if task.__name__ in ("audit_security_groups", "audit_s3_buckets"):
                wrapped_tasks.append(functools.partial(task, dry_run=dry_run_override))
            else:
                wrapped_tasks.append(task)
        audit_tasks = wrapped_tasks

    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(task, findings_queue) for task in audit_tasks]
        for f in futures:
            try:
                f.result()
            except Exception as e:
                logger.error(f"A task crashed: {e}")

    master_findings = list(findings_queue.queue)
    security_score = max(0, 100 - (len(master_findings) * 4))

    logger.info(f"FINAL SECURITY SCORE: {security_score}/100")

    if output == "console":
        print_console_report(master_findings)
        report_path = generate_markdown_report(master_findings)
        logger.info(f"Detailed report saved to: {report_path}")
    elif output == "json":
        report_path = generate_json_report(master_findings)
        logger.info(f"JSON report saved to: {report_path}")
    elif output == "markdown":
        report_path = generate_markdown_report(master_findings)
        logger.info(f"Markdown report saved to: {report_path}")

    return security_score, master_findings

    # 2. Execute in Parallel 
    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(task, findings_queue) for task in audit_tasks]
        for f in futures:
            try:
                f.result()
            except Exception as e:
                logger.error(f"A task crashed: {e}")
            
    master_findings = list(findings_queue.queue)
    # 3. Security Scoring Logic 
    issues_found = len(master_findings)
    
    security_score = max(0, 100 - (len(master_findings) * 4))
    
    logger.info("------------------------------------------")
    logger.info(f"📊 FINAL SECURITY SCORE: {security_score}/100")
    logger.info("------------------------------------------")

    if master_findings:
        logger.info(f"Audit Complete. Found {issues_found} total issues.")
        print_console_report(master_findings)
        report_path = generate_markdown_report(master_findings)
        logger.info(f"Detailed report saved to: {report_path}")
    else:
        logger.info("Audit Complete. No high-risk vulnerabilities detected.")
        
if __name__ == "__main__":
    run_sentinel()