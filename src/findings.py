"""
Central knowledge base for all Cloud-Sentry-Alpha security checks.
Each entry maps a check ID to its severity, plain-English explanation,
and step-by-step remediation instructions.
"""

SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"

CHECKS = {

    
    # AWS CHECKS
    

    "EC2_PUBLIC_SG": {
        "title": "EC2 Security Group Allows Public Access",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "This security group allows traffic from any IP address on the "
            "internet (0.0.0.0/0) on a port that is not standard web traffic "
            "(80/443). Anyone in the world can attempt to connect directly "
            "to this resource."
        ),
        "how_to_fix": [
            "Open the EC2 console and go to Security Groups.",
            "Select the flagged security group.",
            "Edit the inbound rules.",
            "Change the source from 0.0.0.0/0 to a specific IP range, such "
            "as your office network or VPN CIDR.",
            "Save the rule.",
        ],
    },

    "S3_PUBLIC_ACCESS_BLOCK_MISSING": {
        "title": "S3 Bucket Missing Public Access Block",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "Without a Public Access Block, a future bucket policy or ACL "
            "misconfiguration could expose the bucket's contents to the "
            "internet, even if it is private today."
        ),
        "how_to_fix": [
            "Open the S3 console and select the bucket.",
            "Go to the Permissions tab.",
            "Under 'Block public access', click Edit.",
            "Enable all four options.",
            "Save changes.",
        ],
    },

    "S3_NOT_ENCRYPTED": {
        "title": "S3 Bucket Not Encrypted At Rest",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Data stored in this bucket is not encrypted at rest. If the "
            "underlying storage were ever compromised, the data would be "
            "readable in plain form."
        ),
        "how_to_fix": [
            "Open the S3 console and select the bucket.",
            "Go to the Properties tab.",
            "Find 'Default encryption' and click Edit.",
            "Enable SSE-S3 or SSE-KMS encryption.",
            "Save changes.",
        ],
    },

    "RDS_PUBLICLY_ACCESSIBLE": {
        "title": "RDS Database Is Publicly Accessible",
        "severity": SEVERITY_CRITICAL,
        "why_it_matters": (
            "This database can be reached directly from the internet. "
            "Databases should sit in a private network and only be "
            "reachable from your application servers."
        ),
        "how_to_fix": [
            "Open the RDS console and select the database instance.",
            "Click Modify.",
            "Set 'Public accessibility' to No.",
            "Apply the change (this may require a brief restart).",
        ],
    },

    "IAM_STALE_ACCESS_KEY": {
        "title": "IAM Access Key Older Than 90 Days",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Long-lived access keys increase the risk that a leaked or "
            "stolen credential remains usable for a long time before "
            "anyone notices."
        ),
        "how_to_fix": [
            "Open the IAM console and select the affected user.",
            "Go to the Security credentials tab.",
            "Create a new access key and update it wherever the old one "
            "was used.",
            "Deactivate the old key, confirm nothing breaks, then delete it.",
        ],
    },

    "CLOUDTRAIL_NO_TRAILS": {
        "title": "No CloudTrail Trails Found",
        "severity": SEVERITY_CRITICAL,
        "why_it_matters": (
            "Without CloudTrail, there is no record of who did what in "
            "your AWS account. If something goes wrong, you will have no "
            "way to investigate it."
        ),
        "how_to_fix": [
            "Open the CloudTrail console.",
            "Click 'Create trail'.",
            "Apply it to all regions.",
            "Send logs to a dedicated, access-restricted S3 bucket.",
            "Enable log file validation.",
        ],
    },

    "CLOUDTRAIL_NOT_LOGGING": {
        "title": "CloudTrail Trail Exists But Is Not Logging",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "A trail exists but has been turned off, which means recent "
            "account activity is not being recorded."
        ),
        "how_to_fix": [
            "Open the CloudTrail console and select the trail.",
            "Click 'Start logging'.",
            "Confirm new events start appearing within a few minutes.",
        ],
    },

    "VPC_NO_FLOW_LOGS": {
        "title": "VPC Has No Flow Logs Enabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Flow logs record network traffic in and out of your VPC. "
            "Without them, you cannot see unusual or malicious network "
            "activity after the fact."
        ),
        "how_to_fix": [
            "Open the VPC console and select the flagged VPC.",
            "Go to the Flow Logs tab.",
            "Click 'Create flow log'.",
            "Send the logs to CloudWatch Logs or an S3 bucket.",
        ],
    },

    "GUARDDUTY_DISABLED": {
        "title": "GuardDuty Threat Detection Is Disabled",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "GuardDuty is AWS's automated threat detection service. "
            "Without it, malicious activity such as compromised "
            "credentials or crypto-mining may go unnoticed."
        ),
        "how_to_fix": [
            "Open the GuardDuty console.",
            "Click 'Enable GuardDuty'.",
            "No further configuration is required to get baseline "
            "protection.",
        ],
    },

    "WAF_NO_WEB_ACLS": {
        "title": "No WAF Web ACLs Found",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "Without a Web Application Firewall, public-facing "
            "applications are exposed to common attacks such as SQL "
            "injection and cross-site scripting."
        ),
        "how_to_fix": [
            "Open the WAF console.",
            "Create a Web ACL for your load balancer or API Gateway.",
            "Attach the AWS Managed Rules baseline rule group.",
            "Associate the Web ACL with your resource.",
        ],
    },

    "WAF_LOGGING_DISABLED": {
        "title": "WAF Web ACL Has No Logging Enabled",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "A firewall exists but its activity is not being logged, "
            "which makes it hard to see what it is blocking or allowing."
        ),
        "how_to_fix": [
            "Open the WAF console and select the Web ACL.",
            "Go to the Logging tab.",
            "Enable logging and choose a destination (Kinesis Firehose or "
            "CloudWatch Logs).",
        ],
    },

    "CONFIG_RECORDER_MISSING": {
        "title": "AWS Config Recorder Not Found or Not Recording",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "AWS Config tracks configuration changes to your resources "
            "over time. Without it, you cannot easily audit historical "
            "changes or detect drift from a secure baseline."
        ),
        "how_to_fix": [
            "Open the AWS Config console.",
            "Set up a configuration recorder if none exists.",
            "Make sure it is recording all resource types.",
            "Point it at an S3 bucket for delivery.",
        ],
    },

    "INSPECTOR_DISABLED": {
        "title": "Inspector Vulnerability Scanning Is Disabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Inspector scans EC2 instances, containers, and Lambda "
            "functions for known software vulnerabilities. Without it, "
            "outdated or vulnerable packages may go undetected."
        ),
        "how_to_fix": [
            "Open the Inspector console.",
            "Click 'Enable Inspector'.",
            "Select the resource types you want scanned (EC2, ECR, "
            "Lambda).",
        ],
    },

    "EBS_ENCRYPTION_DISABLED": {
        "title": "EBS Encryption By Default Is Disabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "New EBS volumes created in this region will not be "
            "encrypted automatically, risking plaintext data at rest."
        ),
        "how_to_fix": [
            "Open the EC2 console.",
            "Go to Settings (in the left sidebar under EC2 Dashboard).",
            "Under 'EBS encryption', click Manage.",
            "Enable 'Always encrypt new EBS volumes'.",
        ],
    },

    "SECRETS_ROTATION_DISABLED": {
        "title": "Secrets Manager Secret Has Rotation Disabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Secrets that never rotate remain valid indefinitely if "
            "leaked. Rotation limits how long a leaked secret stays "
            "useful to an attacker."
        ),
        "how_to_fix": [
            "Open the Secrets Manager console and select the secret.",
            "Go to the Rotation configuration section.",
            "Click 'Edit rotation'.",
            "Enable automatic rotation and choose a rotation Lambda "
            "function (AWS provides templates for RDS, Redshift, and "
            "DocumentDB).",
        ],
    },

    "IAM_NO_PASSWORD_POLICY": {
        "title": "No Account Password Policy Defined",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Without a password policy, IAM users can set weak, short, "
            "or reused passwords, making accounts easier to compromise."
        ),
        "how_to_fix": [
            "Open the IAM console.",
            "Go to Account settings.",
            "Set a minimum password length of at least 14 characters.",
            "Require uppercase, lowercase, numbers, and symbols.",
            "Enable password expiration and reuse prevention.",
        ],
    },

    "LAMBDA_PUBLIC_PERMISSIONS": {
        "title": "Lambda Function Has Public Invoke Permissions",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "This function's resource policy allows anyone on the "
            "internet to invoke it directly, which could lead to abuse, "
            "unexpected costs, or unauthorized data access."
        ),
        "how_to_fix": [
            "Open the Lambda console and select the function.",
            "Go to the Permissions tab.",
            "Review the resource-based policy statements.",
            "Remove any statement with Principal set to '*' unless it is "
            "intentionally public (e.g. behind API Gateway with its own "
            "auth).",
        ],
    },

    "KMS_ROTATION_DISABLED": {
        "title": "KMS Customer Key Has Rotation Disabled",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "Without automatic rotation, the same key material is used "
            "indefinitely, which is weaker practice than periodically "
            "rotating cryptographic material."
        ),
        "how_to_fix": [
            "Open the KMS console and select the customer managed key.",
            "Go to the Key rotation tab.",
            "Enable automatic key rotation.",
        ],
    },

    "IAM_ACCESS_ANALYZER_DISABLED": {
        "title": "IAM Access Analyzer Is Disabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Access Analyzer automatically detects resources (like S3 "
            "buckets or IAM roles) that are shared with entities outside "
            "your account. Without it, unintended external access can go "
            "unnoticed."
        ),
        "how_to_fix": [
            "Open the IAM console.",
            "Go to Access Analyzer.",
            "Click 'Create analyzer' and choose your account or "
            "organization as the zone of trust.",
        ],
    },

    "ACCOUNT_NO_SECURITY_CONTACT": {
        "title": "No Security Alternate Contact Defined",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "AWS uses this contact to reach you about security issues "
            "affecting your account. Without it, urgent notices may not "
            "reach the right person."
        ),
        "how_to_fix": [
            "Open the AWS Billing/Account console.",
            "Go to Alternate Contacts.",
            "Add a Security contact with a monitored email and phone "
            "number.",
        ],
    },

    "ROUTE53_DOMAIN_NOT_LOCKED": {
        "title": "Route 53 Domain Transfer Lock Disabled",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Without a transfer lock, your domain could be transferred "
            "to another registrar without your explicit action, "
            "potentially handing control of your domain to someone else."
        ),
        "how_to_fix": [
            "Open the Route 53 console and select the domain.",
            "Enable 'Transfer lock'.",
        ],
    },

    "GUARDDUTY_EXPORT_MISSING": {
        "title": "GuardDuty Findings Not Exported",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "GuardDuty findings are only kept for a limited time in the "
            "console. Without an export destination, you lose long-term "
            "history useful for audits and investigations."
        ),
        "how_to_fix": [
            "Open the GuardDuty console.",
            "Go to Settings, then Findings export options.",
            "Configure an S3 bucket as the export destination.",
        ],
    },

    "EBS_REMEDIATION_FAILED": {
        "title": "Automatic EBS Encryption Remediation Failed",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "Cloud-Sentry attempted to automatically enable EBS "
            "encryption by default but the underlying API call failed. "
            "This is a tool-level issue, not a finding about your "
            "account's security posture."
        ),
        "how_to_fix": [
            "Enable EBS encryption by default manually via the EC2 "
            "console settings, or check the tool's logs for the specific "
            "API error and report it as a bug.",
        ],
    },

    # GCP CHECKS
 

    "GCP_STORAGE_PUBLIC_ACCESS": {
        "title": "GCP Storage Bucket Allows Public Access",
        "severity": SEVERITY_CRITICAL,
        "why_it_matters": (
            "This Cloud Storage bucket grants access to 'allUsers' or "
            "'allAuthenticatedUsers', meaning anyone on the internet (or "
            "anyone with a Google account) can access its contents."
        ),
        "how_to_fix": [
            "Open the Cloud Storage console and select the bucket.",
            "Go to the Permissions tab.",
            "Remove any IAM binding that grants access to 'allUsers' or "
            "'allAuthenticatedUsers'.",
            "Enable 'Prevent public access' at the bucket level.",
        ],
    },

    "GCP_SQL_PUBLIC_IP": {
        "title": "GCP Cloud SQL Instance Has a Public IP",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "This database instance is reachable over the public "
            "internet rather than only from within your private network, "
            "increasing its exposure to attack."
        ),
        "how_to_fix": [
            "Open the Cloud SQL console and select the instance.",
            "Go to Connections.",
            "Disable the public IP, or at minimum restrict authorized "
            "networks to known, trusted IP ranges.",
            "Prefer connecting via a private IP and VPC peering or the "
            "Cloud SQL Auth Proxy.",
        ],
    },

    "GCP_SQL_NO_SSL_REQUIRED": {
        "title": "GCP Cloud SQL Instance Does Not Require SSL",
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": (
            "Without enforced SSL, connections to this database could be "
            "intercepted or read in transit."
        ),
        "how_to_fix": [
            "Open the Cloud SQL console and select the instance.",
            "Go to Connections, then the Security section.",
            "Enable 'Require SSL/TLS' for all connections.",
        ],
    },

    "GCP_IAM_OVERLY_PERMISSIVE": {
        "title": "GCP IAM Binding Grants Overly Broad Access",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "A primitive role such as Owner or Editor has been granted "
            "at the project level, giving very broad permissions beyond "
            "what is likely needed."
        ),
        "how_to_fix": [
            "Open the IAM console for the project.",
            "Review members with Owner or Editor roles.",
            "Replace primitive roles with specific predefined or custom "
            "roles that match the actual required permissions.",
        ],
    },


    # AZURE CHECKS
  

    "AZURE_STORAGE_PUBLIC_ACCESS": {
        "title": "Azure Storage Account Allows Public Blob Access",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "This storage account permits anonymous public read access "
            "to blob data, meaning containers or blobs could be readable "
            "by anyone with the URL."
        ),
        "how_to_fix": [
            "Open the Azure Portal and select the storage account.",
            "Go to Configuration.",
            "Set 'Allow Blob public access' to Disabled.",
            "Review individual containers to confirm none are set to "
            "public access level.",
        ],
    },

    "AZURE_SQL_FIREWALL_OPEN": {
        "title": "Azure SQL Server Firewall Allows All IPs",
        "severity": SEVERITY_CRITICAL,
        "why_it_matters": (
            "A firewall rule with a range covering 0.0.0.0 to "
            "255.255.255.255 (or 'Allow Azure services' combined with no "
            "restriction) allows connections from any IP address on the "
            "internet."
        ),
        "how_to_fix": [
            "Open the Azure Portal and select the SQL server.",
            "Go to Networking.",
            "Remove any firewall rule spanning the full IP range.",
            "Add specific rules for only the IP ranges that need access.",
        ],
    },

    "AZURE_NSG_OPEN_INBOUND": {
        "title": "Azure Network Security Group Allows Broad Inbound Access",
        "severity": SEVERITY_HIGH,
        "why_it_matters": (
            "This NSG has an inbound rule allowing traffic from 'Any' "
            "source on a sensitive port (such as SSH/3389 or a database "
            "port), exposing the resource to internet-wide scanning and "
            "attack attempts."
        ),
        "how_to_fix": [
            "Open the Azure Portal and select the Network Security "
            "Group.",
            "Go to Inbound security rules.",
            "Edit the overly broad rule.",
            "Restrict the source to specific IP ranges, or use Azure "
            "Bastion for management access instead of exposing "
            "SSH/RDP directly.",
        ],
    },

    "AZURE_STORAGE_NO_ENCRYPTION": {
        "title": "Azure Storage Account Encryption Not Verified",
        "severity": SEVERITY_LOW,
        "why_it_matters": (
            "Storage encryption at rest could not be confirmed as "
            "enabled for this account. While Azure encrypts data by "
            "default in most cases, explicit verification is good "
            "practice, especially with customer-managed keys."
        ),
        "how_to_fix": [
            "Open the Azure Portal and select the storage account.",
            "Go to Encryption.",
            "Confirm encryption is enabled, and consider switching to "
            "customer-managed keys (CMK) for additional control.",
        ],
    },
}


def get_check_info(check_id: str) -> dict:
    """Returns metadata for a check, or a safe default if the ID is unknown."""
    return CHECKS.get(check_id, {
        "title": check_id,
        "severity": SEVERITY_MEDIUM,
        "why_it_matters": "No detailed explanation available for this check yet.",
        "how_to_fix": [
            "Refer to your cloud provider's documentation for this service."
        ],
    })