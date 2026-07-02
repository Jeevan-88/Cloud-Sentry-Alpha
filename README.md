<p align="center">
  <img src="docs/assets/CloudSentry.png" alt="Cloud-Sentry-Alpha" width="500">
</p>

<h1 align="center">Cloud-Sentry-Alpha</h1>

<p align="center">
<b>Python-based Cloud Security Posture Management (CSPM)</b>
</p>
Cloud-Sentry-Alpha is a Python-based Cloud Security Posture Management (CSPM) tool that audits AWS, Microsoft Azure, and Google Cloud environments for common security misconfigurations.

The scanner performs concurrent security checks across multiple cloud services, generates security findings, calculates an overall security score, and supports automated remediation for selected issues.



---

## Features

- Multi-cloud security auditing for AWS, Microsoft Azure, and Google Cloud
- Concurrent execution using Python ThreadPoolExecutor
- Automated remediation for supported findings
- Security scoring based on audit results
- GitHub Actions workflow for scheduled scans
- Findings aggregation with thread-safe queues
- Modular architecture for adding new security checks

## Architecture
</p>

Cloud-Sentry-Alpha follows...
<p align="center">
  <img src="docs/assets/architecture.svg" alt="Cloud-Sentry Architecture" width="850">
</p>
Cloud-Sentry-Alpha follows a modular architecture where each cloud provider is implemented as an independent scanning engine. The main application coordinates concurrent execution, aggregates findings, calculates a security score, and triggers remediation for supported checks.
