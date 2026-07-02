<p align="center">
  <img src="docs/assets/CloudSentry.png" alt="Cloud-Sentry-Alpha" width="500">
</p>

<h1 align="center">Cloud-Sentry-Alpha</h1>

<p align="center">
Python-based Cloud Security Posture Management (CSPM)
</p>
# Cloud-Sentry-Alpha

Cloud-Sentry-Alpha is a Python-based Cloud Security Posture Management (CSPM) tool that audits AWS, Microsoft Azure, and Google Cloud environments for common security misconfigurations.

The project performs concurrent security checks across multiple cloud services, reports security findings, calculates an overall security score, and supports automated remediation for selected issues.

It is intended as an educational open-source project demonstrating cloud security auditing, automation, and multi-cloud SDK integration using Python.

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
<p align="center">
  <img src="docs/assets/architecture.svg" alt="Cloud-Sentry Architecture" width="850">
</p>
Cloud-Sentry-Alpha follows a modular architecture where each cloud provider is implemented as an independent scanning engine. The main application coordinates concurrent execution, aggregates findings, calculates a security score, and triggers remediation for supported checks.


(LOGO)

Cloud-Sentry-Alpha

Python-based Cloud Security Posture Management (CSPM)

GitHub Badges

------------------------------------------------