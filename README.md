![Tests](https://github.com/Jeevan-88/Cloud-Sentry-Alpha/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.12-blue)


![Cloud-Sentry-Alpha](docs/assets/CloudSentry.png)

# Cloud-Sentry-Alpha

**A multi-cloud security auditor for AWS, Google Cloud, and Microsoft Azure.**

Cloud-Sentry-Alpha scans your cloud accounts for common misconfigurations, explains why each one is a risk in plain English, and gives you exact, numbered steps to fix it. It is safe by default - scanning never modifies your infrastructure unless you explicitly opt in to remediation.

---

## Why this exists

Most cloud security scanners are built for people who already know cloud security. Cloud-Sentry-Alpha is built for the rest of us - every finding tells you what's wrong, why it's a problem, and exactly what to click or type to fix it, without requiring you to already understand the underlying service.

---

## Demo

![](docs/assets/demo.png)

---

## Architecture

<!-- PLACEHOLDER: paste the Mermaid diagram (generated at mermaid.live) as a PNG here -->
 ![](docs/assets/architecture.png)

Cloud-Sentry-Alpha follows a modular, provider-per-file architecture:

- `sentry.py` - CLI entry point (argument parsing, confirmation prompts)
- `src/main.py` - orchestrates concurrent scanning across providers using `ThreadPoolExecutor`
- `src/config.py` - loads all cloud identifiers from environment variables, never hardcoded
- `src/engines/` - one file per cloud provider (`aws_engine.py`, `gcp_engine.py`, `azure_engine.py`), each exposing independent `audit_*` functions
- `src/findings.py` - the knowledge base: every check ID maps to a severity, a plain-English explanation, and fix steps
- `src/reporter.py` - renders the same findings as a console report, a Markdown file, or JSON
- `src/handlers/remediator.py` - auto-fix logic, gated behind an explicit `--auto-heal` flag and an interactive confirmation prompt
- `src/handlers/notifier.py` - sends critical findings to SNS

---

## How it handles your credentials

Cloud-Sentry-Alpha never asks for, stores, or transmits your cloud credentials. It uses each cloud provider's own official SDK credential chain - the same mechanism the official CLIs use.

Authenticate with your provider's own tooling before running a scan:

| Provider | Command |
|---|---|
| AWS | `aws configure` (or an existing SSO/profile) |
| Azure | `az login` |
| GCP | `gcloud auth application-default login` |

If you haven't authenticated, the tool tells you exactly which command to run - it does not proceed silently.

---

## Installation

```bash
git clone https://github.com/Jeevan-88/Cloud-Sentry-Alpha.git
cd Cloud-Sentry-Alpha
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in your own account/project/subscription IDs
```

## Usage

```bash
# Scan everything, safe by default - no changes are ever made
python3 sentry.py --provider all

# Scan a single provider
python3 sentry.py --provider aws

# Explicitly force dry-run (already the default)
python3 sentry.py --provider aws --dry-run

# Allow auto-remediation for the small set of checks that support it
# (requires typed confirmation before anything changes)
python3 sentry.py --provider aws --auto-heal

# JSON output, for CI pipelines
python3 sentry.py --provider all --output json
```

### Flags

| Flag | Description |
|---|---|
| `--provider` | `aws`, `gcp`, `azure`, or `all` (default: `all`) |
| `--dry-run` | Force scan-only mode (already the default) |
| `--auto-heal` | Allow auto-fixing supported findings. Requires interactive confirmation unless `--yes` is also passed |
| `--yes` | Skip the confirmation prompt (for CI/automation use with `--auto-heal`) |
| `--output` | `console` (default), `json`, or `markdown` |

---

## Safety model

- **Scanning and remediation are separate actions.** Scanning never modifies anything.
- **Auto-remediation is opt-in, off by default**, and requires typed confirmation before it touches a live resource.
- All account identifiers (AWS account ID, GCP project ID, Azure subscription ID) are read from your own `.env` file - see `.env.example` - never hardcoded in source.

---

## Supported checks

31 checks currently, across AWS, GCP, and Azure - covering security groups, storage encryption and public access, database exposure, IAM hygiene, and logging/monitoring coverage. See `src/findings.py` for the full, current list with severities and fix instructions.

This list is actively growing. Adding a check is a well-defined, three-part pattern (a knowledge base entry, a detection function, a test) - see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Running tests

```bash
pip install pytest moto --break-system-packages
PYTHONPATH=. pytest tests/ -v
```

Tests run automatically on every push and pull request via GitHub Actions - see the badge at the top of this README.

---

## Known issues

Tracked, not-yet-fixed bugs are documented in [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT - see [LICENSE](LICENSE). Free for personal and commercial use, including forks and redistribution, provided the original copyright notice is retained.
