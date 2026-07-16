# Contributing to Cloud-Sentry-Alpha

Thanks for considering a contribution. The most valuable thing you can add is a new security check - here's exactly how.

## Adding a new check

Every check has two parts: the **detection logic** (in an engine file) and the **knowledge base entry** (in `src/findings.py`). Both are required.

### 1. Add the knowledge base entry

Open `src/findings.py` and add a new entry to the `CHECKS` dictionary:

```python
"YOUR_CHECK_ID": {
    "title": "Short, human-readable title",
    "severity": SEVERITY_HIGH,  # or SEVERITY_CRITICAL / SEVERITY_MEDIUM / SEVERITY_LOW
    "why_it_matters": (
        "Plain-English explanation of the risk. Write it for someone who "
        "isn't a security expert."
    ),
    "how_to_fix": [
        "Step 1, written as a concrete action.",
        "Step 2.",
        "Step 3.",
    ],
},
```

Pick a severity honestly:
- **CRITICAL** - direct path to data exposure or account takeover
- **HIGH** - significant exposure, no direct compromise path
- **MEDIUM** - weakens defense-in-depth, not immediately exploitable
- **LOW** - best-practice / hygiene issue

### 2. Add the detection logic

Open the relevant engine file (`src/engines/aws_engine.py`, `gcp_engine.py`, or `azure_engine.py`) and add a function following the existing pattern:

```python
def audit_your_new_check(findings_list):
    """One-line description of what this checks."""
    logger.info("Starting Your Check audit...")
    try:
        # call the relevant SDK method
        # if the resource is misconfigured:
        findings_list.put({"check_id": "YOUR_CHECK_ID", "resource": resource_name})
    except Exception as e:
        logger.error(f"Your Check Audit Failed: {str(e)}")
```

Important conventions to follow:
- Always wrap SDK calls in `try/except` and log the failure - one broken check should never crash the whole scan.
- Push findings as a dict with `check_id` and `resource`, never a raw string.
- If your check can auto-remediate, respect the `dry_run` parameter (see `audit_security_groups` in `aws_engine.py` for the pattern) - never modify a resource without checking `dry_run` first.

### 3. Register the function

Add your new function to the relevant task list in `src/main.py` (`aws_tasks`, `gcp_tasks`, or `azure_tasks`) and to the matching import block.

### 4. Add a test

At minimum, add a test in `tests/` using `moto` (for AWS) that confirms your check fires when the resource is misconfigured and stays silent when it isn't. See `tests/test_aws_engine.py` for the pattern.

### 5. Open a PR

Include in your PR description:
- Which cloud service the check covers
- Why the severity you chose is appropriate
- Confirmation that you ran the test suite locally (`pytest tests/ -v`)

## Reporting bugs

Open an issue with the command you ran, the full error output, and your Python version. If it's a security-sensitive bug (e.g. something that could cause unintended cloud modifications), please open a private security advisory instead of a public issue.

## Code style

- No hardcoded account IDs, subscription IDs, or project IDs - always read from `src/config.py`.
- No bare credentials in code, ever.
- Keep functions short and single-purpose, matching the existing style in the codebase.
