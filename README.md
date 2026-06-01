# anomaly

**Find what's weird about any project directory.**

You know that feeling when you `cd` into a project and something feels off? A file that's way too big. A `.env` file that shouldn't be tracked. An empty file left behind by a merge. A random binary with a weird extension that nobody remembers adding.

`anomaly` scans any directory and tells you what's anomalous:

| What it finds | Why it matters |
|---|---|
| **Oversized files** (> 1MB or top 5%) | Someone checked in a dataset or build artifact |
| **Size outliers** | Files that are statistically abnormal for their type |
| **Suspicious files** | `.env`, `credentials.json`, `id_rsa` — secrets that slipped in |
| **Unexpected binaries** | Binary files where they don't belong |
| **Empty files** | Leftovers from merges, aborted edits, or placeholders |
| **World-writable files** | Permission issues that could cause problems |
| **Rare extensions** | One-off file types that stand out |

## Quick start

```bash
pip install anomaly
# or: python -m anomaly

# Scan the current directory
anomaly .

# Scan with JSON output for CI
anomaly /some/project --json

# Only show high-severity issues
anomaly src/ --severity high

# Quiet mode: one line per anomaly
anomaly . --quiet
```

## Example output

```
$ anomaly .

============================================================
  anomaly: Anomaly Scan Report
============================================================
  Scanned: /home/user/my-project
  Anomalies found: 3
============================================================

  1. [!!] suspicious file (high)
       File: .env.local
       Why:  Filename '.env.local' is often committed by accident, may contain secrets

  2. [!] oversized file (medium)
       File: data/training_set.csv
       Why:  File is 234.5 MB — unusually large

  3. [?] empty file (low)
       File: src/utils/__init__.py
       Why:  File is empty (0 bytes)
```

## Use cases

- **CI/CD pipeline** — Run `anomaly . --json --severity high` to catch secrets before they're committed
- **Pre-commit hook** — Block commits that contain oversized or suspicious files
- **Onboarding audit** — When you inherit a project, run `anomaly` to see what's unusual
- **Repository cleanup** — Find files that shouldn't be in your repo

## What makes it different

- **Statistically aware** — doesn't just flag files above a fixed threshold; it compares each file to others of the same type using z-scores
- **Zero dependencies** — pure Python standard library, works everywhere Python 3.8+ runs
- **CI-friendly** — JSON output and exit codes make it easy to integrate
- **Privacy-respecting** — all scanning is local, nothing leaves your machine

## License

MIT
