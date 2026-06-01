"""CLI entry point for anomaly scanner."""

import argparse
import json
import sys

from anomaly.scanner import scan_dir, find_anomalies
from anomaly import __version__


def format_report(anomalies, root_path, show_all=False):
    """Format anomalies as a human-readable text report."""
    if not anomalies:
        return f"\n  No anomalies found in {root_path}\n"

    lines = []
    lines.append("=" * 60)
    lines.append(f"  anomaly: Anomaly Scan Report")
    lines.append("=" * 60)
    lines.append(f"  Scanned: {root_path}")
    lines.append(f"  Anomalies found: {len(anomalies)}")
    lines.append("=" * 60)
    lines.append("")

    severity_icons = {"high": "!!", "medium": "!", "low": "?"}

    for i, a in enumerate(anomalies, 1):
        icon = severity_icons.get(a["severity"], "?")
        lines.append(f"  {i:3d}. [{icon}] {a['type'].replace('_', ' ')} ({a['severity']})")
        lines.append(f"       File: {a['file']}")
        lines.append(f"       Why:  {a['detail']}")
        lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="anomaly - Find anomalous files, patterns, and edge cases in any directory",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  anomaly .
  anomaly /some/project --json
  anomaly src/ --severity high
  anomaly . --exclude .git node_modules dist
        """,
    )
    parser.add_argument(
        "directory", nargs="?", default=".",
        help="Directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output as JSON",
    )
    parser.add_argument(
        "--severity", choices=["high", "medium", "low", "all"], default="all",
        help="Minimum severity level to report (default: all)",
    )
    parser.add_argument(
        "--exclude", nargs="*", default=[],
        help="Additional directories to skip",
    )
    parser.add_argument(
        "--version", action="version", version=f"anomaly {__version__}",
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="Only print anomaly count and names",
    )

    args = parser.parse_args()

    # Add user-specified excludes
    skip_dirs = None
    if args.exclude:
        skip_dirs = {
            ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
            ".tox", ".eggs", "*.egg-info", ".pytest_cache", ".mypy_cache",
            ".cache", "dist", "build", ".next", ".nuxt",
        }
        skip_dirs.update(args.exclude)

    try:
        files_info = scan_dir(args.directory, skip_dirs)
    except (FileNotFoundError, NotADirectoryError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    all_anomalies = find_anomalies(files_info)

    # Filter by severity
    if args.severity != "all":
        severity_levels = {"high": 0, "medium": 1, "low": 2}
        min_level = severity_levels[args.severity]
        all_anomalies = [
            a for a in all_anomalies
            if severity_levels.get(a["severity"], 99) >= min_level
        ]

    if args.json:
        print(json.dumps({
            "scanned": args.directory,
            "files_analyzed": len(files_info),
            "anomalies_count": len(all_anomalies),
            "anomalies": all_anomalies,
        }, indent=2))
        return 0

    if args.quiet:
        if not all_anomalies:
            print("No anomalies found.")
        else:
            print(f"{len(all_anomalies)} anomaly(s) found:")
            for a in all_anomalies:
                print(f"  [{a['severity']}] {a['file']}: {a['type']}")
        return 0

    print(format_report(all_anomalies, args.directory))
    return 0 if not all_anomalies else 1


if __name__ == "__main__":
    sys.exit(main())
