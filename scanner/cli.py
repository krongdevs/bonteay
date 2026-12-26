#!/usr/bin/env python3
"""Standalone CLI for Bonteay's pure-stdlib Python file scanner core.

Usage:
    python3 cli.py <path-to-file> [--json]
"""

from __future__ import annotations

import argparse
import json
import sys

from core.scanner import scan_file


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely scan a file for malware/spoofing indicators without executing it."
    )
    parser.add_argument("path", help="Path to the file to scan")
    parser.add_argument("--json", action="store_true", help="Output raw JSON report")
    args = parser.parse_args()

    try:
        report = scan_file(args.path)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"File    : {report.filename} ({report.sizeBytes} bytes)")
        print(f"SHA-256 : {report.sha256}")
        print(f"Type    : {report.detectedType} ({report.detectedMime})")
        print(f"Entropy : {report.entropy:.3f} / 8.000")
        print(f"Verdict : {report.verdict} (Risk Score: {report.riskScore}/100)")
        print(f"Summary : {report.summary}")
        print(f"Engines : {', '.join(report.enginesUsed)}")
        if report.findings:
            print("\nFindings:")
            for f in report.findings:
                print(f"  [{f.severity}] {f.code}: {f.title}")
                print(f"      -> {f.detail}")

    return 1 if report.verdict == "MALICIOUS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
