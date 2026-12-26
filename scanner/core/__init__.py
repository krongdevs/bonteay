"""Bonteay pure-stdlib static malware and spoofed-file analysis core."""

from .models import ArchiveEntry, Finding, ScanReport, Severity, Verdict
from .scanner import SCANNER_VERSION, scan_bytes, scan_file

__all__ = [
    "ArchiveEntry",
    "Finding",
    "SCANNER_VERSION",
    "ScanReport",
    "Severity",
    "Verdict",
    "scan_bytes",
    "scan_file",
]
