"""Main orchestrator combining static filename, magic byte, archive, heuristic, and optional AV scans."""

from __future__ import annotations

import hashlib
import os
import time

from .archive_inspector import inspect_zip_container
from .content_heuristics import compute_entropy, inspect_content
from .filename_checks import inspect_filename, sanitize_display_filename
from .magic_bytes import check_magic_mismatch, detect_magic
from .models import ArchiveEntry, Finding, ScanReport, Verdict
from .optional_engines import run_optional_engines

SCANNER_VERSION = "1.0.0"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _compute_verdict(score: int) -> tuple[Verdict, str, str]:
    if score >= 75:
        return (
            "MALICIOUS",
            "High probability of malware or spoofed dangerous file. Do NOT open.",
            "មានហានិភ័យខ្ពស់បំផុត (អាចជាមេរោគ ឬឯកសារក្លែងបន្លំ)។ កុំបើកជាដាច់ខាត!",
        )
    if score >= 45:
        return (
            "SUSPICIOUS",
            "Suspicious indicators detected. Verify with the sender out-of-band before opening.",
            "រកឃើញសញ្ញាគួរឱ្យសង្ស័យ។ សូមទូរស័ព្ទសួរអ្នកផ្ញើជាមុន មុននឹងបើក។",
        )
    if score >= 20:
        return (
            "CAUTION",
            "Exercise caution (archive, macro, or active document). Inspect contents carefully.",
            "គួរប្រុងប្រយ័ត្ន (ឯកសារបង្រួម ឬមាន macro/action)។ ពិនិត្យមាតិកាជាមុនសិន។",
        )
    return (
        "SAFE",
        "No obvious static threat indicators found. Still remain cautious with unknown senders.",
        "មិនទាន់រកឃើញសញ្ញាគ្រោះថ្នាក់ទេ — ប៉ុន្តែនៅតែត្រូវប្រុងប្រយ័ត្នបើមិនស្គាល់អ្នកផ្ញើ។",
    )


def scan_bytes(data: bytes, raw_filename: str) -> ScanReport:
    """Runs all static analyzers purely in memory (never executes or saves uploaded bytes)."""
    start = time.monotonic()
    safe_name = sanitize_display_filename(raw_filename)
    sha256 = hashlib.sha256(data).hexdigest()
    engines_used = ["static", "magic", "heuristics"]

    findings: list[Finding] = []
    archive_entries: list[ArchiveEntry] = []

    # 1. Filename / extension / double-extension / Unicode RLO / Telegram lure keywords
    fn_findings, final_ext = inspect_filename(raw_filename)
    findings.extend(fn_findings)

    # 2. Magic byte signature detection & spoofed extension mismatch
    detected_type, detected_mime = detect_magic(data)
    findings.extend(check_magic_mismatch(detected_type, final_ext))

    # 3. Safe in-memory archive inspection (.zip / .apk / .jar / .docx / .xlsx / ...)
    if detected_type == "ZIP_CONTAINER":
        engines_used.append("archive")
        arch_findings, entries, _, _ = inspect_zip_container(data, final_ext)
        findings.extend(arch_findings)
        archive_entries.extend(entries)

    # 4. Content heuristics & Shannon entropy
    entropy = compute_entropy(data)
    findings.extend(inspect_content(data, detected_type, final_ext, entropy))

    # 5. Optional local AV adapters (ClamAV / YARA / bsdtar listing)
    opt_findings, opt_entries, opt_engines = run_optional_engines(data, safe_name, detected_type)
    findings.extend(opt_findings)
    archive_entries.extend(opt_entries)
    engines_used.extend(opt_engines)

    # Sort findings highest severity first & compute bounded risk score
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.scoreImpact))
    raw_score = sum(max(0, f.scoreImpact) for f in findings)
    risk_score = min(100, raw_score)
    verdict, summary_en, summary_km = _compute_verdict(risk_score)
    duration_ms = int((time.monotonic() - start) * 1000)

    return ScanReport(
        filename=safe_name,
        sizeBytes=len(data),
        sha256=sha256,
        detectedType=detected_type,
        detectedMime=detected_mime,
        entropy=entropy,
        riskScore=risk_score,
        verdict=verdict,
        summary=summary_en,
        summaryKm=summary_km,
        scannerVersion=SCANNER_VERSION,
        enginesUsed=list(dict.fromkeys(engines_used)),
        findings=findings,
        archiveEntries=archive_entries,
        scanDurationMs=duration_ms,
    )


def scan_file(path: str, max_bytes: int = 25 * 1024 * 1024) -> ScanReport:
    """Safely reads a local file up to `max_bytes` and analyzes its bytes."""
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"File exceeds maximum scan size ({max_bytes} bytes).")
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds maximum scan size ({max_bytes} bytes).")
    return scan_bytes(data, os.path.basename(path))
