"""Optional local AV adapters (ClamAV clamscan, YARA rules, 7z/bsdtar listing).

All adapters fail gracefully and never execute scanned files.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import ArchiveEntry, Finding

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def detect_available_engines() -> list[str]:
    """Lists active scanner engines available in this environment."""
    engines = ["static", "magic", "archive", "heuristics"]
    if shutil.which("clamscan"):
        engines.append("clamav")
    if shutil.which("yara") and any(RULES_DIR.glob("*.yar")):
        engines.append("yara")
    if shutil.which("7z") or shutil.which("bsdtar"):
        engines.append("archive-list")
    return engines


def run_optional_engines(
    data: bytes,
    filename: str,
    detected_type: str,
) -> tuple[list[Finding], list[ArchiveEntry], list[str]]:
    findings: list[Finding] = []
    extra_entries: list[ArchiveEntry] = []
    used: list[str] = []

    has_clam = bool(shutil.which("clamscan"))
    has_yara = bool(shutil.which("yara")) and any(RULES_DIR.glob("*.yar"))
    need_rar_7z_list = detected_type in {"RAR_ARCHIVE", "SEVENZIP_ARCHIVE"} and bool(
        shutil.which("7z") or shutil.which("bsdtar")
    )

    if not (has_clam or has_yara or need_rar_7z_list):
        return findings, extra_entries, used

    # Secure ephemeral temp dir — wiped automatically even on crash/timeout
    with tempfile.TemporaryDirectory(prefix="bonteay-scan-") as tmpdir:
        target = os.path.join(tmpdir, "payload.bin")
        with open(target, "wb") as f:
            f.write(data)
        try:
            os.chmod(target, 0o400)
        except OSError:
            pass

        if has_clam:
            used.append("clamav")
            findings.extend(_run_clamscan(target))

        if has_yara:
            used.append("yara")
            findings.extend(_run_yara(target))

        if need_rar_7z_list:
            used.append("archive-list")
            e, f_list = _list_non_zip_archive(target, filename)
            extra_entries.extend(e)
            findings.extend(f_list)

    return findings, extra_entries, used


def _run_clamscan(target_path: str) -> list[Finding]:
    try:
        proc = subprocess.run(
            ["clamscan", "--no-summary", "--stdout", target_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 1:
            line = (proc.stdout or "").strip()
            sig = line.split(":", 1)[1].strip() if ":" in line else line
            return [
                Finding(
                    code="CLAMAV_SIGNATURE_MATCH",
                    severity="CRITICAL",
                    title="ClamAV Malware Signature Detected",
                    titleKm="ClamAV រកឃើញហត្ថលេខាមេរោគ",
                    detail=f"ClamAV reported: {sig or 'FOUND'}",
                    detailKm=f"ClamAV រាយការណ៍ថា៖ {sig or 'FOUND'}",
                    recommendation="Do NOT open. Quarantine or delete immediately.",
                    recommendationKm="កុំបើកជាដាច់ខាត! សូមលុបចោលភ្លាម។",
                    scoreImpact=100,
                )
            ]
    except (subprocess.TimeoutExpired, OSError):
        pass
    return []


def _run_yara(target_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_file in sorted(RULES_DIR.glob("*.yar")):
        try:
            proc = subprocess.run(
                ["yara", str(rule_file), target_path],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                rules = [ln.split()[0] for ln in proc.stdout.strip().splitlines() if ln.strip()]
                if rules:
                    findings.append(
                        Finding(
                            code="YARA_RULE_MATCH",
                            severity="HIGH",
                            title=f"YARA Rule Matched ({', '.join(rules[:4])})",
                            titleKm=f"ត្រូវគ្នានឹងច្បាប់ YARA ({', '.join(rules[:4])})",
                            detail=f"Local rule file '{rule_file.name}' matched: {', '.join(rules)}",
                            detailKm=f"ច្បាប់សុវត្ថិភាព '{rule_file.name}' រកឃើញ៖ {', '.join(rules)}",
                            recommendation="Inspect carefully and do not open from untrusted sources.",
                            recommendationKm="កុំបើកឯកសារនេះប្រសិនបើមកពីប្រភពមិនទុកចិត្ត។",
                            scoreImpact=60,
                        )
                    )
        except (subprocess.TimeoutExpired, OSError):
            continue
    return findings


def _list_non_zip_archive(target_path: str, _filename: str) -> tuple[list[ArchiveEntry], list[Finding]]:
    """Lists RAR/7z members without extracting using bsdtar or 7z if installed."""
    entries: list[ArchiveEntry] = []
    findings: list[Finding] = []
    bsdtar = shutil.which("bsdtar")
    if bsdtar:
        try:
            proc = subprocess.run(
                [bsdtar, "-tf", target_path],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0:
                from .filename_checks import HIGH_RISK_EXTENSIONS, extract_extensions

                danger: list[str] = []
                for raw in proc.stdout.splitlines()[:200]:
                    name = raw.strip()
                    if not name:
                        continue
                    exts = extract_extensions(name)
                    ext = exts[-1] if exts else ""
                    risky = ext in HIGH_RISK_EXTENSIONS
                    if risky:
                        danger.append(name)
                    entries.append(
                        ArchiveEntry(
                            name=name,
                            size=0,
                            compressedSize=0,
                            isEncrypted=False,
                            isDangerous=risky,
                            reason=f"risky extension ({ext})" if risky else "",
                        )
                    )
                if danger:
                    findings.append(
                        Finding(
                            code="ARCHIVE_CONTAINS_EXECUTABLE",
                            severity="CRITICAL",
                            title=f"Archive Hides Dangerous File(s): {len(danger)}",
                            titleKm=f"មានឯកសារគ្រោះថ្នាក់លាក់ក្នុង archive ({len(danger)} files)",
                            detail="Detected high-risk entries: " + ", ".join(danger[:4]),
                            detailKm="រកឃើញ file គ្រោះថ្នាក់ខាងក្នុង: " + ", ".join(danger[:4]),
                            recommendation="Do NOT extract or open.",
                            recommendationKm="កុំពន្លា និងកុំបើកជាដាច់ខាត។",
                            scoreImpact=70,
                        )
                    )
        except (subprocess.TimeoutExpired, OSError):
            pass
    return entries, findings
