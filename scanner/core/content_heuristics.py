"""Static content heuristics: EICAR, script droppers, PDF active content, Shannon entropy."""

from __future__ import annotations

import math
import re
from collections import Counter

from .models import Finding

# Standard harmless antivirus test string (safe for QA verification)
EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

SCRIPT_PATTERNS: tuple[tuple[str, re.Pattern[bytes], int, str, str], ...] = (
    (
        "SCRIPT_POWERSHELL_ENCODED",
        re.compile(rb"powershell(?:\.exe)?\b[^\r\n]{0,80}(?:-e|-en|-enc|-encodedcommand)\b", re.IGNORECASE),
        60,
        "Obfuscated Encoded PowerShell Command",
        "ពាក្យបញ្ជា PowerShell លាក់កូដ (EncodedCommand)",
    ),
    (
        "SCRIPT_DOWNLOAD_EXEC",
        re.compile(
            rb"(?:invoke-expression|\biex\b|downloadstring|invoke-webrequest|start-bitstransfer|frombase64string)",
            re.IGNORECASE,
        ),
        45,
        "Dynamic Download / Execution Pattern",
        "ស្គ្រីបមានទម្រង់ទាញយក និងដំណើរការ code ដោយស្វ័យប្រវត្តិ",
    ),
    (
        "SCRIPT_LOLBIN_DROPPER",
        re.compile(
            rb"(?:certutil\s+[^\r\n]{0,40}-urlcache|bitsadmin\s+[^\r\n]{0,40}/transfer|mshta\s+http|regsvr32\s+[^\r\n]{0,40}/i:|rundll32\s+javascript)",
            re.IGNORECASE,
        ),
        65,
        "Windows LOLBin Dropper Technique",
        "បច្ចេកទេសប្រើកម្មវិធី Windows (certutil/mshta/regsvr32) ដើម្បីទាញមេរោគ",
    ),
    (
        "SCRIPT_WSCRIPT_SHELL",
        re.compile(rb"(?:wscript\.shell|adodb\.stream|shell\.application)", re.IGNORECASE),
        45,
        "Windows Script Host / Stream Abuse",
        "ស្គ្រីបប្រើ WScript.Shell / ADODB.Stream ដើម្បីសរសេរ ឬ run file",
    ),
    (
        "SCRIPT_PERSISTENCE",
        re.compile(
            rb"(?:schtasks\s+/create|reg\s+add\s+[^\r\n]{0,60}\\run|currentversion\\run)",
            re.IGNORECASE,
        ),
        45,
        "System Persistence Mechanism",
        "ព្យាយាមបន្ថែមខ្លួនឯងឱ្យ run ស្វ័យប្រវត្តិរាល់ពេលបើកកុំព្យូទ័រ",
    ),
    (
        "SCRIPT_UNIX_PIPE_EXEC",
        re.compile(rb"(?:curl|wget)\s+[^\r\n]{0,120}\|\s*(?:sh|bash|zsh)", re.IGNORECASE),
        55,
        "Remote Script Pipe-to-Shell Execution",
        "ទាញយកស្គ្រីបពីអ៊ីនធឺណិតហើយ run ភ្លាមៗ (curl | sh)",
    ),
    (
        "SCRIPT_EXFIL_WEBHOOK",
        re.compile(rb"(?:api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks)", re.IGNORECASE),
        50,
        "Telegram / Discord Data Exfiltration Endpoint",
        "រកឃើញតំណ Telegram Bot ឬ Discord Webhook ដែលមេរោគតែងប្រើលួចទិន្នន័យ",
    ),
)

PDF_RISK_TOKENS: tuple[tuple[bytes, str], ...] = (
    (b"/JavaScript", "Embedded JavaScript"),
    (b"/JS", "Short JS trigger"),
    (b"/OpenAction", "Automatic OpenAction"),
    (b"/AA", "Additional Action trigger"),
    (b"/Launch", "External Launch command"),
    (b"/EmbeddedFile", "Embedded file payload"),
)

MAX_HEURISTIC_SCAN_BYTES = 4 * 1024 * 1024  # Bound CPU usage cleanly


def compute_entropy(data: bytes) -> float:
    """Computes Shannon entropy (0.0..8.0 bits/byte) on up to 1 MB sample."""
    sample = data[: 1024 * 1024]
    if not sample:
        return 0.0
    counts = Counter(sample)
    length = float(len(sample))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def inspect_content(
    data: bytes,
    detected_type: str,
    final_ext: str,
    entropy: float,
) -> list[Finding]:
    findings: list[Finding] = []
    if not data:
        return findings

    window = data[:MAX_HEURISTIC_SCAN_BYTES]

    # 1. EICAR standard harmless AV test file
    if EICAR_SIGNATURE in window:
        findings.append(
            Finding(
                code="EICAR_TEST_SIGNATURE",
                severity="CRITICAL",
                title="EICAR Antivirus Test Signature Detected",
                titleKm="រកឃើញ EICAR Test Signature (ឯកសារតេស្តការពារមេរោគ)",
                detail="Matched the standard industry EICAR test pattern. Harmless test file — verifies scanner blocking works.",
                detailKm="នេះជាឯកសារតេស្តស្តង់ដារ EICAR (មិនមានគ្រោះថ្នាក់ទេ) ដើម្បីបញ្ជាក់ថាប្រព័ន្ធស្គេនដំណើរការល្អ។",
                recommendation="Scanner alert verified. Delete the test file when finished.",
                recommendationKm="ការតេស្តស្គេនជោគជ័យ! អាចលុប file តេស្តចោលបាន។",
                scoreImpact=100,
            )
        )
        return findings

    # 2. PDF active content heuristics
    if detected_type == "PDF_DOCUMENT" or final_ext == ".pdf":
        hit_labels = [label for tok, label in PDF_RISK_TOKENS if tok in window]
        # Avoid flagging /JS alone if it's purely incidental binary; emphasize strong combos
        if b"/Launch" in window or (b"/JavaScript" in window and (b"/OpenAction" in window or b"/AA" in window)):
            findings.append(
                Finding(
                    code="PDF_ACTIVE_EXPLOIT_RISK",
                    severity="HIGH",
                    title="PDF Contains Active Scripts / Launch Actions",
                    titleKm="ឯកសារ PDF មាន JavaScript ឬពាក្យបញ្ជា Launch បង្កប់",
                    detail="Detected risky PDF directives: " + ", ".join(hit_labels),
                    detailKm="រកឃើញ directive គ្រោះថ្នាក់ក្នុង PDF: " + ", ".join(hit_labels),
                    recommendation="Open only in a hardened viewer with JavaScript disabled.",
                    recommendationKm="កុំបើក PDF នេះជាមួយកម្មវិធីដែលបើក JavaScript ស្វ័យប្រវត្តិ។",
                    scoreImpact=55,
                )
            )
        elif hit_labels:
            findings.append(
                Finding(
                    code="PDF_EMBEDDED_DIRECTIVES",
                    severity="MEDIUM",
                    title="PDF Contains Embedded Actions or Files",
                    titleKm="ឯកសារ PDF មាន action ឬ file បង្កប់",
                    detail="Detected PDF directives: " + ", ".join(hit_labels),
                    detailKm="រកឃើញ: " + ", ".join(hit_labels),
                    recommendation="Verify the sender before clicking links or prompts inside the PDF.",
                    recommendationKm="ផ្ទៀងផ្ទាត់អ្នកផ្ញើមុននឹងចុច link ក្នុង PDF។",
                    scoreImpact=25,
                )
            )

    # 3. Script & dropper pattern heuristics (skip pure compressed media/images)
    if detected_type not in {"PNG_IMAGE", "JPEG_IMAGE", "GIF_IMAGE", "WEBP_IMAGE", "ZIP_CONTAINER", "RAR_ARCHIVE", "SEVENZIP_ARCHIVE", "GZIP_ARCHIVE"}:
        for code, pattern, impact, title_en, title_km in SCRIPT_PATTERNS:
            if pattern.search(window):
                findings.append(
                    Finding(
                        code=code,
                        severity="HIGH" if impact >= 55 else "MEDIUM",
                        title=title_en,
                        titleKm=title_km,
                        detail=f"Static pattern match for {code.lower()} inside file payload.",
                        detailKm=f"រកឃើញទម្រង់គួរឱ្យសង្ស័យ ({code}) នៅខាងក្នុងឯកសារ។",
                        recommendation="Do NOT execute this script or file.",
                        recommendationKm="កុំ run ស្គ្រីប ឬឯកសារនេះជាដាច់ខាត។",
                        scoreImpact=impact,
                    )
                )

    # 4. High Shannon entropy indicator for packed/obfuscated executables or scripts
    if (
        detected_type in {"PE_EXECUTABLE", "ELF_EXECUTABLE", "MACHO_EXECUTABLE", "TEXT", "SCRIPT_SHEBANG"}
        and len(data) >= 1024
        and entropy > 7.2
    ):
        findings.append(
            Finding(
                code="HIGH_ENTROPY_PACKED",
                severity="MEDIUM",
                title=f"High Entropy ({entropy:.2f}/8.0) — Possibly Packed or Obfuscated",
                titleKm=f"តម្លៃ Entropy ខ្ពស់ ({entropy:.2f}/8.0) — អាចត្រូវបានលាក់/ចាក់កូដ",
                detail="Unusually random byte distribution suggests encryption, packing, or obfuscation often used to evade antivirus tools.",
                detailKm="ទិន្នន័យខាងក្នុងមើលទៅដូចត្រូវបាន pack ឬ obfuscate ដើម្បីគេចពីការស្គេន antivirus។",
                recommendation="Treat with suspicion unless from an officially signed vendor.",
                recommendationKm="សូមប្រុងប្រយ័ត្នខ្ពស់ លុះត្រាតែមកពីក្រុមហ៊ុនផ្លូវការ។",
                scoreImpact=25,
            )
        )

    return findings
