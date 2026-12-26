"""Filename, extension, double-extension, Unicode spoofing, and Telegram lure checks."""

from __future__ import annotations

import os
import re

from .models import Finding

# Covers Cambodia MEF Telegram warning poster + common Windows/Android/macOS dropper formats
HIGH_RISK_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".scr",
        ".src",  # Common typo variant shown in awareness posters
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".ps1",
        ".psm1",
        ".psd1",
        ".msi",
        ".msp",
        ".hta",
        ".lnk",
        ".pif",
        ".com",
        ".reg",
        ".jar",
        ".apk",
        ".xapk",
        ".apks",
        ".dmg",
        ".pkg",
        ".sh",
        ".dll",
        ".sys",
        ".cpl",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".chm",
    }
)

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab"}
)

BENIGN_DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".txt",
        ".csv",
        ".rtf",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".mp3",
        ".mp4",
    }
)

MACRO_OFFICE_EXTENSIONS: frozenset[str] = frozenset(
    {".docm", ".xlsm", ".xlsb", ".pptm", ".dotm", ".xltm", ".potm"}
)

# Bidi controls and invisible characters commonly used for filename spoofing (RTLO attack)
BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
)
INVISIBLE_SPOOF_CHARS: frozenset[str] = frozenset(
    {"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff"}
)

# Khmer and English lure terms commonly seen on malicious Telegram forwards
LURE_KEYWORDS: tuple[str, ...] = (
    "ប្រាក់ខែ",
    "តារាងប្រាក់",
    "វិក្កយបត្រ",
    "បញ្ជីឈ្មោះ",
    "កិច្ចសន្យា",
    "សារាចរ",
    "សេចក្តីជូនដំណឹង",
    "ពាក្យស្នើសុំ",
    "salary",
    "payroll",
    "invoice",
    "receipt",
    "bonus",
    "urgent",
    "contract",
    "statement",
    "document",
    "report",
    "crack",
    "keygen",
    "patch",
    "activator",
    "gift",
    "bonus",
    "telegram",
    "update",
)


def sanitize_display_filename(filename: str) -> str:
    """Strips directory components and control chars for safe display."""
    base = os.path.basename(filename or "unnamed")
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return cleaned or "unnamed"


def extract_extensions(filename: str) -> list[str]:
    """Extracts lowercased trailing extensions (handles whitespace padding like 'a.pdf   .exe')."""
    base = os.path.basename(filename or "").strip()
    # Normalize spaces immediately before a dot so 'salary.pdf   .exe' yields ['.pdf', '.exe']
    normalized = re.sub(r"\s+\.", ".", base)
    parts = normalized.split(".")
    if len(parts) < 2:
        return []
    return [f".{p.strip().lower()}" for p in parts[1:] if p.strip()]


def inspect_filename(raw_filename: str) -> tuple[list[Finding], str]:
    """Inspects a filename for risky extensions, spoofing tricks, and social-engineering lures."""
    findings: list[Finding] = []
    name = os.path.basename(raw_filename or "unnamed")
    lower_name = name.lower()
    exts = extract_extensions(name)
    final_ext = exts[-1] if exts else ""

    # 1. Unicode Right-to-Left Override / bidi spoofing (e.g. report<RLO>fdp.exe -> reportexe.pdf)
    if any(ch in BIDI_CONTROL_CHARS for ch in name):
        findings.append(
            Finding(
                code="UNICODE_RLO_SPOOF",
                severity="CRITICAL",
                title="Unicode Right-to-Left Spoofing Detected",
                titleKm="រកឃើញការក្លែងបន្លំឈ្មោះឯកសារដោយ Unicode RLO",
                detail="Filename contains hidden bidirectional control characters used to disguise executable extensions as documents.",
                detailKm="ឈ្មោះឯកសារមានតួអក្សរ Unicode លាក់កំបាំង ដែលជនខិលខូចប្រើដើម្បីបន្លំ file ប្រភេទ .exe ឱ្យមើលទៅដូច .pdf ឬ .jpg។",
                recommendation="Do NOT open this file. Delete it immediately.",
                recommendationKm="កុំបើកឯកសារនេះជាដាច់ខាត។ សូមលុបចោលភ្លាម។",
                scoreImpact=80,
            )
        )
    elif any(ch in INVISIBLE_SPOOF_CHARS for ch in name):
        findings.append(
            Finding(
                code="UNICODE_INVISIBLE_CHARS",
                severity="MEDIUM",
                title="Hidden Invisible Characters in Filename",
                titleKm="មានតួអក្សរមើលមិនឃើញលាក់ក្នុងឈ្មោះឯកសារ",
                detail="Filename contains zero-width or invisible formatting characters that may be used to evade filters.",
                detailKm="ឈ្មោះឯកសារមានតួអក្សរមើលមិនឃើញ ដែលអាចប្រើសម្រាប់គេចពីប្រព័ន្ធស្គេន។",
                recommendation="Verify with the sender before opening.",
                recommendationKm="សូមផ្ទៀងផ្ទាត់ជាមួយអ្នកផ្ញើមុននឹងបើក។",
                scoreImpact=20,
            )
        )

    # 2. Space padding trick (e.g., 'salary.pdf        .exe')
    if re.search(r"\.[a-zA-Z0-9]{2,5}\s{3,}\.[a-zA-Z0-9]{2,5}$", name):
        findings.append(
            Finding(
                code="SPACE_PADDING_EXT_SPOOF",
                severity="HIGH",
                title="Whitespace-Padded Extension Trick",
                titleKm="ការបន្លំដកឃ្លាច្រើនដើម្បីលាក់កន្ទុយឯកសារ",
                detail="Filename inserts multiple spaces between extensions to hide the real file type in chat previews.",
                detailKm="ឈ្មោះឯកសារដាក់ដកឃ្លាច្រើន ដើម្បីលាក់កន្ទុយ file ពិតប្រាកដលើ Telegram។",
                recommendation="Do NOT open this file.",
                recommendationKm="កុំបើកឯកសារនេះ។",
                scoreImpact=55,
            )
        )

    # 3. Double-extension disguise (e.g., 'តារាងប្រាក់ខែ.pdf.exe')
    if len(exts) >= 2 and final_ext in HIGH_RISK_EXTENSIONS and any(
        e in BENIGN_DECOY_EXTENSIONS for e in exts[:-1]
    ):
        decoy = next(e for e in reversed(exts[:-1]) if e in BENIGN_DECOY_EXTENSIONS)
        findings.append(
            Finding(
                code="DOUBLE_EXTENSION_LURE",
                severity="CRITICAL",
                title=f"Double Extension Disguise ({decoy}{final_ext})",
                titleKm=f"ការបន្លំកន្ទុយឯកសារពីរជាន់ ({decoy}{final_ext})",
                detail=f"Uses a harmless-looking extension ({decoy}) before an executable/script extension ({final_ext}).",
                detailKm=f"ប្រើកន្ទុយឯកសារធម្មតា ({decoy}) នៅមុខកន្ទុយកម្មវិធីគ្រោះថ្នាក់ ({final_ext}) ដើម្បីបោកអ្នកប្រើប្រាស់។",
                recommendation="Delete immediately and warn the group/sender.",
                recommendationKm="សូមលុបភ្លាម និងជូនដំណឹងប្រាប់ក្រុម/អ្នកផ្ញើ។",
                scoreImpact=70,
            )
        )

    # 4. High-risk executable/script/installer extension
    is_risky = final_ext in HIGH_RISK_EXTENSIONS
    if is_risky:
        findings.append(
            Finding(
                code="DANGEROUS_EXTENSION",
                severity="HIGH",
                title=f"High-Risk Executable / Script Type ({final_ext})",
                titleKm=f"ប្រភេទឯកសារគ្រោះថ្នាក់ខ្ពស់ ({final_ext})",
                detail=f"Files ending in {final_ext} can run code or install software directly on your device.",
                detailKm=f"ឯកសារកន្ទុយ {final_ext} អាចដំណើរការ code ឬដំឡើងមេរោគលើទូរស័ព្ទ/កុំព្យូទ័ររបស់អ្នកបានផ្ទាល់។",
                recommendation="Never run executables or scripts received via Telegram/chat.",
                recommendationKm="កុំបើក ឬ run file ប្រភេទនេះដែលផ្ញើមកតាម Telegram ឬឆាត។",
                scoreImpact=55,
            )
        )
    elif final_ext in MACRO_OFFICE_EXTENSIONS:
        findings.append(
            Finding(
                code="MACRO_ENABLED_EXTENSION",
                severity="MEDIUM",
                title=f"Macro-Enabled Office Document ({final_ext})",
                titleKm=f"ឯកសារ Office ដែលមាន Macro ({final_ext})",
                detail=f"{final_ext} files can execute embedded VBA macros when opened with macros enabled.",
                detailKm=f"ឯកសារ {final_ext} អាចដំណើរការ VBA macro បង្កប់មេរោគ ប្រសិនបើអ្នកចុច Enable Content។",
                recommendation="Do not click 'Enable Macros / Enable Content'.",
                recommendationKm="កុំចុច Enable Macros ឬ Enable Content ជាដាច់ខាត។",
                scoreImpact=35,
            )
        )
    elif final_ext in ARCHIVE_EXTENSIONS:
        findings.append(
            Finding(
                code="ARCHIVE_FILE",
                severity="LOW",
                title=f"Compressed Archive File ({final_ext})",
                titleKm=f"ឯកសារបង្រួម ({final_ext}) — សូមប្រុងប្រយ័ត្ន",
                detail="Archives are frequently used on Telegram to hide dangerous executables or bypass chat previews.",
                detailKm="ជនខិលខូចតែងប្រើ file បង្រួមដើម្បីលាក់ .exe/.bat/.js នៅខាងក្នុង និងគេចពីការពិនិត្យ។",
                recommendation="Inspect archive contents below before extracting anything.",
                recommendationKm="សូមពិនិត្យបញ្ជីឯកសារខាងក្នុងជាមុនសិន មុននឹងពន្លា។",
                scoreImpact=20,
            )
        )

    # 5. Social-engineering lure keyword combined with risky/archive/macro file
    matched_lures = [kw for kw in LURE_KEYWORDS if kw in lower_name]
    if matched_lures and (
        is_risky or final_ext in ARCHIVE_EXTENSIONS or final_ext in MACRO_OFFICE_EXTENSIONS
    ):
        shown = ", ".join(sorted(set(matched_lures))[:3])
        findings.append(
            Finding(
                code="TELEGRAM_LURE_KEYWORD",
                severity="MEDIUM",
                title=f"Social-Engineering Lure Keyword ({shown})",
                titleKm=f"ពាក្យទាក់ទាញឱ្យចុចបើក ({shown})",
                detail="Combines a common urgent/financial lure filename with an executable, macro, or archive file type.",
                detailKm="ឈ្មោះឯកសារប្រើពាក្យហិរញ្ញវត្ថុ ឬបន្ទាន់ គួបផ្សំជាមួយប្រភេទឯកសារគ្រោះថ្នាក់/បង្រួម — ជាល្បិចផ្ញើតាម Telegram ញឹកញាប់។",
                recommendation="Confirm with the sender via phone call before trusting this file.",
                recommendationKm="សូមទូរស័ព្ទសួរអ្នកផ្ញើផ្ទាល់ជាមុនសិន មុននឹងជឿជាក់។",
                scoreImpact=15,
            )
        )

    return findings, final_ext
