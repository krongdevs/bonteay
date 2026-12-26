"""Safe in-memory archive inspection (.zip / OOXML / .apk / .jar) — NEVER extracts to disk."""

from __future__ import annotations

import io
import re
import zipfile

from .filename_checks import (
    ARCHIVE_EXTENSIONS,
    BIDI_CONTROL_CHARS,
    HIGH_RISK_EXTENSIONS,
    extract_extensions,
)
from .models import ArchiveEntry, Finding

MAX_ENTRIES = 500
MAX_TOTAL_UNCOMPRESSED_BYTES = 200 * 1024 * 1024  # 200 MB declared cap
ZIP_BOMB_RATIO = 100.0
MIN_COMPRESSED_FOR_RATIO = 1024  # Avoid false positives on tiny 10-byte dummy files


def _is_path_traversal(entry_name: str) -> bool:
    norm = entry_name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[a-zA-Z]:/", norm):
        return True
    parts = [p for p in norm.split("/") if p]
    return ".." in parts


def inspect_zip_container(
    data: bytes,
    final_ext: str,
) -> tuple[list[Finding], list[ArchiveEntry], bool, bool]:
    """
    Safely inspects ZIP-based containers in memory.
    Returns (findings, entries, has_office_macro, is_apk).
    """
    findings: list[Finding] = []
    entries: list[ArchiveEntry] = []
    has_office_macro = False
    is_apk = final_ext in {".apk", ".xapk", ".apks"}

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except (zipfile.BadZipFile, OSError, ValueError):
        findings.append(
            Finding(
                code="CORRUPT_ARCHIVE",
                severity="MEDIUM",
                title="Malformed or Corrupt Archive Header",
                titleKm="ឯកសារបង្រួមខូចទ្រង់ទ្រាយ ឬក្លែងក្លាយ",
                detail="File starts with ZIP magic bytes but cannot be parsed cleanly.",
                detailKm="ឯកសារមានក្បាល ZIP ប៉ុន្តែមិនអាចអានរចនាសម្ព័ន្ធខាងក្នុងបានទេ (អាចជា file បន្លំ ឬបំពុល)។",
                recommendation="Avoid opening corrupt archives received from untrusted chats.",
                recommendationKm="កុំបើកឯកសារបង្រួមដែលខូចទ្រង់ទ្រាយពីប្រភពមិនច្បាស់។",
                scoreImpact=30,
            )
        )
        return findings, entries, False, is_apk

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            findings.append(
                Finding(
                    code="ARCHIVE_EXCESSIVE_ENTRIES",
                    severity="MEDIUM",
                    title=f"Archive Contains Excessive Entries ({len(infos)})",
                    titleKm=f"ឯកសារបង្រួមមាន file ច្រើនខុសប្រក្រតី ({len(infos)})",
                    detail=f"Inspection capped at {MAX_ENTRIES} entries to guard against denial-of-service archives.",
                    detailKm=f"ប្រព័ន្ធកំណត់ការពិនិត្យត្រឹម {MAX_ENTRIES} files ដើម្បីការពារ zip bomb។",
                    recommendation="Treat oversized archives from unknown senders with caution.",
                    recommendationKm="សូមប្រុងប្រយ័ត្នខ្ពស់ចំពោះឯកសារប្រភេទនេះ។",
                    scoreImpact=25,
                )
            )

        total_uncompressed = 0
        dangerous_names: list[str] = []
        nested_archives: list[str] = []
        encrypted_count = 0
        traversal_names: list[str] = []
        rlo_names: list[str] = []
        max_ratio = 0.0
        has_manifest = False

        is_ooxml = final_ext in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}

        for info in infos[:MAX_ENTRIES]:
            name = info.filename
            lower = name.lower()
            total_uncompressed += max(0, info.file_size)
            is_encrypted = bool(info.flag_bits & 0x1)
            if is_encrypted:
                encrypted_count += 1

            if lower == "androidmanifest.xml":
                has_manifest = True
                is_apk = True

            # Office VBA macro / embedded OLE checks
            if re.search(r"(^|/)vbaproject\.bin$", lower) or re.search(
                r"(^|/)embeddings/oleobject", lower
            ):
                has_office_macro = True

            reasons: list[str] = []
            is_dangerous = False

            if _is_path_traversal(name):
                traversal_names.append(name)
                reasons.append("path traversal")
                is_dangerous = True

            if any(ch in BIDI_CONTROL_CHARS for ch in name):
                rlo_names.append(name)
                reasons.append("unicode RLO spoof")
                is_dangerous = True

            if not info.is_dir():
                entry_exts = extract_extensions(name)
                entry_ext = entry_exts[-1] if entry_exts else ""
                # Inside APKs/JARs, ignore standard resources unless native/shell script droppers appear
                if entry_ext in HIGH_RISK_EXTENSIONS and not (
                    is_apk and entry_ext in {".xml", ".png"}
                ):
                    if not (is_apk and lower.endswith(".apk") is False and entry_ext in {".so"}):
                        dangerous_names.append(name)
                        reasons.append(f"risky extension ({entry_ext})")
                        is_dangerous = True
                elif entry_ext in ARCHIVE_EXTENSIONS and not is_ooxml:
                    nested_archives.append(name)
                    reasons.append(f"nested archive ({entry_ext})")

                if info.compress_size >= MIN_COMPRESSED_FOR_RATIO:
                    ratio = info.file_size / float(info.compress_size)
                    if ratio > max_ratio:
                        max_ratio = ratio

            entries.append(
                ArchiveEntry(
                    name=name,
                    size=info.file_size,
                    compressedSize=info.compress_size,
                    isEncrypted=is_encrypted,
                    isDangerous=is_dangerous,
                    reason=", ".join(reasons),
                )
            )

        if is_ooxml and has_office_macro:
            findings.append(
                Finding(
                    code="OFFICE_MACRO_DETECTED",
                    severity="HIGH",
                    title="Embedded Office VBA Macro Detected",
                    titleKm="រកឃើញ VBA Macro បង្កប់ក្នុងឯកសារ Office",
                    detail="Document contains vbaProject.bin or embedded OLE objects capable of executing arbitrary code.",
                    detailKm="ឯកសារ Office នេះមាន vbaProject.bin / OLE object ដែលអាចដំណើរការ code មេរោគពេលបើក។",
                    recommendation="Never click 'Enable Content' or 'Enable Macros'.",
                    recommendationKm="កុំចុច Enable Content ឬ Enable Macros ជាដាច់ខាត។",
                    scoreImpact=55,
                )
            )

        if dangerous_names and not is_apk:
            sample = ", ".join(dangerous_names[:4])
            findings.append(
                Finding(
                    code="ARCHIVE_CONTAINS_EXECUTABLE",
                    severity="CRITICAL",
                    title=f"Archive Hides Dangerous File(s): {len(dangerous_names)}",
                    titleKm=f"មានឯកសារគ្រោះថ្នាក់លាក់ក្នុង ZIP ({len(dangerous_names)} files)",
                    detail=f"Detected high-risk entries inside archive: {sample}",
                    detailKm=f"រកឃើញ file ប្រភេទគ្រោះថ្នាក់លាក់នៅខាងក្នុង: {sample}",
                    recommendation="Do NOT extract or execute these files.",
                    recommendationKm="កុំពន្លា និងកុំបើក file ទាំងនេះជាដាច់ខាត។",
                    scoreImpact=70,
                )
            )

        if rlo_names:
            findings.append(
                Finding(
                    code="ARCHIVE_RLO_ENTRY",
                    severity="CRITICAL",
                    title="Archive Entry Uses Unicode RLO Spoofing",
                    titleKm="ឯកសារខាងក្នុង ZIP ប្រើល្បិច Unicode RLO",
                    detail="One or more archive members contain bidirectional override characters to disguise file types.",
                    detailKm="មាន file ខាងក្នុងបន្លំឈ្មោះដោយតួអក្សរ Unicode លាក់កំបាំង។",
                    recommendation="Delete this archive immediately.",
                    recommendationKm="សូមលុបឯកសារ ZIP នេះភ្លាម។",
                    scoreImpact=75,
                )
            )

        if traversal_names:
            sample = ", ".join(traversal_names[:3])
            findings.append(
                Finding(
                    code="ARCHIVE_ZIP_SLIP",
                    severity="HIGH",
                    title="Zip-Slip Path Traversal Detected",
                    titleKm="រកឃើញការវាយប្រហារ Zip-Slip (Path Traversal)",
                    detail=f"Archive entry attempts to escape target folder: {sample}",
                    detailKm=f"file ខាងក្នុងព្យាយាមសរសេរចេញក្រៅ folder ដើម្បីជំនួស file ប្រព័ន្ធ: {sample}",
                    recommendation="Do NOT extract this archive.",
                    recommendationKm="កុំពន្លាឯកសារនេះ។",
                    scoreImpact=65,
                )
            )

        if encrypted_count > 0:
            findings.append(
                Finding(
                    code="ARCHIVE_ENCRYPTED",
                    severity="MEDIUM",
                    title=f"Password-Protected Archive ({encrypted_count} encrypted entries)",
                    titleKm=f"ឯកសារ ZIP ជាប់ពាក្យសម្ងាត់ ({encrypted_count} files)",
                    detail="Encrypted archives prevent antivirus scanners from inspecting payloads — a common Telegram evasion trick.",
                    detailKm="ឯកសារជាប់ password ការពារមិនឱ្យ antivirus ស្គេនខាងក្នុងបាន ដែលជនខិលខូចតែងផ្ញើ kèm password ក្នុងសារ។",
                    recommendation="Only extract if you personally requested this encrypted file.",
                    recommendationKm="ពន្លាបានលុះត្រាតែអ្នកជាអ្នកស្នើសុំផ្ទាល់ពីប្រភពទុកចិត្ត។",
                    scoreImpact=30,
                )
            )

        if nested_archives:
            sample = ", ".join(nested_archives[:3])
            findings.append(
                Finding(
                    code="ARCHIVE_NESTED",
                    severity="MEDIUM",
                    title=f"Nested Archive Detected ({len(nested_archives)})",
                    titleKm="មានឯកសារបង្រួមច្រើនជាន់ (Nested Archive)",
                    detail=f"Contains inner archive(s): {sample}",
                    detailKm=f"មាន ZIP/RAR លាក់ខាងក្នុងមួយជាន់ទៀត: {sample}",
                    recommendation="Be cautious of multi-layer archives hiding malware.",
                    recommendationKm="ប្រុងប្រយ័ត្នខ្ពស់ចំពោះឯកសារបង្រួមច្រើនជាន់។",
                    scoreImpact=20,
                )
            )

        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES or max_ratio > ZIP_BOMB_RATIO:
            findings.append(
                Finding(
                    code="ARCHIVE_ZIP_BOMB",
                    severity="HIGH",
                    title="Possible Zip Bomb / Extreme Compression Ratio",
                    titleKm="សង្ស័យថាជា Zip Bomb (ពន្លាធំខុសប្រក្រតី)",
                    detail=f"Declared size: {total_uncompressed} bytes, max compression ratio: {max_ratio:.1f}:1.",
                    detailKm=f"ទំហំពេលពន្លា {total_uncompressed:,} bytes (អត្រាបង្រួម {max_ratio:.1f}:1) អាចធ្វើឱ្យម៉ាស៊ីនគាំង។",
                    recommendation="Do NOT extract this archive.",
                    recommendationKm="កុំពន្លាឯកសារនេះ។",
                    scoreImpact=60,
                )
            )

        # Quick bounded static scan inside small non-encrypted members (never written to disk!)
        if is_apk and has_manifest:
            apk_findings = _scan_apk_indicators(zf, infos[:MAX_ENTRIES])
            findings.extend(apk_findings)

    return findings, entries, has_office_macro, is_apk


def _scan_apk_indicators(zf: zipfile.ZipFile, infos: list[zipfile.ZipInfo]) -> list[Finding]:
    """Scans raw AndroidManifest.xml and small DEX metadata inside APK for spyware permissions."""
    suspicious_perms = (
        b"BIND_ACCESSIBILITY_SERVICE",
        b"READ_SMS",
        b"SEND_SMS",
        b"RECEIVE_SMS",
        b"REQUEST_INSTALL_PACKAGES",
        b"SYSTEM_ALERT_WINDOW",
        b"BIND_DEVICE_ADMIN",
        b"READ_CALL_LOG",
    )
    matched: set[str] = set()
    budget = 12 * 1024 * 1024  # Read at most 12 MB total into RAM
    read_so_far = 0

    for info in infos:
        lower = info.filename.lower()
        if not (lower == "androidmanifest.xml" or lower.endswith(".dex")):
            continue
        if info.flag_bits & 0x1:
            continue
        if info.file_size <= 0 or read_so_far + info.file_size > budget:
            continue
        try:
            blob = zf.read(info.filename)
            read_so_far += len(blob)
            # Check both ASCII and UTF-16LE (Android binary XML stores strings in UTF-16LE)
            for perm in suspicious_perms:
                if perm in blob or perm.decode("ascii").encode("utf-16le") in blob:
                    matched.add(perm.decode("ascii"))
        except Exception:
            continue

    if not matched:
        return []

    sorted_perms = sorted(matched)
    severity = "CRITICAL" if (
        "BIND_ACCESSIBILITY_SERVICE" in matched or "SEND_SMS" in matched or "BIND_DEVICE_ADMIN" in matched
    ) else "HIGH"
    score = 70 if severity == "CRITICAL" else 45

    return [
        Finding(
            code="APK_RISKY_PERMISSIONS",
            severity=severity,
            title=f"APK Requests High-Risk Spyware / SMS Permissions ({len(sorted_perms)})",
            titleKm=f"ឯកសារ APK ស្នើសុំសិទ្ធិគ្រោះថ្នាក់ខ្ពស់ ({len(sorted_perms)})",
            detail="Detected permissions commonly abused by banking trojans / OTP stealers: "
            + ", ".join(sorted_perms),
            detailKm="រកឃើញសិទ្ធិដែលមេរោគលួចលុយ/លួច OTP តែងប្រើ: " + ", ".join(sorted_perms),
            recommendation="Never install APKs forwarded through Telegram. Use Google Play Store only.",
            recommendationKm="កុំដំឡើង APK ផ្ញើតាម Telegram។ ប្រើតែ Google Play Store ប៉ុណ្ណោះ។",
            scoreImpact=score,
        )
    ]
