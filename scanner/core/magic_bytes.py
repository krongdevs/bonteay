"""True binary magic-byte identification and extension spoofing detection."""

from __future__ import annotations

from .models import Finding

EXECUTABLE_TYPES: frozenset[str] = frozenset(
    {
        "PE_EXECUTABLE",
        "ELF_EXECUTABLE",
        "MACHO_EXECUTABLE",
        "SCRIPT_SHEBANG",
        "WINDOWS_LNK",
        "JAVA_CLASS",
        "OLE_COMPOUND",
    }
)

# Extensions that claim to be safe non-executable media or documents
STRICT_BENIGN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".txt",
        ".csv",
        ".json",
        ".xml",
        ".mp3",
        ".mp4",
        ".wav",
        ".docx",
        ".xlsx",
        ".pptx",
    }
)


def detect_magic(data: bytes) -> tuple[str, str]:
    """Returns (detected_type_code, mime_type) from leading magic bytes."""
    if not data:
        return ("EMPTY", "application/octet-stream")

    head = data[:64]

    if head.startswith(b"MZ"):
        return ("PE_EXECUTABLE", "application/vnd.microsoft.portable-executable")
    if head.startswith(b"\x7fELF"):
        return ("ELF_EXECUTABLE", "application/x-elf")
    if head[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        # Distinguish Java class files from universal Mach-O binaries heuristically
        if head[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8:
            major = int.from_bytes(data[6:8], "big")
            if 44 <= major <= 75:
                return ("JAVA_CLASS", "application/java-vm")
        return ("MACHO_EXECUTABLE", "application/x-mach-binary")
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return ("OLE_COMPOUND", "application/x-ole-storage")
    if head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return ("WINDOWS_LNK", "application/x-ms-shortcut")
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return ("ZIP_CONTAINER", "application/zip")
    if head.startswith(b"Rar!\x1a\x07\x00") or head.startswith(b"Rar!\x1a\x07\x01\x00"):
        return ("RAR_ARCHIVE", "application/vnd.rar")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ("SEVENZIP_ARCHIVE", "application/x-7z-compressed")
    if head.startswith(b"\x1f\x8b\x08"):
        return ("GZIP_ARCHIVE", "application/gzip")
    if head.startswith(b"MSCF"):
        return ("CAB_ARCHIVE", "application/vnd.ms-cab-compressed")
    if head.startswith(b"%PDF-"):
        return ("PDF_DOCUMENT", "application/pdf")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("PNG_IMAGE", "image/png")
    if head.startswith(b"\xff\xd8\xff"):
        return ("JPEG_IMAGE", "image/jpeg")
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return ("GIF_IMAGE", "image/gif")
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return ("WEBP_IMAGE", "image/webp")
    if head.startswith(b"#!"):
        return ("SCRIPT_SHEBANG", "text/x-shellscript")
    if head[:4] == b"dex\n":
        return ("ANDROID_DEX", "application/vnd.android.dex")

    # Check if payload is mostly printable text
    sample = data[:2048]
    try:
        sample.decode("utf-8")
        if b"\x00" not in sample:
            return ("TEXT", "text/plain")
    except UnicodeDecodeError:
        pass

    return ("BINARY_UNKNOWN", "application/octet-stream")


def check_magic_mismatch(
    detected_type: str, final_ext: str
) -> list[Finding]:
    """Flags spoofed files where true magic bytes contradict the declared extension."""
    findings: list[Finding] = []

    if detected_type in EXECUTABLE_TYPES and final_ext in STRICT_BENIGN_EXTENSIONS:
        # Legacy .doc/.xls/.ppt use OLE_COMPOUND legitimately, so skip those if not in STRICT_BENIGN_EXTENSIONS
        findings.append(
            Finding(
                code="MAGIC_EXTENSION_MISMATCH_EXEC",
                severity="CRITICAL",
                title=f"Disguised Executable Hidden as {final_ext}",
                titleKm=f"ឯកសារក្លែងបន្លំ! ជាកម្មវិធីពិតប្រាកដ ({detected_type}) តែប្តូរឈ្មោះជា {final_ext}",
                detail=f"File declares extension '{final_ext}' but its actual binary signature is {detected_type}.",
                detailKm=f"ឯកសារនេះប្រើឈ្មោះកន្ទុយ '{final_ext}' ប៉ុន្តែទិន្នន័យពិតខាងក្នុងគឺ {detected_type} (កម្មវិធី/ស្គ្រីប)។",
                recommendation="Do NOT open. This is a classic malware disguise technique.",
                recommendationKm="កុំបើកជាដាច់ខាត! នេះជាល្បិចបន្លំមេរោគដ៏គ្រោះថ្នាក់។",
                scoreImpact=85,
            )
        )
    elif detected_type == "ZIP_CONTAINER" and final_ext in {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".txt"}:
        findings.append(
            Finding(
                code="MAGIC_EXTENSION_MISMATCH_ARCHIVE",
                severity="HIGH",
                title=f"Archive / APK Disguised as {final_ext}",
                titleKm=f"ឯកសារ ZIP/APK ត្រូវបានបន្លំកន្ទុយជា {final_ext}",
                detail=f"Declared as '{final_ext}' but actual content is a ZIP/APK/JAR container.",
                detailKm=f"ឈ្មោះឯកសារបង្ហាញជា '{final_ext}' ប៉ុន្តែខាងក្នុងគឺជា file បង្រួម ZIP/APK/JAR។",
                recommendation="Do not open or rename without verifying source.",
                recommendationKm="កុំបើក ឬពន្លា មុននឹងផ្ទៀងផ្ទាត់ប្រភពច្បាស់លាស់។",
                scoreImpact=50,
            )
        )
    elif detected_type == "ANDROID_DEX" and final_ext != ".dex":
        findings.append(
            Finding(
                code="DISGUISED_ANDROID_DEX",
                severity="CRITICAL",
                title=f"Android Executable DEX Hidden as {final_ext or 'unknown'}",
                titleKm="រកឃើញ Android DEX code លាក់ក្នុងឯកសារ",
                detail="File starts with Dalvik Executable (DEX) magic bytes commonly used in Android malware payloads.",
                detailKm="ឯកសារនេះជា code កម្មវិធី Android (DEX) ដែលអាចជា payload មេរោគលើទូរស័ព្ទ។",
                recommendation="Delete immediately.",
                recommendationKm="សូមលុបចោលភ្លាម។",
                scoreImpact=75,
            )
        )

    return findings
