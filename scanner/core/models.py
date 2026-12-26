"""Structured data models for Bonteay file scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
Verdict = Literal["SAFE", "CAUTION", "SUSPICIOUS", "MALICIOUS"]


@dataclass(slots=True)
class Finding:
    code: str
    severity: Severity
    title: str
    titleKm: str
    detail: str
    detailKm: str
    recommendation: str
    recommendationKm: str
    scoreImpact: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ArchiveEntry:
    name: str
    size: int
    compressedSize: int
    isEncrypted: bool
    isDangerous: bool
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    filename: str
    sizeBytes: int
    sha256: str
    detectedType: str
    detectedMime: str
    entropy: float
    riskScore: int
    verdict: Verdict
    summary: str
    summaryKm: str
    scannerVersion: str
    enginesUsed: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    archiveEntries: list[ArchiveEntry] = field(default_factory=list)
    scanDurationMs: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sizeBytes": self.sizeBytes,
            "sha256": self.sha256,
            "detectedType": self.detectedType,
            "detectedMime": self.detectedMime,
            "entropy": round(self.entropy, 3),
            "riskScore": self.riskScore,
            "verdict": self.verdict,
            "summary": self.summary,
            "summaryKm": self.summaryKm,
            "scannerVersion": self.scannerVersion,
            "enginesUsed": self.enginesUsed,
            "findings": [f.to_dict() for f in self.findings],
            "archiveEntries": [e.to_dict() for e in self.archiveEntries],
            "scanDurationMs": self.scanDurationMs,
        }
