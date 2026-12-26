"""Loopback-only FastAPI microservice exposing Bonteay's Python malware scanner core.

Bind strictly to 127.0.0.1. Requires `X-Scanner-Token` header when `SCANNER_INTERNAL_TOKEN` is set.
Files are analyzed strictly in memory and never executed or saved to disk.
"""

from __future__ import annotations

import hmac
import os

from fastapi import FastAPI, File, Header, HTTPException, UploadFile

from core.optional_engines import detect_available_engines
from core.scanner import SCANNER_VERSION, scan_bytes

MAX_FILE_BYTES = int(os.getenv("SCANNER_MAX_FILE_BYTES", str(25 * 1024 * 1024)))
INTERNAL_TOKEN = os.getenv("SCANNER_INTERNAL_TOKEN", "").strip()

app = FastAPI(
    title="Bonteay File Scanner Core",
    version=SCANNER_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _verify_internal_token(provided: str | None) -> None:
    if not INTERNAL_TOKEN:
        return
    if not provided or not hmac.compare_digest(provided.strip(), INTERNAL_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid scanner internal token.")


@app.get("/internal/v1/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "service": "bonteay-scanner",
        "version": SCANNER_VERSION,
        "engines": detect_available_engines(),
        "maxFileBytes": MAX_FILE_BYTES,
    }


@app.post("/internal/v1/scan")
async def scan_upload(
    file: UploadFile = File(...),
    x_scanner_token: str | None = Header(default=None, alias="X-Scanner-Token"),
) -> dict[str, object]:
    _verify_internal_token(x_scanner_token)

    chunks: list[bytes] = []
    total = 0
    chunk_size = 64 * 1024

    try:
        while True:
            chunk = await file.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum scan size ({MAX_FILE_BYTES} bytes).",
                )
            chunks.append(chunk)
    finally:
        await file.close()

    if total == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    payload = b"".join(chunks)
    report = scan_bytes(payload, file.filename or "unnamed")
    return report.to_dict()
