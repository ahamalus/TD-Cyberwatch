"""TrustData MetaStudio processing service.

Internal-only API consumed by the Laravel queue workers. Never expose this service publicly.
Authentication: `Authorization: Bearer <MS_INTERNAL_TOKEN>` (constant-time comparison).
"""
from __future__ import annotations

import hmac
import json
import logging
import shutil
import time
import traceback

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import ops  # noqa: F401  (registers operations)
from .config import get_settings
from .detect import detect
from .errors import InvalidInput, ProcessingError, UnsupportedFormat
from .registry import OPERATIONS
from .runner import which
from .storage import Context, resolve_inside

log = logging.getLogger("metastudio.processing")
app = FastAPI(title="TrustData MetaStudio Processing Service", version="1.0.0",
              docs_url=None, redoc_url=None, openapi_url="/internal/openapi.json")

ENGINES = ["exiftool", "qpdf", "gs", "soffice", "ffmpeg", "ffprobe", "tesseract", "mediainfo", "pdftoppm", "convert"]


def auth(authorization: str = Header(default="")):
    token = get_settings().internal_token
    supplied = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(supplied.encode(), token.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")


class InputFile(BaseModel):
    path: str = Field(..., max_length=500)
    name: str = Field(..., max_length=255)


class RunRequest(BaseModel):
    operation: str = Field(..., max_length=80)
    inputs: list[InputFile] = Field(..., min_length=1, max_length=500)
    params: dict = Field(default_factory=dict)
    output_dir: str = Field(..., max_length=500)


@app.get("/health")
def health():
    engines = {e: bool(which(e)) for e in ENGINES}
    libs = {}
    for mod in ("pymupdf", "pikepdf", "PIL", "mutagen", "docx", "openpyxl", "pptx", "pyhanko", "anthropic"):
        try:
            __import__(mod)
            libs[mod] = True
        except ImportError:
            libs[mod] = False
    s = get_settings()
    return {"status": "ok", "engines": engines, "libraries": libs, "operations": len(OPERATIONS),
            "ai_provider": s.ai_provider if s.ai_provider != "none" else None,
            "storage_writable": s.storage_root.exists()}


@app.get("/v1/operations", dependencies=[Depends(auth)])
def operations():
    return [{"id": o.id, "description": o.description, "accepts": sorted(o.accepts),
             "min_inputs": o.min_inputs, "max_inputs": o.max_inputs,
             "available": all(which(e) for e in o.engines)} for o in OPERATIONS.values()]


@app.post("/v1/run", dependencies=[Depends(auth)])
def run_operation(req: RunRequest):
    s = get_settings()
    op = OPERATIONS.get(req.operation)
    if not op:
        return _error(404, "unknown_operation", f"Unknown operation '{req.operation}'.")
    t0 = time.monotonic()
    out_dir = None
    try:
        if not (op.min_inputs <= len(req.inputs) <= op.max_inputs):
            raise InvalidInput(f"This tool accepts {op.min_inputs}–{op.max_inputs} file(s); {len(req.inputs)} supplied.")
        paths, names = [], []
        for i, f in enumerate(req.inputs):
            p = resolve_inside(f.path)
            if not p.is_file():
                raise InvalidInput(f"Input file '{f.name}' is missing from storage.")
            if p.stat().st_size > s.max_input_bytes:
                raise InvalidInput(f"'{f.name}' exceeds the maximum processing size.", code="limit_exceeded")
            det = detect(p)
            # Primary input must match the operation; secondary inputs (artwork, certificates…) are validated by the op.
            if i == 0 and "*" not in op.accepts and det.format not in op.accepts and det.family not in op.accepts:
                raise UnsupportedFormat(f"'{f.name}' is a {det.format.upper()} file, which this tool does not accept.")
            if det.family == "executable":
                raise UnsupportedFormat("Executable files are not processed.")
            paths.append(p)
            names.append(f.name)
        out_dir = resolve_inside(req.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        ctx = Context(paths, names, req.params or {}, out_dir)
        # JSON-safe: engine values (rationals, bytes, datetimes) are stringified rather than crashing the response
        data = json.loads(json.dumps(op.handler(ctx) or {}, default=str))
        # Clean hidden working dirs, then describe (and verify) outputs
        for child in out_dir.iterdir():
            if child.name.startswith(".") and child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
        outputs = []
        for o in ctx.outputs:
            if not o.path.exists() or o.path.stat().st_size == 0:
                raise ProcessingError("The processing engine produced an empty output.", code="empty_output")
            outputs.append(o.describe())
        return {"ok": True, "operation": op.id, "data": data, "outputs": outputs, "warnings": ctx.warnings,
                "duration_ms": int((time.monotonic() - t0) * 1000)}
    except ProcessingError as exc:
        _cleanup(out_dir)
        return _error(exc.status, exc.code, exc.message, exc.details)
    except Exception as exc:  # unexpected: never leak internals to the user
        _cleanup(out_dir)
        log.error("operation %s crashed: %s\n%s", req.operation, exc, traceback.format_exc())
        return _error(500, "internal_error", "The file could not be processed due to an unexpected engine error.",
                      {"exception": type(exc).__name__})


def _cleanup(out_dir):
    if out_dir is not None and out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)


def _error(status: int, code: str, message: str, details: dict | None = None):
    return JSONResponse(status_code=status, content={"ok": False, "error": {"code": code, "message": message,
                                                                             "details": details or {}}})
