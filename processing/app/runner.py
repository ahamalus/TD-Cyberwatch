"""Safe subprocess execution: argument lists only (never a shell), timeouts, rlimits."""
from __future__ import annotations

import os
import resource
import shutil
import subprocess
from typing import Sequence

from .config import get_settings
from .errors import EngineTimeout, EngineUnavailable, ProcessingError


def which(binary: str) -> str | None:
    return shutil.which(binary)


def require(binary: str) -> str:
    path = which(binary)
    if not path:
        raise EngineUnavailable(f"The '{binary}' engine is not installed on this processing node.")
    return path


def _limits(memory_mb: int):
    def apply():  # runs in the child before exec
        mem = memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.setsid()
    return apply


def run(args: Sequence[str], *, timeout: int | None = None, memory_mb: int | None = None,
        cwd: str | None = None, check: bool = True, env: dict | None = None,
        stdin: bytes | None = None) -> subprocess.CompletedProcess:
    s = get_settings()
    binary = require(args[0])
    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": cwd or "/tmp"}
    if env:
        child_env.update(env)
    try:
        proc = subprocess.run(
            [binary, *args[1:]], input=stdin, capture_output=True, cwd=cwd, env=child_env,
            timeout=timeout or s.subprocess_timeout,
            preexec_fn=_limits(memory_mb or s.subprocess_memory_mb),
        )
    except subprocess.TimeoutExpired as exc:
        raise EngineTimeout(f"{args[0]} exceeded the processing time limit.") from exc
    if check and proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")[-2000:]
        raise ProcessingError(f"{args[0]} failed: {err.strip() or 'exit code ' + str(proc.returncode)}",
                              code="engine_error")
    return proc
