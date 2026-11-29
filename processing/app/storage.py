"""Path confinement and output bookkeeping for the shared storage volume."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .config import get_settings
from .detect import detect
from .errors import InvalidInput, SecurityViolation


def resolve_inside(relative: str) -> Path:
    """Resolve a storage-relative path, refusing anything that escapes the storage root."""
    root = get_settings().storage_root.resolve()
    if not relative or "\x00" in relative or relative.startswith("/") or "\\" in relative:
        raise SecurityViolation("Invalid storage path.")
    candidate = (root / relative).resolve()
    if candidate != root and root not in candidate.parents:
        raise SecurityViolation("Path escapes the storage root.")
    return candidate


def safe_name(name: str, default: str = "file") -> str:
    name = unicodedata.normalize("NFKC", name or "").replace("\x00", "")
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^\w.\- ()\[\]]+", "_", name, flags=re.UNICODE).strip(" ._")
    return (name or default)[:180]


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Output:
    path: Path
    name: str
    role: str = "result"

    def describe(self) -> dict:
        root = get_settings().storage_root.resolve()
        d = detect(self.path)
        return {
            "path": str(self.path.resolve().relative_to(root)),
            "name": self.name,
            "role": self.role,
            "mime": d.mime,
            "format": d.format,
            "size": self.path.stat().st_size,
            "sha256": sha256_of(self.path),
        }


@dataclass
class Context:
    """Everything an operation receives. Operations must only write inside `out_dir`."""
    inputs: list[Path]
    input_names: list[str]
    params: dict
    out_dir: Path
    outputs: list[Output] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def output(self, name: str, role: str = "result") -> Path:
        name = safe_name(name)
        path = self.out_dir / name
        stem, dot, ext = name.rpartition(".")
        i = 1
        while path.exists():
            path = self.out_dir / (f"{stem}-{i}.{ext}" if dot else f"{name}-{i}")
            i += 1
        self.outputs.append(Output(path, path.name, role))
        return path

    def stem(self, i: int = 0) -> str:
        n = self.input_names[i] if i < len(self.input_names) else "file"
        return safe_name(n.rsplit(".", 1)[0] if "." in n else n)

    def one(self) -> Path:
        if len(self.inputs) != 1:
            raise InvalidInput("This operation requires exactly one file.")
        return self.inputs[0]

    def at_least(self, n: int) -> list[Path]:
        if len(self.inputs) < n:
            raise InvalidInput(f"This operation requires at least {n} files.")
        return self.inputs
