"""Operation registry. Each operation declares accepted families/formats and its handler."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .storage import Context


@dataclass
class Operation:
    id: str
    handler: Callable[[Context], dict | None]
    accepts: set[str]          # detected formats or families; "*" accepts anything
    min_inputs: int = 1
    max_inputs: int = 1
    engines: tuple[str, ...] = ()
    description: str = ""


OPERATIONS: dict[str, Operation] = {}


def op(id: str, *, accepts: set[str] | str = "*", min_inputs: int = 1, max_inputs: int = 1,
       engines: tuple[str, ...] = (), description: str = ""):
    acc = {accepts} if isinstance(accepts, str) else set(accepts)

    def deco(fn):
        OPERATIONS[id] = Operation(id, fn, acc, min_inputs, max_inputs, engines, description or (fn.__doc__ or "").strip())
        return fn
    return deco
