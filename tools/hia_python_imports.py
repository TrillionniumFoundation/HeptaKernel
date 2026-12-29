#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static local import closure with a cache keyed only by complete source bytes.

Every closure call rereads every visited source and repeats all candidate-file
existence checks. Only the immutable import-name tuple from AST parsing is
cached; no filesystem result, file identity, validator outcome or proof is cached.
"""
from __future__ import annotations
import ast
from functools import lru_cache
from pathlib import Path

if not __debug__:
    raise SystemExit("Source dependency discovery requires assertions")

MAX_CACHED_SOURCE_BYTES = 256 * 1024

def _parse_import_names(source: bytes) -> tuple[str, ...]:
    names = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
            names.extend(node.module + "." + alias.name for alias in node.names)
    return tuple(names)

@lru_cache(maxsize=256)
def _cached_import_names(source: bytes) -> tuple[str, ...]:
    return _parse_import_names(source)

def import_names(source: bytes) -> tuple[str, ...]:
    """Return the exact retained AST walk's static import-name sequence."""
    if len(source) > MAX_CACHED_SOURCE_BYTES:
        return _parse_import_names(source)
    return _cached_import_names(source)

def local_import_closure(root: Path, seeds) -> set[Path]:
    """Preserve the existing ROOT/tools/tests candidate search and containment."""
    root = Path(root).resolve()
    pending = list(seeds)
    seen = set()
    while pending:
        path = Path(pending.pop()).resolve()
        if path in seen:
            continue
        assert path.is_relative_to(root) and path.is_file()
        seen.add(path)
        for name in import_names(path.read_bytes()):
            suffix = Path(*name.split(".")).with_suffix(".py")
            for candidate in (root / suffix, root / "tools" / suffix, root / "tests" / suffix):
                if candidate.is_file():
                    pending.append(candidate)
    return seen
