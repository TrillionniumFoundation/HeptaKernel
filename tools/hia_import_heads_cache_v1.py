#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cache only import heads parsed from exactly identical immutable bytes."""
from __future__ import annotations
import ast
from collections import OrderedDict
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Cached import qualification requires assertions')
import author_getrusage_cached_observers_v1 as generation

CAPACITY = 256
_entries = OrderedDict()
_hits = 0
_parses = 0


def import_heads(path, raw, *, filename='<unknown>'):
    """Retain ast.walk order and duplicates; caller supplies fresh raw bytes.

    No filesystem result, byte read, hash, closure or critical AST is cached.
    Changed bytes are parsed again. Failed parses never install entries.
    """
    global _hits, _parses
    assert type(raw) is bytes and type(filename) is str
    key = (str(path), filename)
    previous = _entries.get(key)
    if previous is not None and previous[0] == raw:
        _entries.move_to_end(key)
        _hits += 1
        return previous[1]
    _parses += 1
    tree = ast.parse(raw, filename=filename)
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module.split('.')[0])
    result = tuple(names)
    _entries[key] = (raw, result)
    _entries.move_to_end(key)
    while len(_entries) > CAPACITY:
        _entries.popitem(last=False)
    return result


def statistics():
    return dict(entries=len(_entries), capacity=CAPACITY, hits=_hits, parses=_parses)


def clear_cache():
    """Explicit test boundary; never replaces or modifies another module."""
    global _hits, _parses
    _entries.clear()
    _hits = _parses = 0


def provenance_paths(root, module_path):
    root = Path(root).resolve()
    generated = str(Path(module_path).resolve().relative_to(root))
    originals = generation.originals_for(generated)
    copies = generation.generated_for(generated)
    return {root / name for name in (*generation.METADATA_PATHS, *originals, *copies)}


def generation_binding(root, module_path):
    root = Path(root).resolve()
    generated = str(Path(module_path).resolve().relative_to(root))
    return generation.binding(root, generation.generated_for(generated))
