#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ext2 parent traversal and unchanged full-state publication model."""
from __future__ import annotations
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Model checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import ext2_typed_openat_v1_reference as previous

owner, metadata = previous.owner, previous.metadata
MASK, CONTEXT, PATH_BYTES = previous.MASK, previous.CONTEXT, previous.PATH_BYTES
EXPORT = "native_ext2_typed_openat_v2"
require, AdmissionError = previous.require, previous.AdmissionError


def resolve(image, before, path, trace):
    """Walk immutable raw ext2 records using struct-based reference readers."""
    rawfd = owner.get(before, 24) & 0xffffffff
    expected_size = None
    if path.startswith(b"/") or rawfd == previous.AT_FDCWD:
        current = 2
    else:
        state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
        require(rawfd < 8 and state["fd"][rawfd][1] != 0, 9, "relative-fd")
        row = owner.ROWS + 64 * (state["fd"][rawfd][1] - 1)
        require(owner.get(before, row) == 2, 20, "relative-fd-kind")
        current, expected_size = owner.get(before, row + 24), owner.get(before, row + 32)
    sb = metadata.admit_super(image)
    if expected_size is not None:
        at, mode = metadata.admit_inode(image, current, sb)
        require(mode & 0xf000 == 0x4000 and metadata.u32(image, at + 4) == expected_size,
                5, "relative-directory-binding")
    position = 0
    while position < len(path):
        at, mode = metadata.admit_inode(image, current, sb)
        require(mode & 0xf000 == 0x4000, 20, "component-current-kind")
        if path[position:position + 1] == b"/":
            position += 1
            continue
        end = path.find(b"/", position)
        if end < 0:
            end = len(path)
        component = path[position:end]
        require(len(component) <= 255, 36, "component-length")
        if component == b".":
            trace.append(dict(kind="logical-dot", inode=current))
        elif component == b".." and current == 2:
            trace.append(dict(kind="root-parent-clamp", inode=2))
        elif component == b"..":
            parent = previous.find_name(image, sb, at, component, trace)
            require(parent != current, 5, "nonroot-self-parent")
            _parent_at, parent_mode = metadata.admit_inode(image, parent, sb)
            require(parent_mode & 0xf000 == 0x4000, 20, "parent-not-directory")
            trace.append(dict(kind="parent-inode-admission", child=current, parent=parent))
            current = parent
        else:
            current = previous.find_name(image, sb, at, component, trace)
        position = end
    _at, mode = metadata.admit_inode(image, current, sb)
    return current, mode & 0xf000


def prepare(image, before, captured):
    """Read-only result: packed kind/inode or the original negative errno."""
    trace = []
    try:
        require(len(before) == CONTEXT and len(captured) == PATH_BYTES, 22, "shape")
        require(previous.regular.bound(before), 5, "bound")
        require(owner.get(before) == 257, 38, "syscall-number")
        flags = owner.get(before, 40) & 0xffffffff
        require(flags in previous.FLAGS, 95, "flags-profile")
        previous.allocation(before)
        end = captured.find(b"\0")
        require(end >= 0, 36, "capture-no-nul")
        require(end > 0, 2, "capture-empty")
        inode, kind = resolve(image, before, captured[:end], trace)
        return dict(code=((2 if kind == 0x4000 else 3) << 32) | inode,
                    inode=inode, kind=kind, trace=trace)
    except AdmissionError as error:
        return dict(code=-error.errno & MASK, stage=error.stage, trace=trace)


def explain(image, before, captured):
    result = prepare(image, before, captured)
    if result["code"] >= 1 << 63:
        return dict(result, context=before)
    inode, kind = result["inode"], result["kind"]
    flags = owner.get(before, 40) & 0xffffffff
    if flags & previous.O_DIRECTORY and kind != 0x4000:
        return dict(result, code=-20 & MASK, context=before, stage="directory-flag")
    payload, error = None, None
    if kind == 0x4000:
        try:
            payload = previous.directory_payload(image, inode)
        except AdmissionError as failure:
            error = failure.errno
    code, after = previous.publish_fact(image, before, inode, kind, payload, error)
    return dict(result, code=code, context=after, stage="publication")


def expected_prepare(row):
    """Literal/tree facts are authored before serialization, outside the parser."""
    fact = row["fact"]
    if fact.get("errno") is not None:
        # O_DIRECTORY is checked by the retained final adapter, after prepare.
        if fact.get("prepare_inode") is None:
            return -fact["errno"] & MASK
        return (3 << 32) | fact["prepare_inode"]
    return ((2 if fact["kind"] == 0x4000 else 3) << 32) | fact["inode"]


def expected(row):
    return previous.expected(row)


def logical_target(nodes, parents, path, start=2):
    """Expected tree walk uses authored parent edges, never serialized '..'."""
    current, position = start, 0
    while position < len(path):
        node = nodes[current]
        require(node["kind"] != 0xa000, 40, "logical-current-symlink")
        require(node["kind"] in (0x4000, 0x8000), 95, "logical-current-special")
        require(node["kind"] == 0x4000, 20, "logical-current-type")
        if path[position:position + 1] == b"/":
            position += 1
            continue
        end = path.find(b"/", position)
        if end < 0:
            end = len(path)
        component = path[position:end]
        require(len(component) <= 255, 36, "logical-component-length")
        if component == b"..":
            current = parents[current]
        elif component != b".":
            entries = [inode for name, inode, _ in node["entries"]
                       if inode and name == component]
            require(len(entries) == 1, 2 if not entries else 5, "logical-name")
            current = entries[0]
        position = end
    kind = nodes[current]["kind"]
    require(kind != 0xa000, 40, "logical-symlink")
    require(kind in (0x4000, 0x8000), 95, "logical-special")
    return current, kind
