#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact source inverses for the two bitmap registrations in shared29.

The historical shared27 controls continue to inspect their exact original
runner and Make bytes. The separate bitmap integration tests inspect the live
shared29 bytes. This module performs only identity checks and text operations;
it is not imported by the native runner or its build, HOST or SAVED stages.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "tests/fixtures/linux_bitmap_native_integration/edits.json"
PLAN_SHA256 = "87dc1b40907bd11e953161215d92efec51aa75f780618e37cade6b8f5c98d2ee"


def identity(raw):
    assert type(raw) is bytes
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


@lru_cache(maxsize=1)
def plan():
    assert PLAN.resolve() == PLAN and PLAN.is_file() and not PLAN.is_symlink()
    raw = PLAN.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PLAN_SHA256
    value = json.loads(raw)
    assert value["schema"] == "heptakernel.bitmap-shared29-integration.v1"
    assert [row["path"] for row in value["files"]] == [
        "tests/linux_time64_native.py", "tools/linux_time64_native.mk",
        "tests/test_linux_time64_native_static.py"]
    return value


def restore(raw, row):
    """Reject altered candidates and restore every original byte, at fixed offsets."""
    assert identity(raw) == row["candidate"]
    text = raw.decode("ascii")
    previous_end = 0
    offset_delta = 0
    for edit in row["edits"]:
        assert type(edit["parent_offset"]) is int and type(edit["candidate_offset"]) is int
        assert edit["parent_offset"] >= previous_end
        assert edit["candidate_offset"] == edit["parent_offset"] + offset_delta
        previous_end = edit["parent_offset"] + len(edit["before"])
        offset_delta += len(edit["after"]) - len(edit["before"])
    for edit in reversed(row["edits"]):
        offset = edit["candidate_offset"]
        assert text[offset:offset + len(edit["after"])] == edit["after"]
        text = text[:offset] + edit["before"] + text[offset + len(edit["after"]):]
    restored = text.encode("ascii")
    assert identity(restored) == row["parent"]
    return restored


def parent_bytes_if_current(raw):
    """Normalize only one of the three exact measured shared29 inputs."""
    found = identity(raw)
    for row in plan()["files"]:
        if found == row["candidate"]:
            return restore(raw, row)
    return raw


def parent_text_if_current(text):
    return parent_bytes_if_current(text.encode("utf-8")).decode("utf-8")


def current_inputs():
    """Record actual compatibility inputs separately from historical subjects."""
    names = [row["path"] for row in plan()["files"]] + [
        "tests/linux_bitmap_native_integration.py",
        "tests/fixtures/linux_bitmap_native_integration/edits.json",
        "tests/test_linux_bitmap_native_integration.py",
    ]
    result = {}
    for name in names:
        path = ROOT / name
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        result[name] = identity(path.read_bytes()) | {"mode": path.stat().st_mode & 0o777}
    return result
