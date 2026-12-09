#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind an inventory leaf to its immutable pinned Git tree and blob bytes."""
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        check=True, timeout=40, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def pinned_regular_blob(repo: Path, commit: str, path: bytes, record: dict) -> bytes:
    """Do not let self-consistent ledger hashes select a different source blob.

    A local replacement ref must not change the table behind a pinned object
    ID. The leaf's mode, type, ID and size come from the original commit tree;
    a separate Git blob hash binds the returned bytes to that ID.
    """
    raw = git(repo, "ls-tree", "--full-tree", "-l", "-z", commit,
              "--", path.decode("ascii"))
    entries = raw.split(b"\0")
    if len(entries) != 2 or entries[-1] != b"":
        raise ValueError("pinned tree path must identify exactly one regular blob")
    metadata, separator, observed_path = entries[0].partition(b"\t")
    fields = metadata.split()
    if separator != b"\t" or observed_path != path or len(fields) != 4:
        raise ValueError("malformed pinned tree path entry")
    mode, kind, oid, size = fields
    if (mode not in (b"100644", b"100755") or kind != b"blob"
            or not size.isdigit()):
        raise ValueError("pinned tree path is not a regular blob")
    if (record.get("mode") != mode.decode("ascii")
            or record.get("type") != "blob"
            or record.get("oid") != oid.decode("ascii")
            or type(record.get("size")) is not int
            or record["size"] != int(size)):
        raise ValueError("source ledger entry does not match pinned tree path")
    blob = git(repo, "cat-file", "blob", oid.decode("ascii"))
    header = b"blob " + str(len(blob)).encode("ascii") + b"\0"
    if (len(blob) != int(size)
            or hashlib.sha1(header + blob).hexdigest().encode("ascii") != oid):
        raise ValueError("pinned source blob object identity mismatch")
    return blob
