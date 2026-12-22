#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Invocation-private byte snapshots and a finite, non-executable value graph."""
from __future__ import annotations
from contextlib import nullcontext
import hashlib
import json
import math
import os
from pathlib import Path
import stat

SCHEMA = "heptakernel.provenance-continuation-value-graph.v1"
_PATH_TYPE = type(Path())


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate snapshot JSON key")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError("Non-finite snapshot JSON constant: " + value)


def encode(value):
    nodes, memo, active = [], {}, set()

    def visit(item):
        kind = type(item)
        if item is None or kind in (bool, int, str):
            return item
        if kind is float:
            require(math.isfinite(item), "Non-finite continuation scalar")
            return item
        require(kind in (dict, list, tuple, _PATH_TYPE), "Unsupported continuation value type")
        identity = id(item)
        require(identity not in active, "Cyclic continuation values are unsupported")
        if identity in memo:
            return ["ref", memo[identity]]
        index = len(nodes)
        memo[identity] = index
        nodes.append(None)
        active.add(identity)
        if kind is dict:
            require(all(type(key) is str for key in item), "Continuation dictionary keys must be strings")
            node = ["dict", [[key, visit(child)] for key, child in item.items()]]
        elif kind in (list, tuple):
            node = ["list" if kind is list else "tuple", [visit(child) for child in item]]
        else:
            node = ["path", str(item)]
        active.remove(identity)
        nodes[index] = node
        return ["ref", index]

    root = visit(value)
    return dict(schema=SCHEMA, root=root, nodes=nodes)


def decode(document):
    require(type(document) is dict and set(document) == {"schema", "root", "nodes"} and
            document["schema"] == SCHEMA and type(document["nodes"]) is list,
            "Continuation graph envelope differs")
    nodes = document["nodes"]
    cache, visiting, reached = {}, set(), set()

    def visit(item):
        if item is None or type(item) in (bool, int, str):
            return item
        if type(item) is float:
            require(math.isfinite(item), "Non-finite continuation scalar")
            return item
        require(type(item) is list and len(item) == 2 and item[0] == "ref" and
                type(item[1]) is int and 0 <= item[1] < len(nodes), "Invalid continuation reference")
        index = item[1]
        require(index not in visiting, "Cyclic continuation reference")
        reached.add(index)
        if index in cache:
            return cache[index]
        visiting.add(index)
        node = nodes[index]
        require(type(node) is list and len(node) == 2 and type(node[0]) is str,
                "Invalid continuation node")
        tag, content = node
        if tag == "dict":
            require(type(content) is list, "Invalid dictionary node")
            value = {}
            for row in content:
                require(type(row) is list and len(row) == 2 and type(row[0]) is str and
                        row[0] not in value, "Invalid or duplicate continuation dictionary key")
                value[row[0]] = visit(row[1])
        elif tag in ("list", "tuple"):
            require(type(content) is list, "Invalid sequence node")
            children = [visit(child) for child in content]
            value = children if tag == "list" else tuple(children)
        elif tag == "path":
            require(type(content) is str, "Invalid path node")
            value = Path(content)
        else:
            raise ValueError("Unknown continuation node tag: " + tag)
        visiting.remove(index)
        cache[index] = value
        return value

    value = visit(document["root"])
    require(reached == set(range(len(nodes))), "Unreachable continuation nodes")
    return value


class BlobStore:
    """Files are accepted only through this invocation's private row registry."""
    def __init__(self, directory, *, quiet=nullcontext):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.quiet = quiet
        self.nonce = os.urandom(24).hex()
        self.rows = {}
        self.closed = False
        self.total_bytes = 0
        self.maximum_blob_bytes = 0

    def _registered(self, row):
        require(not self.closed and type(row) is dict and
                self.rows.get(row.get("path")) is row and
                row.get("invocation") == self.nonce, "Snapshot does not belong to this invocation")
        path = Path(row["path"])
        require(path.parent == self.directory and path.resolve() == path,
                "Snapshot escaped its private directory")
        mode = path.lstat().st_mode
        require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o400,
                "Snapshot is not a private read-only regular file")
        return path

    def put(self, raw, origin):
        require(not self.closed and type(raw) is bytes and type(origin) is dict,
                "Invalid snapshot payload or origin")
        # Origin is explicit finite data; no import name or callable is decoded.
        frozen_origin = json.loads(json.dumps(origin, sort_keys=True, allow_nan=False),
                                   object_pairs_hook=pairs, parse_constant=invalid_constant)
        with self.quiet():
            path = self.directory / ("%06d.blob" % len(self.rows))
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o400)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
            require(path.stat().st_size == len(raw), "Snapshot write was incomplete")
        row = dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                   invocation=self.nonce, origin=frozen_origin)
        self.rows[str(path)] = row
        self.total_bytes += len(raw)
        self.maximum_blob_bytes = max(self.maximum_blob_bytes, len(raw))
        return row

    def get(self, row, *, origin=None):
        with self.quiet():
            path = self._registered(row)
            if origin is not None:
                require(row["origin"] == origin, "Snapshot origin differs")
            raw = path.read_bytes()
            require(len(raw) == row["bytes"] and sha(raw) == row["sha256"],
                    "Snapshot bytes or identity changed")
            return raw

    def equals(self, row, raw):
        require(type(raw) is bytes, "Snapshot comparison needs complete bytes")
        require(len(raw) == row["bytes"] and sha(raw) == row["sha256"] and
                self.get(row) == raw, "Complete captured bytes differ")

    def compare_file(self, row, path):
        """Read every original byte again without retaining a whole second file."""
        with self.quiet():
            snapshot = self._registered(row)
            left_hash, right_hash, total = hashlib.sha256(), hashlib.sha256(), 0
            with Path(path).open("rb") as left, snapshot.open("rb") as right:
                while True:
                    first, second = left.read(65536), right.read(65536)
                    require(first == second, "Complete final input readback differs: " + str(path))
                    if not first:
                        break
                    total += len(first)
                    left_hash.update(first)
                    right_hash.update(second)
            require(total == row["bytes"] and left_hash.hexdigest() == row["sha256"] and
                    right_hash.hexdigest() == row["sha256"], "Final snapshot identity differs")

    def put_values(self, value, origin):
        envelope = dict(origin=origin, values=encode(value))
        raw = json.dumps(envelope, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        return self.put(raw, origin)

    def get_values(self, row, origin):
        raw = self.get(row, origin=origin)
        envelope = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
        require(type(envelope) is dict and set(envelope) == {"origin", "values"} and
                envelope["origin"] == origin, "Continuation origin envelope differs")
        return decode(envelope["values"])

    def close(self):
        self.closed = True
        self.rows.clear()

