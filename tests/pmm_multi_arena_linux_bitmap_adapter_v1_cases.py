#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed legacy-model catalog for the native multi-arena bitmap adapter."""
from __future__ import annotations
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_pmm_multi_arena as legacy

MODEL_SHA256 = "43a5fb679b3c887eb45c1530d66297e6a05b0d3b99c15ef79c687111daf6bb7b"
SEED = 2026122701
ROLES = ("request", "io", "state")
SALTS = (0x91, 0xa7, 0xb3)


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def read_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key: " + key)
            result[key] = value
        return result
    def bad(value):
        raise ValueError("Non-finite JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def expected(request, io, state):
    """All roots, including private packet and preserved io[24:32]."""
    if len(io) != 64:
        return 1, (request, io, state), 0
    status, reply, after_state = legacy.model(request, 24, state)
    result = bytearray(io)
    result[:24] = reply
    expected_leaf_calls = 0
    if len(request) == 32:
        op, arg, b, c = struct.unpack("<4Q", request)
        valid = not b and not c and (
            op == 0 and 1 <= arg <= 1 << 40 and arg.bit_count() == 1
            or op == 1 and arg < legacy.LIMIT and not arg % legacy.PAGE)
        rows = legacy.decode(state) if valid else None
        if rows is not None:
            if op == 0:
                result[32:64] = struct.pack("<4Q", 0, 1, arg, 0)
                expected_leaf_calls = struct.unpack("<3Q", reply)[2] + 1 if status == 0 else len(rows)
            else:
                result[32:64] = struct.pack("<4Q", 1, arg, 1, 0)
                expected_leaf_calls = sum(r["base"] <= arg < r["base"] + r["pages"] * legacy.PAGE
                                          for r in rows)
    require(bytes(result[24:32]) == io[24:32], "Reserved io bytes changed in model")
    return status, (request, bytes(result), after_state), expected_leaf_calls


def catalog():
    require(sha(Path(legacy.__file__).read_bytes()) == MODEL_SHA256, "Legacy oracle identity changed")
    rows = []
    previous = {}
    def add(name, suite, request, state, io_size=64, chain=None):
        index = len(rows)
        io = bytes((index * 37 + i * 19 + 0x53) & 255 for i in range(io_size))
        status, after, leaf_calls = expected(request, io, state)
        prior = previous.get(chain) if chain is not None else None
        if prior is not None:
            require(state == rows[prior]["after"][2], "Broken reference lifecycle")
        row = dict(index=index, name=name, suite=suite, chain=chain,
                   chain_ordinal=0 if prior is None else rows[prior]["chain_ordinal"] + 1,
                   previous_call=prior, before=(request, io, state), status=status,
                   after=after, model_expected_leaf_calls=leaf_calls)
        rows.append(row)
        if chain is not None:
            previous[chain] = index
        return row
    for index, (request, reply_size, state) in enumerate(legacy.directed_cases()):
        add(f"original-{index:03d}", "original-directed", request, state,
            64 if reply_size == 24 else reply_size)
    require(len(rows) == 156, "Original catalog size changed")
    valid = legacy.pack([legacy.arena(0x503000, 9, 1, [3]), legacy.arena(0x901000, 65, 2)])
    for size in (24, 31, 32, 56, 63, 65, 72, 128):
        add(f"io-size-{size}", "io-shape", legacy.request(), valid, size)
    for index, request in enumerate((b"", bytes(31), bytes(33), legacy.request(9, 0),
        legacy.request(0, 0), legacy.request(1, 1), legacy.request(2, 1),
        legacy.request(0, 1, 1), legacy.request(1, legacy.LIMIT))):
        add(f"precedence-{index}", "error-precedence", request, bytes(48))
    for pages in (1, 7, 8, 9, 63, 64, 65, 65536):
        state = legacy.pack([legacy.arena(0x100000, pages)])
        for tag, request in (("count", legacy.request(2, 0)), ("claim", legacy.request()),
                             ("huge-align", legacy.request(0, 1 << 40))):
            add(f"pages-{pages}-{tag}", "page-boundaries", request, state)
    many = legacy.pack([legacy.arena(0x100000 + i * 0x10000, 9, 1, [1]) for i in range(32)])
    last = struct.unpack_from("<Q", many, 24 + 31 * 8)[0]
    corruptions = [("magic", 0, 0), ("pages", 8, 0), ("reserved", 24, 10),
                   ("free", 32, 0), ("pad40", 40, 1), ("pad56", 56, 1),
                   ("overlap", 16, 0x100000)]
    damaged = [(tag, legacy.setword(many, last + offset, value))
               for tag, offset, value in corruptions]
    tail = bytearray(many); tail[-1] |= 0x80
    damaged.append(("tail-bit", bytes(tail)))
    for tag, state in damaged:
        for operation, request in (("claim", legacy.request()),
                                   ("release", legacy.request(1, 0x101000)),
                                   ("count", legacy.request(2, 0))):
            row = add(f"late-{tag}-{operation}", "late-arena-refusal", request, state)
            require(row["status"] == 4 and row["after"][2] == state and
                    row["model_expected_leaf_calls"] == 0, "Late corruption must reject before mutation")
    for tag, request in (("claim", legacy.request()), ("release", legacy.request(1, 0x101000)),
                         ("count", legacy.request(2, 0))):
        add("arenas32-" + tag, "arena-count-boundary", request, many)
    for scenario in range(8):
        rng = random.Random(SEED + scenario)
        shift = scenario * 0x400000
        initial = legacy.pack([legacy.arena(0x901000 + shift, 33, 3),
            legacy.arena(0x503000 + shift, 9, 1), legacy.arena(0x701000 + shift, 65, 2)])
        state, live = initial, set()
        chain = f"lifecycle-{scenario}"
        row = add(chain + "-initial-count", "random-lifecycle", legacy.request(2, 0), state, chain=chain)
        for step in range(256):
            choice = rng.randrange(20)
            if choice < 11:
                request = legacy.request(0, rng.choice((1, 1, 2, 4, 8, 16, 1 << 40)))
            elif choice < 16 and live:
                request = legacy.request(1, rng.choice(sorted(live)))
            elif choice < 19:
                request = legacy.request(2, 0)
            else:
                request = legacy.request(1, legacy.LIMIT)
            row = add(f"{chain}-step-{step:03d}", "random-lifecycle", request, state, chain=chain)
            op = struct.unpack_from("<Q", request)[0]
            if row["status"] == 0 and op in (0, 1):
                address = struct.unpack_from("<Q", row["after"][1], 8)[0]
                if op == 0:
                    require(address not in live, "Model returned a live page twice")
                    live.add(address)
                else:
                    live.remove(address)
            state = row["after"][2]
        for index, address in enumerate(sorted(live, reverse=True)):
            row = add(f"{chain}-drain-{index:03d}", "random-lifecycle",
                      legacy.request(1, address), state, chain=chain)
            require(row["status"] == 0, "Model drain failed")
            state = row["after"][2]
        require(state == initial, "Reference lifecycle did not restore all arena bytes")
        add(chain + "-final-count", "random-lifecycle", legacy.request(2, 0), state, chain=chain)
    return rows


def serializable(row):
    return {**{k: v for k, v in row.items() if k not in ("before", "after")},
            "before": [value.hex() for value in row["before"]],
            "after": [value.hex() for value in row["after"]]}


def catalog_identity(rows=None):
    rows = catalog() if rows is None else rows
    raw = b"".join(canonical(serializable(row)) for row in rows)
    return dict(cases=len(rows), sha256=sha(raw), bytes=len(raw),
                suites=dict(sorted(Counter(row["suite"] for row in rows).items())),
                statuses=dict(sorted(Counter(str(row["status"]) for row in rows).items())),
                seed=SEED, model_expected_leaf_calls=sum(row["model_expected_leaf_calls"] for row in rows),
                lifecycle_chains=8)


def mapping(payload, salt):
    size = ((len(payload) + 64 + 4095) // 4096) * 4096
    offset = size - len(payload)
    return offset, bytes([salt]) * offset + payload


if __name__ == "__main__":
    print(json.dumps(catalog_identity(), sort_keys=True, indent=2))
