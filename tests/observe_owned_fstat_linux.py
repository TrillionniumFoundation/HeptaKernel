#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe raw x86-64 Linux fstat on this process's own page boundaries.

This is a host observation, not execution of the repository's pinned Linux
source or any privileged HIA object. The companion binary emits complete
before/after pages so the verifier can check both the copied prefix and every
untouched byte. Partial progress is reported without requiring maximal progress.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

PAGE = 4096
REGION = 8192
STAT = 144
MASK = (1 << 64) - 1
FIELDS = ("prefix", "protection", "valid", "special", "high_fd", "descriptor",
          "address", "offset", "result", "cursor_before", "cursor_after",
          "alias_before", "alias_after")


def expected_cases():
    rows = [("full-first-page", 144, 3, 1, 0, 0),
            ("full-cross-page", 7, 3, 1, 0, 0)]
    for kind, protection in (("none", 0), ("readonly", 1)):
        for prefix in (0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 63, 64, 127, 143, 144):
            rows.append((f"boundary-{kind}-prefix-{prefix:03d}", prefix,
                         protection, 1, 0, 0))
    rows += [("bad-fd-before-readonly", 7, 1, 0, 0, 0),
             ("bad-fd-before-null", 0, 0, 0, 1, 0),
             ("valid-fd-null", 0, 0, 1, 1, 0),
             ("valid-fd-out-of-user-range", 0, 0, 1, 2, 0),
             ("high-fd-bits-ignored", 17, 3, 1, 0, 1)]
    return rows


def require(condition, message):
    if not condition:
        raise ValueError(message)


def signed(word):
    return word - (1 << 64) if word >> 63 else word


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def parse(data):
    cursor = 0

    def take(length):
        nonlocal cursor
        require(length <= len(data) - cursor, "truncated observation")
        value = data[cursor:cursor + length]
        cursor += length
        return value

    def word():
        return struct.unpack("<Q", take(8))[0]

    require(take(8) == b"HKFSREF1", "invalid packet header")
    count = word()
    require(count == len(expected_cases()), "incorrect case count")
    rows = []
    for index in range(count):
        require(word() == index, "nonsequential case index")
        name_length = word()
        require(0 < name_length < 128, "invalid case name length")
        name = take(name_length).decode("ascii")
        row = dict(zip(FIELDS, (word() for _ in FIELDS)))
        row.update(index=index, name=name, reference=take(STAT),
                   before=take(REGION), after=take(REGION))
        rows.append(row)
    require(take(8) == b"HKFSREND", "invalid packet footer")
    require(cursor == len(data), "trailing packet bytes")
    return rows


def validate_row(row, expected):
    name, prefix, protection, valid, special, high_fd = expected
    require(row["name"] == name, "case name mismatch")
    for field, value in zip(FIELDS[:5], expected[1:]):
        require(row[field] == value, f"{name}: unexpected {field}")
    reference = row["reference"]
    require(len(reference) == STAT, f"{name}: short stat reference")
    require(struct.unpack_from("<q", reference, 48)[0] == 73,
            f"{name}: reference file size is not 73")
    require(struct.unpack_from("<I", reference, 24)[0] & 0o170000 == 0o100000,
            f"{name}: reference is not a regular file")
    for position in (80, 96, 112):
        require(struct.unpack_from("<q", reference, position)[0] in range(10**9),
                f"{name}: invalid timestamp nanoseconds")
    for field in ("cursor_before", "cursor_after", "alias_before", "alias_after"):
        require(row[field] == 17, f"{name}: changed {field}")
    require((row["descriptor"] >> 32) == (0x13579bdf if high_fd else 0),
            f"{name}: unexpected descriptor high bits")
    offset = MASK if special else PAGE - prefix
    require(row["offset"] == offset, f"{name}: destination offset mismatch")
    if special:
        require(row["address"] == (0 if special == 1 else MASK),
                f"{name}: special destination mismatch")
    before = bytearray(((i * 37) ^ (i >> 3) ^ (row["index"] * 29)) & 0xff
                       for i in range(REGION))
    if not special:
        before[offset:offset + STAT] = bytes(value ^ 0xff for value in reference)
    require(row["before"] == bytes(before), f"{name}: initial full memory mismatch")
    copied = 0
    if valid and not special:
        while copied < STAT and row["after"][offset + copied] == reference[copied]:
            copied += 1
    expected_after = bytearray(before)
    if copied:
        expected_after[offset:offset + copied] = reference[:copied]
    require(row["after"] == bytes(expected_after),
            f"{name}: output is not an exact prefix or untouched bytes changed")
    full = valid and not special and (protection == 3 or prefix == STAT)
    expected_result = -9 if not valid else 0 if full else -14
    require(signed(row["result"]) == expected_result,
            f"{name}: unexpected return value {signed(row['result'])}")
    if full:
        require(copied == STAT, f"{name}: successful stat did not copy 144 bytes")
    elif valid and not special:
        require(copied <= prefix, f"{name}: copied beyond writable prefix")
        require(prefix == 0 or copied > 0, f"{name}: no progress in a writable prefix")
    else:
        require(copied == 0, f"{name}: descriptor/address rejection changed output")
    return {"name": name, "writable_prefix": prefix, "protection": protection,
            "valid_fd": bool(valid), "special_destination": special,
            "high_fd_bits": bool(high_fd), "raw_result_signed": expected_result,
            "copied_prefix": copied, "full_memory_compared": REGION * 2,
            "cursor_and_alias_unchanged": True,
            "maximal_writable_prefix_observed": copied == min(prefix, STAT)
                if valid and not special and protection != 3 else None}


def validate(rows):
    require(len(rows) == len(expected_cases()), "missing cases")
    base = rows[0]["address"] - rows[0]["offset"]
    require(base % PAGE == 0 and 0 < base < (1 << 47), "unexpected host page mapping")
    live = rows[0]["descriptor"]
    absent = rows[-5]["descriptor"]
    require(live != absent, "absent descriptor aliases the live descriptor")
    summaries = []
    for index, (row, expected) in enumerate(zip(rows, expected_cases())):
        require(row["index"] == index, "case index mismatch")
        require(row["reference"] == rows[0]["reference"], "reference metadata changed")
        require(row["descriptor"] & 0xffffffff == (live if row["valid"] else absent),
                "descriptor identity changed")
        if not row["special"]:
            require(row["address"] == base + row["offset"], "mapped destination changed")
        summaries.append(validate_row(row, expected))
    return summaries


def negative_controls(rows, packet):
    rejected = []
    for row, expected in zip(rows, expected_cases()):
        for field in ("result", "cursor_after", "alias_after", "before", "after"):
            damaged = copy.copy(row)
            if field in ("before", "after"):
                damaged[field] = bytes([row[field][0] ^ 1]) + row[field][1:]
            else:
                damaged[field] ^= 1
            try:
                validate_row(damaged, expected)
            except ValueError:
                rejected.append(f"{row['name']}:{field}")
            else:
                raise ValueError(f"observer accepted corrupt {row['name']}:{field}")
    for name, damaged in (("header", b"X" + packet[1:]),
                          ("footer", packet[:-1] + bytes([packet[-1] ^ 1])),
                          ("truncated", packet[:-1]),
                          ("trailing", packet + b"X")):
        try:
            parse(damaged)
        except ValueError:
            rejected.append(f"packet:{name}")
        else:
            raise ValueError(f"observer accepted corrupt packet:{name}")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cc", default=shutil.which("cc"))
    args = parser.parse_args()
    require(platform.machine() == "x86_64", "x86-64 Linux host required")
    require(platform.system() == "Linux", "Linux host required")
    require(os.sysconf("SC_PAGE_SIZE") == PAGE, "4 KiB host pages required")
    require(args.cc is not None, "C compiler not found")
    cc = Path(args.cc).resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = Path(__file__).resolve().parent / "linux_reference" / "owned_fstat_observer.c"
    script = Path(__file__).resolve()
    original_sources = {"observer": identity(source), "verifier": identity(script)}
    shutil.copyfile(source, output / source.name)
    shutil.copyfile(script, output / script.name)
    binary = output / "owned-fstat-linux-observer"
    compile_command = [str(cc), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                       str(output / source.name), "-o", str(binary)]
    compiled = subprocess.run(compile_command, capture_output=True, timeout=30)
    (output / "compile.stdout").write_bytes(compiled.stdout)
    (output / "compile.stderr").write_bytes(compiled.stderr)
    require(compiled.returncode == 0, f"observer compilation failed: {compiled.stderr!r}")
    executed = subprocess.run([str(binary)], capture_output=True, timeout=30)
    (output / "observation.bin").write_bytes(executed.stdout)
    (output / "observation.stderr").write_bytes(executed.stderr)
    require(executed.returncode == 0, f"observer exited {executed.returncode}: {executed.stderr!r}")
    require(not executed.stderr, "observer emitted unexpected stderr")
    rows = parse(executed.stdout)
    summaries = validate(rows)
    controls = negative_controls(rows, executed.stdout)
    require(original_sources == {"observer": identity(source), "verifier": identity(script)},
            "observer source changed during this campaign")
    cc_version = subprocess.run([str(cc), "--version"], capture_output=True, timeout=10)
    require(cc_version.returncode == 0, "compiler version query failed")
    (output / "compiler-version.txt").write_bytes(cc_version.stdout + cc_version.stderr)
    report = {
        "schema": "heptakernel.owned-fstat-linux-observation.v1",
        "status": "PASS_HOST_OBSERVATION", "full_linux_acceptance": "HOLD",
        "scope": "Finite raw Linux fstat calls on this process's own two mapped pages and memfd",
        "host": dict(platform.uname()._asdict()),
        "host_page_bytes": PAGE, "raw_syscall_number": 5,
        "stat_bytes": STAT, "raw_subject_calls": len(rows),
        "separate_libc_reference_calls": len(rows),
        "source": original_sources, "compiler": identity(cc),
        "compile_command": compile_command, "run_command": [str(binary)],
        "native_hia_objects_executed": 0, "guest_executions": 0,
        "pinned_linux_source_executed": False,
        "full_before_after_bytes_compared": len(rows) * REGION * 2,
        "all_cursor_alias_positions_unchanged": True,
        "all_outputs_exact_reference_prefix_with_unchanged_suffix_and_guards": True,
        "all_37_calls_use_nonzero_ignored_rdx": True,
        "descriptor_errors_precede_pointer_errors": True,
        "observer_corruption_controls_rejected": len(controls),
        "observer_corruption_controls": controls,
        "cases": summaries,
        "limits": [
            "The running host kernel release is recorded; it is not the pinned Linux commit.",
            "The libc metadata snapshot checks copy shape on one memfd, not HeptaKernel metadata identity.",
            "A failed user copy may copy less than the available prefix; no maximal-progress claim is required.",
            "This does not execute or qualify the HIA fstat wrapper or privileged usercopy terminal.",
        ],
    }
    report["files"] = {path.name: identity(path) for path in sorted(output.iterdir()) if path.is_file()}
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "calls": len(rows), "bytes_compared": report["full_before_after_bytes_compared"],
                      "controls_rejected": len(controls),
                      "partial_copies": [[row["name"], row["copied_prefix"]] for row in summaries
                                         if row["raw_result_signed"] == -14 and not row["special_destination"]]},
                     sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"owned fstat Linux observer: {error}", file=sys.stderr)
        raise SystemExit(1)
