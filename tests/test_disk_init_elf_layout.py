#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently check the runtime's native fixed ELF layout owner.

This tests ordinary native code over resident, disjoint roots. The caller must
first perform complete ELF admission; guest execution is a separate campaign.
The 27-case matrix was first executed against the locked views compiler before
being incorporated into this source-bound runtime harness.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native layout qualification requires Python assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_runtime as runtime
import test_elf64_load_segments as admission_oracle

SYMBOL = "native_disk_init_elf_layout"
sha, identity = runtime.sha, runtime.identity


class Buffer:
    def __init__(self, payload):
        self.payload_before = payload
        self.before = b"\x6d" * 32 + payload + b"\xb7" * 32
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32

    def observed(self):
        raw = self.owner.raw
        assert raw[:32] == self.before[:32]
        assert raw[-32:] == self.before[-32:]
        return raw[32:-32]


def authored_image(code_size=512, data_size=1024, entry=0x40000100, kind=2):
    """Author complete ELF bytes without using the native layout algorithm."""
    image = bytearray(8192)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", image, 16,
                     kind, 62, 1, entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64,
                     1, 5, 0, 0x40000000, 0x40000000,
                     code_size, 4096, 4096)
    struct.pack_into("<IIQQQQQQ", image, 120,
                     1, 6, 4096, 0x40004000, 0x40004000,
                     data_size, 16384, 4096)
    return bytes(image)


def header_metadata(image):
    return struct.pack("<4Q",
        struct.unpack_from("<Q", image, 24)[0],
        struct.unpack_from("<Q", image, 32)[0],
        struct.unpack_from("<H", image, 54)[0],
        struct.unpack_from("<H", image, 56)[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    built = runtime.verify_runtime(args.runtime_report.resolve())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(
        schema="heptakernel.disk-init-elf-layout-host.v1",
        status="FAIL", runtime_qualified=False, actual_guest_executions=0,
        full_linux_acceptance="HOLD", complete_elf_validator=False,
        caller_complete_elf_admission_required=True,
        runtime_report=identity(args.runtime_report.resolve()),
        native_calls=0, accepted_calls=0, refusal_calls=0,
        complete_root_bytes_compared=0, cases=[])
    save = lambda: (output / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        paths = {Path(__file__).resolve(), Path(admission_oracle.__file__).resolve()}
        sources = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
        for name, row in sources.items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            data = (ROOT / name).read_bytes()
            assert sha(data) == row["sha256"]
            target.write_bytes(data)
        report["source_inputs"] = sources

        graph = built["native"]["boot_graph"]
        library_path = Path(graph["linked"]["path"])
        library = C.CDLL(str(library_path))
        function = getattr(library, SYMBOL)
        function.argtypes = [C.c_void_p, C.c_size_t] * 3
        function.restype = C.c_uint32
        parsed = runtime.elf(library_path.read_bytes())
        load = C.cast(function, C.c_void_p).value - parsed["symbols"][SYMBOL]["value"]
        text = parsed["sections"][".text"]
        assert C.string_at(load + text["address"], text["size"]) == text["data"]

        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8") as trace:
            def execute(label, image, metadata, expected_status, lengths=None):
                before = (image, metadata, b"\xa5" * 40)
                roots = [Buffer(data) for data in before]
                ranges = sorted((C.addressof(root.owner),
                                 C.addressof(root.owner) + len(root.before))
                                for root in roots)
                assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
                sizes = lengths if lengths is not None else [len(image), len(metadata), 40]
                arguments = [item for root, size in zip(roots, sizes)
                             for item in (root.pointer, size)]
                actual_status = int(function(*arguments))
                assert actual_status == expected_status, (label, actual_status, expected_status)
                observed = tuple(root.observed() for root in roots)
                expected_output = (
                    struct.pack("<5Q", 0x40002000,
                        struct.unpack_from("<Q", image, 24)[0],
                        0x40000040, 56, 2)
                    if expected_status == 0 else before[2])
                assert observed == (image, metadata, expected_output), label
                row = dict(label=label, status=actual_status,
                    root_lengths=list(sizes),
                    inputs_sha256=[sha(value) for value in before],
                    outputs_sha256=[sha(value) for value in observed])
                trace.write(json.dumps(dict(row, before_hex=[v.hex() for v in before],
                    after_hex=[v.hex() for v in observed],
                    allocation_ranges=ranges), sort_keys=True) + "\n")
                report["cases"].append(row)
                report["native_calls"] += 1
                report["accepted_calls" if actual_status == 0 else "refusal_calls"] += 1
                report["complete_root_bytes_compared"] += sum(map(len, observed))

            for code_size in (256, 512, 4096):
                for data_size in (0, 1, 4096):
                    image = authored_image(code_size, data_size, 0x40000000 + code_size - 1)
                    assert admission_oracle.reference(image) == 0
                    execute(f"complete-elf-{code_size}-{data_size}",
                            image, header_metadata(image), 0)

            image = authored_image()
            metadata = header_metadata(image)
            for word in range(4):
                changed = bytearray(metadata)
                changed[word * 8] ^= 1
                execute(f"metadata-mismatch-{word}", image, bytes(changed), 2)

            for root, size in ((0, 175), (0, 65537), (1, 31), (1, 33), (2, 39), (2, 41)):
                lengths = [8192, 32, 40]
                lengths[root] = size
                execute(f"root-shape-{root}-{size}", image, metadata, 1, lengths)

            for label, offset, encoding, value in (
                ("dynamic", 16, "H", 3),
                ("code-flags", 68, "I", 4),
                ("code-memsz", 104, "Q", 4095),
                ("data-offset", 128, "Q", 8192),
                ("data-flags", 124, "I", 4),
                ("data-vaddr", 136, "Q", 0x40005000),
                ("data-memsz", 160, "Q", 8192),
                ("header-coverage", 96, "Q", 175),
            ):
                changed = bytearray(image)
                struct.pack_into("<" + encoding, changed, offset, value)
                execute(label, bytes(changed), metadata, 8)

        assert (report["native_calls"], report["accepted_calls"], report["refusal_calls"]) == (27, 9, 18)
        assert C.string_at(load + text["address"], text["size"]) == text["data"]
        runtime.verify_runtime(args.runtime_report.resolve())
        for name, row in sources.items():
            assert identity(ROOT / name) == row
            assert sha((output / "inputs" / name).read_bytes()) == row["sha256"]
        report.update(status="PASS",
            loaded_native_text_unchanged=True,
            complete_roots_and_canaries_compared=True,
            native_layout=built["native"]["boot_policy"]["native"],
            native_graph=graph["linked"],
            trace=identity(output / "calls.jsonl.gz"))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in
        ("status", "native_calls", "accepted_calls", "refusal_calls",
         "complete_root_bytes_compared")}))


if __name__ == "__main__":
    main()
