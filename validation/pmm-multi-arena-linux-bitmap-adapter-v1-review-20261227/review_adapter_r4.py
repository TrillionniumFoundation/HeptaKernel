#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent functional review of the fixed r4 adapter; does not compile subjects."""
from pathlib import Path
import argparse
import ctypes as C
import hashlib
import json
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Review requires assertions")
ROOT = Path(__file__).resolve().parents[2]
MODEL_SHA = "43a5fb679b3c887eb45c1530d66297e6a05b0d3b99c15ef79c687111daf6bb7b"
ADAPTER_SHA = "5f7b3501c1e2c5f77abdcd0d7cf38c44d4e6518cdf42bcafa7b32f3f69969893"
CALLER_AUTHOR_SHA = "1b56db30a582838194e259c4fe60b558bc8d4a523bd734432a1ba5569befb6c9"
for relative, digest in (("tests/test_pmm_multi_arena.py", MODEL_SHA),
                         ("tools/author_disk_init_bitmap_pmm_callers_v2.py", CALLER_AUTHOR_SHA)):
    assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == digest
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hia_primitives_native as native
import test_pmm_multi_arena as model
import author_disk_init_bitmap_pmm_callers_v2 as callers


def review(probe, leaf_object):
    source = (probe / "adapter.hepta").read_bytes()
    assert hashlib.sha256(source).hexdigest() == ADAPTER_SHA
    assert ((probe / "compile-0.stdout").read_bytes() == (probe / "adapter.o").read_bytes()
            == (probe / "compile-1.stdout").read_bytes())
    parsed = native.elf((probe / "adapter.so").read_bytes())
    leaf = native.elf(leaf_object.read_bytes())
    imports = [row["name"] for row in native.elf((probe / "adapter.o").read_bytes())["records"]
               if row["name"] and row["section"] == 0]
    assert imports == ["pmm_contiguous"]
    assert parsed["sections"][".text"]["data"].count(leaf["sections"][".text"]["data"]) == 1
    decoder = Path(shutil.which("objdump")).resolve()
    listing = subprocess.run([str(decoder), "-d", "--no-show-raw-insn", str(probe / "adapter.so")],
                             capture_output=True, check=True, text=True).stdout
    calls = [line for line in listing.splitlines() if "call" in line and "<pmm_contiguous>" in line]
    assert len(calls) == 1
    library = C.CDLL(str(probe / "adapter.so"))
    function = library.native_disk_init_pmm_pages_linux_bitmap_v2
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    text = parsed["sections"][".text"]["data"]
    address = (C.cast(function, C.c_void_p).value
               - parsed["symbols"]["native_disk_init_pmm_pages_linux_bitmap_v2"]["value"]
               + parsed["sections"][".text"]["address"])
    assert C.string_at(address, len(text)) == text
    count, prepared, count_tail, statuses = 0, 0, 0, {}
    for request, old_length, state_raw in model.directed_cases():
        length = 64 if old_length == 24 else old_length
        initial = bytes((11 + 37 * index) % 256 for index in range(length))
        roots = (b"\x91" * 35 + request + b"\x79" * 32,
                 b"\xa7" * 35 + initial + b"\x17" * 32,
                 b"\xb3" * 35 + state_raw + b"\xc8" * 32)
        buffers = [C.create_string_buffer(raw, len(raw)) for raw in roots]
        expected_status, expected_reply, expected_state = model.model(request, old_length, state_raw)
        actual = function(C.addressof(buffers[0]) + 35, len(request),
                          C.addressof(buffers[1]) + 35, length,
                          C.addressof(buffers[2]) + 35, len(state_raw))
        assert actual == expected_status, (count, "status", actual, expected_status)
        assert buffers[0].raw == roots[0], (count, "request root")
        assert buffers[2].raw == b"\xb3" * 35 + expected_state + b"\xc8" * 32, (count, "state root")
        expected_io = bytearray(initial)
        if length == 64:
            expected_io[:24] = expected_reply
            if len(request) == 32:
                operation, argument, unused0, unused1 = struct.unpack("<4Q", request)
                arguments_ok = ((operation == 0 and 1 <= argument <= 1 << 40 and argument.bit_count() == 1)
                                or (operation == 1 and argument < model.LIMIT and argument % model.PAGE == 0))
                if not unused0 and not unused1 and arguments_ok and model.decode(state_raw) is not None:
                    expected_io[32:] = struct.pack("<4Q", operation, 1 if operation == 0 else argument,
                                                   argument if operation == 0 else 1, 0)
                    prepared += 1
                if operation == 2:
                    count_tail += 1
        assert buffers[1].raw == b"\xa7" * 35 + bytes(expected_io) + b"\x17" * 32, (count, "io root")
        statuses[str(actual)] = statuses.get(str(actual), 0) + 1
        count += 1
    assert count == 156
    assert C.string_at(address, len(text)) == text
    caller_sources = []
    for spec in callers.PARENTS:
        path, raw, contract = callers.generate(spec)
        assert path.read_bytes() == raw
        caller_sources.append(dict(source=native.identity(path), old_reply=contract["old_reply"],
                                   adapter_io=contract["adapter_io"], exact_parent_inverse=True))
    return dict(schema="heptakernel.pmm-adapter-r4-independent-functional-review.v1", status="PASS",
                source_sha256=ADAPTER_SHA, model_sha256=MODEL_SHA,
                adapter_library=native.identity(probe / "adapter.so"), leaf_object=native.identity(leaf_object),
                decoder=native.identity(decoder), independent_directed_native_calls=count, statuses=statuses,
                full_request_io_state_roots_and_guards_checked=True, prepared_scratch_cases=prepared,
                count_scratch_unchanged_cases=count_tail, leaf_text_bytes_verified=len(leaf["sections"][".text"]["data"]),
                linked_direct_leaf_calls=calls, caller_inverse_checks=caller_sources, subject_files_modified=False,
                actionable_functional_findings=[], guest_executions=0,
                scope="Functional component review and caller source inverses; not a complete boot qualification.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--leaf-object", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = review(args.probe.resolve(), args.leaf_object.resolve())
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end="")
