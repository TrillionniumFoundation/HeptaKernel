#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and execute the scalar HIA callback completion against complete RAM pages.

The optional original runtime objects provide an additional native differential
check. Host execution covers the returned owner; architectural SYSCALL/IRET and
the candidate kernel image have separate qualification requirements.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit("Callback completion qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_callback_complete_v1 as author
import check_disk_init_boot_stack as stack
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_callback_complete_v1.hepta"
COMPILER_SHA256 = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
MASK = (1 << 64) - 1
EINVAL = MASK - 21
SIZES = {"frame": 160, "runtime": 512, "process": 32}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def prediction(before, base, arguments):
    """Independent before/after oracle; no HIA interpreter or native helper calls."""
    frame, runtime, process, status, low, high = arguments
    out = bytearray(before)
    kind = status & 0xffffffff
    if kind not in (0, 16):
        return status, bytes(out)
    source, size = (frame, 160) if kind == 0 else (process, 32)
    intervals = ((source, size), (runtime, 512))
    if not (0 < low < high <= 1 << 30):
        return EINVAL, bytes(out)
    for address, length in intervals:
        if address % 8 or not low <= address < address + length <= high:
            return EINVAL, bytes(out)
    if source < runtime + 512 and runtime < source + size:
        return EINVAL, bytes(out)
    get = lambda address: struct.unpack_from("<Q", before, address - base)[0]
    def put(address, value):
        struct.pack_into("<Q", out, address - base, value & MASK)
    if kind == 0:
        put(runtime + 16, 11)
        put(runtime + 112, get(frame + 112))
        put(runtime + 40, get(runtime + 40) + 1)
        put(runtime + 200, frame)
        return 0, bytes(out)
    put(runtime + 216, get(process + 8))
    put(runtime + 224, get(process + 16))
    put(runtime + 16, 16)
    return 16, bytes(out)


class LowPages:
    """One RW page between PROT_NONE guards, reserved without replacing mappings."""
    def __init__(self):
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int,
                                   C.c_int, C.c_int, C.c_long]
        self.libc.mmap.restype = C.c_void_p
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
        self.address = None
        for attempt in range(128):
            desired = 0x08000000 + attempt * 0x10000
            result = self.libc.mmap(desired, 12288, 0, 0x100000 | 0x22, -1, 0)
            if result == desired:
                self.address = desired
                break
            if result not in (None, C.c_void_p(-1).value):
                self.libc.munmap(result, 12288)
        if self.address is None:
            raise RuntimeError("Cannot reserve a low-address page with MAP_FIXED_NOREPLACE")
        self.base = self.address + 4096
        if self.libc.mprotect(self.base, 4096, 3):
            self.close()
            raise OSError(C.get_errno(), "mprotect")

    def write(self, raw):
        assert len(raw) == 4096
        C.memmove(self.base, raw, len(raw))

    def read(self):
        return C.string_at(self.base, 4096)

    def close(self):
        if self.address is not None:
            assert self.libc.munmap(self.address, 12288) == 0
            self.address = None


def cases(base, guard):
    frame, runtime, process = base + 256, base + 1024, base + 2048
    low, high = base + 64, base + 4032
    upper = (0, 1, 1 << 31, (1 << 32) - 1)
    values = (0, 1, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK)
    result = []
    for hi in upper:
        for count in values:
            result.append((f"normal-{hi}-{count}", [frame, runtime, guard, hi << 32, low, high],
                           {runtime + 40: count, frame + 112: count ^ 0xa53c7e9182d04b6f}, True))
        for status in values:
            for number in (0, 60, 231, (1 << 32) | 60, MASK):
                result.append((f"terminal-{hi}-{status}-{number}",
                    [guard, runtime, process, (hi << 32) | 16, low, high],
                    {process + 8: status, process + 16: number}, True))
        for code in (1, 15, 17, 31, 1 << 31, (1 << 32) - 1):
            result.append((f"opaque-error-{hi}-{code}",
                [guard, guard, guard, (hi << 32) | code, 0, MASK], {}, True))
    for terminal in (False, True):
        original = [frame, runtime, process, 16 if terminal else 0, low, high]
        used_index = 2 if terminal else 0
        source_size = 32 if terminal else 160
        for label, address in (("exact-bounds", original[used_index]),
                               ("left-adjacent", runtime - source_size),
                               ("right-adjacent", runtime + 512)):
            args = original.copy()
            args[used_index] = address
            args[4] = min(address, runtime)
            args[5] = max(address + source_size, runtime + 512)
            result.append((f"{'exit' if terminal else 'return'}-{label}", args, {}, True))
        variations = [
            ("null-source", used_index, 0), ("unaligned-source", used_index, original[used_index] + 1),
            ("source-overflow", used_index, MASK - 7), ("null-runtime", 1, 0),
            ("unaligned-runtime", 1, runtime + 1), ("runtime-overflow", 1, MASK - 7),
            ("overlap", used_index, runtime), ("partial-overlap", used_index, runtime - 8),
            ("zero-floor", 4, 0), ("reversed-bounds", 5, low - 1),
            ("above-identity-cap", 5, (1 << 30) + 1),
            ("exclude-source", 4, original[used_index] + 8),
            ("exclude-runtime-tail", 5, runtime + 511), ("protected-source", used_index, guard),
        ]
        variations += [(f"source-alignment-{delta}", used_index, original[used_index] + delta)
                       for delta in range(2, 8)]
        variations += [(f"runtime-alignment-{delta}", 1, runtime + delta)
                       for delta in range(2, 8)]
        for label, index, value in variations:
            args = original.copy()
            args[index] = value
            result.append((f"{'exit' if terminal else 'return'}-{label}", args, {}, False))
    return result


def load(path, symbol, count):
    library = C.CDLL(str(Path(path).resolve()))
    function = getattr(library, symbol)
    function.argtypes = [C.c_uint64] * count
    function.restype = C.c_uint64
    return library, function


def execute(library_path, output, reference=None):
    library, function = load(library_path, author.EXPORT, 6)
    parsed = elf(Path(library_path).read_bytes())
    text = parsed["sections"][".text"]
    mapped_base = C.cast(function, C.c_void_p).value - parsed["symbols"][author.EXPORT]["value"]
    assert C.string_at(mapped_base + text["address"], text["size"]) == text["data"]
    prior_library = dispatch = publish = None
    if reference is not None:
        prior_library, dispatch = load(reference, "native_disk_init_callback_dispatch", 6)
        publish = getattr(prior_library, "native_disk_init_exit_publish")
        publish.argtypes = [C.c_uint64] * 4
        publish.restype = C.c_uint64
    pages = LowPages()
    totals = dict(native_calls=0, normal=0, terminal=0, bridge_errors=0,
                  boundary_refusals=0, reference_calls=0, reference_cases=0)
    try:
        with gzip.open(output / "cases.jsonl.gz", "wt") as stream:
            for index, (name, args, words, differential) in enumerate(cases(pages.base, pages.address)):
                before = bytearray(hashlib.shake_256(name.encode()).digest(4096))
                for address, value in words.items():
                    struct.pack_into("<Q", before, address - pages.base, value & MASK)
                before = bytes(before)
                expected, wanted = prediction(before, pages.base, args)
                pages.write(before)
                actual = function(*args)
                after = pages.read()
                assert actual == expected, (name, actual, expected)
                assert after == wanted, (name, "complete page changed unexpectedly")
                totals["native_calls"] += 1
                key = "boundary_refusals" if not differential else (
                    "normal" if args[3] & 0xffffffff == 0 else
                    "terminal" if args[3] & 0xffffffff == 16 else "bridge_errors")
                totals[key] += 1
                reference_result = None
                if dispatch is not None and differential:
                    pages.write(before)
                    reference_result = dispatch(args[0], 160, args[1], 512, args[0], args[3])
                    totals["reference_calls"] += 1
                    if reference_result == 16:
                        status = publish(args[2], 32, args[1], 512)
                        totals["reference_calls"] += 1
                        reference_result = 16 if status == 0 else status
                    assert reference_result == actual and pages.read() == after, (name, "native differential")
                    totals["reference_cases"] += 1
                stream.write(json.dumps(dict(index=index, name=name, arguments=args,
                    page_address=pages.base, before_hex=before.hex(), after_hex=after.hex(),
                    result=actual, expected=expected, reference_result=reference_result)) + "\n")
        assert C.string_at(mapped_base + text["address"], text["size"]) == text["data"]
    finally:
        pages.close()
    totals.update(status="PASS", compared_bytes_per_case=4096,
                  complete_native_text_reread=True, guarded_page_mapping=True,
                  protected_unused_frame_and_process=True, guest_executions=0)
    write_json(output / "native.json", totals)
    return totals


def bind_objects(objects, linked):
    final = elf(Path(linked).read_bytes())
    bindings = []
    for path in objects:
        parsed = elf(Path(path).read_bytes())
        text = parsed["sections"][".text"]
        exported = {n: r for n, r in parsed["symbols"].items()
                    if r["info"] == 18 and r["section"] == text["index"]}
        assert exported
        offsets = {final["symbols"][n]["value"] - r["value"] for n, r in exported.items()}
        assert len(offsets) == 1
        base = offsets.pop()
        expected = bytearray(text["data"])
        rel = parsed["sections"].get(".rela.text", dict(size=0, data=b""))
        for pos in range(0, rel["size"], 24):
            offset, info, addend = struct.unpack_from("<QQq", rel["data"], pos)
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4)
            target = parsed["records"][info >> 32]["name"]
            struct.pack_into("<i", expected, offset, final["symbols"][target]["value"] - 4 - base - offset)
        final_text = final["sections"][".text"]
        start = base - final_text["address"]
        assert start >= 0 and final_text["data"][start:start + len(expected)] == expected
        bindings.append(dict(object=identity(path), linked_base=base, text_bytes=len(expected),
                             linked_text_sha256=sha(expected), original_text_sha256=sha(text["data"])))
    return bindings


def build(compiler, output, reference_objects=()):
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="heptakernel.disk-init-callback-complete-v1-native.v1", status="FAIL",
                  runtime_qualified=False, guest_executions=0)
    commands = []
    def run(label, command, **kwargs):
        process = subprocess.run(list(map(str, command)), capture_output=True, timeout=60, **kwargs)
        (output / (label + ".stdout")).write_bytes(process.stdout)
        (output / (label + ".stderr")).write_bytes(process.stderr)
        row = dict(label=label, command=list(map(str, command)), returncode=process.returncode,
                   stdout=identity(output / (label + ".stdout")), stderr=identity(output / (label + ".stderr")))
        commands.append(row)
        write_json(output / "commands.json", commands)
        assert process.returncode == 0, (label, process.returncode, process.stderr.decode(errors="replace"))
        return process.stdout
    try:
        compiler = compiler.resolve()
        assert identity(compiler)["sha256"] == COMPILER_SHA256
        source = SOURCE.read_bytes()
        source_inputs = [SOURCE, Path(__file__), Path(author.__file__), author.ORIGINAL, author.TARGET,
                         Path(stack.__file__), ROOT / "tests/virtio_blk_legacy_support.py",
                         ROOT / "tests/hia_link_scalar_support.py"]
        for path in source_inputs:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        result.update(compiler=identity(compiler), source=identity(SOURCE),
                      source_inputs={str(p.relative_to(ROOT)): identity(p) for p in source_inputs},
                      caller=author.inspect(author.TARGET.read_bytes(), author.ORIGINAL.read_bytes()))
        first = run("compile-1", [compiler], input=source, env={"PATH": ""}, cwd=output)
        second = run("compile-2", [compiler], input=source, env={"PATH": ""}, cwd=output)
        assert first == second and first.startswith(b"\x7fELF")
        raw_object = output / "complete-original.o"
        raw_object.write_bytes(first)
        native_object = output / "complete.o"
        run("alias", ["objcopy", "--redefine-sym", "f0=" + author.EXPORT, raw_object, native_object])
        parsed = elf(first)
        assert not any(r["name"] and r["section"] == 0 for r in parsed["records"])
        assert not any(r["size"] for r in parsed["sections"].values() if r["type"] in (4, 9))
        assert elf(native_object.read_bytes())["sections"][".text"]["data"] == parsed["sections"][".text"]["data"]
        library = output / "complete.so"
        run("link", ["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", library, native_object])
        result["native_binding"] = bind_objects([native_object], library)
        section = elf(library.read_bytes())["sections"][".text"]
        symbols = {n: r["value"] for n, r in elf(library.read_bytes())["symbols"].items()}
        instructions = stack.decode(section["data"], section["address"], Path(shutil.which("objdump")))
        analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                                  symbols, -1, 65536)
        measured = analyzer.function(symbols[author.EXPORT])
        result["stack"] = dict(native_export_bytes=measured["bytes"], callback_prefix_bytes=224,
            call_return_bytes=8, candidate_peak_bytes=224 + 8 + measured["bytes"],
            policy_required_bytes=3 * (224 + 8 + measured["bytes"]) + 4096,
            reserved_syscall_bytes=262144, critical_chain=measured["chain"],
            linked_candidate_transport_proof_required=True)
        assert result["stack"]["policy_required_bytes"] <= 262144
        run("candidate-assemble", ["cc", "-c", "-m64", "-nostdlib", "-fno-pie", "-o",
                                    output / "candidate-boot.o", author.TARGET],
            env=dict(os.environ, TMPDIR=str(output)))
        reference_library = None
        if reference_objects:
            assert len(reference_objects) == 3
            reference_library = output / "original-providers.so"
            run("reference-link", ["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o",
                                   reference_library, *reference_objects])
            result["reference_bindings"] = bind_objects(reference_objects, reference_library)
        command = [sys.executable, "-I", "-B", Path(__file__), "--execute-native", library, "--output", output]
        if reference_library is not None:
            command += ["--reference-library", reference_library]
        run("native-execution", command)
        result.update(status="PASS", native=json.loads((output / "native.json").read_bytes()),
                      native_object=identity(native_object), shared_library=identity(library),
                      cases=identity(output / "cases.jsonl.gz"), actual_compiler_executions=2)
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        result["commands"] = commands
        write_json(output / "report.json", result)
    return result


class SourceControls(unittest.TestCase):
    def test_complete_parent_inverse_and_one_fewer_call(self):
        report = author.inspect(author.TARGET.read_bytes(), author.ORIGINAL.read_bytes())
        self.assertEqual((report["parent_assembly_calls"], report["candidate_assembly_calls"]), (26, 25))
        self.assertTrue(report["complete_inverse_equal"])

    def test_modified_transport_and_parent_are_rejected(self):
        parent, candidate = author.ORIGINAL.read_bytes(), author.TARGET.read_bytes()
        with self.assertRaises(ValueError):
            author.inspect(candidate.replace(b"cmpq $16,%rax", b"cmpl $16,%eax"), parent)
        with self.assertRaises(ValueError):
            author.inspect(candidate, parent + b"\n")

    def test_no_new_compiler_or_pointer_conversion(self):
        text = SOURCE.read_text()
        self.assertTrue(text.startswith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"))
        self.assertNotIn("import ", text)
        self.assertNotIn("buffer.address", text)
        self.assertEqual(text.count("fn "), 4)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--execute-native", type=Path)
    parser.add_argument("--reference-library", type=Path)
    parser.add_argument("--reference-objects", nargs=3, type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.execute_native is not None:
        result = execute(args.execute_native, args.output, args.reference_library)
    else:
        parser.error("--compiler is required") if args.compiler is None else None
        result = build(args.compiler, args.output.resolve(), args.reference_objects or ())
        result = dict(status=result["status"], native=result["native"], stack=result["stack"])
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
