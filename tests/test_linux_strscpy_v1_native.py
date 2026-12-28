#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run bounded HIA strscpy against pinned Linux's byte path and an independent model."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_primitives_native as native
from hia_link_views_support import GuardedView

ROOT = native.ROOT
SOURCE = ROOT / "src/linux_strscpy_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-strscpy-v1-abi.json"
REFERENCE = ROOT / "tests/linux_reference/bitmap_replace_locked/lib/string.c"
REFERENCE_HEADER = ROOT / "tests/linux_reference/bitmap_replace_locked/include/linux/string.h"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
MASK = (1 << 64) - 1
INVALID = (-256) & MASK
E2BIG = (-7) & MASK
MAXIMUM_COUNT = (1 << 31) - 1
NAMES = ("sized_strscpy", "strscpy_pad")
EXPORTS = {"native_linux_" + name + "_v1": dict(parameters=[6, 7, 1], effects=14)
           for name in NAMES}


class Buffer:
    def __init__(self, data, alignment=0):
        self.offset = 32 + alignment
        self.initial = b"\xa5" * self.offset + bytes(data) + b"\x5a" * 32
        self.storage = (C.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = C.addressof(self.storage) + self.offset
        self.length = len(data)

    def complete(self):
        return bytes(self.storage)

    def expected(self, payload):
        return self.initial[:self.offset] + payload + self.initial[self.offset + self.length:]


def cases():
    """A fixed catalog; source bounds are independent of destination count."""
    rng = random.Random(0x53545253435059)
    for length in range(25):
        endings = {-1} | (set(range(length)) if length <= 8 else {0, length // 2, length - 1})
        for ending in sorted(endings):
            source = bytearray((17 + index * 37) % 255 + 1 for index in range(length))
            if ending >= 0:
                source[ending] = 0
            for count in sorted({0, 1, max(0, length - 1), length, length + 1, length + 3}):
                for extent in sorted({max(0, count - 1), count, count + 7}):
                    destination = bytes((0xC0 + index * 7) & 255 for index in range(extent))
                    for name in NAMES:
                        yield name, bytes(source), destination, count
    for byte in range(1, 256):
        source = bytes([byte]) * 3 + b"\0\xff"
        for count in (1, 2, 3, 4, 5):
            for name in NAMES:
                yield name, source, b"\xd3" * 9, count
    for _ in range(512):
        length = rng.randrange(1025)
        source = bytearray(rng.randrange(1, 256) for _ in range(length))
        if length and rng.randrange(3):
            source[rng.randrange(length)] = 0
        count = rng.randrange(2 * length + 5)
        extent = max(0, count + rng.choice((-3, -1, 0, 1, 9)))
        destination = rng.randbytes(extent)
        for name in NAMES:
            yield name, bytes(source), destination, count
    for length in (4095, 4096, 4097, 65536):
        for ending in (0, length // 2, length - 1):
            source = bytearray(b"\xe9" * length)
            source[ending] = 0
            for count in (length - 1, length, length + 1):
                for name in NAMES:
                    yield name, bytes(source), b"\xb6" * (count + 17), count
    for count in (0, 1 << 31, (1 << 32) - 1, 1 << 32, 1 << 63, MASK):
        for name in NAMES:
            yield name, b"hi\0", b"\x91" * 8, count


def model(name, source, destination, count):
    if count == 0 or count > MAXIMUM_COUNT:
        return E2BIG, destination
    if count > len(destination):
        return INVALID, destination
    terminator = source[:count].find(b"\0")
    if terminator < 0 and len(source) < count:
        return INVALID, destination
    copied = terminator if terminator >= 0 else count - 1
    after = bytearray(destination)
    after[:copied] = source[:copied]
    after[copied] = 0
    if name == "strscpy_pad" and terminator >= 0:
        after[copied + 1:count] = bytes(count - copied - 1)
    return (copied if terminator >= 0 else E2BIG), bytes(after)


def observe(index, name, source, destination, count, result, roots):
    return dict(index=index, name=name, count=count, result=result,
                source_sha256=native.sha(source), destination_sha256=native.sha(destination),
                complete_roots_hex=[root.complete().hex() for root in roots])


def expected_observation(index, name, source, destination, count):
    result, after = model(name, source, destination, count)
    roots = [Buffer(source, index % 8), Buffer(destination, (index + 3) % 8)]
    row = observe(index, name, source, destination, count, result, roots)
    row["complete_roots_hex"] = [roots[0].expected(source).hex(), roots[1].expected(after).hex()]
    return row


def linux_reference(output):
    """Compile exact pinned bodies with the kernel's byte-at-a-time selection.

    CONFIG_KMSAN forces max=0 in sized_strscpy. Attribute-error declarations
    ensure this oracle cannot silently execute substitute word-access helpers.
    The pinned padding macro and memset definition are used without rewriting.
    """
    lock = json.loads(REFERENCE_LOCK.read_bytes())
    for path, upstream in ((REFERENCE, "lib/string.c"), (REFERENCE_HEADER, "include/linux/string.h")):
        row, = [item for item in lock["files"] if item["upstream_path"] == upstream]
        raw = path.read_bytes()
        native.require(len(raw) == row["bytes"] and native.sha(raw) == row["sha256"],
                       "Changed pinned Linux " + upstream)
    text = REFERENCE.read_text()
    definitions = []
    for signature in (r"ssize_t sized_strscpy", r"void \*memset"):
        matches = re.findall(r"(?m)^" + signature + r"\([^\n]*\)\n\{[\s\S]*?^\}\n", text)
        native.require(len(matches) == 1, "Missing exact Linux definition: " + signature)
        definitions.append(matches[0])
    header = REFERENCE_HEADER.read_text()
    macro = re.search(r"(?m)^#define sized_strscpy_pad\([\s\S]*?^\}\)\n", header)
    native.require(macro is not None, "Missing exact Linux padding macro")
    prefix = r'''#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <sys/types.h>
#define E2BIG 7
#define WARN_ON_ONCE(value) (!!(value))
#define unlikely(value) (value)
#define CONFIG_KMSAN 1
#define IS_ENABLED(value) (value)
#define ALLBUTLAST_BYTE_MASK (~0ul >> 8)
struct word_at_a_time { unsigned long unused; };
#define WORD_AT_A_TIME_CONSTANTS { 0 }
extern unsigned long read_word_at_a_time(const void *) __attribute__((error("word access in byte oracle")));
extern unsigned long has_zero(unsigned long, unsigned long *, const struct word_at_a_time *) __attribute__((error("word access in byte oracle")));
extern unsigned long prep_zero_mask(unsigned long, unsigned long, const struct word_at_a_time *) __attribute__((error("word access in byte oracle")));
extern unsigned long create_zero_mask(unsigned long) __attribute__((error("word access in byte oracle")));
extern unsigned long zero_bytemask(unsigned long) __attribute__((error("word access in byte oracle")));
extern unsigned long find_zero(unsigned long) __attribute__((error("word access in byte oracle")));
#define sized_strscpy oracle_sized_strscpy
#define memset oracle_memset
'''
    wrapper = "\nssize_t oracle_strscpy_pad(char *dst, const char *src, size_t count) { return sized_strscpy_pad(dst, src, count); }\n"
    source = output / "linux-reference.c"
    source.write_text(prefix + "\n".join(reversed(definitions)) + macro.group(0) + wrapper)
    library = output / "linux-reference.so"
    cc = shutil.which("cc")
    native.require(cc is not None, "C compiler required for independent Linux oracle")
    argv = [cc, "-std=gnu11", "-O2", "-fno-builtin", "-fno-strict-aliasing", "-shared", "-fPIC",
            "-Wl,-Bsymbolic", "-Wl,-z,noexecstack", "-o", str(library), str(source)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    (output / "linux-reference.stdout").write_bytes(result.stdout)
    (output / "linux-reference.stderr").write_bytes(result.stderr)
    native.require(result.returncode == 0 and not result.stderr, "Linux oracle compilation failed")
    loaded = C.CDLL(str(library))
    for name in NAMES:
        function = getattr(loaded, "oracle_" + name)
        function.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
        function.restype = C.c_ssize_t
    return loaded, dict(source=native.identity(REFERENCE), header=native.identity(REFERENCE_HEADER),
                        lock=native.identity(REFERENCE_LOCK), extracted=native.identity(source),
                        library=native.identity(library), compiler=native.identity(cc), argv=argv,
                        upstream_commit=lock["commit"], byte_path_config="CONFIG_KMSAN=1")


def protected_catalog():
    for length in (0, 1, 7, 8, 15, 16, 31, 4095, 4096, 4097):
        for suffix in (False, True):
            source = (b"\x85" * (length - 1) + b"\0") if length and suffix else b"\x85" * length
            for count in sorted({0, 1, max(0, length - 1), length, length + 1}):
                for name in NAMES:
                    yield name, source, b"\xae" * (count + 3), count


def protected_worker(report_path):
    loaded = native.Loaded(json.loads(Path(report_path).read_bytes()))
    observations = []
    for index, (name, source, destination, count) in enumerate(protected_catalog()):
        roots = [GuardedView(source, readonly=True, guard_end=True),
                 GuardedView(destination, guard_end=True)]
        try:
            expected, after = model(name, source, destination, count)
            result = loaded["native_linux_" + name + "_v1"](
                roots[0].address, roots[0].length, roots[1].address, roots[1].length, count)
            native.require(result == expected, "Protected-page return differs")
            observations.append(dict(index=index, name=name, count=count, result=result,
                roots=[roots[0].check(source), roots[1].check(after)]))
        finally:
            for root in roots:
                root.close()
    refusals = []
    for name in NAMES:
        for source_length, destination_length, count, expected in pointer_refusals():
            result = loaded["native_linux_" + name + "_v1"](0, source_length, 0, destination_length, count)
            native.require(result == expected, "Inaccessible-pointer admission differs")
            refusals.append(dict(name=name, source_length=source_length, destination_length=destination_length,
                                 count=count, result=result))
    loaded.check()
    print(json.dumps(dict(status="PASS", observations=observations, pointer_refusals=refusals)))


def pointer_refusals():
    for count in (0, 1 << 31, (1 << 32) - 1, 1 << 32, 1 << 63, MASK):
        for source_length, destination_length in ((0, 0), (MASK, MASK)):
            yield source_length, destination_length, count, E2BIG
    for source_length, destination_length, count in (
        (1 << 63, 4, 1), (MASK, 4, 1), (4, 1 << 63, 1), (4, MASK, 1),
        (4, 0, 1), (4, 1, 2), (0, 4, 1), (0, 4, 4)):
        yield source_length, destination_length, count, INVALID


def verify_protected(process):
    native.require(process["exit_code"] == 0, "Protected-page worker failed")
    for key in ("stdout", "stderr"):
        native.require(native.identity(process[key]["path"]) == process[key], "Changed protected " + key)
    native.require(not Path(process["stderr"]["path"]).read_bytes(), "Protected worker diagnostics")
    observed = json.loads(Path(process["stdout"]["path"]).read_bytes())
    native.require(observed["status"] == "PASS", "Incomplete protected output")
    catalog = list(protected_catalog())
    native.require(len(observed["observations"]) == len(catalog), "Protected count differs")
    for index, ((name, source, destination, count), row) in enumerate(zip(catalog, observed["observations"])):
        expected, after = model(name, source, destination, count)
        native.require({key: row[key] for key in ("index", "name", "count", "result")} ==
                       dict(index=index, name=name, count=count, result=expected), "Protected result differs")
        native.require(len(row["roots"]) == 2, "Missing protected root")
        for role, (payload, initial, root) in enumerate(zip((source, after), (source, destination), row["roots"])):
            native.require(root["payload_hex"] == payload.hex() and root["logical_bytes"] == len(payload),
                           "Protected payload differs")
            native.require(root["readonly_mapping"] is (role == 0) and
                           root["complete_mapping_matches"] is True and root["canaries_unchanged"] is True and
                           root["exact_logical_end_has_prot_none_page"] is True, "Protected bounds differ")
            size = ((len(initial) + 64 + 4095) // 4096) * 4096
            before = b"\xa5" * (size - len(initial)) + initial
            complete = before[:size - len(initial)] + payload
            native.require(root["mapped_bytes"] == size and
                           root["initial_complete_mapping_sha256"] == native.sha(before) and
                           root["observed_complete_mapping_sha256"] == native.sha(complete) and
                           root["expected_complete_mapping_sha256"] == native.sha(complete),
                           "Protected complete mapping differs")
    expected_refusals = [dict(name=name, source_length=sl, destination_length=dl, count=count, result=result)
                        for name in NAMES for sl, dl, count, result in pointer_refusals()]
    native.require(observed["pointer_refusals"] == expected_refusals, "Pointer refusal catalog differs")
    return len(catalog) + len(expected_refusals)


def compiled_controls(output, args):
    original = SOURCE.read_text()
    plans = (
        ("missing_terminator", "  _ = buffer.store(finish_destination,finish_at,finish_nul)",
         "  _ = buffer.store(finish_destination,finish_at,marker)",
         "sized_strscpy", b"abcde", b"\xa9" * 8, 4),
        ("missing_padding", "  padding:bool = compare.ne(finish_padded,finish_zero)",
         "  padding:bool = compare.eq(finish_padded,finish_zero)",
         "strscpy_pad", b"x\0", b"\xa9" * 8, 8),
        ("wide_count", '  maximum_count:u64 = const() {"value":2147483647}',
         '  maximum_count:u64 = const() {"value":4294967295}',
         "sized_strscpy", b"x\0", b"\xa9" * 8, 1 << 31),
    )
    controls = []
    for name, old, new, entry, source, destination, count in plans:
        native.require(original.count(old) == 1, "Mutation site differs")
        text = original.replace(old, new)
        if name == "missing_terminator":
            text = text.replace("  _ = buffer.store(finish_destination,finish_at,marker)",
                                '  marker:u8 = const() {"value":91}\n  _ = buffer.store(finish_destination,finish_at,marker)')
        path = output / (name + ".hepta")
        path.write_text(text)
        built = native.build(output / name, path, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        loaded = native.Loaded(built)
        roots = [Buffer(source), Buffer(destination)]
        expected, after = model(entry, source, destination, count)
        result = loaded["native_linux_" + entry + "_v1"](
            roots[0].address, roots[0].length, roots[1].address, roots[1].length, count)
        differs = result != expected or roots[1].complete() != roots[1].expected(after)
        native.require(differs and roots[0].complete() == roots[0].expected(source),
                       "Compiled control was not detected")
        loaded.check()
        controls.append(dict(name=name, build_report=native.identity(output / name / "report.json"),
            entry=entry, source_hex=source.hex(), destination_hex=destination.hex(), count=count,
            expected_result=expected, actual_result=result,
            actual_complete_source_hex=roots[0].complete().hex(),
            actual_complete_destination_hex=roots[1].complete().hex(), detected=True, subject_calls=1))
    return controls


def verify_report(report):
    native.require(report["schema"] == "heptakernel.linux-strscpy-v1-native.v1" and report["status"] == "PASS",
                   "Incomplete strscpy qualification")
    native.require(report["guest_executions"] == 0 and report["default_runtime_integrated"] is False and
                   report["full_linux_acceptance"] == "HOLD", "Unexpected qualification scope")
    for key, expected in (("runner", __file__), ("contract", CONTRACT)):
        native.require(report[key] == native.identity(expected), "Unexpected " + key)
    for key in ("journal", "build_report", "protected_process"):
        native.require(native.identity(report[key]["path"]) == report[key], "Changed " + key)
    native.require(report["all_native_roots_and_guards_compared"] is True and
                   report["all_loaded_text_unchanged"] is True, "Incomplete native observations")
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    native.require(built["exports"] == EXPORTS and built["source"] == native.identity(SOURCE), "Wrong subject")
    native.verify_build(built)
    counts, oracle_count = Counter(), 0
    with gzip.open(report["journal"]["path"], "rt") as stream:
        for index, (name, source, destination, count) in enumerate(cases()):
            row = json.loads(next(stream))
            native.require(row == expected_observation(index, name, source, destination, count),
                           "Saved complete observation differs")
            counts[name] += 1
            oracle_count += row["result"] != INVALID
        native.require(stream.read() == "", "Trailing native observation")
    native.require(report["native_calls_by_function"] == dict(counts) and
                   type(report["native_calls"]) is int and report["native_calls"] == sum(counts.values()) and
                   report["linux_oracle_calls"] == oracle_count, "Wrong native/oracle totals")
    reference = report["linux_reference"]
    native.require(reference["byte_path_config"] == "CONFIG_KMSAN=1" and
                   reference["source"] == native.identity(REFERENCE) and
                   reference["header"] == native.identity(REFERENCE_HEADER) and
                   reference["lock"] == native.identity(REFERENCE_LOCK), "Wrong Linux oracle")
    for key in ("source", "header", "lock", "extracted", "library", "compiler"):
        native.require(native.identity(reference[key]["path"]) == reference[key], "Changed oracle " + key)
    protected_calls = verify_protected(json.loads(Path(report["protected_process"]["path"]).read_bytes()))
    native.require(report["protected_calls"] == protected_calls, "Wrong protected total")
    native.require([x["name"] for x in report["controls"]] ==
                   ["missing_terminator", "missing_padding", "wide_count"], "Wrong compiled controls")
    for item in report["controls"]:
        row = item["build_report"]
        native.require(native.identity(row["path"]) == row and item["detected"] is True and item["subject_calls"] == 1,
                       "Changed control")
        native.verify_build(json.loads(Path(row["path"]).read_bytes()))
        source, destination = bytes.fromhex(item["source_hex"]), bytes.fromhex(item["destination_hex"])
        expected, after = model(item["entry"], source, destination, item["count"])
        roots = [Buffer(source), Buffer(destination)]
        native.require(item["expected_result"] == expected and
                       item["actual_complete_source_hex"] == roots[0].expected(source).hex() and
                       (item["actual_result"] != expected or
                        item["actual_complete_destination_hex"] != roots[1].expected(after).hex()),
                       "Undetected compiled control")
    native.require(report["compiled_incorrect_calls"] == 3, "Wrong control count")
    return dict(status="PASS", saved_observations=sum(counts.values()), linux_oracle_observations=oracle_count,
                protected_observations=protected_calls, compiled_incorrect_observations=3,
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.linux-strscpy-v1-native.v1", status="FAIL", output=str(output),
                  guest_executions=0, default_runtime_integrated=False, full_linux_acceptance="HOLD",
                  runner=native.identity(__file__), contract=native.identity(CONTRACT))
    try:
        contract = json.loads(CONTRACT.read_bytes())
        native.require(contract["exports"] == EXPORTS and contract["invalid_result"] == INVALID and
                       contract["e2big_result"] == E2BIG, "Contract mismatch")
        built = native.build(output / "build", SOURCE, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        loaded = native.Loaded(built)
        reference, report["linux_reference"] = linux_reference(output)
        counts, oracle_count = Counter(), 0
        journal = output / "observations.jsonl.gz"
        with gzip.open(journal, "xt") as stream:
            for index, (name, source, destination, count) in enumerate(cases()):
                roots = [Buffer(source, index % 8), Buffer(destination, (index + 3) % 8)]
                expected, after = model(name, source, destination, count)
                result = loaded["native_linux_" + name + "_v1"](
                    roots[0].address, roots[0].length, roots[1].address, roots[1].length, count)
                native.require(result == expected, f"Native return differs: {index} {name} {count}")
                native.require(roots[0].complete() == roots[0].expected(source) and
                               roots[1].complete() == roots[1].expected(after), f"Native complete root differs: {index}")
                if expected != INVALID:
                    oracle = [Buffer(source, index % 8), Buffer(destination, (index + 3) % 8)]
                    value = getattr(reference, "oracle_" + name)(oracle[1].address, oracle[0].address, count) & MASK
                    native.require(value == expected and oracle[0].complete() == oracle[0].expected(source) and
                                   oracle[1].complete() == oracle[1].expected(after), "Pinned Linux differs")
                    oracle_count += 1
                stream.write(json.dumps(observe(index, name, source, destination, count, result, roots),
                                        separators=(",", ":")) + "\n")
                counts[name] += 1
        loaded.check()
        native.verify_build(built)
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(output / "build/report.json")]
        protected = subprocess.run(argv, capture_output=True, timeout=180)
        (output / "protected.stdout").write_bytes(protected.stdout)
        (output / "protected.stderr").write_bytes(protected.stderr)
        process = dict(argv=argv, exit_code=protected.returncode, stdout=native.identity(output / "protected.stdout"),
                       stderr=native.identity(output / "protected.stderr"))
        native.save(output / "protected-process.json", process)
        report["protected_calls"] = verify_protected(process)
        report["controls"] = compiled_controls(output, args)
        report.update(status="PASS", native_calls=sum(counts.values()), native_calls_by_function=dict(counts),
            linux_oracle_calls=oracle_count, compiled_incorrect_calls=3,
            protected_process=native.identity(output / "protected-process.json"), journal=native.identity(journal),
            all_native_roots_and_guards_compared=True, all_loaded_text_unchanged=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
        ("status", "native_calls", "linux_oracle_calls", "protected_calls", "compiled_incorrect_calls")}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected-worker", type=Path)
    args = parser.parse_args()
    if args.protected_worker:
        return protected_worker(args.protected_worker)
    if args.verify_only:
        print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes()))))
        return
    if not all((args.output, args.core_compiler, args.disjoint_compiler_dir)):
        parser.error("native run requires --output, --core-compiler and --disjoint-compiler-dir")
    campaign(args)


if __name__ == "__main__":
    main()
