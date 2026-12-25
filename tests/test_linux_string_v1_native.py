#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute HIA byte primitives against pinned Linux C and an independent byte model."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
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
SOURCE = ROOT / "src/linux_string_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-string-v1-abi.json"
REFERENCE = ROOT / "tests/linux_reference/bitmap_replace_locked/lib/string.c"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
MASK = (1 << 64) - 1
INVALID = (-256) & MASK
SIGNATURES = {"memset": [7, 1, 1, 1], "memcpy": [6, 7, 1],
              "memmove": [7, 1, 1, 1], "memcmp": [6, 6, 1],
              "memscan": [6, 1, 1], "memchr_inv": [6, 1, 1], "strnlen": [6, 1]}
EXPORTS = {"native_linux_" + name + "_v1": dict(parameters=params,
           effects=14 if name in ("memset", "memcpy", "memmove") else 10)
           for name, params in SIGNATURES.items()}

class Buffer:
    def __init__(self, data, alignment=0):
        self.offset = 32 + alignment
        self.initial = bytes([0xA5]) * self.offset + bytes(data) + bytes([0x5A]) * 32
        self.storage = (C.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = C.addressof(self.storage) + self.offset
        self.length = len(data)

    def complete(self):
        return bytes(self.storage)

    def expected(self, payload):
        return self.initial[:self.offset] + payload + self.initial[self.offset + self.length:]

def cases():
    rng = random.Random(0x484941535452)
    for size in range(17):
        data = bytes((i * 37 + size * 13) & 255 for i in range(size))
        for source in range(size + 1):
            for destination in range(size + 1):
                for count in range(min(size-source, size-destination) + 1):
                    yield "memmove", [data], [destination, source, count], 0
    for _ in range(800):
        size = rng.randrange(4097); data = rng.randbytes(size)
        source, destination = rng.randrange(size + 1), rng.randrange(size + 1)
        count = rng.randrange(min(size-source, size-destination) + 1)
        yield "memmove", [data], [destination, source, count], 0
    sizes = (0, 1, 7, 8, 15, 16, 17, 31, 63, 64, 65, 4095, 4096, 4097, 65536)
    values = (0, 1, 127, 128, 255, 256, 257, (1 << 32)-1, 1 << 63, MASK)
    for size in sizes:
        data = rng.randbytes(size)
        for value in values:
            for offset in sorted({0, size//2, size}):
                for count in sorted({0, (size-offset)//2, size-offset}):
                    yield "memset", [data], [offset, value, count], 0
        for count in sorted({0, size//2, size}):
            yield "memcpy", [data, rng.randbytes(size + 7)], [count], 0
    for _ in range(800):
        a, b = rng.randbytes(rng.randrange(513)), rng.randbytes(rng.randrange(513))
        yield "memcpy", [a, b], [rng.randrange(min(len(a), len(b)) + 1)], 0
    for a in range(256):
        for b in range(256):
            yield "memcmp", [bytes([a]), bytes([b])], [1], 0
    for _ in range(800):
        a = rng.randbytes(rng.randrange(1025)); b = bytearray(a)
        if b and rng.randrange(2):
            at = rng.randrange(len(b)); b[at] ^= 0x80
        yield "memcmp", [a, bytes(b)], [rng.randrange(len(a) + 1)], 0
    for value in values:
        for size in sizes:
            matching = bytes([value & 255]) * size
            for data in (matching, rng.randbytes(size), matching[:-1] + bytes([(value+1) & 255]) if size else b""):
                for count in sorted({0, size//2, size}):
                    yield "memscan", [data], [value, count], 0
                    yield "memchr_inv", [data], [value, count], 0
                    yield "strnlen", [data], [count], 0
    for byte in range(256):
        yield "memscan", [bytes(range(256))], [byte, 256], 0
    data = bytes(range(32))
    for bad in (33, 1 << 32, 1 << 63, MASK):
        yield "memset", [data], [bad, 0, 0], INVALID
        yield "memset", [data], [0, 0, bad], INVALID
        yield "memmove", [data], [bad, 0, 0], INVALID
        yield "memmove", [data], [0, bad, 0], INVALID
        yield "memmove", [data], [0, 0, bad], INVALID
        yield "memcpy", [data, data], [bad], INVALID
        yield "memcmp", [data, data], [bad], INVALID
        yield "memscan", [data], [0, bad], INVALID
        yield "memchr_inv", [data], [0, bad], INVALID
        yield "strnlen", [data], [bad], INVALID
    for name in ("memcpy", "memcmp"):
        yield name, [data, b""], [1], INVALID
        yield name, [b"", data], [1], INVALID

def model(name, roots, args, refusal):
    after = list(roots)
    if refusal: return refusal, after
    if name == "memmove":
        destination, source, count = args
        result = bytearray(roots[0]); result[destination:destination+count] = roots[0][source:source+count]
        after[0] = bytes(result); value = 0
    elif name == "memset":
        offset, byte, count = args
        result = bytearray(roots[0]); result[offset:offset+count] = bytes([byte & 255]) * count
        after[0] = bytes(result); value = 0
    elif name == "memcpy":
        count, = args; after[1] = roots[0][:count] + roots[1][count:]; value = 0
    elif name == "memcmp":
        count, = args
        value = next((a-b for a, b in zip(roots[0][:count], roots[1][:count]) if a != b), 0) & MASK
    else:
        byte, count = (0, args[0]) if name == "strnlen" else args
        value = next((i for i, b in enumerate(roots[0][:count])
            if (b != (byte & 255) if name == "memchr_inv" else b == (byte & 255))), count)
    return value, after

def arguments(roots, args):
    return [word for root in roots for word in (root.address, root.length)] + list(args)

def record(index, name, roots, args, expected, after):
    return dict(index=index, name=name, args=args, result=expected,
                before=[native.sha(x) for x in roots], after=[native.sha(x) for x in after],
                complete_guards_unchanged=True)

def linux_reference(output):
    raw = REFERENCE.read_bytes(); lock = json.loads(REFERENCE_LOCK.read_bytes())
    row, = [x for x in lock["files"] if x["upstream_path"] == "lib/string.c"]
    native.require(len(raw) == row["bytes"] and native.sha(raw) == row["sha256"], "Linux source differs")
    signatures = (r"void \*memset", r"void \*memcpy", r"void \*memmove", r"__visible int memcmp",
                  r"void \*memscan", r"static void \*check_bytes8", r"void \*memchr_inv", r"size_t strnlen")
    definitions = []
    for signature in signatures:
        matches = re.findall(r"(?m)^" + signature + r"\([^\n]*\)\n\{[\s\S]*?^\}\n", raw.decode())
        native.require(len(matches) == 1, "Missing exact Linux definition: " + signature)
        definitions.append(matches[0])
    prefix = "#include <stddef.h>\n#include <stdint.h>\n#define __visible\ntypedef uint8_t u8;\ntypedef uint64_t u64;\n"
    prefix += "".join("#define " + name + " oracle_" + name + "\n" for name in SIGNATURES)
    cfile = output / "linux-string-reference.c"; cfile.write_text(prefix + "\n".join(definitions))
    library = output / "linux-string-reference.so"; cc = shutil.which("cc")
    native.require(cc is not None, "C compiler required for the independent Linux oracle")
    argv = [cc, "-std=gnu11", "-O2", "-fno-builtin", "-fno-strict-aliasing", "-shared", "-fPIC",
            "-Wl,-Bsymbolic", "-Wl,-z,noexecstack", "-o", str(library), str(cfile)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    (output / "linux-reference.stdout").write_bytes(result.stdout)
    (output / "linux-reference.stderr").write_bytes(result.stderr)
    native.require(result.returncode == 0, "Linux oracle compilation failed")
    loaded = C.CDLL(str(library))
    types = {"memset": [C.c_void_p, C.c_int, C.c_size_t],
             "memcpy": [C.c_void_p, C.c_void_p, C.c_size_t],
             "memmove": [C.c_void_p, C.c_void_p, C.c_size_t],
             "memcmp": [C.c_void_p, C.c_void_p, C.c_size_t],
             "memscan": [C.c_void_p, C.c_int, C.c_size_t],
             "memchr_inv": [C.c_void_p, C.c_int, C.c_size_t], "strnlen": [C.c_void_p, C.c_size_t]}
    for name in SIGNATURES:
        fn = getattr(loaded, "oracle_" + name); fn.argtypes = types[name]
        fn.restype = C.c_int if name == "memcmp" else C.c_size_t if name == "strnlen" else C.c_void_p
    return loaded, dict(source=native.identity(REFERENCE), lock=native.identity(REFERENCE_LOCK),
                        extracted=native.identity(cfile), library=native.identity(library),
                        compiler=native.identity(cc), argv=argv, upstream_commit=lock["commit"])

def compare_linux(library, name, data, args, expected, after, alignment):
    roots = [Buffer(x, alignment) for x in data]; fn = getattr(library, "oracle_" + name)
    if name == "memset":
        offset, value, count = args; result = fn(roots[0].address+offset, C.c_int(value & 0xffffffff), count)
        native.require(result == roots[0].address+offset, "Linux memset return pointer")
    elif name == "memmove":
        dest, source, count = args; result = fn(roots[0].address+dest, roots[0].address+source, count)
        native.require(result == roots[0].address+dest, "Linux memmove return pointer")
    elif name == "memcpy":
        result = fn(roots[1].address, roots[0].address, args[0])
        native.require(result == roots[1].address, "Linux memcpy return pointer")
    elif name == "memcmp":
        native.require((fn(roots[0].address, roots[1].address, args[0]) & MASK) == expected, "Linux memcmp differs")
    elif name == "strnlen":
        native.require(fn(roots[0].address, args[0]) == expected, "Linux strnlen differs")
    else:
        value, count = args; pointer = fn(roots[0].address, C.c_int(value & 0xffffffff), count)
        native.require((pointer-roots[0].address if pointer is not None else count) == expected, "Linux search differs")
    for root, payload in zip(roots, after):
        native.require(root.complete() == root.expected(payload), "Linux complete root differs")

def protected_worker(build_report):
    loaded = native.Loaded(json.loads(Path(build_report).read_bytes())); count = 0
    for size in (0, 1, 7, 16, 17, 63, 4096):
        data = bytes([0xA6]) * size
        for name in SIGNATURES:
            root_count = 2 if name in ("memcpy", "memcmp") else 1
            views = [GuardedView(data, readonly=(name not in ("memset", "memmove") and
                         not (name == "memcpy" and i == 1)), guard_end=True) for i in range(root_count)]
            try:
                scalars = ([0, 0, size] if name == "memmove" else [0, 0x123, size] if name == "memset"
                           else [size] if name in ("memcpy", "memcmp", "strnlen") else [0xA6, size])
                expected, after = model(name, [data] * root_count, scalars, 0)
                result = loaded["native_linux_"+name+"_v1"](*arguments(views, scalars))
                native.require(result == expected, "Protected result differs")
                for view, payload in zip(views, after): view.check(payload)
                count += 1
            finally:
                for view in views: view.close()
    for name, spec in SIGNATURES.items():
        for extent, refused in ((1 << 63, True), (MASK, True), (0, False)):
            args = [word for code in spec for word in ((0, extent) if code in (6, 7) else (0,))]
            result = loaded["native_linux_"+name+"_v1"](*args)
            native.require(result == (INVALID if refused else 0), "Invalid root touched or accepted")
            count += 1
    loaded.check()
    print(json.dumps(dict(status="PASS", protected_calls=count)))

def verify_report(report):
    native.require(report["schema"] == "heptakernel.linux-string-v1-native.v1" and
                   report["status"] == "PASS", "Incomplete string qualification")
    native.require(report["all_native_roots_and_guards_compared"] is True and
                   report["all_loaded_text_unchanged"] is True, "Incomplete native observation")
    native.require(report["guest_executions"] == 0 and
                   report["default_runtime_integrated"] is False and
                   report["full_linux_acceptance"] == "HOLD", "Unexpected qualification scope")
    native.require(report["runner"] == native.identity(__file__) and
                   report["contract"] == native.identity(CONTRACT), "Unexpected qualification inputs")
    native.require(type(report["native_calls"]) is int and report["native_calls"] > 0 and
                   report["native_calls"] == sum(report["native_calls_by_function"].values()),
                   "Invalid total native call count")
    native.require(type(report["linux_oracle_calls"]) is int and
                   0 < report["linux_oracle_calls"] <= report["native_calls"], "Invalid Linux oracle count")
    for key in ("runner", "contract", "journal", "build_report", "protected_process"):
        native.require(native.identity(report[key]["path"]) == report[key], "Changed " + key)
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    native.require(built["exports"] == EXPORTS and built["source"] == native.identity(SOURCE),
                   "Unexpected string subject")
    native.verify_build(built)
    process = json.loads(Path(report["protected_process"]["path"]).read_bytes())
    native.require(process["exit_code"] == 0, "Protected-page process did not succeed")
    for key in ("stdout", "stderr"):
        native.require(native.identity(process[key]["path"]) == process[key], "Changed protected " + key)
    native.require(not Path(process["stderr"]["path"]).read_bytes(), "Protected-page diagnostics")
    native.require(report["protected"] == json.loads(Path(process["stdout"]["path"]).read_bytes()) ==
                   dict(status="PASS", protected_calls=70), "Incomplete protected-page observations")
    native.require(report["linux_reference"]["source"] == native.identity(REFERENCE) and
                   report["linux_reference"]["lock"] == native.identity(REFERENCE_LOCK),
                   "Unexpected Linux reference inputs")
    for key in ("source", "lock", "extracted", "library", "compiler"):
        row = report["linux_reference"][key]
        native.require(native.identity(row["path"]) == row, "Changed Linux oracle " + key)
    counts, oracle_count = Counter(), 0
    with Path(report["journal"]["path"]).open() as stream:
        for index, (name, roots, args, refused) in enumerate(cases()):
            expected, after = model(name, roots, args, refused)
            observed = json.loads(next(stream))
            native.require(observed == record(index, name, roots, args, expected, after), "Saved observation differs")
            counts[name] += 1
            oracle_count += not refused
        native.require(stream.read() == "", "Trailing saved observations")
    native.require(dict(counts) == report["native_calls_by_function"], "Saved count differs")
    native.require(sum(counts.values()) == report["native_calls"] and
                   oracle_count == report["linux_oracle_calls"], "Saved totals differ")
    return dict(status="PASS", saved_observations=sum(counts.values()),
                linux_oracle_observations=oracle_count, protected_observations=70,
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)

def replay(report_path):
    print(json.dumps(verify_report(json.loads(Path(report_path).read_bytes()))))

def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.linux-string-v1-native.v1", status="FAIL",
                  output=str(output), guest_executions=0, default_runtime_integrated=False,
                  full_linux_acceptance="HOLD", runner=native.identity(__file__), contract=native.identity(CONTRACT))
    try:
        contract = json.loads(CONTRACT.read_bytes())
        native.require(contract["exports"] == EXPORTS and contract["invalid_result"] == INVALID, "Contract mismatch")
        built = native.build(output / "build", SOURCE, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        loaded = native.Loaded(built)
        reference, report["linux_reference"] = linux_reference(output)
        counts, oracle_count = Counter(), 0
        with (output / "observations.jsonl").open("x") as stream:
            for index, (name, data, scalars, refused) in enumerate(cases()):
                alignment = index % 8
                roots = [Buffer(payload, (alignment+i) % 8) for i, payload in enumerate(data)]
                expected, after = model(name, data, scalars, refused)
                result = loaded["native_linux_"+name+"_v1"](*arguments(roots, scalars))
                native.require(result == expected, f"Native result differs: {index} {name} {scalars}")
                for root, payload in zip(roots, after):
                    native.require(root.complete() == root.expected(payload), f"Native root/guard differs: {index}")
                if not refused:
                    compare_linux(reference, name, data, scalars, expected, after, alignment)
                    oracle_count += 1
                stream.write(json.dumps(record(index, name, data, scalars, result, after), separators=(",", ":")) + "\n")
                counts[name] += 1
        loaded.check(); native.verify_build(built)
        protected_argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                          "--protected-worker", str(output / "build/report.json")]
        protected = subprocess.run(protected_argv, capture_output=True, timeout=180)
        (output / "protected.stdout").write_bytes(protected.stdout)
        (output / "protected.stderr").write_bytes(protected.stderr)
        native.save(output / "protected-process.json", dict(argv=protected_argv,
                    exit_code=protected.returncode, stdout=native.identity(output / "protected.stdout"),
                    stderr=native.identity(output / "protected.stderr")))
        native.require(protected.returncode == 0 and not protected.stderr, "Protected-page worker failed")
        protection = json.loads(protected.stdout)
        native.require(protection == dict(status="PASS", protected_calls=70), "Protected-page campaign incomplete")
        report.update(status="PASS", native_calls_by_function=dict(counts), native_calls=sum(counts.values()),
                      linux_oracle_calls=oracle_count, protected=protection,
                      protected_process=native.identity(output / "protected-process.json"),
                      journal=native.identity(output / "observations.jsonl"),
                      all_native_roots_and_guards_compared=True, all_loaded_text_unchanged=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({key: report[key] for key in ("status", "native_calls", "linux_oracle_calls", "protected")}))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected-worker", type=Path)
    args = parser.parse_args()
    if args.protected_worker: return protected_worker(args.protected_worker)
    if args.verify_only: return replay(args.verify_only)
    if not all((args.output, args.core_compiler, args.disjoint_compiler_dir)):
        parser.error("native run requires --output, --core-compiler and --disjoint-compiler-dir")
    campaign(args)

if __name__ == "__main__": main()
