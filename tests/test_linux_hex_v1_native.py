#!/usr/bin/env python3
"""Execute the unchanged bounded HIA hex component and replay complete observations."""
from __future__ import annotations

import argparse
import ctypes
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_primitives_native as native
import linux_hex_v1_cases as catalog
import linux_hex_v1_reference as reference
from hia_link_views_support import GuardedView

ROOT = native.ROOT
SOURCE = ROOT / "src/linux_hex_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-hex-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-hex-v1-linux-source-lock.json"
MUTANTS = ROOT / "tests/fixtures/linux_hex_v1/semantic-mutants.json"
SCHEMA = "heptakernel.linux-hex-v1-native.v1"
EXPORTS = {
    "native_linux_hex_to_bin_v1": dict(parameters=[1], effects=0),
    "native_linux_hex2bin_v1": dict(parameters=[7, 1, 1, 1], effects=14),
    "native_linux_bin2hex_v1": dict(parameters=[7, 1, 1, 1], effects=14),
}
CONTROL_NAMES = ("scalar-uppercase", "decode-high-scale", "decode-source-step", "encode-uppercase")
ORACLE_EXPORTS = ("oracle_hex_to_bin", "oracle_hex2bin", "oracle_bin2hex")
SCOPE = dict(guest_executions=0, default_runtime_integrated=False, full_linux_acceptance="HOLD",
             constant_time_qualified=False, native_memory_access_trace_observed=False,
             caller_profile="bounded-hex-caller-v1")


def same(actual, expected, message):
    native.require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
                   json.dumps(expected, sort_keys=True, allow_nan=False), message)


def source_contract():
    contract = json.loads(CONTRACT.read_bytes())
    same(contract["source_identity"]["sha256"], native.sha(SOURCE.read_bytes()), "Original HIA source changed")
    same(contract["source_identity"]["bytes"], SOURCE.stat().st_size, "Original HIA source size changed")
    same({entry["name"]: dict(parameters=entry["parameter_codes"], effects=entry["effect_mask"])
          for entry in contract["exports"]}, EXPORTS, "Original ABI changed")
    same(contract["declared_caller_profile"], SCOPE["caller_profile"], "Caller profile changed")


def inputs():
    return {name: native.identity(path) for name, path in (
        ("runner", __file__), ("source", SOURCE), ("contract", CONTRACT), ("lock", LOCK),
        ("catalog", catalog.__file__), ("reference", reference.__file__), ("controls", MUTANTS),
        ("guard_helper", ROOT / "tests/hia_link_views_support.py"))}


def ordinary_cases():
    for alignment in range(8):
        for item in catalog.selected_cases():
            yield alignment, item
    for high in range(256):
        for low in range(256):
            item = catalog.row("all-pairs/%d/%d" % (high, low), 1,
                               (high, low, 165, 90), (2, 0, 1))
            yield (high + low) % 8, item


def arguments(item):
    return bytes.fromhex(item["arena_hex"]), tuple(int(word) for word in item["raw_words"])


def model(item):
    arena, words = arguments(item)
    return reference.hex_reference(item["entry"], arena, *words)


def complete_root(payload, alignment):
    return b"\xa5" * (32 + alignment) + payload + b"\x5a" * 32


class Buffer:
    def __init__(self, payload, alignment):
        self.initial = complete_root(payload, alignment)
        self.owner = (ctypes.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = ctypes.addressof(self.owner) + 32 + alignment
        self.length = len(payload)

    def complete(self):
        return bytes(self.owner)


def oracle_admitted(item, expected):
    if not expected["admitted"]:
        return False
    if item["entry"] == catalog.ENTRIES[0]:
        return True
    arena, words = arguments(item)
    return words[2] != 0 or (words[0] <= len(arena) and words[1] <= len(arena))


def expected_observation(index, alignment, item):
    expected = model(item)
    roots = [] if item["entry"] == catalog.ENTRIES[0] else [
        complete_root(bytes.fromhex(expected["after_hex"]), alignment).hex()]
    result = dict(result=expected["return"], complete_roots_hex=roots)
    return dict(index=index, alignment=alignment, case=item, **result,
                oracle=dict(result) if oracle_admitted(item, expected) else None)


def call_subject(loaded, item, alignment):
    arena, words = arguments(item)
    if item["entry"] == catalog.ENTRIES[0]:
        return dict(result=loaded[item["entry"]](*words), complete_roots_hex=[])
    buffer = Buffer(arena, alignment)
    value = loaded[item["entry"]](buffer.address, buffer.length, *words)
    return dict(result=value, complete_roots_hex=[buffer.complete().hex()])


def exact_definition(text, signature):
    matches = re.findall(r"(?m)^" + re.escape(signature) + r"\n\{[\s\S]*?^\}\n", text)
    native.require(len(matches) == 1, "Pinned Linux definition missing: " + signature)
    return matches[0]


def oracle_source():
    lock = json.loads(LOCK.read_bytes())
    selected = {}
    identities = {}
    for row in lock["source_files"]:
        if row["upstream_path"] not in ("lib/hexdump.c", "include/linux/hex.h", "include/uapi/asm-generic/errno-base.h"):
            continue
        path = ROOT / row["path"]
        raw = path.read_bytes()
        same((len(raw), native.sha(raw)), (row["bytes"], row["sha256"]), "Pinned Linux source changed")
        selected[row["upstream_path"]] = raw.decode()
        identities[row["path"]] = native.identity(path)
    native.require(set(selected) == {"lib/hexdump.c", "include/linux/hex.h", "include/uapi/asm-generic/errno-base.h"},
                   "Incomplete exact Linux source selection")
    source, header = selected["lib/hexdump.c"], selected["include/linux/hex.h"]
    constants = []
    for expression, text in (
        (r'^const char hex_asc\[\] = "0123456789abcdef";$', source),
        (r'^#define hex_asc_lo\(x\)[^\n]+$', header),
        (r'^#define hex_asc_hi\(x\)[^\n]+$', header),
        (r'^#define\s+EINVAL\s+22\b[^\n]*$', selected["include/uapi/asm-generic/errno-base.h"])):
        matches = re.findall(expression, text, re.M)
        native.require(len(matches) == 1, "Pinned Linux constant missing")
        constants.append(matches[0])
    prefix = "\n".join(("#include <stddef.h>", "typedef unsigned char u8;", "#define unlikely(value) (value)",
                         "#define hex_to_bin oracle_hex_to_bin", "#define hex2bin oracle_hex2bin",
                         "#define bin2hex oracle_bin2hex")) + "\n"
    bodies = [exact_definition(header, "static inline char *hex_byte_pack(char *buf, u8 byte)")]
    for signature in ("int hex_to_bin(unsigned char ch)", "int hex2bin(u8 *dst, const char *src, size_t count)",
                      "char *bin2hex(char *dst, const void *src, size_t count)"):
        bodies.append(exact_definition(source, signature))
    return prefix + "\n".join(constants + bodies), lock["commit"], identities


def build_oracle(output):
    text, commit, sources = oracle_source()
    source, library = output / "linux-reference.c", output / "linux-reference.so"
    source.write_text(text)
    compiler = shutil.which("cc")
    native.require(compiler is not None, "C compiler unavailable")
    argv = [compiler, "-std=gnu11", "-O2", "-fno-builtin", "-shared", "-fPIC", "-Wl,-Bsymbolic",
            "-Wl,-z,noexecstack", "-o", str(library), str(source)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    stdout, stderr = output / "linux-reference.stdout", output / "linux-reference.stderr"
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    native.require(result.returncode == 0 and not result.stderr, "Linux reference compilation failed")
    native.inspect_oracle_library(library, ORACLE_EXPORTS)
    loaded = ctypes.CDLL(str(library))
    loaded.oracle_hex_to_bin.argtypes, loaded.oracle_hex_to_bin.restype = [ctypes.c_ubyte], ctypes.c_int
    loaded.oracle_hex2bin.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    loaded.oracle_hex2bin.restype = ctypes.c_int
    loaded.oracle_bin2hex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    loaded.oracle_bin2hex.restype = ctypes.c_void_p
    receipt = dict(sources=sources, upstream_commit=commit, source=native.identity(source),
                   library=native.identity(library), compiler=native.identity(compiler), argv=argv,
                   stdout=native.identity(stdout), stderr=native.identity(stderr), exit_code=result.returncode)
    return loaded, receipt


def call_oracle(loaded, item, alignment):
    arena, words = arguments(item)
    if item["entry"] == catalog.ENTRIES[0]:
        value = loaded.oracle_hex_to_bin(words[0] & 255) & reference.MASK64
        return dict(result=value, complete_roots_hex=[])
    buffer = Buffer(arena, alignment)
    destination, source, count = words
    if item["entry"] == catalog.ENTRIES[1]:
        value = loaded.oracle_hex2bin(buffer.address + destination, buffer.address + source, count) & reference.MASK64
    else:
        value = loaded.oracle_bin2hex(buffer.address + destination, buffer.address + source, count) - buffer.address
    return dict(result=value, complete_roots_hex=[buffer.complete().hex()])


def protected_cases():
    for count in (0, 1, 2, 15, 255, 1024, 2048):
        source = bytes(b"19Af"[index % 4] for index in range(2 * count))
        yield catalog.row("protected/decode/%d" % count, 1, b"\xa5" * count + source, (0, count, count)), False
        payload = bytes((index * 71 + 19) & 255 for index in range(count))
        yield catalog.row("protected/encode/%d" % count, 2, payload + b"\xa5" * (2 * count), (count, 0, count)), False
        if count:
            for half in (0, 1):
                data = bytearray(b"\xa5" * count + source)
                data[-2 + half] = 47
                yield catalog.row("protected/partial/%d/%d" % (count, half), 1, data, (0, count, count)), False
    for entry in (1, 2):
        for count, destination, source in ((0, reference.MASK64, reference.MASK64), (2049, 0, 0),
                                          (reference.MASK64, 0, 0), (1, reference.MASK64, 0), (1, 0, reference.MASK64)):
            yield catalog.row("protected/refusal/%d/%d/%d/%d" % (entry, count, destination, source),
                              entry, b"12345678", (destination, source, count)), True
        yield catalog.row("protected/oversize/%d" % entry, entry, b"1" * 8193, (0, 0, 0)), True
    yield catalog.row("protected/invalid-high-readonly", 1, b"/0\xa5", (2, 0, 1)), True


def pointer_cases():
    for entry in catalog.ENTRIES[1:]:
        for length, destination, source, count in (
            (0, reference.MASK64, reference.MASK64, 0), (8192, reference.MASK64, reference.MASK64, 0),
            (8193, 0, 0, 0), (reference.MASK64, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 1),
            (8192, 0, 0, 2049), (8192, 0, 0, reference.MASK64),
            (8192, reference.MASK64, 0, 1), (8192, 0, reference.MASK64, 1)):
            result = (destination if entry == catalog.ENTRIES[2] else 0) if length <= 8192 and count == 0 else reference.CALLER_REFUSAL
            yield dict(entry=entry, length=length, raw_words=[destination, source, count], result=result)


def mapping_observation(before, after, readonly):
    size = ((len(before) + 64 + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE
    prefix = b"\xa5" * (size - len(before))
    return dict(logical_bytes=len(before), mapped_bytes=size, readonly_mapping=readonly,
                initial_complete_mapping_sha256=native.sha(prefix + before),
                observed_complete_mapping_sha256=native.sha(prefix + after),
                expected_complete_mapping_sha256=native.sha(prefix + after),
                complete_mapping_matches=True, payload_hex=after.hex(), canaries_unchanged=True,
                exact_logical_end_has_prot_none_page=True)


def expected_protected():
    rows = []
    for item, readonly in protected_cases():
        before, _ = arguments(item)
        expected = model(item)
        rows.append(dict(case=item, result=expected["return"],
                         root=mapping_observation(before, bytes.fromhex(expected["after_hex"]), readonly)))
    return dict(status="PASS", rows=rows, pointers=list(pointer_cases()), loaded_text_unchanged=True)


def protected_worker(build_report):
    loaded = native.Loaded(json.loads(build_report.read_bytes()))
    rows = []
    for item, readonly in protected_cases():
        before, words = arguments(item)
        expected = model(item)
        guard = GuardedView(before, readonly=readonly, guard_end=True)
        try:
            value = loaded[item["entry"]](guard.address, guard.length, *words)
            same(value, expected["return"], "Protected return differs")
            rows.append(dict(case=item, result=value, root=guard.check(bytes.fromhex(expected["after_hex"])) ))
        finally:
            guard.close()
    pointers = []
    for expected in pointer_cases():
        value = loaded[expected["entry"]](0, expected["length"], *expected["raw_words"])
        same(value, expected["result"], "Inaccessible-pointer shape refusal differs")
        pointers.append(dict(expected, result=value))
    loaded.check()
    print(json.dumps(dict(status="PASS", rows=rows, pointers=pointers, loaded_text_unchanged=True), sort_keys=True))


def run_protected(output, build_report):
    argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), "--protected", str(build_report)]
    result = subprocess.run(argv, capture_output=True, timeout=120)
    stdout, stderr = output / "protected.stdout", output / "protected.stderr"
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    receipt = dict(argv=argv, interpreter=native.identity(sys.executable), exit_code=result.returncode,
                   stdout=native.identity(stdout), stderr=native.identity(stderr))
    native.save(output / "protected-process.json", receipt)
    native.require(result.returncode == 0 and not result.stderr, "Protected child failed")
    same(json.loads(result.stdout), expected_protected(), "Protected complete observations differ")
    return native.identity(output / "protected-process.json")


def control_plans():
    rows = json.loads(MUTANTS.read_bytes())["mutants"]
    return [next(row for row in rows if row["label"] == name) for name in CONTROL_NAMES]


def control_source(plan):
    original = SOURCE.read_text()
    pattern = r"(?m)^fn " + re.escape(plan["function"]) + r"\([\s\S]*?^end\n"
    matches = list(re.finditer(pattern, original))
    native.require(len(matches) == 1, "Incorrect implementation function missing")
    match = matches[0]
    body = match.group()
    native.require(body.count(plan["old"]) == 1, "Incorrect implementation edit is ambiguous")
    return original[:match.start()] + body.replace(plan["old"], plan["new"], 1) + original[match.end():]


def expected_control(plan):
    values = {
        "scalar-uppercase": (reference.MASK64, b""),
        "decode-high-scale": (0, bytes.fromhex("41315100")),
        "decode-source-step": (0, bytes.fromhex("3132333412230000")),
        "encode-uppercase": (3, bytes.fromhex("ab414200")),
    }
    value, after = values[plan["label"]]
    return dict(result=value, complete_roots_hex=[] if not after else [complete_root(after, 0).hex()])


def run_controls(output, core, compiler_directory):
    rows = []
    for plan in control_plans():
        directory = output / "controls" / plan["label"]
        directory.mkdir(parents=True)
        source = directory / "subject.hepta"
        source.write_text(control_source(plan))
        built = native.build(directory / "build", source, EXPORTS, core, compiler_directory)
        loaded = native.Loaded(built)
        observed = call_subject(loaded, plan["witness"], 0)
        same(observed, expected_control(plan), "Incorrect native implementation observation differs")
        original = expected_observation(0, 0, plan["witness"])
        native.require(observed != {key: original[key] for key in observed}, "Incorrect implementation was not detected")
        loaded.check()
        rows.append(dict(name=plan["label"], case=plan["witness"], build_report=native.identity(directory / "build/report.json"),
                         native_calls=1, detected=True, **observed))
    return rows


def verify_oracle(receipt):
    text, commit, sources = oracle_source()
    same(receipt["sources"], sources, "Changed pinned C sources")
    same(receipt["upstream_commit"], commit, "Changed Linux commit")
    for key in ("source", "library", "compiler", "stdout", "stderr"):
        same(native.identity(receipt[key]["path"]), receipt[key], "Changed oracle artifact: " + key)
    native.inspect_oracle_library(receipt["library"]["path"], ORACLE_EXPORTS)
    same(Path(receipt["source"]["path"]).read_text(), text, "Wrong exact C definitions")
    same(receipt["exit_code"], 0, "Oracle compilation failed")
    same(Path(receipt["stderr"]["path"]).read_text(), "", "Oracle compiler diagnostics")
    compiler = receipt["argv"][0]
    same(native.identity(compiler), receipt["compiler"], "Wrong oracle compiler argument")
    same(receipt["argv"], [compiler, "-std=gnu11", "-O2", "-fno-builtin", "-shared", "-fPIC", "-Wl,-Bsymbolic",
                          "-Wl,-z,noexecstack", "-o", receipt["library"]["path"], receipt["source"]["path"]],
         "Changed oracle build command")


def verify_report(report):
    source_contract()
    same(report["schema"], SCHEMA, "Wrong campaign schema")
    same(report["status"], "PASS", "Incomplete campaign")
    same(report["scope"], SCOPE, "Changed qualification scope")
    same(report["inputs"], inputs(), "Changed campaign inputs")
    for key in ("build_report", "journal", "protected_process"):
        same(native.identity(report[key]["path"]), report[key], "Changed campaign artifact: " + key)
    build_report = json.loads(Path(report["build_report"]["path"]).read_bytes())
    same(build_report["source"], native.identity(SOURCE), "Wrong original source")
    same(build_report["exports"], EXPORTS, "Wrong original exports")
    native.verify_build(build_report)
    verify_oracle(report["linux_reference"])
    counts = dict(native_calls=0, linux_oracle_calls=0)
    with gzip.open(report["journal"]["path"], "rt") as stream:
        for index, (alignment, item) in enumerate(ordinary_cases()):
            expected = expected_observation(index, alignment, item)
            same(json.loads(next(stream)), expected, "Changed complete native/oracle observation")
            counts["native_calls"] += 1
            counts["linux_oracle_calls"] += expected["oracle"] is not None
        native.require(stream.read() == "", "Extra ordinary observations")
    protected = json.loads(Path(report["protected_process"]["path"]).read_bytes())
    for key in ("stdout", "stderr", "interpreter"):
        same(native.identity(protected[key]["path"]), protected[key], "Changed protected artifact")
    same(protected["exit_code"], 0, "Protected process failed")
    same(Path(protected["stderr"]["path"]).read_text(), "", "Protected process diagnostics")
    interpreter = protected["argv"][0]
    same(native.identity(interpreter), protected["interpreter"], "Wrong protected interpreter argument")
    same(protected["argv"], [interpreter, "-I", "-S", "-B", str(Path(__file__).resolve()), "--protected",
                             report["build_report"]["path"]], "Changed protected command")
    expected_guard = expected_protected()
    same(json.loads(Path(protected["stdout"]["path"]).read_bytes()), expected_guard, "Changed protected observations")
    counts["protected_calls"] = len(expected_guard["rows"]) + len(expected_guard["pointers"])
    same(len(report["controls"]), len(CONTROL_NAMES), "Incomplete compiled controls")
    for plan, row in zip(control_plans(), report["controls"], strict=True):
        same(native.identity(row["build_report"]["path"]), row["build_report"], "Changed control build report")
        controlled = json.loads(Path(row["build_report"]["path"]).read_bytes())
        native.verify_build(controlled)
        same(controlled["exports"], EXPORTS, "Wrong control exports")
        same(Path(controlled["source"]["path"]).read_text(), control_source(plan), "Wrong compiled control source")
        same(row, dict(name=plan["label"], case=plan["witness"], build_report=row["build_report"],
                       native_calls=1, detected=True, **expected_control(plan)), "Changed control observation")
    for key, value in counts.items():
        same(report[key], value, "Changed count: " + key)
    same(report["loaded_text_unchanged"], True, "Changed loaded-text claim")
    return dict(status="PASS", saved_observations=counts["native_calls"], linux_oracle_observations=counts["linux_oracle_calls"],
                protected_observations=counts["protected_calls"], compiled_incorrect_observations=len(CONTROL_NAMES),
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    source_contract()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", scope=SCOPE, inputs=inputs())
    try:
        built = native.build(output / "build", SOURCE, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        loaded = native.Loaded(built)
        oracle, report["linux_reference"] = build_oracle(output)
        counts = dict(native_calls=0, linux_oracle_calls=0)
        journal = output / "observations.jsonl.gz"
        with gzip.open(journal, "xt") as stream:
            for index, (alignment, item) in enumerate(ordinary_cases()):
                expected = expected_observation(index, alignment, item)
                observed = call_subject(loaded, item, alignment)
                same(observed, {key: expected[key] for key in observed}, "Native observation differs at " + str(index))
                oracle_row = call_oracle(oracle, item, alignment) if expected["oracle"] is not None else None
                same(oracle_row, expected["oracle"], "Pinned Linux observation differs at " + str(index))
                stream.write(json.dumps(dict(index=index, alignment=alignment, case=item, oracle=oracle_row, **observed),
                                        sort_keys=True) + "\n")
                counts["native_calls"] += 1
                counts["linux_oracle_calls"] += oracle_row is not None
        loaded.check()
        report.update(counts, journal=native.identity(journal), loaded_text_unchanged=True)
        report["protected_process"] = run_protected(output, output / "build/report.json")
        guard = expected_protected()
        report["protected_calls"] = len(guard["rows"]) + len(guard["pointers"])
        report["controls"] = run_controls(output, args.core_compiler, args.disjoint_compiler_dir)
        report["status"] = "PASS"
        verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({key: report[key] for key in ("status", "native_calls", "linux_oracle_calls", "protected_calls")}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected", type=Path)
    args = parser.parse_args()
    native.require(not sys.flags.optimize, "Assertions must remain enabled")
    if args.verify_only:
        print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes())), sort_keys=True))
    elif args.protected:
        protected_worker(args.protected)
    else:
        native.require(all((args.core_compiler, args.disjoint_compiler_dir, args.output)), "Native inputs and fresh output required")
        campaign(args)


if __name__ == "__main__":
    main()
